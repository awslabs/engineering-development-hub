# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Admin -> Cluster Status -> Operations.

One page answering the questions an operator opens a dashboard to ask: what is
running, what is waiting and for how long, whether the license pools have room,
and whether shared storage is saturated. Read-only.

Section logic lives in utils/operations/service.py; this module owns the HTTP
boundary and the fan-out. The fan-out copies the sibling DCV overview page:
each section runs under its own budget and degrades to an error dict, so one
slow or unreachable source cannot push the render past the ALB idle timeout or
blank the whole page.
"""

import logging
import time
from typing import Any, Dict

from flask import Blueprint, jsonify, render_template

from decorators import admin_only, login_required
from utils.config import SocaConfig
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

admin_cluster_status_operations = Blueprint(
    "admin_cluster_status_operations",
    __name__,
    template_folder="templates",
)

# Per-section budget. The page fans out to the scheduler, OpenSearch and two
# CloudWatch namespaces; capping each keeps a single slow dependency from
# taking the page past the ALB idle timeout (~60s).
_SECTION_BUDGET_S = 20


def _timed_section(name, fn, **kwargs):
    """Run one section, logging elapsed time and degrading to an error dict
    rather than raising, so one bad section cannot fail the page.

    The section functions return a SocaResponse whose message is the panel
    dict; this is where that is unwrapped, so the template sees one shape per
    section however the section ended. A SocaError from a section means it
    could not be assembled at all, and renders through the same error field a
    partially readable section uses.
    """
    _t0 = time.monotonic()
    try:
        _resp = fn(**kwargs)
        _elapsed = time.monotonic() - _t0
        logger.info("operations: section '%s' completed in %.2fs", name, _elapsed)
        if _resp.get("success") is False:
            return {
                "available": False,
                "error": f"{name} error: {_resp.get('message')}",
                "_elapsed_s": round(_elapsed, 2),
            }
        _out = _resp.get("message")
        if not Validators.is_dict(value=_out):
            # A section that answered with something other than a panel dict is
            # a broken contract, not a missing reading. Said out loud in the
            # panel rather than returned as-is, which rendered an empty panel
            # that reads as a measurement of nothing.
            logger.warning(
                "operations: section '%s' returned no panel dict: %r", name, _out
            )
            return {
                "available": False,
                "error": f"{name} returned no panel data",
                "_elapsed_s": round(_elapsed, 2),
            }
        _out.setdefault("_elapsed_s", round(_elapsed, 2))
        return _out
    except Exception as err:  # noqa: BLE001 - a section degrades, never crashes the page
        _elapsed = time.monotonic() - _t0
        logger.warning(
            "operations: section '%s' failed after %.2fs: %s", name, _elapsed, err
        )
        return {
            "available": False,
            "error": f"{name} error: {err}",
            "_elapsed_s": round(_elapsed, 2),
        }


def _run_sections(sections):
    """Run sections concurrently under gevent with a per-section budget,
    falling back to serial execution where gevent is absent (unit tests)."""
    try:
        import gevent
    except Exception:  # noqa: BLE001 - gevent absent: run serially
        gevent = None

    if gevent is None:
        return {
            n: _timed_section(name=n, fn=fn, **kw)
            for n, (fn, kw) in sections.items()
        }

    _jobs = {
        n: gevent.spawn(_timed_section, name=n, fn=fn, **kw)
        for n, (fn, kw) in sections.items()
    }
    gevent.joinall(list(_jobs.values()), timeout=_SECTION_BUDGET_S)
    _out = {}
    for _name, _job in _jobs.items():
        if _job.ready():
            _out[_name] = (
                _job.value
                if _job.successful()
                else {"available": False, "error": f"{_name} error: {_job.exception}"}
            )
        else:
            _job.kill(block=False)
            logger.warning(
                "operations: section '%s' exceeded %ss budget", _name, _SECTION_BUDGET_S
            )
            _out[_name] = {
                "available": False,
                "error": f"{_name} timed out after {_SECTION_BUDGET_S}s",
            }
    return _out


def _cluster_id() -> str:
    _resp = SocaConfig(key="/configuration/ClusterId").get_value()
    _value = _resp.get("message") if _resp.get("success") else None
    return _value if Validators.is_string(value=_value) else ""


def _build_snapshot() -> Dict[str, Any]:
    from utils.operations import service

    return _run_sections(
        sections={
            "queue_now": (service.queue_now, {}),
            "queue_wait": (service.queue_wait, {}),
            "licenses": (service.licenses, {}),
            "storage": (service.storage, {}),
            "commitments": (service.commitments, {}),
        }
    )


@admin_cluster_status_operations.route(
    "/admin/cluster_status/operations", methods=["GET"]
)
@login_required
@admin_only
def operations():
    _snapshot = _build_snapshot()
    return render_template(
        "admin/cluster_status/operations.html",
        page="admin_cluster_status_operations",
        snapshot=_snapshot,
        cluster_id=_cluster_id(),
    )


@admin_cluster_status_operations.route(
    "/admin/cluster_status/operations.json", methods=["GET"]
)
@login_required
@admin_only
def operations_json():
    """Same snapshot as JSON, so the page can refresh without a full render
    and so an operator without a console can curl it."""
    return jsonify(_build_snapshot())
