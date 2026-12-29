# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
edhctl placement-history -- what an ordered candidate list actually did.

Reads the placement-history DynamoDB table directly, the way `userprefs` reads
the user-preferences table: no Flask app context and no web-tier config import.

DOMAIN-NEUTRAL. `--domain vdi_capacity_group --subject <group id>` today; an
HPC queue recording its own history is read with `--domain hpc_queue` and no
change to this command.

Three views, because they answer different questions:

    summary   per candidate, in LAUNCH units: how many attempts reached this
              priority and how many it placed. "0 of 12" is a priority that
              refuses every time; "no history" is one nothing got to.
    az        per (candidate, Availability Zone), in PROBE units: how many
              times that pair was asked for capacity and what it answered.
              One request asking three AZs is one launch and three probes --
              the two are never added together.
    raw       the underlying records, newest first, so any number above can be
              traced back to the launches behind it.
"""

import logging
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import click

from commands.common import get_cluster_id, print_output
from utils.aws import boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.validators import Validators

# ONE implementation of the vocabulary and the aggregation, shared with
# web_interface/helpers/placement_history.py. Both were duplicated here and
# drifted: this command counted every candidate order while the web helper
# counted only the current one, so the same data read two ways disagreed.
# utils/placement_aggregate imports nothing but the standard library, so it
# does not breach this command's no-web-tier-config rule.
from utils.placement_aggregate import (
    AGGREGATE_MAX_RECORDS,
    DEFAULT_WINDOW_DAYS,
    QUERY_LIMIT,
    RETENTION_DAYS,
    _DOMAIN_RE,
    build_stats,
    plain_numbers,
    plan_key,
)

logger = logging.getLogger("soca_logger")

_TABLE_SUFFIX = "-placement-history"

# Probe results, in the order they are worth reading.
_PROBE_COLUMNS = (
    "reserved",
    "reservation_unavailable",
    "reservation_unreadable",
    "insufficient_capacity",
    "quota_exceeded",
    "throttled",
    "not_authorized",
    "unsupported",
    "error",
)


def _fail(message):
    print_output(message=message, error=True)
    sys.exit(1)




def _validate_domain(ctx, param, value):
    """click callback: reject a malformed --domain before any query runs."""
    if not _DOMAIN_RE.match(str(value or "")):
        raise click.BadParameter(
            f"{value!r} is not a valid domain. Expected a lower-case slug "
            f"starting with a letter, e.g. vdi_capacity_group or hpc_queue."
        )
    return value


def _ddb_resource():
    _resp = utils_boto3.get_boto(service_name="dynamodb", resource=True)
    if _resp.get("success") is False:
        _fail(message=f"Unable to get a DynamoDB resource: {_resp.get('message')}")
    return _resp.message


def _table_name() -> str:
    """The placement-history table, or exit saying why it cannot be read.

    Mirrors helpers/placement_history.table_name() in the web tier and is kept
    in step with it by name on purpose -- if one changes, the other has to.
    There is no second table to fall back to: {cluster}-vdi-launch-history
    holds launch-checkpoint durations for the ETA feature, a different dataset
    under different keys, so querying it here would report no history rather
    than report that this cluster has no placement table.
    """
    _cluster = get_cluster_id()
    if not _cluster:
        _fail(message="Unable to determine the cluster id")
    _name = f"{_cluster}{_TABLE_SUFFIX}"
    _resp = utils_boto3.get_boto(service_name="dynamodb")
    if _resp.get("success") is False:
        _fail(message=f"Unable to get a DynamoDB client: {_resp.get('message')}")
    _client = _resp.message
    try:
        _client.describe_table(TableName=_name)
        return _name
    except _client.exceptions.ResourceNotFoundException:
        _fail(
            message=(
                f"{_name} does not exist. A cluster upgraded in place does not "
                f"get it, because EDH performs no CloudFormation stack update, "
                f"so there is no placement history to read."
            )
        )
    except Exception as _err:  # noqa: BLE001 - reported, never swallowed
        _fail(message=f"Unable to read {_name}: {_err}")


def _records(domain, subject, window_days, limit):
    """Up to `limit` records for one subject inside the window, newest first.

    Follows the query's pages. One Query answers at most QUERY_LIMIT items and
    at most 1 MB, so a single call cannot be assumed to have returned the whole
    window -- and a short page is not proof of the end either. Reading only the
    first page made every figure in the summary and az views report on the
    newest slice while presenting itself as complete.

    A read that stops at `limit` with pages still outstanding says so on
    stderr, which keeps stdout valid for --output json.
    """
    from boto3.dynamodb.conditions import Key

    _cutoff = (
        datetime.now(timezone.utc)
        - timedelta(days=max(_int(value=window_days), 1))
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _table = _ddb_resource().Table(_table_name())
    _want = max(_int(value=limit), 1)
    _condition = (
        Key("pk").eq(f"PLACEMENT#{domain}#{subject}")
        & Key("sk").gte(f"PLACE#{_cutoff}#")
    )
    _items = []
    _start_key = None
    try:
        while True:
            _page_args = {
                "KeyConditionExpression": _condition,
                "ScanIndexForward": False,
                "Limit": min(_want - len(_items), QUERY_LIMIT),
            }
            if _start_key is not None:
                _page_args["ExclusiveStartKey"] = _start_key
            _resp = _table.query(**_page_args)
            _items.extend(_resp.get("Items", []) or [])
            _start_key = _resp.get("LastEvaluatedKey")
            if not _start_key or Validators.is_list_length_greater_equal_than(
                value=_items, number=_want
            ):
                break
    except Exception as err:  # noqa: BLE001
        _fail(message=f"Query failed: {err}")
    if _start_key and Validators.is_list_length_greater_equal_than(
        value=_items, number=_want
    ):
        click.echo(
            f"warning: {domain}/{subject} has more than {_want} records in "
            f"the last {window_days} day(s). Read the newest {len(_items)}; "
            f"the figures below cover that subset only.",
            err=True,
        )
    return plain_numbers(value=_items)


def _int(value, default: int = 0) -> int:
    """Cast via SocaCastEngine, falling back to the default.

    The default is substituted BEFORE the cast: passing None through
    cast_as(int) logs a CAST_ERROR with a stack trace, and an absent field in
    an advisory record is an ordinary state rather than an error.
    """
    _cast = SocaCastEngine(data=value if value else default).cast_as(
        expected_type=int
    )
    return _cast.message if _cast.success else default


@click.group(name="placement-history")
def placement_history():
    """Placement history for an ordered list of instance candidates."""


_domain_option = click.option(
    "--domain",
    default="vdi_capacity_group",
    show_default=True,
    callback=_validate_domain,
    help="Owner of the candidate list, e.g. vdi_capacity_group / hpc_queue",
)
_subject_option = click.option(
    "--subject", required=True, help="Id of the candidate list in its domain"
)
_window_option = click.option(
    "--window-days",
    default=DEFAULT_WINDOW_DAYS,
    show_default=True,
    type=int,
    help=f"Look-back window; capped at the {RETENTION_DAYS}-day retention",
)


@placement_history.command(name="summary")
@_domain_option
@_subject_option
@_window_option
@click.option("--output", default="text", help="text | json | yaml")
def ph_summary(domain, subject, window_days, output):
    """Per candidate: attempts at it, and how many it placed."""
    _window = min(window_days, RETENTION_DAYS)
    _items = _records(
        domain=domain,
        subject=subject,
        window_days=_window,
        limit=AGGREGATE_MAX_RECORDS,
    )
    if not _items:
        print_output(
            message=f"No placement history for {domain}/{subject} in the last "
            f"{_window} day(s).",
            output=output,
        )
        return

    # LAUNCH units are counted against ONE candidate order. This command has
    # no Aurora access, so it cannot read the subject's order as it stands
    # now -- it counts against the order on the NEWEST record and names it, so
    # the figure is reproducible and any disagreement with the web UI has a
    # visible reason instead of being a mystery.
    _reference = (_items[0].get("plan") or []) if _items else []
    _ref_key = plan_key(plan=_reference)
    _stats = build_stats(
        items=_items,
        domain=domain,
        subject_id=subject,
        current_plan_key=_ref_key,
        window_days=_window,
    ).message
    _by = _stats.get("by_candidate") or {}

    _outcomes = defaultdict(int)
    for _it in _items:
        _outcomes[str(_it.get("outcome") or "")] += 1

    if output in ("json", "yaml"):
        print_output(
            message={
                "domain": domain,
                "subject_id": subject,
                "window_days": _window,
                "records": len(_items),
                "outcomes": dict(_outcomes),
                "counted_against_order": [
                    {"instance_type": _t, "lifecycle": _l} for _t, _l in _ref_key
                ],
                "other_order_total": _stats.get("other_order_total", 0),
                "candidates": [
                    {
                        "instance_type": _k.partition("|")[0],
                        "purchasing_option": _k.partition("|")[2],
                        "reached": _v.get("reached", 0),
                        "served": _v.get("served", 0),
                        "refused": _v.get("refused", 0),
                        "pool_served": _v.get("pool_served", 0),
                    }
                    for _k, _v in sorted(_by.items())
                ],
            },
            output=output,
        )
        return

    _ref_text = " > ".join(f"{_t}/{_l}" for _t, _l in _ref_key) or "(none)"
    _lines = [
        f"{domain}/{subject} -- last {_window} day(s), {len(_items)} record(s)",
        "  outcomes: "
        + ", ".join(f"{_k}={_v}" for _k, _v in sorted(_outcomes.items())),
        f"  counted against order: {_ref_text}",
    ]
    _other = _stats.get("other_order_total", 0)
    if _other:
        _lines.append(
            f"  {_other} record(s) written under a different order are not "
            f"counted below"
        )
    _lines += [
        "",
        # "placed of attempts", the same pair the admin page's History column
        # shows. NOT "served": the web UI reserves that word for a pool claim,
        # which it calls out as not an attempt at capacity, so using it here
        # for the capacity success inverts the meaning between two surfaces.
        # The JSON keys stay served/reached -- those mirror build_stats, which
        # the web helper and /api/placement also read.
        f"  {'instance type':22s} {'buy':10s} {'placed/attempts':>15s} "
        f"{'refused':>8s} {'pool':>6s}",
    ]
    for _k, _v in sorted(_by.items()):
        _type, _, _life = _k.partition("|")
        _r = _v.get("reached", 0)
        _s = _v.get("served", 0)
        _lines.append(
            f"  {_type:22s} {_life:10s} "
            f"{(str(_s) + '/' + str(_r)) if _r else 'no history':>15s} "
            f"{_v.get('refused', 0):>8d} {_v.get('pool_served', 0):>6d}"
        )
    print_output(message="\n".join(_lines), output=output)


@placement_history.command(name="az")
@_domain_option
@_subject_option
@_window_option
@click.option("--output", default="text", help="text | json | yaml")
def ph_az(domain, subject, window_days, output):
    """Per (candidate, AZ): capacity probes and what each answered."""
    _window = min(window_days, RETENTION_DAYS)
    _items = _records(
        domain=domain,
        subject=subject,
        window_days=_window,
        limit=AGGREGATE_MAX_RECORDS,
    )

    # Counted by the shared aggregation, not here. Hand-rolling this loop is
    # what let the two readers drift before, and it diverged again on
    # malformed input: an unrecognized result was counted under its own name,
    # which is in no column below, so it inflated probes while appearing
    # nowhere; and a non-dict attempt raised AttributeError and took the
    # command down. build_stats normalizes both.
    #
    # The reference order does not affect this view. PROBE units are never
    # filtered by candidate order -- "g6.2xlarge refused in use2-az1" is a
    # fact about a type and an AZ, not about where that type sat in a ladder --
    # so the order is supplied only because build_stats takes one, and the
    # newest record's order is used for consistency with `summary`.
    _reference = (_items[0].get("plan") or []) if _items else []
    _stats = build_stats(
        items=_items,
        domain=domain,
        subject_id=subject,
        current_plan_key=plan_key(plan=_reference),
        window_days=_window,
    ).message
    _cells = {
        tuple(_k.split("|", 1)): _v
        for _k, _v in (_stats.get("by_candidate_az") or {}).items()
        if "|" in _k
    }

    if not _cells:
        print_output(
            message=f"No per-AZ capacity probes recorded for {domain}/{subject} in "
            f"the last {_window} day(s). Pool claims and spot priorities "
            f"record no probes, because neither asks EC2 for capacity.",
            output=output,
        )
        return

    if output in ("json", "yaml"):
        print_output(
            message={
                "domain": domain,
                "subject_id": subject,
                "window_days": _window,
                "cells": [
                    {
                        "instance_type": _k[0],
                        "az": _k[1],
                        **{_c: _v.get(_c, 0) for _c in ("probes",) + _PROBE_COLUMNS},
                    }
                    for _k, _v in sorted(_cells.items())
                ],
            },
            output=output,
        )
        return

    _used = [
        _c for _c in _PROBE_COLUMNS
        if any(_v.get(_c) for _v in _cells.values())
    ]
    _header = (
        f"  {'instance type':22s} {'az':12s} {'probes':>7s} "
        + " ".join(f"{_c[:13]:>14s}" for _c in _used)
    )
    _lines = [
        f"{domain}/{subject} -- per-AZ capacity probes, last {_window} day(s)",
        "  one request asking three AZs is three probes, not three launches",
        "",
        _header,
    ]
    for _k, _v in sorted(_cells.items()):
        _lines.append(
            f"  {_k[0]:22s} {_k[1]:12s} {_v.get('probes', 0):>7d} "
            + " ".join(f"{_v.get(_c, 0):>14d}" for _c in _used)
        )
    print_output(message="\n".join(_lines), output=output)


@placement_history.command(name="raw")
@_domain_option
@_subject_option
@_window_option
@click.option("--limit", default=25, show_default=True, type=int)
@click.option("--output", default="json", help="text | json | yaml")
def ph_raw(domain, subject, window_days, limit, output):
    """The underlying records, newest first."""
    _window = min(window_days, RETENTION_DAYS)
    _items = _records(domain=domain, subject=subject, window_days=_window, limit=min(limit, QUERY_LIMIT))
    if output == "text":
        if not _items:
            print_output(message="No records.", output=output)
            return
        _lines = []
        for _it in _items:
            _lines.append(
                f"{_it.get('recorded_on') or '-'} {_it.get('outcome') or '-':10s} "
                f"{_it.get('placed_type') or '-':22s} "
                f"az={_it.get('placed_az') or '-':12s} "
                f"rank={_int(value=_it.get('rank')) or '-'} "
                f"probes={len(_it.get('attempts') or [])} "
                f"session={_it.get('session_uuid') or '-'}"
            )
        print_output(message="\n".join(_lines), output=output)
        return
    print_output(message=_items, output=output)
