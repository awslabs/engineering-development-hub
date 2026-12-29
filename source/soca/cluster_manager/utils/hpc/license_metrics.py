# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""CloudWatch metric schema for license availability, and its emitters.

Namespace: EDH/Licenses

    MetricName          Unit    Emitted by          Providers   Dimensions
    ------------------  ------  ------------------  ----------  -------------------
    LicensesIssued      Count   metrics sweep       flexlm      ClusterId, Resource
    LicensesInUse       Count   metrics sweep       flexlm      ClusterId, Resource
    LicensesAvailable   Count   metrics sweep       flexlm      ClusterId, Resource
    LicenseQueryFailed  Count   metrics sweep       all         ClusterId, Resource
    LicenseDenied       Count   dispatcher refusal  all         ClusterId, Resource
    LicenseDenied       Count   dispatcher refusal  all         ClusterId

Resource is the scheduler resource name from the license mapping, for example
ansys_lic_hpcpack. It is the stable identifier, so adding a daemon entry to the
configuration starts its metrics with no code change. Application and feature
labels are derivable from that name (see license_registry.split_resource_name)
and are deliberately NOT dimensions: they would multiply the series count
without letting an alarm say anything the Resource dimension cannot.

Three decisions worth knowing before changing this schema:

1. LicenseDenied is emitted TWICE, once with the Resource dimension and once
   with ClusterId alone. CloudWatch never aggregates across dimension values,
   so a cluster-wide "any license was denied in the last 24 hours" alarm cannot
   read per-Resource datums, and an alarm declaring no dimensions over
   dimensioned data stays in INSUFFICIENT_DATA forever. The level metrics are
   not dual-emitted: summing available seats across unrelated features is not a
   number anyone should alarm on.

2. LicenseQueryFailed is emitted on every sweep, 0 on success and 1 on failure,
   rather than only when a query fails. A metric that appears only on failure is
   indistinguishable from one that was never emitted, which is the trap the
   AWS/Usage quota metrics fall into: an absent datapoint reads as "unknown",
   not as "fine".

3. The configured `minus` reserve pool is not a metric. It is static
   configuration, readable where it is set, and a paid metric series per
   feature for a constant buys nothing. LicensesIssued is the raw seat count
   the license server reported, so (issued - available - in_use) recovers the
   reserve without a series of its own.

These metrics are observational. The dispatcher's own check at dispatch time
stays the authority on whether a job may start; nothing here is a gate.
"""

import logging
import os
from itertools import islice
from typing import Optional

import utils.aws.boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.hpc.license_check import SocaLicenseQuery
from utils.hpc.license_registry import resolve_license_daemons
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

METRIC_NAMESPACE = "EDH/Licenses"

METRIC_ISSUED = "LicensesIssued"
METRIC_IN_USE = "LicensesInUse"
METRIC_AVAILABLE = "LicensesAvailable"
METRIC_QUERY_FAILED = "LicenseQueryFailed"
METRIC_DENIED = "LicenseDenied"

# Providers whose query reports the full pool rather than only an availability
# count. A script provider prints one integer by contract, so it can only
# support LicensesAvailable; see the sweep below.
_FULL_DETAIL_PROVIDERS = ("flexlm",)


def _cluster_id() -> Optional[str]:
    """Cluster id for the ClusterId dimension, or None when it cannot be read.

    EDH_CLUSTER_ID is the only source, deliberately. SocaConfig would be the
    obvious fallback, but it builds its own parameter prefix out of this same
    variable (`/edh/{os.environ.get('EDH_CLUSTER_ID')}` in SocaConfig.__init__),
    so SocaConfig(key="/configuration/ClusterId") reads /edh/None/... and fails
    for exactly the reason the env lookup did. A fallback through it would be
    dead code that hides the real cause.

    Both emitters do have the variable: the dispatcher is launched by
    orchestrator/jobs_dispatcher.sh, which does `set -a; source /etc/environment`
    before exec'ing python, and the web tier inherits it from its own unit. A
    missing value is therefore a broken environment, so it is logged at error
    level instead of being swallowed.
    """
    _value = os.environ.get("EDH_CLUSTER_ID")
    if Validators.is_string(value=_value):
        return _value
    logger.error(
        "license metrics: EDH_CLUSTER_ID is not set, no license metric can be "
        "published; source /etc/environment in the caller's environment"
    )
    return None


def _put(metric_data: list) -> bool:
    """Publish a prepared MetricData list. Returns False on failure.

    Metrics never break the caller: a dispatcher cycle must not fail because
    CloudWatch did, and neither must a scheduled sweep.
    """
    if not metric_data:
        return True
    try:
        _client = utils_boto3.get_boto(service_name="cloudwatch")
        if _client.get("success") is False:
            logger.warning(
                "license metrics: no cloudwatch client: %s", _client.get("message")
            )
            return False
        _client.message.put_metric_data(
            Namespace=METRIC_NAMESPACE, MetricData=metric_data
        )
        return True
    except Exception as err:
        logger.warning("license metrics: put_metric_data failed: %s", err)
        return False


def _batched(items: list, size: int):
    """Yield `items` in consecutive chunks of at most `size` entries.

    islice rather than a range over len(): the house validation rules forbid
    a bare len(), and this also avoids materialising index arithmetic for a
    list that is only ever walked once.
    """
    _iterator = iter(items)
    for _chunk in iter(lambda: list(islice(_iterator, size)), []):
        yield _chunk


def _add_datum(
    metric_data: list, metric_name: str, value, dimensions: list
) -> bool:
    """Append one MetricData entry, dropping it if the value is not numeric.

    PutMetricData rejects the whole call when any datum carries a non-numeric
    Value, so one unparseable seat count would discard the levels of every
    other feature batched with it. Dropping just that datum keeps the rest of
    the sweep publishable.
    """
    _value = SocaCastEngine(data=value).cast_as(expected_type=float)
    if _value.get("success") is False:
        logger.warning(
            "license metrics: %s value %r is not a number, dropping the datum",
            metric_name,
            value,
        )
        return False
    metric_data.append(
        {
            "MetricName": metric_name,
            "Value": _value.get("message"),
            "Unit": "Count",
            "Dimensions": dimensions,
        }
    )
    return True


def _resource_dimensions(cluster_id: str, resource_name: str) -> list:
    return [
        {"Name": "ClusterId", "Value": cluster_id},
        {"Name": "Resource", "Value": resource_name},
    ]


_denial_batch: list = []


def queue_denial(
    resource_name: str, requested: int, available: int
) -> SocaResponse:
    """Accumulate one denial for a single batched publish.

    The dispatcher re-evaluates the same queued jobs every cycle, so emitting
    inline made one PutMetricData request per denied job per cycle: an
    unbounded stream of billed, TPS-limited calls on exactly the cluster that
    is already starved. Queuing keeps the per-denial count exact -- two datums
    per denial, as before -- and flush_denials() publishes the whole cycle in
    one request.
    """
    _cluster = _cluster_id()
    if _cluster is None:
        return SocaError.GENERIC_ERROR(
            helper="EDH_CLUSTER_ID is not set, cannot emit LicenseDenied for "
            f"{resource_name}"
        )
    logger.info(
        "license denied resource=%s requested=%s available=%s",
        resource_name,
        requested,
        available,
    )
    _add_datum(
        metric_data=_denial_batch,
        metric_name=METRIC_DENIED,
        value=1,
        dimensions=_resource_dimensions(
            cluster_id=_cluster, resource_name=resource_name
        ),
    )
    _add_datum(
        metric_data=_denial_batch,
        metric_name=METRIC_DENIED,
        value=1,
        dimensions=[{"Name": "ClusterId", "Value": _cluster}],
    )
    return SocaResponse(success=True, message="denial queued")


def flush_denials() -> SocaResponse:
    """Publish every queued denial, one PutMetricData call per 1000 datums.

    Safe to call with nothing queued, and registered with atexit by the
    dispatcher so a cycle's denials go out in one request when the process
    exits. A failed chunk is dropped rather than retried: the queue is cleared
    before publishing, and there is no next cycle in a process that is exiting.
    The failure is logged at WARNING by _put and returned to the caller.
    """
    global _denial_batch
    if not _denial_batch:
        return SocaResponse(success=True, message="no denials queued")
    _pending = _denial_batch
    _denial_batch = []
    _published = True
    for _chunk in _batched(items=_pending, size=1000):
        if not _put(metric_data=_chunk):
            _published = False
    if not _published:
        return SocaError.AWS_API_ERROR(
            service_name="cloudwatch",
            helper=f"Unable to publish one or more {METRIC_DENIED} batches",
        )
    return SocaResponse(
        success=True,
        message=f"{sum(1 for _ in _pending)} {METRIC_DENIED} datums published",
    )


def emit_denied(resource_name: str, requested: int, available: int) -> SocaResponse:
    """Record one denial immediately. Queue and flush in one call.

    Kept for callers that have a single denial to report. The dispatcher uses
    queue_denial() across its cycle and flushes once, so it does not pay one
    PutMetricData request per denied job.
    """
    _queued = queue_denial(
        resource_name=resource_name, requested=requested, available=available
    )
    if _queued.get("success") is False:
        return _queued
    return flush_denials()


def collect_and_emit(mapping_file: Optional[str] = None) -> SocaResponse:
    """Query every configured license daemon once and publish its levels.

    Consumed in-process by the scheduled task; never an HTTP response, so no
    .as_flask() here. Returns a per-resource summary so the task can log what
    the cycle actually saw.

    A single daemon that cannot be queried produces LicenseQueryFailed=1 for
    that resource and does not stop the rest of the sweep: one unreachable
    license server must not blind the dashboard to every other feature.
    """
    _cluster = _cluster_id()
    if _cluster is None:
        return SocaError.GENERIC_ERROR(
            helper="EDH_CLUSTER_ID is not set, cannot emit license metrics"
        )

    _config = resolve_license_daemons(mapping_file=mapping_file)
    if _config.get("success") is False:
        return _config

    _settings = _config.get("message").get("settings") or {}
    _daemons = _config.get("message").get("daemons") or {}
    _lmutil_path = _settings.get("flexlm_lmutil_path")

    _metric_data = []
    _summary = {"queried": 0, "failed": 0, "skipped": 0, "resources": {}}

    for _resource_name, _daemon in _daemons.items():
        if not Validators.is_dict(value=_daemon):
            _summary["skipped"] += 1
            _summary["resources"][_resource_name] = "malformed entry"
            continue

        _provider = _daemon.get("provider")
        _dimensions = _resource_dimensions(
            cluster_id=_cluster, resource_name=_resource_name
        )

        if _provider not in _FULL_DETAIL_PROVIDERS:
            # A script provider reports one integer (available) by contract, and
            # its query path currently lives in the dispatcher with an ownership
            # check written against the dispatcher's own euid. Reusing it from
            # the web tier would change what that check means, so the sweep
            # reports the resource as unmeasured rather than guessing.
            _summary["skipped"] += 1
            _summary["resources"][_resource_name] = f"provider {_provider!r} not swept"
            continue

        if not Validators.is_string(value=_lmutil_path):
            _add_datum(
                metric_data=_metric_data,
                metric_name=METRIC_QUERY_FAILED,
                value=1,
                dimensions=_dimensions,
            )
            _summary["failed"] += 1
            _summary["resources"][_resource_name] = "flexlm_lmutil_path is not set"
            continue

        try:
            _query = SocaLicenseQuery(
                server=_daemon.get("server"),
                port=_daemon.get("port"),
                feature=_daemon.get("feature"),
                minus=_daemon.get("minus", 0),
            ).flexlm_detail(lmutil_path=_lmutil_path)
        except Exception as err:
            _add_datum(
                metric_data=_metric_data,
                metric_name=METRIC_QUERY_FAILED,
                value=1,
                dimensions=_dimensions,
            )
            _summary["failed"] += 1
            _summary["resources"][_resource_name] = f"query raised: {err}"
            continue

        if _query.get("success") is False:
            _add_datum(
                metric_data=_metric_data,
                metric_name=METRIC_QUERY_FAILED,
                value=1,
                dimensions=_dimensions,
            )
            _summary["failed"] += 1
            _message = SocaCastEngine(data=_query.get("message")).cast_as(
                expected_type=str
            )
            _summary["resources"][_resource_name] = (
                _message.get("message")
                if _message.get("success")
                else "unprintable error"
            )
            continue

        _detail = _query.get("message")
        for _metric_name, _value in (
            (METRIC_ISSUED, _detail.get("issued")),
            (METRIC_IN_USE, _detail.get("in_use")),
            (METRIC_AVAILABLE, _detail.get("available")),
            (METRIC_QUERY_FAILED, 0),
        ):
            _add_datum(
                metric_data=_metric_data,
                metric_name=_metric_name,
                value=_value,
                dimensions=_dimensions,
            )
        _summary["queried"] += 1
        _summary["resources"][_resource_name] = (
            f"issued={_detail.get('issued')} in_use={_detail.get('in_use')} "
            f"available={_detail.get('available')}"
        )

    # One PutMetricData call per 1000 datums is the API ceiling; a cluster would
    # need 250 flexlm features to reach it, so chunk rather than assume.
    _published = True
    for _chunk in _batched(items=_metric_data, size=1000):
        if not _put(metric_data=_chunk):
            _published = False

    _summary["published"] = _published
    _summary["datums"] = sum(1 for _ in _metric_data)
    if not _published:
        return SocaError.AWS_API_ERROR(
            service_name="cloudwatch",
            helper=f"Unable to publish one or more license metric batches: {_summary}",
        )
    return SocaResponse(success=True, message=_summary)
