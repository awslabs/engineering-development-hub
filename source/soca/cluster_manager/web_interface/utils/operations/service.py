# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Operations overview service layer.

Assembles the Admin -> Cluster Status -> Operations page from data EDH already
produces. The five section functions are consumed IN-PROCESS by the view
(views/admin/cluster_status/operations.py); none is a Flask route handler and
none appends .as_flask() -- the view owns the HTTP boundary.

Each section returns a SocaResponse whose message is the panel dict. The
response is successful even when a section could not read its source, because
the panel dict is the section's whole output: it carries "available" and
"error" per section, and the template renders that reason in place. Collapsing
a partial reading into a SocaError would throw away the fields the panel
renders alongside the reason, which is the opposite of what this page is for.
A SocaError here means the section could not be assembled at all.

Five sections, each reading a source that already exists:

    queue_now     live jobs from the scheduler, via SocaHpcJobFetcher
    queue_wait    realized wait time from the edh_jobs_* OpenSearch index
    licenses      EDH/Licenses CloudWatch metrics
    storage       AWS/EFS CloudWatch metrics per configured filesystem
    commitments   capacity reservations, Savings Plans, Cost Explorer coverage

Two design points worth knowing before extending this:

1. No section invents a denominator. On an on-demand cluster there is no fixed
   core count, so the page reports what is running and what is committed, never
   "cores available" against a cluster total that does not exist. A section with
   no data says so; it never renders a zero that reads as a measurement.

2. Every section degrades independently. One unreachable source must not blank
   the page, so each returns {"available": bool, "error": str|None, ...} and the
   caller fans them out under a per-section budget, the same contract the
   sibling DCV overview page uses.
"""

import logging
import statistics
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from botocore.exceptions import ClientError

from utils.aws.boto3_wrapper import get_boto
from utils.cache.decorator import soca_cache
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Namespace the license metrics sweep publishes to. Kept as a literal rather
# than imported from utils.hpc.license_metrics so this page still renders on a
# cluster where that sweep is not deployed: the section reports "no data" and
# the import cannot fail the page.
_LICENSE_NAMESPACE = "EDH/Licenses"

_EFS_NAMESPACE = "AWS/EFS"

# How far back the realized-wait section reads. The edh_jobs_* index holds
# FINISHED jobs only (job_tracking.py ingests PBS accounting 'E' records), so
# this is history, never the live queue -- the queue_now section is the live one.
_WAIT_LOOKBACK_DAYS = 7
# Operators tune this: a cluster that runs continuously wants a short window,
# while one used in bursts needs a longer one or the panel reports nothing
# measured. Shipped default stays 7 days; the config store overrides it, which
# is the house pattern for an operational knob an admin must change without
# editing source on the controller.
_CONFIG_KEY_WAIT_LOOKBACK = "/configuration/HPC/Operations/wait_lookback_days"
_WAIT_LOOKBACK_MIN_DAYS = 1
_WAIT_LOOKBACK_MAX_DAYS = 365
# Cap on documents pulled for the wait distribution. Percentiles are computed
# in Python rather than by an OpenSearch script aggregation, because scripted
# aggregations are not available on every backing engine EDH can be pointed at.
#
# Note this is a REQUEST size, not a guarantee: SocaAnalyticsClient.search()
# paginates and has been observed returning more documents than the requested
# size, so treat it as a floor on what may arrive rather than a hard cap.
_WAIT_MAX_DOCS = 1000
# Display cap for the live waiting list. The .json endpoint returns the same
# snapshot, so an unbounded list would grow the response with the queue.
_WAITING_LIMIT = 25


def _as_str(value) -> Optional[str]:
    """Text rendering of a value, or None when it cannot be rendered.

    The display fields built from scheduler attributes are strings in every
    real case; this routes the conversion through SocaCastEngine so an object
    whose __str__ raises is reported as unreadable rather than taking down
    the section.
    """
    if value is None:
        return None
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.get("success") is False:
        return None
    return _cast.get("message")


def _as_float(value) -> Optional[float]:
    """Number from an int, float or numeric string, or None.

    Every numeric field on this page arrives from somewhere EDH does not
    control -- an SSM parameter an admin typed, a CloudWatch datapoint, an
    indexed accounting document -- so "not a number" is an expected input and
    not an exception. None means the panel reports nothing measured, which is
    the distinction this page is built on: never a zero that reads as a
    measurement.
    """
    if value is None or Validators.is_bool(value=value):
        # A bool casts to 1.0 and would be rendered as a count.
        return None
    _cast = SocaCastEngine(data=value).cast_as(expected_type=float)
    if _cast.get("success") is False:
        return None
    return _cast.get("message")


def _as_int(value) -> Optional[int]:
    """Whole number from an int, float or numeric string, or None.

    Normalised through _as_float first: cast_as(int) calls int() on the raw
    value, which rejects a string like "7.0" that an SSM parameter or a
    re-indexed document can legitimately carry.
    """
    _float = _as_float(value=value)
    if _float is None:
        return None
    _cast = SocaCastEngine(data=_float).cast_as(expected_type=int)
    if _cast.get("success") is False:
        return None
    return _cast.get("message")


def _wait_lookback_days() -> int:
    """Configured lookback for the realized-wait panel, in days."""
    _resp = SocaConfig(key=_CONFIG_KEY_WAIT_LOOKBACK).get_value(
        default=_WAIT_LOOKBACK_DAYS, allow_unknown_key=True
    )
    if _resp.get("success") is False:
        return _WAIT_LOOKBACK_DAYS
    _days = _as_int(value=_resp.get("message"))
    if _days is None:
        logger.warning(
            "operations: %s is not a number, using %s",
            _CONFIG_KEY_WAIT_LOOKBACK,
            _WAIT_LOOKBACK_DAYS,
        )
        return _WAIT_LOOKBACK_DAYS
    if not Validators.is_int_greater_or_equal(
        value=_days, other=_WAIT_LOOKBACK_MIN_DAYS
    ) or not Validators.is_int_lower_or_equal(
        value=_days, other=_WAIT_LOOKBACK_MAX_DAYS
    ):
        logger.warning(
            "operations: %s=%s is outside %s-%s, using %s",
            _CONFIG_KEY_WAIT_LOOKBACK,
            _days,
            _WAIT_LOOKBACK_MIN_DAYS,
            _WAIT_LOOKBACK_MAX_DAYS,
            _WAIT_LOOKBACK_DAYS,
        )
        return _WAIT_LOOKBACK_DAYS
    return _days


def _cluster_id() -> Optional[str]:
    _resp = SocaConfig(key="/configuration/ClusterId").get_value()
    _value = _resp.get("message") if _resp.get("success") else None
    return _value if Validators.is_string(value=_value) else None


def _cloudwatch():
    _resp = get_boto(service_name="cloudwatch")
    if _resp.get("success") is False:
        return None
    return _resp.message


def _fmt_seconds(value) -> Optional[str]:
    """Render a duration the way an operator reads a queue wait."""
    _seconds = _as_float(value=value)
    if _seconds is None:
        return None
    _s = _as_int(value=round(_seconds))
    if _s is None:
        return None
    if _s < 60:
        return f"{_s}s"
    if _s < 3600:
        return f"{_s // 60}m {_s % 60:02d}s"
    return f"{_s // 3600}h {(_s % 3600) // 60:02d}m"


def _as_epoch(value) -> Optional[int]:
    """Coerce an indexed timing field to epoch seconds, or None.

    Accepts int, float and numeric string rather than requiring int: the
    accounting ingest casts these itself, but a mapping change or a
    re-indexed document should not silently remove a job from the sample.
    """
    return _as_int(value=value)


def _percentile(values: List[float], pct: int) -> Optional[float]:
    """Linear-interpolated percentile of a sample, or None when it is empty.

    statistics.quantiles with method="inclusive" places cut point m at
    (N-1) * m/100 of the sorted sample, which is the same interpolation this
    computed by hand. n=100 so an integer percentage indexes it directly.
    """
    if not Validators.is_list_not_empty(value=values):
        return None
    if Validators.is_list_length_lower_than(value=values, number=2):
        # quantiles() needs two points on some Python versions; one sample is
        # its own percentile on any of them.
        return values[0]
    _cut_points = statistics.quantiles(
        data=values, n=100, method="inclusive"
    )
    return _cut_points[pct - 1]


def queue_now() -> SocaResponse:
    """Live scheduler state: what is running, what is waiting, on what.

    Reports cores and nodes actually held by running jobs. It deliberately does
    not report a cluster core total or a percentage: capacity here is created
    per job, so a utilization percentage would need a denominator that does not
    exist.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "running": 0,
        "queued": 0,
        "held": 0,
        "other": 0,
        "cores_running": 0,
        "nodes_running": 0,
        "by_queue": {},
        "waiting": [],
        "schedulers": [],
    }
    try:
        from utils.datamodels.hpc.scheduler import get_schedulers
        from utils.hpc.job_fetcher import SocaHpcJobFetcher
    except Exception as err:
        _out["error"] = f"scheduler modules unavailable: {err}"
        return SocaResponse(success=True, message=_out)

    _schedulers = get_schedulers()
    if not _schedulers:
        _out["error"] = "no enabled scheduler configured"
        return SocaResponse(success=True, message=_out)

    _now = datetime.now(timezone.utc).timestamp()
    _any_success = False
    for _scheduler in _schedulers:
        _out["schedulers"].append(getattr(_scheduler, "identifier", "unknown"))
        _resp = SocaHpcJobFetcher(scheduler_info=_scheduler).get_all_jobs(
            queue=None, user=None, include_finished=False
        )
        if _resp.get("success") is False:
            logger.warning(
                "operations: job fetch failed on %s: %s",
                getattr(_scheduler, "identifier", "?"),
                _resp.get("message"),
            )
            continue
        _any_success = True
        for _job in _resp.get("message") or []:
            _state = (_as_str(value=getattr(_job, "job_state", "")) or "").lower()
            _queue = _as_str(value=getattr(_job, "queue", "")) or "unknown"
            _bucket = _out["by_queue"].setdefault(
                _queue, {"running": 0, "queued": 0, "cores": 0}
            )

            if "run" in _state:
                _out["running"] += 1
                _bucket["running"] += 1
                _cores = getattr(_job, "ncpus", None)
                _nodes = getattr(_job, "nodect", None)
                if Validators.is_int(value=_cores):
                    _out["cores_running"] += _cores
                    _bucket["cores"] += _cores
                if Validators.is_int(value=_nodes):
                    _out["nodes_running"] += _nodes
            elif "hold" in _state:
                _out["held"] += 1
            elif "queue" in _state or "pend" in _state or "wait" in _state:
                _out["queued"] += 1
                _bucket["queued"] += 1
                # Why a queued job is waiting is the question an operator
                # actually has. The scheduler's own reason field is the only
                # thing that answers it today; EDH's license and capacity
                # verdicts are not yet recorded anywhere this page can read.
                _qtime = getattr(_job, "qtime", None)
                _waiting_for = (
                    getattr(_job, "error_message", None)
                    or getattr(_job, "comment", None)
                    or None
                )
                _out["waiting"].append(
                    {
                        "job_id": _as_str(value=getattr(_job, "job_id", "")) or "",
                        "owner": _as_str(value=getattr(_job, "job_owner", "")) or "",
                        "queue": _queue,
                        "cores": getattr(_job, "ncpus", None),
                        "instance_types": (
                            _as_str(value=getattr(_job, "instance_types", "")) or ""
                        ),
                        "queued_for_s": (
                            _as_int(value=_now - _qtime)
                            if Validators.is_int(value=_qtime)
                            else None
                        ),
                        "queued_for_human": (
                            _fmt_seconds(value=_now - _qtime)
                            if Validators.is_int(value=_qtime)
                            else None
                        ),
                        "reason": _waiting_for,
                    }
                )
            else:
                _out["other"] += 1

    if not _any_success:
        _out["error"] = "every configured scheduler failed to answer"
        return SocaResponse(success=True, message=_out)

    _out["waiting"].sort(
        key=lambda row: row.get("queued_for_s") or 0, reverse=True
    )
    _out["waiting"] = _out["waiting"][:_WAITING_LIMIT]
    _out["available"] = True
    return SocaResponse(success=True, message=_out)


def queue_wait(lookback_days: Optional[int] = None) -> SocaResponse:
    """Realized queue wait per queue, from finished jobs.

    wait = start - qtime, the same arithmetic PBS accounting records support.
    The index holds finished jobs only, so this is history and is labelled as
    such; it is the panel that shows whether committed capacity is earning its
    cost, because a queue backed by pre-provisioned capacity reports a wait
    near zero while an on-demand queue reports provisioning time.
    """
    if lookback_days is None:
        lookback_days = _wait_lookback_days()
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "lookback_days": lookback_days,
        "job_count": 0,
        "by_queue": [],
        "overall": {},
        "queued_share_pct": None,
    }
    _cluster = _cluster_id()
    if _cluster is None:
        _out["error"] = "ClusterId not available"
        return SocaResponse(success=True, message=_out)

    try:
        from utils.analytics_client import SocaAnalyticsClient
    except Exception as err:
        _out["error"] = f"analytics client unavailable: {err}"
        return SocaResponse(success=True, message=_out)

    # The client is constructed disconnected and refuses every call until
    # initialize() runs; see the is_initialized guard in analytics_client.py.
    # is_enabled() is checked first so a cluster deployed without analytics
    # reports that plainly instead of an initialization failure.
    _client = SocaAnalyticsClient()
    _enabled = _client.is_enabled()
    if _enabled.success is False:
        _out["available"] = True
        _out["not_configured"] = True
        _out["error"] = None
        logger.debug("operations: analytics disabled, wait history unavailable")
        return SocaResponse(success=True, message=_out)
    try:
        _client.initialize()
    except Exception as err:
        _out["error"] = f"analytics initialize failed: {err}"
        return SocaResponse(success=True, message=_out)

    _since = _as_int(
        value=(
            datetime.now(timezone.utc) - timedelta(days=lookback_days)
        ).timestamp()
    )
    _body = {
        "query": {"range": {"start": {"gte": _since}}},
        "_source": ["queue", "qtime", "start", "end", "ncpus", "instance_types"],
        "sort": [{"start": {"order": "desc"}}],
    }
    try:
        _resp = _client.search(
            index=f"edh_jobs_*_{_cluster}", body=_body, size=_WAIT_MAX_DOCS
        )
    except Exception as err:
        _out["error"] = f"index search raised: {err}"
        return SocaResponse(success=True, message=_out)

    if _resp.get("success") is False:
        _out["error"] = _as_str(value=_resp.get("message"))
        return SocaResponse(success=True, message=_out)

    _rows = []
    _skipped = 0
    _matched = _resp.get("message") or []
    # search() paginates and has been observed returning more than `size`, so
    # the request is not a cap. Truncate here so the percentile work stays
    # bounded on a cluster with a wide lookback and a large job history.
    _hits = _matched[:_WAIT_MAX_DOCS]
    _out["matched_docs"] = len(_matched)
    _out["sampled_docs"] = len(_hits)
    for _hit in _hits:
        if not Validators.is_dict(value=_hit):
            _skipped += 1
            continue
        # SocaAnalyticsClient.search() returns FLATTENED source documents, so
        # the timing fields sit at the top level of each hit rather than under
        # "_source". Both shapes are accepted: reading only "_source" made
        # every row fail the type check below and the panel reported zero jobs
        # while the query had matched, which is the worst failure mode here
        # because an empty panel looks like a measurement.
        _doc = _hit.get("_source") if Validators.is_dict(value=_hit.get("_source")) else _hit
        _qtime = _as_epoch(value=_doc.get("qtime"))
        _start = _as_epoch(value=_doc.get("start"))
        _end = _as_epoch(value=_doc.get("end"))
        if None in (_qtime, _start, _end):
            _skipped += 1
            continue
        _rows.append(
            {
                "queue": _as_str(value=_doc.get("queue")) or "unknown",
                "wait": max(0, _start - _qtime),
                "run": max(0, _end - _start),
            }
        )
    # Surfaced rather than swallowed: a document whose timing fields cannot be
    # read is a mapping or client-shape change, and the panel must say so
    # instead of rendering a smaller sample as though it were the whole set.
    _out["skipped_docs"] = _skipped

    if not _rows:
        # Distinct from zero: no finished job in the window, so there is
        # nothing measured rather than a measured wait of zero.
        _out["available"] = True
        _out["error"] = None
        return SocaResponse(success=True, message=_out)

    _grouped: Dict[str, List[Dict[str, Any]]] = {}
    _job_counts: Counter = Counter()
    for _row in _rows:
        _grouped.setdefault(_row["queue"], []).append(_row)
        _job_counts[_row["queue"]] += 1

    for _queue, _items in sorted(
        _grouped.items(), key=lambda kv: -_job_counts[kv[0]]
    ):
        _waits = [i["wait"] for i in _items]
        _out["by_queue"].append(
            {
                "queue": _queue,
                "jobs": _job_counts[_queue],
                "mean_s": statistics.mean(_waits),
                "mean_human": _fmt_seconds(value=statistics.mean(_waits)),
                "p50_human": _fmt_seconds(
                    value=_percentile(values=_waits, pct=50)
                ),
                "p90_human": _fmt_seconds(
                    value=_percentile(values=_waits, pct=90)
                ),
                "max_human": _fmt_seconds(value=max(_waits)),
                "mean_run_human": _fmt_seconds(
                    value=statistics.mean([i["run"] for i in _items])
                ),
            }
        )

    _all_waits = [r["wait"] for r in _rows]
    _total_wait = sum(_all_waits)
    _total_run = sum(r["run"] for r in _rows)
    _out["overall"] = {
        "mean_human": _fmt_seconds(value=statistics.mean(_all_waits)),
        "p50_human": _fmt_seconds(
            value=_percentile(values=_all_waits, pct=50)
        ),
        "p90_human": _fmt_seconds(
            value=_percentile(values=_all_waits, pct=90)
        ),
        "max_human": _fmt_seconds(value=max(_all_waits)),
    }
    if _total_wait + _total_run > 0:
        _out["queued_share_pct"] = round(
            100.0 * _total_wait / (_total_wait + _total_run), 1
        )
    _out["job_count"] = sum(1 for _ in _rows)
    _out["available"] = True
    return SocaResponse(success=True, message=_out)


def licenses() -> SocaResponse:
    """License pool levels from the EDH/Licenses namespace.

    Reads back what the license metrics sweep publishes rather than querying
    the license server itself: the page must not add a round trip to a vendor
    license server on every render, and the sweep already samples on a clock.

    A cluster where the sweep is not deployed reports available=True with an
    empty resource list, which the template renders as "not collected" rather
    than as a pool of zero.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "collected": False,
        "resources": [],
        "denied_24h": None,
    }
    _cluster = _cluster_id()
    if _cluster is None:
        _out["error"] = "ClusterId not available"
        return SocaResponse(success=True, message=_out)
    _cw = _cloudwatch()
    if _cw is None:
        _out["error"] = "cloudwatch client unavailable"
        return SocaResponse(success=True, message=_out)

    # Discover which license resources exist from the metrics themselves, so a
    # resource added to the license configuration appears here with no change.
    try:
        _listed = _cw.list_metrics(
            Namespace=_LICENSE_NAMESPACE,
            MetricName="LicensesAvailable",
            Dimensions=[{"Name": "ClusterId", "Value": _cluster}],
        )
    except Exception as err:
        _out["error"] = f"list_metrics failed: {err}"
        return SocaResponse(success=True, message=_out)

    _resource_names = []
    for _metric in _listed.get("Metrics", []):
        for _dim in _metric.get("Dimensions", []):
            if _dim.get("Name") == "Resource":
                _resource_names.append(_dim.get("Value"))
    _resource_names = sorted(set(n for n in _resource_names if n))

    if not _resource_names:
        _out["available"] = True
        return SocaResponse(success=True, message=_out)

    _end = datetime.now(timezone.utc).replace(microsecond=0)
    # These are levels, read as "the most recent sample", not as a window
    # average: the query spans a day and takes the newest datapoint with
    # ScanBy=TimestampDescending. A day rather than an hour because the sweep
    # interval is operator-configurable and a cluster whose sweep is paused
    # should show its last known pool with the age visible, not an empty panel
    # that reads as a pool of zero.
    _start = _end - timedelta(days=1)
    _metric_names = [
        ("LicensesIssued", "issued"),
        ("LicensesInUse", "in_use"),
        ("LicensesAvailable", "available"),
        ("LicenseQueryFailed", "query_failed"),
    ]
    _queries = []
    _id_map = {}
    for _r_idx, _resource in enumerate(_resource_names):
        for _m_idx, (_metric, _key) in enumerate(_metric_names):
            _qid = f"l{_r_idx}x{_m_idx}"
            _id_map[_qid] = (_resource, _key)
            _queries.append(
                {
                    "Id": _qid,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": _LICENSE_NAMESPACE,
                            "MetricName": _metric,
                            "Dimensions": [
                                {"Name": "ClusterId", "Value": _cluster},
                                {"Name": "Resource", "Value": _resource},
                            ],
                        },
                        "Period": 300,
                        "Stat": "Maximum",
                    },
                    "ReturnData": True,
                }
            )
    # Cluster-wide denial count. This reads the ClusterId-only datum, which is
    # why the emitter publishes one: CloudWatch cannot sum across Resource
    # dimension values, so a per-resource series could not answer this.
    _queries.append(
        {
            "Id": "denied",
            "MetricStat": {
                "Metric": {
                    "Namespace": _LICENSE_NAMESPACE,
                    "MetricName": "LicenseDenied",
                    "Dimensions": [{"Name": "ClusterId", "Value": _cluster}],
                },
                "Period": 86400,
                "Stat": "Sum",
            },
            "ReturnData": True,
        }
    )

    try:
        _resp = _cw.get_metric_data(
            MetricDataQueries=_queries,
            StartTime=_start,
            EndTime=_end,
            ScanBy="TimestampDescending",
        )
    except Exception as err:
        _out["error"] = f"get_metric_data failed: {err}"
        return SocaResponse(success=True, message=_out)

    _collected: Dict[str, Dict[str, Any]] = {}
    for _result in _resp.get("MetricDataResults", []):
        _values = _result.get("Values") or []
        _qid = _result.get("Id")
        if _qid == "denied":
            _out["denied_24h"] = _as_int(value=sum(_values)) if _values else 0
            continue
        if _qid not in _id_map:
            continue
        _resource, _key = _id_map[_qid]
        _collected.setdefault(_resource, {})[_key] = (
            _values[0] if _values else None
        )

    for _resource in _resource_names:
        _row = _collected.get(_resource, {})
        _issued = _row.get("issued")
        _in_use = _row.get("in_use")
        _available = _row.get("available")
        _failed = _row.get("query_failed")
        _query_failed = _as_float(value=_failed)
        # Reserve is recovered rather than published: the emitter deliberately
        # does not pay for a metric series to carry a constant.
        _reserved = None
        if None not in (_issued, _in_use, _available):
            _reserved = _issued - _in_use - _available
        _out["resources"].append(
            {
                "resource": _resource,
                "issued": _issued,
                "in_use": _in_use,
                "available": _available,
                "reserved": _reserved,
                "query_failed": (
                    None if _query_failed is None else _query_failed > 0
                ),
                "used_pct": (
                    round(100.0 * _in_use / _issued, 1)
                    if _issued not in (None, 0) and _in_use is not None
                    else None
                ),
            }
        )
    _out["collected"] = True
    _out["available"] = True
    return SocaResponse(success=True, message=_out)


def storage(window_minutes: int = 60) -> SocaResponse:
    """Shared filesystem throughput and I/O headroom.

    Filesystems are discovered from /configuration/FileSystems rather than
    hardcoded, so a cluster with extra mounts reports them all. Only providers
    with a CloudWatch namespace EDH can read are reported; anything else is
    listed as unmeasured rather than omitted, so a mount never silently
    disappears from the page.

    No total-capacity figure is reported. EFS in its standard mode has no
    provisioned size, so a "TB of TB used" gauge would be inventing a
    denominator. PercentIOLimit is the real saturation signal and is reported
    instead.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "filesystems": [],
        "unmeasured": [],
    }
    # Trailing slash is required: SocaConfig treats a key without one as a
    # single parameter and refuses a hierarchy read, which is the same shape
    # get_schedulers() uses for /configuration/HPC/schedulers/.
    _resp = SocaConfig(key="/configuration/FileSystems/").get_value(return_as=dict)
    if _resp.get("success") is False:
        _out["error"] = f"filesystem configuration unavailable: {_resp.get('message')}"
        return SocaResponse(success=True, message=_out)

    _config = _resp.get("message")
    if not Validators.is_dict(value=_config):
        _out["error"] = "filesystem configuration is not a mapping"
        return SocaResponse(success=True, message=_out)

    # This hierarchy returns a FLAT dict keyed by the full SSM path, one entry
    # per leaf:
    #   {"/configuration/FileSystems/apps/provider": "efs",
    #    "/configuration/FileSystems/apps/mount_target": "fs-...", ...}
    # It is NOT shaped like /configuration/HPC/schedulers/, where each key's
    # value is itself a dict, because that tree stores one JSON object per
    # scheduler while this one stores a scalar per setting. Group by the
    # segment after FileSystems/ to rebuild one record per filesystem.
    _prefix = "/configuration/FileSystems/"
    _settings_by_name: Dict[str, Dict[str, Any]] = {}
    for _key, _value in _config.items():
        _key_text = _as_str(value=_key) or ""
        if not _key_text.startswith(_prefix):
            continue
        _remainder = _key_text.removeprefix(_prefix).strip("/")
        if "/" not in _remainder:
            continue
        _fs_name, _setting = _remainder.split("/", 1)
        _settings_by_name.setdefault(_fs_name, {})[_setting] = _value

    _efs_targets = []
    for _name, _settings in sorted(_settings_by_name.items()):
        if (_as_str(value=_settings.get("enabled")) or "").lower() not in (
            "true",
            "1",
            "yes",
        ):
            continue
        _provider = (_as_str(value=_settings.get("provider")) or "").lower()
        _target = _settings.get("mount_target")
        _mount = _settings.get("mount_path")
        if _provider == "efs" and Validators.is_string(value=_target):
            _efs_targets.append(
                {"name": _name, "fs_id": _target, "mount_path": _mount}
            )
        else:
            _out["unmeasured"].append(
                {
                    "name": _name,
                    "provider": _provider or "unknown",
                    "mount_path": _mount,
                    "why": f"no CloudWatch source wired for provider {_provider or 'unknown'}",
                }
            )

    if not _efs_targets:
        _out["available"] = True
        return SocaResponse(success=True, message=_out)

    _cw = _cloudwatch()
    if _cw is None:
        _out["error"] = "cloudwatch client unavailable"
        return SocaResponse(success=True, message=_out)

    _end = datetime.now(timezone.utc).replace(microsecond=0)
    _start = _end - timedelta(minutes=window_minutes)
    # (metric, key, stat). PercentIOLimit is the saturation signal; the
    # throughput pair is what an operator correlates a slow job against.
    _specs = [
        ("PercentIOLimit", "percent_io_limit", "Maximum"),
        ("DataReadIOBytes", "read_bytes", "Sum"),
        ("DataWriteIOBytes", "write_bytes", "Sum"),
        ("PermittedThroughput", "permitted_bps", "Average"),
        ("MeteredIOBytes", "metered_bytes", "Sum"),
        ("ClientConnections", "client_connections", "Maximum"),
    ]
    _queries = []
    _id_map = {}
    for _f_idx, _fs in enumerate(_efs_targets):
        for _m_idx, (_metric, _key, _stat) in enumerate(_specs):
            _qid = f"s{_f_idx}x{_m_idx}"
            _id_map[_qid] = (_fs["name"], _key)
            _queries.append(
                {
                    "Id": _qid,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": _EFS_NAMESPACE,
                            "MetricName": _metric,
                            "Dimensions": [
                                {"Name": "FileSystemId", "Value": _fs["fs_id"]}
                            ],
                        },
                        "Period": 300,
                        "Stat": _stat,
                    },
                    "ReturnData": True,
                }
            )
    try:
        _resp_cw = _cw.get_metric_data(
            MetricDataQueries=_queries,
            StartTime=_start,
            EndTime=_end,
            ScanBy="TimestampDescending",
        )
    except Exception as err:
        _out["error"] = f"get_metric_data failed: {err}"
        return SocaResponse(success=True, message=_out)

    _values: Dict[str, Dict[str, Any]] = {}
    for _result in _resp_cw.get("MetricDataResults", []):
        _qid = _result.get("Id")
        if _qid not in _id_map:
            continue
        _name, _key = _id_map[_qid]
        _vals = _result.get("Values") or []
        _values.setdefault(_name, {})[_key] = _vals[0] if _vals else None

    for _fs in _efs_targets:
        _row = _values.get(_fs["name"], {})
        _out["filesystems"].append(
            {
                "name": _fs["name"],
                "mount_path": _fs["mount_path"],
                "provider": "efs",
                "percent_io_limit": _row.get("percent_io_limit"),
                "read_mb_5m": _bytes_to_mb(value=_row.get("read_bytes")),
                "write_mb_5m": _bytes_to_mb(value=_row.get("write_bytes")),
                "metered_mb_5m": _bytes_to_mb(value=_row.get("metered_bytes")),
                "permitted_mibps": (
                    round(_row["permitted_bps"] / 1048576.0, 1)
                    if _row.get("permitted_bps") is not None
                    else None
                ),
                "client_connections": _row.get("client_connections"),
            }
        )
    _out["available"] = True
    return SocaResponse(success=True, message=_out)


def _bytes_to_mb(value) -> Optional[float]:
    _bytes = _as_float(value=value)
    if _bytes is None:
        return None
    return round(_bytes / 1048576.0, 1)


# ---------------------------------------------------------------------------
# Capacity commitments
# ---------------------------------------------------------------------------

# Cost Explorer is a global endpoint and only answers in us-east-1.
_CE_REGION = "us-east-1"

# Cost Explorer bills per request (USD 0.01 at time of writing), so this is the
# one section that must never read live on a page render. A long TTL is correct
# rather than merely cheap: coverage and utilization are monthly aggregates
# that do not move minute to minute.
_COMMITMENT_TTL_SECONDS = 3600

# Reservation state that means capacity is held for us right now. EC2 reports
# several terminal states; only an active reservation is capacity you have.
_ODCR_LIVE_STATES = ("active",)

_ODCR_HISTORY_HOURS = 24


def _previous_month_period() -> Dict[str, str]:
    """The last full calendar month, as Cost Explorer's Start/End pair."""
    _this_month_start = datetime.now(timezone.utc).replace(day=1)
    _prev_month_end = _this_month_start
    _prev_month_start = (_this_month_start - timedelta(days=1)).replace(day=1)
    return {
        "Start": _prev_month_start.strftime("%Y-%m-%d"),
        "End": _prev_month_end.strftime("%Y-%m-%d"),
    }


def _odcr_inventory() -> Dict[str, Any]:
    """On-demand capacity reservations for this cluster, now and recently.

    An instantaneous count is close to useless on its own here: EDH creates a
    reservation per job and per desktop and cancels it at teardown, so the live
    number is usually zero even on a busy cluster. The recent-history count is
    the number that tells an operator whether reservations are being used at
    all, and the tags EDH writes (edh:ClusterId, edh:AssociatedStackId,
    edh:CapacityReservationInstanceType) make that attributable per cluster.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "active": [],
        "active_count": 0,
        "instances_held": 0,
        "instances_free": 0,
        "recent_count": 0,
        "recent_hours": _ODCR_HISTORY_HOURS,
        "recent_by_instance_type": {},
        "recent_by_az": {},
        "capacity_blocks": 0,
    }
    _cluster = _cluster_id()
    if _cluster is None:
        _out["error"] = "ClusterId not available"
        return _out
    _resp = get_boto(service_name="ec2")
    if _resp.get("success") is False:
        _out["error"] = f"ec2 client unavailable: {_resp.get('message')}"
        return _out
    _ec2 = _resp.message

    try:
        _paginator = _ec2.get_paginator("describe_capacity_reservations")
        _reservations = []
        for _page in _paginator.paginate():
            _reservations.extend(_page.get("CapacityReservations", []))
    except ClientError as err:
        _code = err.response.get("Error", {}).get("Code", "")
        if _code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            _out["error"] = (
                "the controller role is missing ec2:DescribeCapacityReservations"
            )
        else:
            _out["error"] = f"describe_capacity_reservations failed: {err}"
        return _out
    except Exception as err:
        _out["error"] = f"describe_capacity_reservations raised: {err}"
        return _out

    _cutoff = datetime.now(timezone.utc) - timedelta(hours=_ODCR_HISTORY_HOURS)
    _by_type: Counter = Counter()
    _by_az: Counter = Counter()

    for _reservation in _reservations:
        _tags = {
            t.get("Key"): t.get("Value") for t in _reservation.get("Tags", []) or []
        }
        # Only this cluster's reservations. An account can host several EDH
        # clusters, and attributing another cluster's capacity here would be
        # worse than showing nothing.
        if _tags.get("edh:ClusterId") not in (None, _cluster):
            continue
        if "edh:ClusterId" not in _tags:
            # Untagged reservations exist in shared accounts and are not ours
            # to claim; counted separately rather than silently folded in.
            continue

        _state = (_as_str(value=_reservation.get("State")) or "").lower()
        _instance_type = _reservation.get("InstanceType") or "unknown"
        _az = _reservation.get("AvailabilityZone") or "unknown"
        if (
            _as_str(value=_reservation.get("ReservationType")) or ""
        ).lower() == "capacity-block":
            _out["capacity_blocks"] += 1

        if _state in _ODCR_LIVE_STATES:
            _total = _reservation.get("TotalInstanceCount") or 0
            _free = _reservation.get("AvailableInstanceCount") or 0
            _out["active_count"] += 1
            _out["instances_held"] += _total
            _out["instances_free"] += _free
            _out["active"].append(
                {
                    "id": _reservation.get("CapacityReservationId"),
                    "instance_type": _instance_type,
                    "availability_zone": _az,
                    "platform": _reservation.get("InstancePlatform"),
                    "total": _total,
                    "free": _free,
                    "used": max(0, _total - _free),
                    "end_date_type": _reservation.get("EndDateType"),
                    "end_date": _as_str(value=_reservation.get("EndDate")),
                    "stack": _tags.get("edh:AssociatedStackId"),
                }
            )

        _created = _reservation.get("CreateDate")
        if Validators.is_datetime(value=_created) and _created >= _cutoff:
            _out["recent_count"] += 1
            _by_type[_instance_type] += 1
            _by_az[_az] += 1

    _out["active"].sort(key=lambda row: (row["instance_type"], row["availability_zone"]))
    _out["recent_by_instance_type"] = dict(_by_type.most_common(8))
    _out["recent_by_az"] = dict(sorted(_by_az.items()))
    _out["available"] = True
    return _out


def _savings_plans_owned() -> Dict[str, Any]:
    """Savings Plans this account owns.

    DescribeSavingsPlans returns only plans owned by the calling account, so an
    empty list on a linked account means "none here", never "none in the
    organization".
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "plans": [],
        "count": 0,
    }
    _resp = get_boto(service_name="savingsplans", region_name=_CE_REGION)
    if _resp.get("success") is False:
        _out["error"] = f"savingsplans client unavailable: {_resp.get('message')}"
        return _out
    try:
        _described = _resp.message.describe_savings_plans(
            states=["payment-pending", "active"]
        )
    except ClientError as err:
        _code = err.response.get("Error", {}).get("Code", "")
        if _code in ("AccessDeniedException", "AccessDenied"):
            _out["error"] = (
                "the controller role is missing savingsplans:DescribeSavingsPlans"
            )
        else:
            _out["error"] = f"describe_savings_plans failed: {err}"
        return _out
    except Exception as err:
        _out["error"] = f"describe_savings_plans raised: {err}"
        return _out

    for _plan in _described.get("savingsPlans", []) or []:
        _out["count"] += 1
        _out["plans"].append(
            {
                "id": _plan.get("savingsPlanId"),
                "type": _plan.get("savingsPlanType"),
                "state": _plan.get("state"),
                "commitment_hourly": _plan.get("commitment"),
                "currency": _plan.get("currency"),
                "instance_family": _plan.get("ec2InstanceFamily"),
                "region": _plan.get("region"),
                "end": _plan.get("end"),
            }
        )
    _out["available"] = True
    return _out


@soca_cache(
    prefix="operations:commitment_spend",
    ttl=_COMMITMENT_TTL_SECONDS,
    is_admin=True,
)
def _commitment_spend(month_start: str, month_end: str) -> SocaResponse:
    """Savings Plan coverage and reservation utilization for a month.

    Returns a SocaResponse rather than a bare dict because soca_cache only
    stores a SUCCESSFUL SocaResponse: a plain dict is refused with "Result is
    not a successful SocaResponse", the entry is never written, and every page
    render then issues three billed Cost Explorer requests.

    Every outcome is success=True, including "not permitted" and "no data
    yet", and the payload carries the available/permitted flags that render
    it. That is deliberate: a denied account is the steady state until the
    role changes, so caching only successful reads would re-issue the billed
    calls on every render, which is the outcome this cache exists to prevent.
    _out["available"] says whether the reading itself succeeded.

    The default pickle serializer is used, matching the other cached functions
    in this codebase that return a SocaResponse; the JSON serializer the
    decorator recommends for new code expects a JSON-safe payload, which a
    SocaResponse object is not.

    Cached for an hour and keyed on the month boundaries, because every call
    here is billed. Coverage and utilization are monthly aggregates that do not
    move minute to minute, so a long TTL costs nothing in accuracy.

    Coverage and utilization fail differently and cannot share an error path:
    GetSavingsPlansCoverage answers normally when no plan is owned (0% of some
    eligible spend, which is exactly the number worth seeing), while
    GetSavingsPlansUtilization raises DataUnavailableException in that same
    state because there is nothing to utilize.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "permitted": True,
        "error": None,
        "coverage_pct": None,
        "eligible_on_demand": None,
        "covered_spend": None,
        "by_family": [],
        "utilization_pct": None,
        "utilization_note": None,
        "ri_purchased_hours": None,
        "ri_utilization_pct": None,
    }
    _resp = get_boto(service_name="ce", region_name=_CE_REGION)
    if _resp.get("success") is False:
        _out["error"] = f"cost explorer client unavailable: {_resp.get('message')}"
        return SocaResponse(success=True, message=_out)
    _ce = _resp.message
    _period = {"Start": month_start, "End": month_end}

    def _denied(err) -> bool:
        _code = err.response.get("Error", {}).get("Code", "")
        return _code in ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation")

    # 1. Coverage, grouped by instance family so the uncovered spend is
    #    actionable rather than a single aggregate.
    try:
        _coverage = _ce.get_savings_plans_coverage(
            TimePeriod=_period,
            Granularity="MONTHLY",
            GroupBy=[{"Type": "DIMENSION", "Key": "INSTANCE_TYPE_FAMILY"}],
        )
    except ClientError as err:
        if _denied(err=err):
            _out["permitted"] = False
            _out["error"] = (
                "the controller role has no ce:* permission, so commitment "
                "coverage cannot be read. Add ce:GetSavingsPlansCoverage, "
                "ce:GetSavingsPlansUtilization and ce:GetReservationUtilization "
                "to the controller role."
            )
            return SocaResponse(success=True, message=_out)
        if err.response.get("Error", {}).get("Code") == "DataUnavailableException":
            # On the first day or two of a month Cost Explorer has nothing for
            # the partial period yet and refuses the window outright. The last
            # full month is the useful answer, and the caller labels which
            # period is on screen, so this is a fallback rather than a silent
            # substitution.
            _fallback = _previous_month_period()
            logger.info(
                "operations: no commitment data for %s, falling back to %s",
                _period,
                _fallback,
            )
            try:
                _coverage = _ce.get_savings_plans_coverage(
                    TimePeriod=_fallback,
                    Granularity="MONTHLY",
                    GroupBy=[{"Type": "DIMENSION", "Key": "INSTANCE_TYPE_FAMILY"}],
                )
                _period = _fallback
                _out["period_is_fallback"] = True
                _out["period"] = f"{_fallback['Start']} to {_fallback['End']}"
            except Exception as fallback_err:
                _out["error"] = (
                    "Cost Explorer has no data for this month yet and the "
                    f"previous month also failed: {fallback_err}"
                )
                return SocaResponse(success=True, message=_out)
        else:
            _out["error"] = f"get_savings_plans_coverage failed: {err}"
            return SocaResponse(success=True, message=_out)
    except Exception as err:
        _out["error"] = f"get_savings_plans_coverage raised: {err}"
        return SocaResponse(success=True, message=_out)

    _total_eligible = 0.0
    _total_covered = 0.0
    for _row in _coverage.get("SavingsPlansCoverages", []) or []:
        _cov = _row.get("Coverage", {}) or {}
        _family = (_row.get("Attributes", {}) or {}).get("INSTANCE_TYPE_FAMILY")
        # Cost Explorer returns these amounts as decimal STRINGS, so each one
        # goes through the cast engine. A row whose amount cannot be read is
        # skipped rather than counted as zero: folding it in as zero would
        # understate eligible spend and overstate the coverage percentage,
        # which is the one number an operator acts on here.
        _on_demand = _as_float(value=_cov.get("OnDemandCost") or 0.0)
        _covered = _as_float(value=_cov.get("SpendCoveredBySavingsPlans") or 0.0)
        if _on_demand is None or _covered is None:
            logger.warning(
                "operations: unreadable coverage amounts for family %s: %s",
                _family,
                _cov,
            )
            continue
        _total_eligible += _on_demand
        _total_covered += _covered
        _family_pct = _as_float(value=_cov.get("CoveragePercentage") or 0.0)
        if _family and _on_demand > 0:
            _out["by_family"].append(
                {
                    "family": _family,
                    "on_demand": round(_on_demand, 2),
                    "coverage_pct": (
                        round(_family_pct, 1) if _family_pct is not None else None
                    ),
                }
            )
    _out["by_family"].sort(key=lambda row: -row["on_demand"])
    _out["by_family"] = _out["by_family"][:8]
    _out["eligible_on_demand"] = round(_total_eligible, 2)
    _out["covered_spend"] = round(_total_covered, 2)
    if _total_eligible + _total_covered > 0:
        _out["coverage_pct"] = round(
            100.0 * _total_covered / (_total_eligible + _total_covered), 1
        )

    # 2. Utilization. Its own try block for the reason in the docstring.
    try:
        _utilization = _ce.get_savings_plans_utilization(
            TimePeriod=_period, Granularity="MONTHLY"
        )
        _total = (_utilization.get("Total", {}) or {}).get("Utilization", {}) or {}
        _utilization_pct = _as_float(value=_total.get("UtilizationPercentage"))
        if _utilization_pct is not None:
            _out["utilization_pct"] = round(_utilization_pct, 1)
    except ClientError as err:
        _code = err.response.get("Error", {}).get("Code", "")
        if _code == "DataUnavailableException":
            _out["utilization_note"] = "no active Savings Plan"
        elif _denied(err=err):
            _out["utilization_note"] = "not permitted for the controller role"
        else:
            _out["utilization_note"] = f"unavailable: {err}"
    except Exception as err:
        _out["utilization_note"] = f"unavailable: {err}"

    # 3. Reserved Instances, which answer with zeros rather than raising when
    #    none are owned.
    try:
        _ri = _ce.get_reservation_utilization(
            TimePeriod=_period, Granularity="MONTHLY"
        )
        _ri_total = _ri.get("Total", {}) or {}
        _out["ri_purchased_hours"] = _ri_total.get("PurchasedHours")
        _ri_pct = _as_float(value=_ri_total.get("UtilizationPercentage"))
        if _ri_pct is not None:
            _out["ri_utilization_pct"] = round(_ri_pct, 1)
    except Exception as err:
        logger.debug("operations: reservation utilization unavailable: %s", err)

    _out["available"] = True
    return SocaResponse(success=True, message=_out)


def commitments() -> SocaResponse:
    """Capacity you are holding or paying for, as opposed to capacity in use.

    Three sub-readings with different blast radii, assembled into one section
    so the page can show what is readable rather than failing whole:

        reservations  in-account, always readable
        plans         in-account, owned plans only
        spend         Cost Explorer, billed per request and often not permitted

    None of these is a denominator for the running-capacity section. A cluster
    with no reservation is not at zero capacity; it is on demand.
    """
    _out: Dict[str, Any] = {
        "available": False,
        "error": None,
        "reservations": {},
        "plans": {},
        "spend": {},
        "month": None,
    }
    _now = datetime.now(timezone.utc)
    _month_start = _now.replace(day=1).strftime("%Y-%m-%d")
    _month_end = _now.strftime("%Y-%m-%d")
    # Cost Explorer rejects a period whose End equals its Start, which happens
    # on the first of the month before any usage is recorded.
    if _month_start == _month_end:
        _month_end = (_now + timedelta(days=1)).strftime("%Y-%m-%d")
    _out["month"] = f"{_month_start} to {_month_end}"

    _out["reservations"] = _odcr_inventory()
    _out["plans"] = _savings_plans_owned()
    try:
        # .message carries the payload whether or not the call succeeded, so a
        # denial still reaches the page with its remediation text.
        _spend = _commitment_spend(month_start=_month_start, month_end=_month_end)
        _out["spend"] = (
            _spend.message
            if Validators.is_dict(value=getattr(_spend, "message", None))
            else {"available": False, "permitted": True, "error": _as_str(value=_spend)}
        )
        # The spend reading may have fallen back to the last full month, so the
        # label on screen follows the data rather than the request.
        if _out["spend"].get("period"):
            _out["month"] = _out["spend"]["period"]
    except Exception as err:
        _out["spend"] = {
            "available": False,
            "permitted": True,
            "error": f"commitment spend lookup raised: {err}",
        }

    # The section is available when anything in it is. Only a total failure of
    # all three readings is a section failure.
    _out["available"] = any(
        _out[key].get("available") for key in ("reservations", "plans", "spend")
    )
    if not _out["available"]:
        _out["error"] = _out["reservations"].get("error") or "no commitment data readable"
    return SocaResponse(success=True, message=_out)
