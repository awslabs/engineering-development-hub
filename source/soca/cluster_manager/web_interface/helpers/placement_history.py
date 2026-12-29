# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Placement history: what an ordered list of instance candidates actually did.

DOMAIN-NEUTRAL ON PURPOSE. Nothing here knows about virtual desktops. A record
answers one question for any subsystem that walks a list of instance
candidates: which candidate served the request, which ones were asked and
refused, and in which Availability Zone. VDI capacity groups are the first
caller; an HPC queue is the next one, and it needs no change here beyond
passing its own domain.

    domain       who owns the ordered list: "vdi_capacity_group", "hpc_queue"
    subject_id   the id of that list within its domain
    plan         the ordered candidates the walk was given, in order
    attempts     one entry per (instance type, AZ) probe, with its result

TWO UNITS, DELIBERATELY NOT MIXED:

    launches  how many requests REACHED a candidate, and how many it served.
              Derived from the winning rank and the recorded plan: a walk that
              placed at rank 2 reached priorities 1 and 2 and was refused by 1;
              an exhausted walk reached every priority.

    probes    how many times a single (instance type, AZ) pair was asked for
              capacity, and what it answered. One launch asking three AZs is
              one launch and three probes.

Reporting probes as launches would overstate refusals threefold, so the reader
keeps them in separate sections and every label says which it is.

STORAGE. One DynamoDB partition per subject:

    pk  PLACEMENT#<domain>#<subject_id>
    sk  PLACE#<iso8601.micros>#<session_uuid>

The table is `{cluster}-placement-history`, probed once per process and cached.
A cluster upgraded in place does not have it, because EDH performs no
CloudFormation stack update, and then every read answers empty and every write
is skipped. That is the whole degradation: there is no second table to read.
`{cluster}-vdi-launch-history` is a DIFFERENT table holding launch-checkpoint
durations for the ETA feature, so reading or writing it here would answer from,
and pollute, another feature's dataset.

WRITERS. One record is written by ONE writer, so there is no split-brain. For
VDI that is the controller, on the placement events it already receives. An
HPC writer would own its own records the same way.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any, Dict, List, Optional

from cachetools import TTLCache, cached

import utils.aws.boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")


# ---------------------------------------------------------------- vocabulary
#
# The vocabulary and the aggregation live in utils/placement_aggregate.py so
# this store and the edhctl command share ONE implementation. They were
# duplicated, and the copies drifted: the CLI counted every candidate order
# while this side counted only the current one, so one dataset read two ways
# gave two answers. Re-exported here because callers import these names from
# this module.
from utils.placement_aggregate import (  # noqa: F401  (re-exported)
    AGGREGATE_MAX_RECORDS,
    DEFAULT_WINDOW_DAYS,
    DOMAIN_HPC_QUEUE,
    DOMAIN_VDI_CAPACITY_GROUP,
    MARKS_LIMIT,
    MARK_POOL,
    MARK_REFUSED,
    MARK_SERVED,
    MAX_ATTEMPTS_PER_RECORD,
    MIN_SAMPLE_SIZE,
    OUTCOMES,
    OUTCOME_EXHAUSTED,
    OUTCOME_PLACED,
    OUTCOME_POOL_HOT,
    OUTCOME_POOL_WARM,
    PROBE_ERROR,
    PROBE_INSUFFICIENT_CAPACITY,
    PROBE_NOT_AUTHORIZED,
    PROBE_QUOTA_EXCEEDED,
    PROBE_RESERVED,
    PROBE_RESULTS,
    PROBE_THROTTLED,
    PROBE_UNSUPPORTED,
    QUERY_LIMIT,
    RETENTION_DAYS,
    SERVED_OUTCOMES,
    WALK_OUTCOMES,
    _DOMAIN_RE,
    build_stats,
    plain_numbers,
    plan_key,
)


_TABLE_SUFFIX = "-placement-history"

_STATS_CACHE_TTL_SEC = 60
_stats_cache = TTLCache(maxsize=256, ttl=_STATS_CACHE_TTL_SEC)
# TTLCache.expire() walks a linked list across several bytecodes, so a real
# thread switch inside it corrupts the cache. Legacy thread mode
# (UWSGI_GEVENT_ENABLED=0) has real threads; the gevent default does not.
# cachetools holds this only around the dict read and write, never around the
# query, so nothing serializes either way.
_stats_cache_lock = Lock()

_resolved_table = None
_ddb_resource = None


def _as_int(value: Any, default: int = 0) -> int:
    """Cast via SocaCastEngine, falling back to the default.

    The default is substituted BEFORE the cast: passing None through
    cast_as(int) logs a CAST_ERROR with a stack trace, and an absent field in
    an advisory record is an ordinary state rather than an error.
    """
    _cast = SocaCastEngine(data=value if value else default).cast_as(
        expected_type=int
    )
    return _cast.message if _cast.success else default


# ------------------------------------------------------------------ plumbing


def _cluster_id() -> str:
    import os

    return os.environ.get("EDH_CLUSTER_ID", "") or ""


def _ddb():
    """The DynamoDB resource, or None when the client cannot be built.

    Callers already treat a failure as "no history": the reader returns an
    empty list and the writer skips the write.
    """
    global _ddb_resource
    if _ddb_resource is None:
        _resp = utils_boto3.get_boto(service_name="dynamodb", resource=True)
        if _resp.get("success") is False:
            logger.warning(
                f"placement_history: no DynamoDB resource "
                f"({_resp.get('message')})"
            )
            return None
        _ddb_resource = _resp.message
    return _ddb_resource


def table_name() -> str:
    """The placement-history table, or "" when it cannot be used.

    Probed ONCE per process and cached either way, so the cost is a single
    DescribeTable per web worker rather than one per read. Caching the empty
    answer means a table created later, or a corrected IAM policy, is picked up
    when the web tier is cycled.
    """
    global _resolved_table
    if _resolved_table is not None:
        return _resolved_table
    _cluster = _cluster_id()
    if not _cluster:
        _resolved_table = ""
        return _resolved_table
    _name = f"{_cluster}{_TABLE_SUFFIX}"
    _resolved_table = ""
    _resp = utils_boto3.get_boto(service_name="dynamodb")
    if _resp.get("success") is False:
        logger.warning(
            f"placement_history: no DynamoDB client ({_resp.get('message')}); "
            f"placement history is off"
        )
        return _resolved_table
    _client = _resp.message
    try:
        _client.describe_table(TableName=_name)
        _resolved_table = _name
    except _client.exceptions.ResourceNotFoundException:
        logger.info(
            f"placement_history: {_name} does not exist; placement history is "
            f"off on this cluster"
        )
    except Exception as _err:  # noqa: BLE001 - advisory feature, never fatal
        logger.warning(
            f"placement_history: cannot use {_name} ({_err}); placement "
            f"history is off"
        )
    return _resolved_table


def _table():
    """None when the resource could not be built, so callers degrade."""
    _resource = _ddb()
    if _resource is None:
        return None
    return _resource.Table(table_name())


def partition_key(domain: str, subject_id: Any) -> str:
    return f"PLACEMENT#{domain}#{subject_id}"


def valid_domain(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(str(domain or "")))


# -------------------------------------------------------------------- writer


def _clean_plan(plan) -> List[Dict[str, str]]:
    _out = []
    for _e in plan or []:
        _is_dict = Validators.is_dict(value=_e)
        _type = _e.get("instance_type") if _is_dict else _e
        if not _type:
            continue
        _life = (_e.get("lifecycle") if _is_dict else None) or "on-demand"
        _out.append({"instance_type": str(_type), "lifecycle": str(_life)})
    return _out


def _clean_attempts(attempts) -> List[Dict[str, str]]:
    """Normalize the per-(type, AZ) probe list, dropping anything malformed."""
    _out = []
    for _a in (attempts or [])[:MAX_ATTEMPTS_PER_RECORD]:
        if not Validators.is_dict(value=_a):
            continue
        _type = str(_a.get("instance_type") or "")
        _az = str(_a.get("az") or "")
        _result = str(_a.get("result") or "")
        if not _type or not _az:
            continue
        if _result not in PROBE_RESULTS:
            _result = PROBE_ERROR
        _out.append(
            {
                "instance_type": _type,
                "az": _az,
                "lifecycle": str(_a.get("lifecycle") or "on-demand"),
                "result": _result,
            }
        )
    return _out


def record_outcome(
    domain: str,
    subject_id: Any,
    session_uuid: str,
    outcome: str,
    placed_type: Optional[str] = None,
    placed_lifecycle: str = "on-demand",
    placed_az: str = "",
    rank: Optional[int] = None,
    plan: Optional[List[Dict[str, Any]]] = None,
    attempts: Optional[List[Dict[str, Any]]] = None,
    subject_ref: Any = None,
    detail: str = "",
) -> SocaResponse:
    """Append one placement outcome. Best effort: never raises, never blocks.

    A write miss is a missing data point, not a failed request, which is why
    callers ignore the return value.

    `subject_ref` is free for the domain to use -- VDI puts the software stack
    id there; HPC could put the queue's compute resource.
    """
    if subject_id in (None, "") or not table_name():
        return SocaResponse(success=False, message="no subject or no table")
    if not valid_domain(domain=domain):
        return SocaResponse(success=False, message=f"bad domain {domain}")
    if outcome not in OUTCOMES:
        return SocaResponse(success=False, message=f"bad outcome {outcome}")

    _now = datetime.now(timezone.utc)
    _plan = _clean_plan(plan=plan)
    _attempts = _clean_attempts(attempts=attempts)
    item = {
        "pk": partition_key(domain=domain, subject_id=subject_id),
        # Microsecond precision plus the session uuid: two requests can finish
        # inside the same second and the sort key has to stay unique.
        "sk": f"PLACE#{_now.strftime('%Y-%m-%dT%H:%M:%S.%f')}Z#{session_uuid}",
        "domain": str(domain),
        "subject_id": str(subject_id),
        "session_uuid": str(session_uuid),
        "outcome": outcome,
        "placed_type": placed_type or "",
        "placed_lifecycle": placed_lifecycle or "on-demand",
        "placed_az": placed_az or "",
        "recorded_on": _now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plan": _plan,
        "candidate_count": len(_plan),
        "attempts": _attempts,
        "expires_at": _as_int(
            value=(_now + timedelta(days=RETENTION_DAYS)).timestamp()
        ),
    }
    if rank is not None:
        # Omitted rather than defaulted when it will not cast: a rank of 0
        # would read as a real position in the candidate list.
        _rank_cast = SocaCastEngine(data=rank).cast_as(expected_type=int)
        if _rank_cast.success:
            item["rank"] = _rank_cast.message
    if subject_ref is not None:
        item["subject_ref"] = subject_ref
    if detail:
        item["detail"] = str(detail)[:512]

    _dest = _table()
    if _dest is None:
        return SocaResponse(success=False, message="no dynamodb resource")
    try:
        _dest.put_item(Item=item)
        logger.info(
            f"placement_history: {domain}/{subject_id} outcome={outcome} "
            f"type={placed_type} az={placed_az} rank={rank} "
            f"of {len(_plan)} probes={len(_attempts)}"
        )
        return SocaResponse(success=True, message="recorded")
    except Exception as err:  # noqa: BLE001 - a missed data point, never fatal
        logger.warning(f"placement_history: write failed: {err}")
        return SocaResponse(success=False, message=str(err))


# -------------------------------------------------------------------- reader


def raw_records(
    domain: str, subject_id: Any, window_days: int = DEFAULT_WINDOW_DAYS,
    limit: int = QUERY_LIMIT,
) -> SocaResponse:
    """Records for one subject inside the window, newest first.

    message carries the unaggregated rows, which is what the API's raw view
    renders: everything the summary is computed from is visible here, so a
    number can always be traced back to the launches behind it. The edhctl
    command does NOT come through here -- it runs with no web-tier config and
    reads the table itself.

    success=False means there is no history to show, which on a cluster whose
    table was never created is an ordinary state rather than a failure. It is
    the shape record_outcome already returns for a skipped write, and every
    caller degrades to an empty view instead of failing the request.
    """
    if not table_name():
        return SocaResponse(success=False, message="no table")
    if not valid_domain(domain=domain):
        return SocaResponse(success=False, message=f"bad domain {domain}")
    _cutoff = (
        datetime.now(timezone.utc)
        - timedelta(days=max(_as_int(value=window_days), 1))
    ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _source = _table()
    if _source is None:
        return SocaResponse(success=False, message="no DynamoDB resource")
    _want = max(_as_int(value=limit), 1)
    try:
        from boto3.dynamodb.conditions import Key

        _condition = (
            Key("pk").eq(partition_key(domain=domain, subject_id=subject_id))
            & Key("sk").gte(f"PLACE#{_cutoff}#")
        )
        _items = []
        _start_key = None
        while True:
            _page_args = {
                "KeyConditionExpression": _condition,
                "ScanIndexForward": False,
                "Limit": min(_want - len(_items), QUERY_LIMIT),
            }
            if _start_key is not None:
                _page_args["ExclusiveStartKey"] = _start_key
            _resp = _source.query(**_page_args)
            _items.extend(_resp.get("Items", []) or [])
            _start_key = _resp.get("LastEvaluatedKey")
            # Stop on the last page, or once the caller has what it asked for.
            # Both conditions are needed: DynamoDB may answer with FEWER items
            # than Limit while more still match, because a page is also capped
            # at 1 MB, so a short page is not proof of the end.
            if not _start_key or Validators.is_list_length_greater_equal_than(
                value=_items, number=_want
            ):
                break
        if _start_key and Validators.is_list_length_greater_equal_than(
            value=_items, number=_want
        ):
            logger.warning(
                f"placement_history: {domain}/{subject_id} has more than "
                f"{_want} records in the last {window_days} day(s); read the "
                f"newest {len(_items)} and stopped, so figures derived from "
                f"this read cover that subset only"
            )
        return SocaResponse(success=True, message=plain_numbers(value=_items))
    except Exception as err:  # noqa: BLE001 - advisory view, never fatal
        logger.warning(
            f"placement_history: query {domain}/{subject_id} failed: {err}"
        )
        return SocaResponse(success=False, message=str(err))


@cached(_stats_cache, lock=_stats_cache_lock)
def _get_stats_cached(
    domain: str, subject_id: str, current_plan_key: tuple, window_days: int
) -> Dict[str, Any]:
    """Cached wrapper. `current_plan_key` is part of the cache key on purpose:
    editing the subject's candidate list changes it, so a reorder invalidates
    the cached view instead of serving a stale fall-through summary.

    Private, and it caches the plain dict rather than the SocaResponse that
    get_stats wraps around it, so one envelope object is not shared between
    callers.
    """
    # An aggregate must see the whole window, not the newest page of it, so
    # this asks for the aggregate ceiling rather than letting the per-Query
    # default decide how many launches the percentages are computed from.
    _records = raw_records(
        domain=domain,
        subject_id=subject_id,
        window_days=window_days,
        limit=AGGREGATE_MAX_RECORDS,
    )
    # .message, so the cache holds the plain dict that get_stats wraps rather
    # than nesting one envelope inside another.
    return build_stats(
        items=_records.message if _records.success else [],
        domain=domain,
        subject_id=subject_id,
        current_plan_key=current_plan_key,
        window_days=window_days,
    ).message


def get_stats(
    domain: str,
    subject_id: Any,
    current_plan=None,
    window_days: int = DEFAULT_WINDOW_DAYS,
) -> SocaResponse:
    """Aggregated history for one subject.

    Always success=True: a subject with no records aggregates to a zeroed
    summary carrying enough=False, which is the answer the admin page wants
    rather than an error. message is:
        {
          "domain": str, "subject_id": str,
          "window_days": int,
          "total": int,          # served requests, CURRENT order only
          "enough": bool,        # total >= MIN_SAMPLE_SIZE
          # LAUNCH units, per (type, lifecycle), CURRENT order only: these
          # answer "how is my order behaving", so a record written under a
          # different candidate list is excluded and counted in
          # other_order_total instead. PROBE units below are NOT filtered.
          "by_candidate": {
              "c8i.2xlarge|on-demand": {
                  "reached": 12, "served": 8, "refused": 4,
                  "pool_served": 3, "share": 0.62,
              }
          },
          "by_candidate_az": {   # PROBE units, per (type, az)
              "c8i.2xlarge|use2-az1": {
                  "probes": 9, "reserved": 5,
                  "insufficient_capacity": 4, ...
              }
          },
          "current_order": {     # WALK records matching the order NOW
              "total": int, "first_choice": int, "fell_through": int,
              "exhausted": int,
          },
          "other_order_total": int,
          "pool_served": int,
          "last_recorded_on": str | None,
        }
    """
    return SocaResponse(
        success=True,
        message=_get_stats_cached(
            domain=str(domain),
            subject_id=str(subject_id),
            current_plan_key=plan_key(plan=current_plan),
            window_days=_as_int(value=window_days, default=DEFAULT_WINDOW_DAYS),
        ),
    )



def _clear_cache() -> None:
    """Test-only; production lets the 60s TTL expire.

    Through the decorator's own cache_clear so the clear takes the same lock
    as the read and the write.
    """
    _get_stats_cached.cache_clear()
