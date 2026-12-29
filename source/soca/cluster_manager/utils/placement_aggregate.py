# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Placement-history vocabulary and aggregation -- PURE, no I/O.

Lives in utils/ so BOTH readers can share one implementation:

    web_interface/helpers/placement_history.py   the store (DynamoDB, caching)
    tools/edhctl/commands/placement_history.py   the CLI (DynamoDB, rendering)

It was duplicated before, and the two copies drifted: the CLI kept counting
every candidate order while the web helper was changed to count only the
current one, so the same data read two ways gave two answers. Anything that
decides what a number MEANS belongs here, not in a caller.

Keep this module free of boto3 and config imports: the CLI deliberately runs
with no web-tier config, and the aggregation stays unit-testable without
stubbing anything.

It is NOT free of flask, and claiming otherwise was wrong. build_stats returns
SocaResponse, so this module imports utils.response, which imports flask at
module scope. That costs nothing the CLI was not already paying:
tools/edhctl/commands/placement_history.py imports utils.cast, which imports
utils.response and utils.error, eight lines before it imports this module. The
remaining pure helpers -- plan_key, which builds a cache key, and
plain_numbers, which recurses over nested values -- return raw values, because
an envelope a caller must unwrap inside its own comprehension is worse at
saying nothing can fail.
"""

import re
from typing import Any, Dict, List

from utils.response import SocaResponse
from utils.validators import Validators

# ---------------------------------------------------------------- vocabulary

# Domains known to EDH today. NOT a closed set: any slug matching _DOMAIN_RE is
# accepted, so a new subsystem can start recording without editing this file.
DOMAIN_VDI_CAPACITY_GROUP = "vdi_capacity_group"
DOMAIN_HPC_QUEUE = "hpc_queue"
_DOMAIN_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

# How the request was served.
OUTCOME_PLACED = "placed"          # the walk reserved capacity and launched
OUTCOME_POOL_HOT = "pool_hot"      # an already-running pool member was claimed
OUTCOME_POOL_WARM = "pool_warm"    # a stopped pool member was promoted
OUTCOME_EXHAUSTED = "exhausted"    # every candidate refused
OUTCOMES = (
    OUTCOME_PLACED,
    OUTCOME_POOL_HOT,
    OUTCOME_POOL_WARM,
    OUTCOME_EXHAUSTED,
)
# Outcomes that put capacity in front of the requester.
SERVED_OUTCOMES = (OUTCOME_PLACED, OUTCOME_POOL_HOT, OUTCOME_POOL_WARM)
# Outcomes produced by a capacity WALK. A pool claim is not a walk: the pool
# sweep tries a whole tier across every priority before the next tier, so a
# pool hit on priority 2 says nothing about whether priority 1 had capacity.
WALK_OUTCOMES = (OUTCOME_PLACED, OUTCOME_EXHAUSTED)

# What one (instance type, AZ) probe answered.
PROBE_RESERVED = "reserved"
# An admin reservation that could not take the desktop: full, expired, or in
# an AZ with no cluster subnet.
PROBE_RESERVATION_UNAVAILABLE = "reservation_unavailable"
# EC2 could not be asked about it, which is not a verdict on its capacity.
PROBE_RESERVATION_UNREADABLE = "reservation_unreadable"
PROBE_INSUFFICIENT_CAPACITY = "insufficient_capacity"
PROBE_QUOTA_EXCEEDED = "quota_exceeded"
PROBE_NOT_AUTHORIZED = "not_authorized"
PROBE_UNSUPPORTED = "unsupported"
PROBE_THROTTLED = "throttled"
PROBE_ERROR = "error"
PROBE_RESULTS = (
    PROBE_RESERVED,
    PROBE_RESERVATION_UNAVAILABLE,
    PROBE_RESERVATION_UNREADABLE,
    PROBE_INSUFFICIENT_CAPACITY,
    PROBE_QUOTA_EXCEEDED,
    PROBE_NOT_AUTHORIZED,
    PROBE_UNSUPPORTED,
    PROBE_THROTTLED,
    PROBE_ERROR,
)

# Retention on the item itself.
RETENTION_DAYS = 90
# What a reader sees unless it asks otherwise. Shorter than retention so a
# reorder shows up within a month rather than being diluted by a quarter.
DEFAULT_WINDOW_DAYS = 30
# Below this many served requests a percentage is noise.
MIN_SAMPLE_SIZE = 5
# Per-Query cap. One partition per subject, so this bounds a page render.
QUERY_LIMIT = 500
# Ceiling on an AGGREGATED read, which must follow pages rather than stop at
# the first one: a subject with more than QUERY_LIMIT records inside the
# window would otherwise have every figure computed on the newest page alone
# and reported as if it were complete. Bounded rather than open-ended because
# an aggregate is a shape -- past this many records in one window, another
# page does not move a percentage -- and because an unbounded walk over a hot
# partition is a cost no advisory view should be able to incur. A read that
# reaches it says so instead of quietly rounding down.
AGGREGATE_MAX_RECORDS = 5000

# One mark per launch that reached a candidate, for the per-launch strip on
# the admin page. Capped because the strip is a SHAPE, not a ledger: the raw
# records (edhctl placement-history raw, /api/placement/history view=raw)
# remain the full account, and an uncapped list would grow the group
# serializer payload without telling the admin anything more.
MARK_SERVED = "served"
MARK_REFUSED = "refused"
MARK_POOL = "pool"
MARKS_LIMIT = 20
# A walk is at most 8 candidates across a handful of AZs; the cap is defensive
# against a malformed payload, not a real limit.
MAX_ATTEMPTS_PER_RECORD = 64

def plain_numbers(value: Any) -> Any:
    """Recursively turn DynamoDB Decimal values into int or float.

    The resource API answers every number as Decimal, which both readers then
    serialize as a quoted string, so rank, candidate_count and the numbers
    nested in attempts reach a client as text.
    """
    if Validators.is_dict(value=value):
        return {_k: plain_numbers(value=_v) for _k, _v in value.items()}
    if Validators.is_list(value=value):
        return [plain_numbers(value=_v) for _v in value]
    if Validators.is_decimal(value=value):
        return int(value) if value == value.to_integral_value() else float(value)
    return value


def plan_key(plan) -> tuple:
    """A comparable form of a recorded or current candidate list."""
    return tuple(
        (
            (_e.get("instance_type"), _e.get("lifecycle") or "on-demand")
            if Validators.is_dict(value=_e)
            else (_e, "on-demand")
        )
        for _e in plan or []
    )



def build_stats(
    items: List[Dict[str, Any]],
    domain: str,
    subject_id: str,
    current_plan_key: tuple,
    window_days: int,
) -> SocaResponse:
    """Aggregate already-fetched records. Callers do their own I/O.

    `items` is newest-first, as both readers' DynamoDB queries return them;
    the per-launch marks rely on that order and are reversed on the way out.

    Always success=True: there is no I/O here and no failure mode, so an empty
    `items` aggregates to a zeroed summary carrying enough=False rather than
    to an error.
    """
    _items = items
    _by: Dict[str, Dict[str, int]] = {}
    _by_az: Dict[str, Dict[str, int]] = {}
    _marks: Dict[str, List[str]] = {}
    _served = 0
    _pool = 0
    _cur_total = 0
    _cur_first = 0
    _cur_fell = 0
    _cur_exhausted = 0
    _other = 0
    _last = None

    def _slot(key: str) -> Dict[str, int]:
        return _by.setdefault(
            key, {"reached": 0, "served": 0, "pool_served": 0}
        )

    def _az_slot(key: str) -> Dict[str, int]:
        _d = _by_az.setdefault(key, {"probes": 0})
        return _d

    # Per-launch marks, appended in query order (newest first) and capped, so
    # the cap keeps the MOST RECENT launches. Reversed to oldest-first on the
    # way out, for a left-to-right strip. Built in this same loop as the
    # counts above so a mark and a number can never disagree.
    def _mark(key: str, kind: str) -> None:
        _lst = _marks.setdefault(key, [])
        if Validators.is_list_length_lower_than(value=_lst, number=MARKS_LIMIT):
            _lst.append(kind)

    for _it in _items:
        _outcome = str(_it.get("outcome") or "")
        if _outcome not in OUTCOMES:
            continue
        _plan_tuple = plan_key(plan=_it.get("plan"))
        _matches_now = _plan_tuple == current_plan_key
        if _last is None:
            _last = _it.get("recorded_on")
        try:
            _rank = int(_it.get("rank") or 0)
        except (TypeError, ValueError):
            _rank = 0

        # What this request was served by, from the recorded fact rather than
        # by indexing the plan.
        #
        # Gated on _matches_now with the reached loop below, because LAUNCH
        # units are per-ORDER. "served 2 of 2" only means something against
        # the order that produced it: a record written under a different
        # candidate list answers a question nobody asked. PROBE units further
        # down stay global on purpose -- "m8i-flex.large reserved in
        # use2-az2" is a fact about a type and an AZ, not about where that
        # type sat in a ladder, so reordering must not discard it.
        if _matches_now and _outcome in SERVED_OUTCOMES:
            _served += 1
            _type = str(_it.get("placed_type") or "")
            if _type:
                _life = str(_it.get("placed_lifecycle") or "on-demand")
                _key = f"{_type}|{_life}"
                if _outcome == OUTCOME_PLACED:
                    _slot(key=_key)["served"] += 1
                    _mark(key=_key, kind=MARK_SERVED)
                else:
                    _slot(key=_key)["pool_served"] += 1
                    _pool += 1
                    _mark(key=_key, kind=MARK_POOL)

        # LAUNCH units: how far down the list this request got. Walk records
        # only -- see WALK_OUTCOMES. Zero for a record from another order, so
        # the loop below does not attribute a reach to a position the type no
        # longer holds; other_order_total still reports how many were excluded.
        if not _matches_now:
            _reached = 0
        elif _outcome == OUTCOME_EXHAUSTED:
            _reached = len(_plan_tuple)
        elif _outcome == OUTCOME_PLACED and _rank:
            _reached = min(_rank, len(_plan_tuple))
        else:
            _reached = 0
        _placed_idx = (_reached - 1) if _outcome == OUTCOME_PLACED else -1
        for _i in range(_reached):
            _t, _l = _plan_tuple[_i]
            if _t:
                _slot(key=f"{_t}|{_l}")["reached"] += 1
                # The candidate that was PLACED already got its served mark
                # above, keyed off the recorded placed_type rather than a plan
                # index, so marking it refused here would both double-count it
                # and contradict the counts. Only a candidate the walk moved
                # PAST is a refusal; on an exhausted walk nothing was placed,
                # so _placed_idx is -1 and every candidate is marked.
                if _i != _placed_idx:
                    _mark(key=f"{_t}|{_l}", kind=MARK_REFUSED)

        # PROBE units: per (instance type, AZ), straight from the recorded
        # attempt list. Never derived, because only the walk itself knows
        # which AZs it actually asked.
        for _a in _it.get("attempts") or []:
            if not Validators.is_dict(value=_a):
                continue
            _t = str(_a.get("instance_type") or "")
            _az = str(_a.get("az") or "")
            if not _t or not _az:
                continue
            _result = str(_a.get("result") or PROBE_ERROR)
            if _result not in PROBE_RESULTS:
                _result = PROBE_ERROR
            _d = _az_slot(key=f"{_t}|{_az}")
            _d["probes"] += 1
            _d[_result] = _d.get(_result, 0) + 1

        # The fall-through summary is only meaningful against the order that
        # produced it, so a record written under a different order is counted
        # separately rather than silently folded in.
        if not _matches_now:
            _other += 1
            continue
        # A POOL hit is not a fall-through: the sweep prefers a ready lower
        # priority by design, not for lack of capacity.
        if _outcome not in WALK_OUTCOMES:
            continue
        _cur_total += 1
        if _outcome == OUTCOME_EXHAUSTED:
            _cur_exhausted += 1
            continue
        if _rank == 1:
            _cur_first += 1
        elif _rank > 1:
            _cur_fell += 1

    _stats = {
        "domain": domain,
        "subject_id": subject_id,
        "window_days": window_days,
        "total": _served,
        "enough": _served >= MIN_SAMPLE_SIZE,
        "min_sample_size": MIN_SAMPLE_SIZE,
        "by_candidate": {
            _k: {
                "reached": _v["reached"],
                "served": _v["served"],
                "refused": max(_v["reached"] - _v["served"], 0),
                "pool_served": _v["pool_served"],
                "served_total": _v["served"] + _v["pool_served"],
                "share": (
                    (_v["served"] + _v["pool_served"]) / _served
                )
                if _served
                else 0.0,
                # Oldest first, for a left-to-right strip. The query returns
                # newest first, so the capped list is reversed here.
                "marks": list(reversed(_marks.get(_k, []))),
            }
            for _k, _v in _by.items()
        },
        "by_candidate_az": _by_az,
        "current_order": {
            "total": _cur_total,
            "first_choice": _cur_first,
            "fell_through": _cur_fell,
            "exhausted": _cur_exhausted,
        },
        "other_order_total": _other,
        "pool_served": _pool,
        "last_recorded_on": _last,
    }
    return SocaResponse(success=True, message=_stats)

