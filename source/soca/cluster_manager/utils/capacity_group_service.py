# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
CapacityGroupService -- CRUD + stack binding + validation for VDI capacity
groups (ordered instance-type fallback ladders).

A capacity group is an admin-assembled, ordered list of instance types. At
launch the placement pipeline walks the ladder in rank order so a capacity
refusal on the preferred size falls through to the next one instead of
dropping the request. See docs/VdiCapacityGroups-Design.md.

A group is a PREFERENCE ORDER, NOT A GRANT. Every member must also be inside
the bound stack profile's allowed_instance_types, and that is enforced here at
SAVE and BIND time so a bad ladder fails in the admin UI rather than mid-launch.
This deliberately differs from the VDI pool rule ("the admin who provisioned
the pool IS the authorization"): a pool costs real money to create, a group
costs a click.

Public functions return SocaResponse/SocaError WITHOUT .as_flask(), per the
hardware_profile_service precedent -- this is a service layer consumed by both
the API handlers and (later) edhctl, not a Flask request handler.

Nothing here is consumed by the launch path yet. Phase 1 ships dark: the data
model, the admin API and the admin UI only.
"""

import logging
import re
from datetime import datetime, timezone
from typing import Any

from models import (
    db,
    SoftwareStacks,
    SoftwareStackLaunchPolicy,
    VirtualDesktopCapacityGroups,
    VirtualDesktopCapacityGroupEntries,
    VirtualDesktopCapacityGroupEntryOdcr,
    VirtualDesktopCapacityGroupPermit,
    VirtualDesktopCapacityGroupPolicy,
)
from utils.cast import SocaCastEngine
from utils.datamodels.constants import INSTANCE_TYPE_RE
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")


# A capacity group is a SHAPE, not a quantity. One instance type is a perfectly
# valid group -- it behaves exactly like choosing that type directly, and it is
# the state an admin lands in when temporarily narrowing a group. Requiring two
# would force filler entries just to satisfy the check, so there is no minimum.
#
# An EMPTY group is not refused either: it is simply not offered at launch (the
# launch-side resolver skips a group with no instance types), so an admin can
# empty one without breaking a stack that offers it.

# The ladder has a hard deadline it does not control: session_state_watcher
# flips a `placing` session to error after 5 minutes. Each refusing AZ costs
# roughly 0.35s (the reservation client is built with total_max_attempts=1 so
# an InsufficientInstanceCapacity is not retried), so 8 rungs across 6 AZs is
# about 17s of probing -- comfortably inside the deadline, with room for the
# throttle retries and the ODCR mint on success. The cap also bounds how many
# real CreateCapacityReservation calls one launch can spend against the
# account's ODCR ceiling.
MAX_LADDER_ENTRIES = 8

# How an entry is bought. Per ENTRY, not per launch: the same instance type can
# appear twice in one group, once each way, so "try this shape on-demand, then
# gamble on it" is expressible.
LIFECYCLE_ON_DEMAND = "on-demand"
LIFECYCLE_SPOT = "spot"
LIFECYCLES = (LIFECYCLE_ON_DEMAND, LIFECYCLE_SPOT)

# Spot entries must sit below every on-demand entry, and the editor says so.
#
# The walk's probe is a real CreateCapacityReservation, and capacity
# reservations cover on-demand capacity only -- there is nothing to reserve for
# spot, so a spot candidate cannot be TESTED, only attempted. A failed spot
# attempt surfaces as a CloudFormation failure, which session_state_watcher
# turns into a terminal `error` (there is no retry: `attempt` is hardcoded to 1
# in async_placement). So the first spot attempt ends the walk, and an
# on-demand entry placed below one could never be reached. Rejecting the order
# is better than silently truncating the list.
SPOT_ORDER_RULE = (
    "spot entries must come after every on-demand entry"
)

# Same id pattern as a pool entry (helpers.vdi_pool_config).
CR_ID_RE = re.compile(r"^cr-[0-9a-f]{8,17}$")

# True: a full reservation falls through to ordinary on-demand capacity for the
# same shape. False: the reservation is the rung's cap.
ODCR_FALLBACK_DEFAULT = True

# Whether a group's own instance types count as permitted on its stacks.
AUTO_PERMIT_DEFAULT = True

# How a launch from this group picks between a ready pool member of a lower
# priority and a slower start on a higher one. See
# VirtualDesktopCapacityGroupPolicy for why this is per group, not per entry.
START_READY_FIRST = "ready_first"
START_STRICT_ORDER = "strict_order"
START_PREFERENCES = (START_READY_FIRST, START_STRICT_ORDER)

# The instance-type pattern is INSTANCE_TYPE_RE in utils/datamodels/constants,
# shared with the two control-plane event checks in session_event so the three
# cannot drift apart again.


def _as_int(value: Any, default: int = 0) -> int:
    """Cast via SocaCastEngine, falling back to the default.

    The default is substituted BEFORE the cast: passing None through
    cast_as(int) logs a CAST_ERROR with a stack trace, and an unreadable
    catalog figure here is advisory rather than an error.
    """
    _cast = SocaCastEngine(data=value if value else default).cast_as(
        expected_type=int
    )
    return _cast.message if _cast.success else default


def _as_text(value: Any, default: str = "") -> str:
    """Cast via SocaCastEngine, falling back to the default."""
    _cast = SocaCastEngine(data=value if value else default).cast_as(
        expected_type=str
    )
    return _cast.message if _cast.success else default


def _now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- serializers


def _entry_as_dict(entry: VirtualDesktopCapacityGroupEntries) -> dict:
    _odcr = entry.odcr
    return {
        "id": entry.id,
        "instance_type": entry.instance_type,
        "lifecycle": entry.lifecycle or LIFECYCLE_ON_DEMAND,
        "rank": entry.rank,
        "capacity_reservation_id": (
            _odcr.capacity_reservation_id if _odcr else None
        ),
        "odcr_fallback_to_od_when_full": (
            bool(_odcr.odcr_fallback_to_od_when_full)
            if _odcr
            else ODCR_FALLBACK_DEFAULT
        ),
    }


def _group_stats(group: VirtualDesktopCapacityGroups):
    """Placement-outcome history for one group, or None when unavailable.

    Served from the group serializer rather than its own endpoint so the admin
    page needs no second round trip and no new route. Lazily imported and
    fail-open: the history lives in DynamoDB, and a table hiccup must degrade
    the page to "no data yet" rather than break the editor. The reader caches
    for 60s, keyed partly on the current order, so an entry write invalidates
    it instead of showing a fall-through summary for a list that just changed.
    """
    try:
        from helpers.placement_history import (
            DOMAIN_VDI_CAPACITY_GROUP,
            get_stats,
        )

        _stats = get_stats(
            domain=DOMAIN_VDI_CAPACITY_GROUP,
            subject_id=group.id,
            current_plan=[
                {
                    "instance_type": _e.instance_type,
                    "lifecycle": _e.lifecycle or LIFECYCLE_ON_DEMAND,
                }
                for _e in group.entries
            ],
        )
        return _stats.message if _stats.success else None
    except Exception as _err:  # noqa: BLE001 - advisory view, never fatal
        logger.info(f"capacity_group_service: stats unavailable ({_err})")
        return None


def _group_as_dict(group: VirtualDesktopCapacityGroups) -> dict:
    """Serialize a group with its ordered types, arch and its stack bindings."""
    result = group.as_dict()
    result["entries"] = [_entry_as_dict(entry=e) for e in group.entries]
    # Ordered, and it MAY repeat a type: the same shape can appear once
    # on-demand and once on spot. Readers that need distinct types dedupe.
    _types = [e.instance_type for e in group.entries]
    result["instance_types"] = _types
    result["lifecycles"] = [e.lifecycle or LIFECYCLE_ON_DEMAND for e in group.entries]
    # Parallel to instance_types: the reservation backing each rung, or None.
    result["reservations"] = [
        e.odcr.capacity_reservation_id if e.odcr else None for e in group.entries
    ]
    result["has_reservation"] = any(result["reservations"])
    # Any spot entry makes a launch from this group potentially interruptible,
    # which costs the user Pause and Schedule. The launch picker discloses it.
    result["has_spot"] = any(
        (e.lifecycle or LIFECYCLE_ON_DEMAND) == LIFECYCLE_SPOT for e in group.entries
    )
    # Architectures every member can boot. DERIVED, never stored: it is a fact
    # about the instance types AWS owns, so a column here would be a second
    # truth. [] means undetermined and every caller treats it as unconstrained.
    # Deduped: buying the same shape twice cannot change its architecture.
    result["arch_options"] = group_arch_options(instance_types=sorted(set(_types)))
    result["software_stacks"] = [
        {"id": s.id, "stack_name": s.stack_name, "ami_arch": s.ami_arch}
        for s in group.software_stacks
        if s.is_active
    ]
    # No row means strict_order: the admin's order is what the group IS, and
    # a ready pool member of a lower priority is not a reason to silently
    # hand out a different shape. Opting into ready_first trades shape for
    # about a minute.
    result["start_preference"] = (
        group.start_policy.start_preference
        if group.start_policy
        else START_STRICT_ORDER
    )
    result["auto_permit_instance_types"] = auto_permits(group=group)
    # Which priority launches from this group actually landed on.
    result["stats"] = _group_stats(group=group)
    return result


# ------------------------------------------------------------------ read side


def list_capacity_groups(include_inactive: bool = False) -> SocaResponse:
    """List capacity groups. message=list of dicts."""
    _query = VirtualDesktopCapacityGroups.query
    if not include_inactive:
        _query = _query.filter_by(is_active=True)
    return SocaResponse(
        success=True, message=[_group_as_dict(group=g) for g in _query.all()]
    )


def get_capacity_group(group_id: int) -> SocaResponse:
    """Get one capacity group, active or not. message=dict; 404 if absent."""
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    return SocaResponse(success=True, message=_group_as_dict(group=group))


def describe_launch(
    placement_context,
    name_cache=None,
    landed_type=None,
    landed_is_spot=False,
) -> SocaResponse:
    """What a session's parked launch context says about its capacity group.

    message={"group_name", "not_served", "landed_priority", "candidate_count"}.
    Always successful: a session that did not come from a group, and a group
    whose name cannot be read, are ordinary states on a listing page, so both
    answer with the empty shape rather than an error the page has to render.
    `not_served` is the instance types the walk passed OVER to reach the one
    that launched, in priority order, and `landed_priority` is the 1-based
    position that served. Both are empty when the launch did not come from a
    group, or while the walk is still running.

    The priorities that failed are the useful fact, not the first one: a walk
    may pass four priorities before it lands, which makes naming only the
    lead-off arbitrary.

    Everything here is read from placement_context because none of it survives
    elsewhere: the session row never carries the group, and `instance_type`
    holds the candidate at priority 1 until the `placed` event overwrites it
    with the type that actually placed.

    Matching is on (type, lifecycle), not type alone -- a group may hold one
    instance type twice, once on-demand and once spot -- so `landed_is_spot`
    decides which occurrence landed. Before the `placed` event the session
    still reports priority 1, which yields nothing not-served, which is
    correct: at that point nothing has failed yet.

    `name_cache` is an optional dict the caller owns, so a page listing several
    desktops from one group costs one query.
    """
    _empty = {
        "group_name": "",
        "not_served": [],
        "landed_priority": 0,
        "candidate_count": 0,
    }
    if not placement_context:
        return SocaResponse(success=True, message=_empty)
    # as_json() reports a parse failure in its response rather than raising,
    # so there is no except clause to pair with it. The absent case is handled
    # above, so reaching here with unparseable data means a corrupt context
    # rather than an ordinary legacy launch.
    _cast = SocaCastEngine(data=placement_context).as_json()
    if not _cast.success:
        return SocaResponse(success=True, message=_empty)
    # A payload that parses cleanly but is not an object -- a JSON array, a
    # bare number, string or bool -- is not a context. Testing it for falsity
    # caught only [] and 0, so [1] or a bare 5 reached .get() below and raised
    # AttributeError, which this function promises never to do and which the
    # desktop list would have rendered as a 500. Same guard as
    # _profile_allowed_types.
    if not Validators.is_dict(value=_cast.message):
        return SocaResponse(success=True, message=_empty)
    _ctx = _cast.message
    _gid = _ctx.get("capacity_group_id")
    if _gid in (None, ""):
        return SocaResponse(success=True, message=_empty)
    _types = [str(_t) for _t in (_ctx.get("instance_types") or []) if _t]
    _lifecycles = [str(_l or LIFECYCLE_ON_DEMAND) for _l in (_ctx.get("lifecycles") or [])]
    if not Validators.is_list_length_equal_of(
        value=_lifecycles, number=len(_types)
    ):
        _lifecycles = [LIFECYCLE_ON_DEMAND] * len(_types)
    _landed_life = LIFECYCLE_SPOT if landed_is_spot else LIFECYCLE_ON_DEMAND
    _index = -1
    if landed_type:
        for _i, (_t, _l) in enumerate(zip(_types, _lifecycles)):
            if _t == str(landed_type) and _l == _landed_life:
                _index = _i
                break
    _cache = name_cache if name_cache is not None else {}
    if _gid not in _cache:
        _name = ""
        try:
            _group = db.session.get(VirtualDesktopCapacityGroups, _gid)
            if _group is not None:
                _name = str(_group.group_name or "")
        except Exception as _err:  # noqa: BLE001 - a label, never fatal
            # Callers render this on a listing page. A group that cannot be
            # read degrades to no label rather than failing the page, and the
            # requested type below is still worth returning.
            logger.info(f"capacity_group_service: group {_gid} unreadable ({_err})")
        _cache[_gid] = _name
    return SocaResponse(
        success=True,
        message={
            "group_name": _cache[_gid],
            "not_served": _types[:_index] if _index > 0 else [],
            "landed_priority": _index + 1 if _index >= 0 else 0,
            "candidate_count": len(_types),
        },
    )


def list_all_bindings() -> SocaResponse:
    """Every active stack that offers at least one capacity group.

    message=list of dicts: stack_id, stack_name, ami_arch, groups=[{id, name,
    is_active, instance_types}]. Drives the admin read-only bindings rollup.
    """
    _rows = []
    for _stack in SoftwareStacks.query.filter_by(is_active=True).all():
        if not _stack.capacity_groups:
            continue
        _rows.append(
            {
                "stack_id": _stack.id,
                "stack_name": _stack.stack_name,
                "ami_arch": _stack.ami_arch,
                "instance_type_selection": (
                    _stack.launch_policy.instance_type_selection
                    if _stack.launch_policy
                    else "both"
                ),
                "groups": [
                    {
                        "id": _g.id,
                        "group_name": _g.group_name,
                        "is_active": bool(_g.is_active),
                        "instance_types": [_e.instance_type for _e in _g.entries],
                        "lifecycles": [
                            _e.lifecycle or LIFECYCLE_ON_DEMAND
                            for _e in _g.entries
                        ],
                    }
                    for _g in _stack.capacity_groups
                ],
            }
        )
    return SocaResponse(success=True, message=_rows)


# ------------------------------------------------------------------ validation


def _normalize_instance_type(value) -> SocaResponse:
    """Validate and lowercase one instance type. message=the normalized type."""
    if not Validators.is_string(value=value) or not str(value).strip():
        return SocaError.GENERIC_ERROR(
            helper="instance_type is required for every entry", status_code=400
        )
    _type = str(value).strip().lower()
    if not Validators.is_string_length_lower_equal_than(value=_type, number=64):
        return SocaError.GENERIC_ERROR(
            helper=f"instance_type '{_type}' is longer than 64 characters",
            status_code=400,
        )
    if not INSTANCE_TYPE_RE.match(_type):
        return SocaError.GENERIC_ERROR(
            helper=(
                f"'{_type}' is not a valid instance type "
                f"(expected something like c8i.2xlarge)"
            ),
            status_code=400,
        )
    return SocaResponse(success=True, message=_type)


def _normalize_lifecycle(value) -> SocaResponse:
    """Validate one lifecycle. message=the normalized value.

    Absent means on-demand, so a pre-lifecycle payload (a bare list of type
    strings, which the API still accepts) keeps its original meaning.
    """
    if value is None or str(value).strip() == "":
        return SocaResponse(success=True, message=LIFECYCLE_ON_DEMAND)
    _value = str(value).strip().lower()
    # "ondemand" / "on_demand" are the spellings other EDH surfaces use.
    _value = {"ondemand": LIFECYCLE_ON_DEMAND, "on_demand": LIFECYCLE_ON_DEMAND}.get(
        _value, _value
    )
    if _value not in LIFECYCLES:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"lifecycle '{value}' is not valid; expected one of "
                f"{', '.join(LIFECYCLES)}"
            ),
            status_code=400,
        )
    return SocaResponse(success=True, message=_value)


def _normalize_reservation(value, lifecycle: str, instance_type: str) -> SocaResponse:
    """Validate one entry's capacity_reservation_id. message=the id or None.

    Shape only; validate_reservations() checks it against EC2.
    """
    if value is None:
        return SocaResponse(success=True, message=None)
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if not _cast.success:
        return SocaError.GENERIC_ERROR(
            helper="capacity_reservation_id must be a string",
            status_code=400,
        )
    _value = _cast.message.strip().lower()
    if _value == "":
        return SocaResponse(success=True, message=None)
    if not CR_ID_RE.match(_value):
        return SocaError.GENERIC_ERROR(
            helper=(
                f"capacity_reservation_id '{value}' must be a Capacity "
                f"Reservation id of the form cr-<8 to 17 hex chars>"
            ),
            status_code=400,
        )
    if lifecycle == LIFECYCLE_SPOT:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"'{instance_type}' on spot cannot be backed by capacity "
                f"reservation {_value}: a capacity reservation holds "
                f"on-demand capacity only"
            ),
            status_code=400,
        )
    return SocaResponse(success=True, message=_value)


def _normalize_odcr_fallback(value) -> SocaResponse:
    """Validate one entry's odcr_fallback_to_od_when_full. message=bool."""
    if value is None:
        return SocaResponse(success=True, message=ODCR_FALLBACK_DEFAULT)
    _as_text = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _as_text.success and _as_text.message.strip() == "":
        return SocaResponse(success=True, message=ODCR_FALLBACK_DEFAULT)
    _cast = SocaCastEngine(data=value).cast_as(expected_type=bool)
    if not _cast.success:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"odcr_fallback_to_od_when_full '{value}' is not a boolean"
            ),
            status_code=400,
        )
    return SocaResponse(success=True, message=_cast.message)


def normalize_ladder(desired) -> SocaResponse:
    """Validate and normalize a submitted ladder.

    `desired` is a list of either plain type strings or dicts carrying
    "instance_type" and optionally "lifecycle", "capacity_reservation_id" and
    "odcr_fallback_to_od_when_full" (a "rank" key is accepted and IGNORED --
    list position is the rank, and the service renumbers 1..N so stored ranks
    are always dense).

    Every row is validated before anything is written, so an invalid list fails
    the whole apply. message=list of {"instance_type", "lifecycle"} dicts in
    priority order.

    A list of 0 or 1 entries is ACCEPTED here. A group under construction is a
    draft, and refusing to store a one-entry list makes incremental editing
    impossible -- the admin adds a first type and the write fails, so the UI
    has to stage changes and apply them in a batch, which is exactly the step
    an admin forgets before binding a stack. The two-entry minimum is enforced
    where it actually matters, in set_stack_binding: an unusable group simply
    cannot be offered on a software stack.
    """
    if not Validators.is_list(value=desired):
        return SocaError.GENERIC_ERROR(
            helper="entries must be a list", status_code=400
        )
    if Validators.is_list_length_greater_than(
        value=desired, number=MAX_LADDER_ENTRIES
    ):
        return SocaError.GENERIC_ERROR(
            helper=(
                f"a capacity group holds at most {MAX_LADDER_ENTRIES} "
                f"instance types"
            ),
            status_code=400,
        )
    _entries = []
    _seen = set()
    _spot_seen_at = None
    for _idx, _row in enumerate(desired):
        _is_dict = Validators.is_dict(value=_row)
        _raw = _row.get("instance_type") if _is_dict else _row
        _norm = _normalize_instance_type(value=_raw)
        if not _norm.success:
            return _norm
        _life = _normalize_lifecycle(
            value=_row.get("lifecycle") if _is_dict else None
        )
        if not _life.success:
            return _life
        _cr = _normalize_reservation(
            value=_row.get("capacity_reservation_id") if _is_dict else None,
            lifecycle=_life.message,
            instance_type=_norm.message,
        )
        if not _cr.success:
            return _cr
        _fallback = _normalize_odcr_fallback(
            value=(
                _row.get("odcr_fallback_to_od_when_full") if _is_dict else None
            )
        )
        if not _fallback.success:
            return _fallback
        _key = (_norm.message, _life.message)
        if _key in _seen:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"'{_norm.message}' on {_life.message} appears more than "
                    f"once; each position must be a distinct instance type and "
                    f"lifecycle"
                ),
                status_code=400,
            )
        if _life.message == LIFECYCLE_SPOT:
            _spot_seen_at = _spot_seen_at if _spot_seen_at is not None else _idx + 1
        elif _spot_seen_at is not None:
            # See SPOT_ORDER_RULE: a spot attempt cannot be probed, so it ends
            # the walk, and anything below it is unreachable.
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"'{_norm.message}' on-demand is below a spot entry "
                    f"(priority {_spot_seen_at}), so the walk could never "
                    f"reach it: {SPOT_ORDER_RULE}. Spot capacity cannot be "
                    f"reserved, so a spot attempt is the last thing tried."
                ),
                status_code=400,
            )
        _seen.add(_key)
        _entries.append(
            {
                "instance_type": _norm.message,
                "lifecycle": _life.message,
                "capacity_reservation_id": _cr.message,
                "odcr_fallback_to_od_when_full": _fallback.message,
            }
        )
    _dupe_cr = _duplicate_reservation(entries=_entries)
    if _dupe_cr is not None:
        return _dupe_cr
    return SocaResponse(success=True, message=_entries)


def _duplicate_reservation(entries):
    """Refuse the same reservation on two rungs, or None when all are distinct."""
    _seen = {}
    for _idx, _entry in enumerate(entries or [], start=1):
        _cr = _entry.get("capacity_reservation_id")
        if not _cr:
            continue
        if _cr in _seen:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"capacity reservation {_cr} is named by priority "
                    f"{_seen[_cr]} and priority {_idx}; one reservation backs "
                    f"one instance type, so it belongs on one priority"
                ),
                status_code=400,
            )
        _seen[_cr] = _idx
    return None


def ladder_types(entries) -> list:
    """Distinct instance types in a normalized ladder, order preserved.

    Several checks (architecture, profile authorization, hibernation headroom)
    are about the SHAPE and say nothing about how it is bought, so they run
    over the distinct types rather than once per entry.
    """
    _types = []
    for _entry in entries or []:
        _type = (
            _entry.get("instance_type") if Validators.is_dict(value=_entry) else _entry
        )
        if _type and _type not in _types:
            _types.append(_type)
    return _types


def _arch_set(instance_type: str):
    """Normalized SupportedArchitectures for one instance type, or None.

    None means "could not tell" (catalog unavailable, unknown type, or no arch
    data) and every caller treats it as unconstrained -- the same fail-OPEN
    discipline is_known_instance_type and instance_type_arch_ok use, so a
    transient catalog hiccup never blocks a legitimate save.

    Reuses the typeahead module's own arch parsing rather than re-deriving it.
    A second arch normalizer would be a second truth: `arch` in the cached spec
    is a COMMA-JOINED list (a type can support more than one architecture) and
    the alias table lives in that module.
    """
    try:
        from api.v1.dcv.instance_type_search import catalog_spec, _type_archs

        _spec = catalog_spec(instance_type=instance_type) or {}
    except Exception as _err:  # noqa: BLE001 - arch data is advisory, never fatal
        # Importing the typeahead module pulls the web tier's config and cache
        # layers, and reading the catalog touches Valkey. Neither is allowed to
        # fail a group save: a missing architecture means "cannot tell", which
        # every caller treats as unconstrained.
        logger.info(f"capacity_group_service: arch lookup unavailable ({_err})")
        return None
    if not _spec:
        return None
    _archs = _type_archs(spec=_spec)
    return _archs or None


def group_arch_options(instance_types):
    """Architectures every one of these instance types can boot.

    The INTERSECTION of the members' SupportedArchitectures, because a software
    stack's AMI is a single architecture and every member of the group has to
    be able to boot it. Types whose arch cannot be read are skipped rather than
    treated as incompatible.

    Returns a sorted list, or [] when nothing could be determined (treated as
    unconstrained by every caller).
    """
    _common = None
    for _type in instance_types or []:
        _archs = _arch_set(instance_type=_type)
        if _archs is None:
            continue
        _common = _archs if _common is None else (_common & _archs)
        if not _common:
            return []
    return sorted(_common or [])


def _arch_conflict(instance_types):
    """The first type that leaves no shared architecture, or None.

    Checked in submitted order so the message names the type the admin just
    added rather than one that was already there.
    """
    _common = None
    for _type in instance_types or []:
        _archs = _arch_set(instance_type=_type)
        if _archs is None:
            continue
        if _common is None:
            _common = _archs
            continue
        _next = _common & _archs
        if not _next:
            return _type, sorted(_common), sorted(_archs)
        _common = _next
    return None


def auto_permits(group) -> bool:
    """Whether this group's own types count as permitted on its stacks."""
    _policy = getattr(group, "permit_policy", None)
    if _policy is None:
        return AUTO_PERMIT_DEFAULT
    return bool(_policy.auto_permit_instance_types)


def granted_instance_types(software_stack_id: int) -> SocaResponse:
    """Instance types the stack's capacity groups permit on it. message=set.

    Read live at request time; nothing is copied onto a stack or a profile.
    """
    _stack = db.session.get(SoftwareStacks, software_stack_id)
    if _stack is None:
        return SocaResponse(success=True, message=set())
    _granted = set()
    for _group in _stack.capacity_groups:
        if not _group.is_active or not auto_permits(group=_group):
            continue
        for _entry in _group.entries:
            if _entry.instance_type:
                _granted.add(_entry.instance_type)
    return SocaResponse(success=True, message=_granted)


def _profile_allowed_types(stack: SoftwareStacks) -> SocaResponse:
    """The stack profile's allowed instance types for the stack's architecture.

    `allowed_instance_types` is a JSON object keyed by architecture, so the
    stack's own ami_arch selects the list. message=set of lowercase types, or
    None when the profile carries no usable list (treated as "cannot check").
    """
    _profile = stack.profile
    if _profile is None:
        return SocaResponse(success=True, message=None)
    _cast = SocaCastEngine(
        data=_profile.allowed_instance_types or "{}"
    ).as_json()
    if not _cast.success:
        logger.warning(
            f"capacity_group_service: profile {_profile.id} "
            f"allowed_instance_types is not valid JSON ({_cast.message})"
        )
        return SocaResponse(success=True, message=None)
    _parsed = _cast.message
    if not Validators.is_dict(value=_parsed):
        return SocaResponse(success=True, message=None)
    _for_arch = _parsed.get(stack.ami_arch)
    if not Validators.is_list(value=_for_arch):
        return SocaResponse(success=True, message=None)
    return SocaResponse(
        success=True,
        message={str(t).strip().lower() for t in _for_arch if str(t).strip()},
    )


def _cluster_policy_allowed(instance_types) -> SocaResponse:
    """Instance types the cluster instance policy permits. message=set.

    SocaError when the policy cannot be read, so a caller refuses instead of
    walking a ladder past a type the cluster denies.
    """
    try:
        from helpers.instance_policy import effective_instance_types
    except Exception as _err:  # noqa: BLE001
        return SocaError.GENERIC_ERROR(
            helper=(
                f"Unable to read the cluster instance policy because of {_err}"
            ),
            status_code=500,
        )
    _effective = effective_instance_types(instance_types=list(instance_types))
    if not _effective.success:
        return _effective
    return SocaResponse(success=True, message=set(_effective.message or []))


def _hibernation_headroom_warning(stack: SoftwareStacks, instance_types) -> str:
    """Warn when the largest-RAM rung's hibernation image will not fit the cap.

    The root volume is sized BEFORE placement, so a ladder is sized for its
    largest-RAM member (the only choice that keeps one pre-rendered template
    and can never under-provision). If that size exceeds the profile's
    max_root_size, a hibernating launch from this stack would be refused or
    silently drop hibernation -- so the admin is told while they are building
    the ladder.

    Returns a warning string, or "" when there is nothing to say. A data gap
    (no RAM figure, no cap, web-tier helpers unavailable) returns "" rather
    than blocking the save: an unreadable spec is a gap, not a verdict.
    """
    _profile = stack.profile
    if _profile is None:
        return ""
    _cap = SocaCastEngine(data=_profile.max_root_size).cast_as(expected_type=int)
    if _cap.get("success") is not True or (_cap.get("message") or 0) <= 0:
        return ""
    _cap_gib = _cap.get("message")

    try:
        from helpers.vdi_hibernation import instance_hibernation_facts
        from helpers.vdi_root_volume import effective_min_size
    except ImportError as _err:
        # Service layer imported outside the web tier (edhctl). The check is
        # advisory, so skip it rather than failing the write.
        logger.info(
            f"capacity_group_service: hibernation headroom check skipped "
            f"({_err})"
        )
        return ""

    _worst_type = None
    _worst_ram = 0
    for _type in instance_types:
        try:
            _supported, _mem_mib, _ = instance_hibernation_facts(
                instance_type=_type, base_os=stack.ami_base_os
            )
        except Exception as _err:  # noqa: BLE001 - advisory check, never fatal
            logger.warning(
                f"capacity_group_service: could not read specs for {_type} "
                f"({_err}); skipping it in the headroom check"
            )
            continue
        # A member that cannot hibernate writes no RAM image, so its size must
        # not set the headroom. resolve_for_launch sizes the same way, and
        # including it here warned about a volume the launch never asks for.
        if not _supported or not _mem_mib:
            continue
        _ram_gib = -(-_as_int(value=_mem_mib) // 1024)  # round up, as vdi_hibernation does
        if _ram_gib > _worst_ram:
            _worst_ram = _ram_gib
            _worst_type = _type
    if _worst_type is None or _worst_ram <= 0:
        return ""

    _needed = effective_min_size(
        base_os=stack.ami_base_os,
        ami_min=stack.ami_root_disk_size,
        hibernation_ram_gib=_worst_ram,
    )
    if _needed.get("success") is not True:
        return ""
    _needed_gib = _needed.get("message") or 0
    if _needed_gib <= _cap_gib:
        return ""
    return (
        f"stack '{stack.stack_name}': hibernating a {_worst_type} needs a "
        f"{_needed_gib} GiB root volume but the stack profile allows "
        f"{_cap_gib} GiB. A hibernating launch from this group will drop "
        f"hibernation (automatic) or be refused (required). Raise the "
        f"profile's max root size or remove {_worst_type} from the group."
    )


def validate_ladder_for_stack(
    stack: SoftwareStacks, instance_types, auto_permit: bool = AUTO_PERMIT_DEFAULT
) -> SocaResponse:
    """Check one ladder against one stack. message=list of warning strings.

    A rung outside the stack profile's allowed_instance_types is a WARNING when
    the group permits its own types, and a hard failure when it does not.
    A mixed-architecture ladder is always a hard failure: the AMI is resolved
    before placement and only one architecture can boot it.

    Advisory warnings (returned on success) for anything an admin should see
    but that must not block the write.
    """
    _allowed = _profile_allowed_types(stack=stack)
    if not _allowed.success:
        return _allowed
    _warnings = []

    # Authoritative architecture check, using the same helper pool.py uses so
    # there is one arch guard in the product rather than two. It fails OPEN on
    # a catalog miss or missing arch data, so a data gap never blocks a save.
    try:
        from api.v1.dcv.instance_type_search import instance_type_arch_ok

        _arch_bad = sorted(
            {t for t in instance_types if not instance_type_arch_ok(instance_type=t, ami_arch=stack.ami_arch)}
        )
    except Exception as _err:  # noqa: BLE001 - fail OPEN, same as pool.py
        logger.info(
            f"capacity_group_service: arch guard unavailable ({_err}); "
            f"not blocking the binding on it"
        )
        _arch_bad = []
    if _arch_bad:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"Instance type(s) {', '.join(_arch_bad)} do not support the "
                f"AMI architecture of stack '{stack.stack_name}' "
                f"({stack.ami_arch}). An instance of a different architecture "
                f"cannot boot that stack's image."
            ),
            status_code=400,
        )

    if _allowed.message is None:
        _warnings.append(
            f"stack '{stack.stack_name}': no readable {stack.ami_arch} "
            f"instance-type list in its profile; group not checked against it."
        )
    else:
        _outside = [t for t in instance_types if t not in _allowed.message]
        if _outside:
            _profile_name = stack.profile.profile_name if stack.profile else "its"
            if auto_permit:
                _warnings.append(
                    f"stack '{stack.stack_name}': {', '.join(_outside)} "
                    f"permitted by this group, not by the '{_profile_name}' "
                    f"profile."
                )
            else:
                _families = sorted({t.split(".")[0] + ".*" for t in _outside})
                return SocaError.GENERIC_ERROR(
                    helper=(
                        f"{', '.join(_outside)} is not in the '{_profile_name}' "
                        f"virtual desktop profile, which stack "
                        f"'{stack.stack_name}' ({stack.ami_arch}) uses. Turn on "
                        f"'permit this group's instance types' on the group, "
                        f"add {', '.join(_families)} to that profile, or choose "
                        f"a different instance type."
                    ),
                    status_code=400,
                )

    # Cluster instance policy: a denied rung is dropped at launch whatever the
    # profile says, so the admin is told while they are building the ladder.
    _policy = _cluster_policy_allowed(instance_types=instance_types)
    if not _policy.success:
        _warnings.append(
            "cluster instance policy could not be read; group not checked "
            "against it."
        )
    else:
        _policy_bad = [t for t in instance_types if t not in _policy.message]
        if _policy_bad:
            _warnings.append(
                f"{', '.join(_policy_bad)} not permitted by the cluster "
                f"instance policy; dropped at launch."
            )

    _headroom = _hibernation_headroom_warning(
        stack=stack, instance_types=instance_types
    )
    if _headroom:
        _warnings.append(_headroom)
    return SocaResponse(success=True, message=_warnings)


def _validate_ladder_for_bound_stacks(group, instance_types) -> SocaResponse:
    """Run validate_ladder_for_stack against every stack the group is bound to.

    message=list of warnings across all stacks. Any single stack refusing the
    ladder fails the whole call, so a saved group is valid everywhere it is
    offered.
    """
    _warnings = []
    for _stack in group.software_stacks:
        if not _stack.is_active:
            continue
        _check = validate_ladder_for_stack(
            stack=_stack,
            instance_types=instance_types,
            auto_permit=auto_permits(group=group),
        )
        if not _check.success:
            return _check
        _warnings.extend(_check.message or [])
    return SocaResponse(success=True, message=_warnings)


def _private_subnet_azs() -> SocaResponse:
    """Availability Zones the cluster has a private subnet in. message=set."""
    from utils.aws.ec2_helper import describe_subnets
    from utils.config import SocaConfig

    _subnets = SocaConfig(key="/configuration/PrivateSubnets").get_value(
        return_as=list
    )
    if not _subnets.success or not _subnets.message:
        return SocaError.GENERIC_ERROR(
            helper="Unable to read the cluster private subnets"
        )
    _described = describe_subnets(subnet_ids=_subnets.message)
    if _described.get("success") is not True:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=f"Unable to describe subnets: {_described.get('message')}",
        )
    return SocaResponse(
        success=True,
        message={
            _s.get("AvailabilityZone")
            for _s in _described.get("message", {}).get("Subnets", [])
            if _s.get("AvailabilityZone")
        },
    )


def _group_arch_filter(group_id) -> set:
    """Architectures a group can boot, from its stacks and its own types."""
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None:
        return set()
    _arch = {
        s.ami_arch for s in group.software_stacks if s.is_active and s.ami_arch
    }
    if _arch:
        return _arch
    return set(
        group_arch_options(
            instance_types=sorted({e.instance_type for e in group.entries})
        )
        or []
    )


def _reservation_tags() -> dict:
    """Tags per reservation id, empty when the listing cannot be read."""
    from utils.aws.ec2_helper import list_capacity_reservations

    _listed = list_capacity_reservations(states=["active", "pending"])
    if not _listed.success:
        logger.info(
            "capacity_group_service: reservation listing unavailable; "
            "reservation kind not checked"
        )
        return {}
    return {
        _cr.get("CapacityReservationId"): {
            _t.get("Key"): _t.get("Value") for _t in _cr.get("Tags", []) or []
        }
        for _cr in _listed.message or []
    }


def _disqualifying_kind(kind: str, tags: dict):
    """Why a reservation of this kind cannot back a rung, or None.

    A capacity block terminates the instances running in it when the block
    ends, which a desktop is not built to survive, and a reservation EDH minted
    for one session belongs to that session's lifecycle. Both the picker and
    the save-time check read this, so a direct POST cannot bypass the rule the
    page shows.
    """
    if "edh:CapacityReservationAZ" in (tags or {}):
        return "EDH per-session reservation"
    if _as_text(value=kind).lower() == "capacity-block":
        return "capacity block"
    return None


def _group_platform_filter(group_id) -> set:
    """InstancePlatforms a group's stacks launch with, empty when unknown.

    Resolved from the stack AMIs' PlatformDetails through the same normalizer
    the reservation API paths use, so the values compare directly against a
    reservation's InstancePlatform.
    """
    from utils.aws.ec2_helper import describe_images
    from utils.aws.odcr_helper import (
        ODCR_INSTANCE_PLATFORM_FROM_PLATFORM_DETAILS,
    )

    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None:
        return set()
    _amis = sorted(
        {s.ami_id for s in group.software_stacks if s.is_active and s.ami_id}
    )
    if not _amis:
        return set()
    _described = describe_images(image_ids=_amis)
    if not _described.success:
        logger.info(
            f"capacity_group_service: platform unresolved for group "
            f"{group_id}; reservation platform not checked"
        )
        return set()
    return {
        ODCR_INSTANCE_PLATFORM_FROM_PLATFORM_DETAILS.get(_details, _details)
        for _details in (
            (_img.get("PlatformDetails") or "").strip()
            for _img in (_described.message or {}).get("Images", [])
        )
        if _details
    }


def list_available_reservations(
    instance_type: str = None, capacity_group_id=None
) -> SocaResponse:
    """Capacity reservations this cluster could bind to a rung.

    message=list of rows: id, instance_type, availability_zone, state, total,
    available, platform, tenancy, instance_match_criteria, region, end_date,
    usable and, when not usable, reason. `instance_type` narrows the list to
    the reservations that can back a rung of that shape, and
    `capacity_group_id` drops the ones whose architecture that group's stacks
    cannot boot.
    """
    from utils.aws.ec2_helper import list_capacity_reservations

    _listed = list_capacity_reservations(states=["active", "pending"])
    if not _listed.success:
        return _listed

    _azs = _private_subnet_azs()
    _known_azs = _azs.message if _azs.success else None

    # For the page's EC2 console link; an unreadable region costs the link only.
    _region = ""
    try:
        from utils.config import SocaConfig

        _region_resp = SocaConfig(key="/configuration/Region").get_value()
        if _region_resp.success:
            _region = _region_resp.message or ""
    except Exception as _err:  # noqa: BLE001 - advisory, never fatal
        logger.info(f"capacity_group_service: region unavailable ({_err})")

    _arch_wanted = (
        _group_arch_filter(group_id=capacity_group_id)
        if capacity_group_id
        else set()
    )
    _platforms_wanted = (
        _group_platform_filter(group_id=capacity_group_id)
        if capacity_group_id
        else set()
    )

    _wanted_type = ""
    if instance_type:
        _cast = SocaCastEngine(data=instance_type).cast_as(expected_type=str)
        if not _cast.success:
            return SocaError.GENERIC_ERROR(
                helper="instance_type must be a string", status_code=400
            )
        _wanted_type = _cast.message.strip().lower()

    _rows = []
    for _cr in _listed.message or []:
        _type = (_cr.get("InstanceType") or "").strip()
        if _wanted_type and _type != _wanted_type:
            continue
        if _arch_wanted:
            # An instance of another architecture cannot boot the group's
            # image. An unknown architecture is kept rather than guessed at.
            _type_arch = _arch_set(instance_type=_type)
            if _type_arch and not (_type_arch & _arch_wanted):
                continue
        if _platforms_wanted:
            # capacity-reservations-only has no fallback, so a reservation on
            # another platform can only ever refuse the launch.
            _cr_platform = (_cr.get("InstancePlatform") or "").strip()
            if _cr_platform and _cr_platform not in _platforms_wanted:
                continue
        _az = _cr.get("AvailabilityZone") or ""
        _available = _as_int(value=_cr.get("AvailableInstanceCount"))
        _kind = (_cr.get("ReservationType") or "odcr").lower()
        _tags = {
            _t.get("Key"): _t.get("Value") for _t in _cr.get("Tags", []) or []
        }
        _reason = _disqualifying_kind(kind=_kind, tags=_tags)
        if _reason is None and _known_azs is not None and _az not in _known_azs:
            _reason = f"no cluster private subnet in {_az}"
        if _reason is None and _available < 1:
            _reason = "no free slots"
        _rows.append(
            {
                "id": _cr.get("CapacityReservationId"),
                "instance_type": _type,
                "availability_zone": _az,
                "availability_zone_id": _cr.get("AvailabilityZoneId") or "",
                "state": _cr.get("State"),
                "total": _as_int(value=_cr.get("TotalInstanceCount")),
                "available": _available,
                "platform": _cr.get("InstancePlatform") or "",
                "tenancy": _cr.get("Tenancy") or "",
                "instance_match_criteria": _cr.get("InstanceMatchCriteria") or "",
                "region": _region,
                "reservation_type": _kind,
                "end_date_type": _cr.get("EndDateType") or "",
                "end_date": _as_text(value=_cr.get("EndDate")),
                "associated_stack": _tags.get("edh:AssociatedStackId") or "",
                # A full reservation stays selectable; the other reasons do not.
                "usable": _reason is None or _reason == "no free slots",
                "reason": _reason,
            }
        )
    _rows.sort(key=lambda _r: (_r["instance_type"], _r["availability_zone"]))
    return SocaResponse(success=True, message=_rows)


def validate_reservations(entries, group=None) -> SocaResponse:
    """Check every reservation named by a ladder against EC2.

    Refuses one that does not exist, is in a terminal state, is reserved for a
    different instance type or platform, or sits in an AZ with no cluster
    private subnet. message=warnings; no free slots is a warning, not a
    refusal.
    """
    from utils.aws.odcr_helper import (
        get_reservation_info_soca_capacity_reservation,
    )

    _wanted = [
        _e
        for _e in entries or []
        if (_e or {}).get("capacity_reservation_id")
    ]
    if not _wanted:
        return SocaResponse(success=True, message=[])

    _azs = _private_subnet_azs()
    # A subnet read failure leaves the AZ check unmade rather than failing the
    # save; the three checks below do not need it.
    _known_azs = _azs.message if _azs.success else None
    _platforms = _group_platform_filter(group_id=group.id) if group else set()
    # Tags are not on the per-id describe, so the kind check reads the listing
    # the picker already caches. An unreadable listing leaves it unmade.
    _tags_by_id = _reservation_tags()

    _warnings = []
    for _entry in _wanted:
        _cr_id = _entry.get("capacity_reservation_id")
        _type = _entry.get("instance_type")
        _info = get_reservation_info_soca_capacity_reservation(
            capacity_reservation_id=_cr_id
        )
        if getattr(_info, "lookup_failed", False):
            # Same discipline as the AZ check: a lookup that could not be made
            # leaves the checks below unmade rather than refusing the save.
            _warnings.append(
                f"Capacity reservation {_cr_id} could not be read from EC2; "
                f"it was saved unchecked."
            )
            continue
        if _info.reservation_exist is not True:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} does not exist in this "
                    f"account and region"
                ),
                status_code=400,
            )
        if _info.state not in ("active", "pending"):
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} is in state "
                    f"'{_info.state}' and cannot be targeted"
                ),
                status_code=400,
            )
        if _info.instance_type and _info.instance_type != _type:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} is reserved for "
                    f"{_info.instance_type}, not {_type}"
                ),
                status_code=400,
            )
        _kind_refusal = _disqualifying_kind(
            kind=_info.reservation_type, tags=_tags_by_id.get(_cr_id)
        )
        if _kind_refusal is not None:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} is a {_kind_refusal} and "
                    f"cannot back a capacity group priority"
                ),
                status_code=400,
            )
        if (
            _platforms
            and _info.instance_platform
            and _info.instance_platform not in _platforms
        ):
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} is reserved for "
                    f"{_info.instance_platform}, which none of this group's "
                    f"software stacks launch. Those stacks launch "
                    f"{sorted(_platforms)}."
                ),
                status_code=400,
            )
        if _known_azs is not None and _info.availability_zone not in _known_azs:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity reservation {_cr_id} is in "
                    f"{_info.availability_zone}, where this cluster has no "
                    f"private subnet. Add a subnet in that zone or choose a "
                    f"reservation in one of {sorted(_known_azs)}."
                ),
                status_code=400,
            )
        if _as_int(value=_info.available_instance_count) < 1:
            _warnings.append(
                f"Capacity reservation {_cr_id} ({_type}, "
                f"{_info.availability_zone}) has no free slots: "
                f"{_info.available_instance_count} of "
                f"{_info.total_instance_count} available. Launches at that "
                + (
                    "priority will take ordinary on-demand capacity."
                    if _entry.get("odcr_fallback_to_od_when_full")
                    is not False
                    else "priority will fall through to the next one."
                )
            )
    return SocaResponse(success=True, message=_warnings)


LAUNCH_SELECTION_VALUES = ("both", "group", "type")


def set_auto_permit(group_id: int, auto_permit: bool, actor: str) -> SocaResponse:
    """Turn the group's own permission on or off. message=the group dict.

    Turning it off re-checks the ladder against every bound stack.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    _cast = SocaCastEngine(data=auto_permit).cast_as(expected_type=bool)
    if not _cast.success:
        return SocaError.GENERIC_ERROR(
            helper=f"auto_permit '{auto_permit}' is not a boolean", status_code=400
        )
    _value = _cast.message
    if not _value:
        _types = ladder_types(
            entries=[{"instance_type": e.instance_type} for e in group.entries]
        )
        for _stack in group.software_stacks:
            if not _stack.is_active:
                continue
            _check = validate_ladder_for_stack(
                stack=_stack, instance_types=_types, auto_permit=False
            )
            if not _check.success:
                return _check
    try:
        if group.permit_policy is None:
            group.permit_policy = VirtualDesktopCapacityGroupPermit(
                auto_permit_instance_types=_value
            )
        else:
            group.permit_policy.auto_permit_instance_types = _value
        group.updated_by = actor
        group.updated_on = _now()
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPSERT virtual_desktop_capacity_group_permit",
            helper=f"Failed to set auto_permit on CapacityGroup {group_id} due to {err}",
        )
    db.session.refresh(group)
    return SocaResponse(success=True, message=_group_as_dict(group=group))


def get_start_preference(group_id: int) -> SocaResponse:
    """One group's start preference. message=the string value.

    No row means strict_order, so an unconfigured group honours the order it
    was given rather than letting a ready pool member of any priority beat a
    cold launch of the first.
    """
    _row = db.session.get(VirtualDesktopCapacityGroupPolicy, group_id)
    return SocaResponse(
        success=True,
        message=_row.start_preference if _row else START_STRICT_ORDER,
    )


def set_start_preference(group_id: int, preference: str, actor: str) -> SocaResponse:
    """Set whether a launch from this group prefers speed or the admin's order."""
    _pref = str(preference or "").strip().lower()
    if _pref not in START_PREFERENCES:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"start_preference must be one of {', '.join(START_PREFERENCES)}"
            ),
            status_code=400,
        )
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    _row = db.session.get(VirtualDesktopCapacityGroupPolicy, group_id)
    try:
        if _row is None:
            _row = VirtualDesktopCapacityGroupPolicy(
                capacity_group_id=group_id, start_preference=_pref
            )
            db.session.add(_row)
        else:
            _row.start_preference = _pref
        _row.updated_by = actor
        _row.updated_on = _now()
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPSERT virtual_desktop_capacity_group_policy",
            helper=(
                f"Failed to set the start preference on CapacityGroup "
                f"{group_id} due to {err}"
            ),
        )
    db.session.refresh(group)
    return SocaResponse(
        success=True, message={"group": _group_as_dict(group=group), "warnings": []}
    )


def get_launch_policy(software_stack_id: int) -> SocaResponse:
    """What the launch form may offer for one stack. message=the string value.

    No row means "both" -- an unconfigured stack keeps today's behaviour, so
    nothing has to be backfilled.
    """
    _row = db.session.get(SoftwareStackLaunchPolicy, software_stack_id)
    return SocaResponse(
        success=True, message=_row.instance_type_selection if _row else "both"
    )


def set_launch_policy(
    software_stack_id: int, selection: str, actor: str
) -> SocaResponse:
    """Set what a user may choose from on one stack's launch form.

    "group" is refused when the stack offers no usable capacity group: it would
    leave the user with nothing to pick, which is a worse failure than the
    permissive default.
    """
    _sel = str(selection or "").strip().lower()
    if _sel not in LAUNCH_SELECTION_VALUES:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"instance_type_selection must be one of "
                f"{', '.join(LAUNCH_SELECTION_VALUES)}"
            ),
            status_code=400,
        )
    stack = db.session.get(SoftwareStacks, software_stack_id)
    if stack is None or not stack.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"SoftwareStack {software_stack_id} not found", status_code=404
        )
    if _sel == "group":
        _usable = [
            g for g in stack.capacity_groups if g.is_active and g.entries
        ]
        if not _usable:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Software stack '{stack.stack_name}' offers no capacity "
                    f"group with instance types in it, so restricting users to "
                    f"groups would leave them nothing to choose. Attach a group "
                    f"first."
                ),
                status_code=400,
            )

    _row = db.session.get(SoftwareStackLaunchPolicy, software_stack_id)
    if _row is None:
        _row = SoftwareStackLaunchPolicy(
            software_stack_id=software_stack_id, instance_type_selection=_sel
        )
        db.session.add(_row)
    else:
        _row.instance_type_selection = _sel
    _row.updated_by = actor
    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPSERT software_stack_launch_policy",
            helper=(
                f"Failed to set the launch policy for SoftwareStack "
                f"{software_stack_id} due to {err}"
            ),
        )
    return SocaResponse(success=True, message=_sel)


def resolve_for_launch(
    group_id: int,
    software_stack_id: int,
    base_os: str,
    hibernate: bool,
    user_floor: str = None,
) -> SocaResponse:
    """Resolve a capacity group into what the launch path needs.

    message = {
        "instance_types": ["c8i.4xlarge", "c8i.2xlarge", "c8i.2xlarge"],
        "lifecycles":     ["on-demand",   "on-demand",   "spot"],
        "reservations":   ["cr-0123456789abcdef0", "", ""],
        "odcr_fallbacks": [True,          True,          True],
        "candidates": [
            {"instance_type": "c8i.4xlarge", "lifecycle": "on-demand",
             "cores": 8, "threads": 1, "hibernate": True, "ram_gib": 32,
             "capacity_reservation_id": "cr-0123456789abcdef0",
             "odcr_fallback_to_od_when_full": True}, ...
        ],
        "group_name": "Engineering Medium",
        "dropped": [("m8g.large", "reason"), ...],
        "hibernation_ram_gib": 32,          # the largest-RAM hibernator
        "hibernation_ram_type": "c8i.4xlarge",
    }

    All three lists are PARALLEL and in priority order, and `instance_types`
    may REPEAT a type: an entry is a shape plus a lifecycle, so the same shape
    can appear once on-demand and once on spot. That is why `candidates` is an
    ordered list rather than a map keyed by type -- DcvPlacement reports the
    winning rank and CapacityExecutor indexes `candidates[rank - 1]`. A map
    could not tell the two c8i.2xlarge entries apart.

    cores=0 means omit CpuOptions, which is what resolve_cpu_options returning
    None means (Windows, bare metal, Graviton).

    `hibernate` is the launch's own hibernation decision. A candidate that
    cannot hibernate gets hibernate=False rather than being dropped: falling
    back to a non-hibernating desktop beats refusing the launch, and the
    template omits HibernationOptions for that type. The launch path drops
    those candidates itself when the user REQUIRED hibernation, which is the
    one case where a silent downgrade is the wrong answer. A SPOT candidate is
    always hibernate=False: EC2 allows hibernation on a Spot Instance only for
    a `persistent` spot request, and dcv_cloudformation_builder asks for
    MarketType=spot with no SpotOptions, which is a one-time request.

    `hibernation_ram_gib` is the LARGEST RAM image any hibernating candidate
    could write, which is what the root volume has to carry: the volume is
    sized before the walk runs, so sizing it for priority 1 under-sizes every
    larger candidate below it.

    `user_floor` truncates the list at the first entry with that type
    (inclusive) when the group allows it -- a user may narrow the admin's list,
    never extend it.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"Capacity group {group_id} is not available", status_code=400
        )
    # Look the stack row up here rather than taking it from the caller:
    # SoftwareStacksHelper keeps it in a private attribute with no accessor,
    # and reaching into that from here would couple this service to the
    # helper's internals.
    stack = db.session.get(SoftwareStacks, software_stack_id)
    if stack is None or not stack.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"SoftwareStack {software_stack_id} not found", status_code=400
        )
    if stack not in group.software_stacks:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"Capacity group '{group.group_name}' is not offered on "
                f"software stack '{stack.stack_name}'"
            ),
            status_code=400,
        )

    _entries = [
        {
            "instance_type": e.instance_type,
            "lifecycle": e.lifecycle or LIFECYCLE_ON_DEMAND,
            "capacity_reservation_id": (
                e.odcr.capacity_reservation_id if e.odcr else None
            ),
            "odcr_fallback_to_od_when_full": (
                bool(e.odcr.odcr_fallback_to_od_when_full)
                if e.odcr
                else ODCR_FALLBACK_DEFAULT
            ),
        }
        for e in group.entries
    ]
    if not _entries:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"Capacity group '{group.group_name}' has no instance types, "
                f"so it cannot be used for a launch"
            ),
            status_code=400,
        )

    # User floor: keep everything down to and including the chosen type. Cut at
    # the FIRST entry with that type, so narrowing to a shape also drops that
    # shape's spot entry rather than leaving an orphan below the floor.
    if user_floor:
        _floor = str(user_floor).strip().lower()
        if not group.allow_user_floor:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Capacity group '{group.group_name}' does not allow a "
                    f"user-set minimum"
                ),
                status_code=400,
            )
        _floor_at = next(
            (
                _i
                for _i, _e in enumerate(_entries)
                if _e["instance_type"] == _floor
            ),
            None,
        )
        if _floor_at is None:
            return SocaError.GENERIC_ERROR(
                helper=f"'{_floor}' is not one of this group's instance types",
                status_code=400,
            )
        _entries = _entries[: _floor_at + 1]

    # Authorization is re-checked per candidate at request time: the group was
    # validated when it was saved, but a profile edit since then may have
    # narrowed what this stack permits. A refused type is DROPPED rather than
    # failing the launch -- the rest of the list is still usable.
    _allowed = _profile_allowed_types(stack=stack)
    _dropped = []
    if (
        _allowed.success
        and _allowed.message is not None
        and not auto_permits(group=group)
    ):
        _keep = []
        for _e in _entries:
            if _e["instance_type"] in _allowed.message:
                _keep.append(_e)
            else:
                _dropped.append(
                    (_e["instance_type"], "not permitted by the stack profile")
                )
        _entries = _keep

    if not _entries:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"No instance type in capacity group '{group.group_name}' is "
                f"still permitted by software stack '{stack.stack_name}'. The "
                f"stack's virtual desktop profile has changed since the group "
                f"was configured."
            ),
            status_code=400,
        )

    # The cluster instance policy is the ceiling every launch path shares, so
    # it applies to every rung and auto_permit does not lift it.
    _policy = _cluster_policy_allowed(
        instance_types=ladder_types(entries=_entries)
    )
    if not _policy.success:
        return _policy
    _keep = []
    for _e in _entries:
        if _e["instance_type"] in _policy.message:
            _keep.append(_e)
        else:
            _dropped.append(
                (_e["instance_type"], "not permitted by the cluster instance policy")
            )
    _entries = _keep

    if not _entries:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"No instance type in capacity group '{group.group_name}' is "
                f"permitted by the cluster instance policy"
            ),
            status_code=400,
        )

    # Per-candidate facts are read once per DISTINCT type: resolve_cpu_options
    # and the hibernation lookup are properties of the shape, and the same
    # shape bought two ways would otherwise pay for both lookups twice.
    _facts = {}
    for _t in ladder_types(entries=_entries):
        _cores, _threads = 0, 0
        _can_hibernate = False
        _ram_gib = 0
        try:
            from helpers.vdi_cpu_options import resolve_cpu_options
            from api.v1.dcv.instance_type_search import (
                catalog_spec,
                instance_type_hibernation_ok,
            )

            _cpu = resolve_cpu_options(instance_type=_t, base_os=base_os)
            if _cpu is not None:
                _cores, _threads = _cpu.core_count, _cpu.threads_per_core
            if hibernate:
                _ok, _ = instance_type_hibernation_ok(instance_type=_t, base_os=base_os)
                _can_hibernate = bool(_ok)
                # RAM the hibernation image has to fit, from the cached spec
                # (no EC2 call). The root volume is sized ONCE, before the walk
                # picks a candidate, so the launch path needs this per
                # candidate to size for the worst case it could land on.
                # Rounded UP, as vdi_hibernation._ram_gib does: EC2 allocates
                # space for the whole image, so 15.5 GiB needs 16.
                _mem_mib = (catalog_spec(instance_type=_t) or {}).get("mem_mib")
                if _mem_mib:
                    _ram_gib = -(-_as_int(value=_mem_mib) // 1024)
        except Exception as _err:  # noqa: BLE001 - advisory, never fatal
            # A catalog or import failure must not fail the launch. cores=0
            # omits CpuOptions, which is the same thing an unknown topology
            # means on the synchronous path.
            logger.warning(
                f"capacity_group_service: per-candidate facts unavailable for "
                f"{_t} ({_err}); CpuOptions omitted and hibernation left off"
            )
        _facts[_t] = {
            "cores": _as_int(value=_cores),
            "threads": _as_int(value=_threads),
            "hibernate": _can_hibernate,
            "ram_gib": _as_int(value=_ram_gib),
        }

    _candidates = []
    for _e in _entries:
        _fact = _facts.get(_e["instance_type"]) or {}
        _is_spot = _e["lifecycle"] == LIFECYCLE_SPOT
        _hibernates = False if _is_spot else bool(_fact.get("hibernate"))
        _candidates.append(
            {
                "instance_type": _e["instance_type"],
                "lifecycle": _e["lifecycle"],
            
                "capacity_reservation_id": _e.get("capacity_reservation_id"),
                "odcr_fallback_to_od_when_full": bool(
                    _e.get("odcr_fallback_to_od_when_full")
                ),
                "cores": _as_int(value=_fact.get("cores")),
                "threads": _as_int(value=_fact.get("threads")),
                # Spot is forced off: hibernation on a Spot Instance requires a
                # `persistent` spot request and the template asks for a
                # one-time one, so Configured=True here would fail the launch.
                "hibernate": _hibernates,
                # Only meaningful when this candidate hibernates; 0 otherwise,
                # so it never inflates the volume for a candidate that will not
                # write a RAM image.
                "ram_gib": (
                    _as_int(value=_fact.get("ram_gib")) if _hibernates else 0
                ),
            }
        )
    if hibernate and any(
        _c["lifecycle"] == LIFECYCLE_SPOT for _c in _candidates
    ):
        _dropped.append(
            (
                "spot entries",
                "hibernation is not available on a spot desktop; those "
                "priorities will launch without it",
            )
        )

    # The root volume is baked BEFORE placement, so it has to hold the RAM
    # image of the LARGEST-RAM candidate that could hibernate -- the only
    # choice that keeps one pre-rendered template and can never
    # under-provision. Sizing from priority 1 under-sizes a group ordered
    # small-to-large, and EC2 reserves the space at launch, so the shortfall
    # cannot be fixed afterwards.
    _hib_ram_gib = max(
        [_as_int(value=_c.get("ram_gib")) for _c in _candidates] or [0]
    )
    _hib_ram_type = next(
        (
            _c["instance_type"]
            for _c in _candidates
            if _as_int(value=_c.get("ram_gib")) == _hib_ram_gib
            and _hib_ram_gib
        ),
        None,
    )

    return SocaResponse(
        success=True,
        message={
            "instance_types": [_c["instance_type"] for _c in _candidates],
            "lifecycles": [_c["lifecycle"] for _c in _candidates],
            # Parallel to instance_types.
            "reservations": [
                _c.get("capacity_reservation_id") or "" for _c in _candidates
            ],
            "odcr_fallbacks": [
                bool(_c.get("odcr_fallback_to_od_when_full"))
                for _c in _candidates
            ],
            "candidates": _candidates,
            "group_name": group.group_name,
            "dropped": _dropped,
            # What the root volume has to carry, and which candidate set it.
            "hibernation_ram_gib": _hib_ram_gib,
            "hibernation_ram_type": _hib_ram_type,
            # ready_first | strict_order -- how the launch path sweeps the pool
            # across the priorities. Carried here so the launch path reads the
            # group's policy in the same call it resolves the candidates.
            # Absent row means strict_order, matching the two other fallbacks
            # above; this is the one the launch path actually consumes, so a
            # disagreement here would override both of them.
            "start_preference": (
                group.start_policy.start_preference
                if group.start_policy
                else START_STRICT_ORDER
            ),
        },
    )


def _name_taken(name, exclude_id=None) -> bool:
    """True if another group already uses this name (case-insensitive, across
    ALL rows regardless of is_active, so a disabled group's name stays reserved
    and can be re-enabled without a collision)."""
    _q = VirtualDesktopCapacityGroups.query.filter(
        db.func.lower(VirtualDesktopCapacityGroups.group_name)
        == name.strip().lower()
    )
    if exclude_id is not None:
        _q = _q.filter(VirtualDesktopCapacityGroups.id != exclude_id)
    return _q.first() is not None


# ----------------------------------------------------------------- write side


def _refuse_arch_conflict(instance_types):
    """SocaError when a ladder mixes architectures, None when it does not.

    A software stack's AMI is ONE architecture and every member has to boot it,
    so a group may never mix architectures with no overlap. Caught at save
    time rather than at bind time, where the admin finds out far too late; the
    authoritative per-stack check still runs in validate_ladder_for_stack.

    Shared by every write path. create_capacity_group once validated only
    through normalize_ladder, so a ladder the inline editor refused could be
    persisted by POSTing it with the group.
    """
    _conflict = _arch_conflict(instance_types=instance_types)
    if _conflict is None:
        return None
    _type, _have, _theirs = _conflict
    return SocaError.GENERIC_ERROR(
        helper=(
            f"'{_type}' is {'/'.join(_theirs)} and the other instance "
            f"types in this group are {'/'.join(_have)}. A software stack's "
            f"AMI is a single architecture, so every instance type in one "
            f"capacity group has to share one. Remove the types you do not "
            f"want, or build a second group for {'/'.join(_theirs)}."
        ),
        status_code=400,
    )


def create_capacity_group(
    group_name: str,
    description,
    created_by: str,
    entries=None,
    allow_user_floor: bool = True,
) -> SocaResponse:
    """Create a capacity group, optionally with its ladder in one call.

    message={"group": dict, "warnings": [str, ...]}. A group created without
    entries is valid but is not offerable: the API refuses to bind a stack to
    an empty ladder.
    """
    if not Validators.is_string(value=group_name) or not group_name.strip():
        return SocaError.GENERIC_ERROR(
            helper="group_name is required", status_code=400
        )
    if not Validators.is_string_length_lower_equal_than(value=group_name.strip(), number=255):
        return SocaError.GENERIC_ERROR(
            helper="group_name is longer than 255 characters", status_code=400
        )
    if _name_taken(name=group_name):
        return SocaError.GENERIC_ERROR(
            helper=f"A capacity group named '{group_name.strip()}' already exists",
            status_code=400,
        )
    _entries = []
    _warnings = []
    if entries:
        _norm = normalize_ladder(desired=entries)
        if not _norm.success:
            return _norm
        _entries = _norm.message
        _refusal = _refuse_arch_conflict(
            instance_types=ladder_types(entries=_entries)
        )
        if _refusal is not None:
            return _refusal
        _reservations = validate_reservations(entries=_entries)
        if not _reservations.success:
            return _reservations
        _warnings = _reservations.message or []

    _now_ts = _now()
    group = VirtualDesktopCapacityGroups(
        group_name=group_name.strip(),
        description=description,
        is_active=True,
        allow_user_floor=bool(allow_user_floor),
        created_on=_now_ts,
        created_by=created_by,
    )
    try:
        db.session.add(group)
        db.session.flush()  # need group.id for the entries
        for _rank, _entry in enumerate(_entries, start=1):
            _row = VirtualDesktopCapacityGroupEntries(
                capacity_group_id=group.id,
                instance_type=_entry["instance_type"],
                lifecycle=_entry["lifecycle"],
                rank=_rank,
            )
            if _entry.get("capacity_reservation_id"):
                _row.odcr = VirtualDesktopCapacityGroupEntryOdcr(
                    capacity_reservation_id=_entry["capacity_reservation_id"],
                    odcr_fallback_to_od_when_full=bool(
                        _entry.get("odcr_fallback_to_od_when_full")
                    ),
                )
            db.session.add(_row)
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="INSERT virtual_desktop_capacity_groups",
            helper=f"Failed to create CapacityGroup due to {err}",
        )
    return SocaResponse(
        success=True,
        message={"group": _group_as_dict(group=group), "warnings": _warnings},
    )


def update_capacity_group(group_id: int, updated_by: str, **fields) -> SocaResponse:
    """Update group_name / description / allow_user_floor / is_active.

    Works on disabled rows so they can be re-enabled. Disabling a group clears
    its stack bindings, so no launch can offer it. message={"group", "warnings"}.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    if "group_name" in fields:
        _name = fields["group_name"]
        if not Validators.is_string(value=_name) or not _name.strip():
            return SocaError.GENERIC_ERROR(
                helper="group_name cannot be empty", status_code=400
            )
        if _name_taken(name=_name, exclude_id=group_id):
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"A capacity group named '{_name.strip()}' already exists"
                ),
                status_code=400,
            )
        group.group_name = _name.strip()
    if "description" in fields:
        group.description = fields["description"]
    if "allow_user_floor" in fields:
        group.allow_user_floor = bool(fields["allow_user_floor"])
    if "is_active" in fields:
        _new = bool(fields["is_active"])
        if _new and not group.is_active:
            group.is_active = True
            group.deactivated_on = None
            group.deactivated_by = None
        elif not _new and group.is_active:
            group.is_active = False
            group.deactivated_on = _now()
            group.deactivated_by = updated_by
            group.software_stacks.clear()
    group.updated_by = updated_by
    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPDATE virtual_desktop_capacity_groups",
            helper=f"Failed to update CapacityGroup {group_id} due to {err}",
        )
    return SocaResponse(
        success=True, message={"group": _group_as_dict(group=group), "warnings": []}
    )


def deactivate_capacity_group(group_id: int, deactivated_by: str) -> SocaResponse:
    """Soft-delete a group and clear its stack bindings. message='Deactivated'."""
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    group.is_active = False
    group.deactivated_on = _now()
    group.deactivated_by = deactivated_by
    group.software_stacks.clear()
    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPDATE virtual_desktop_capacity_groups SET is_active=false",
            helper=f"Failed to deactivate CapacityGroup {group_id} due to {err}",
        )
    return SocaResponse(success=True, message="Deactivated")


def set_entries(group_id: int, actor: str, desired) -> SocaResponse:
    """Replace a group's ladder with `desired`, in ONE transaction.

    A declarative replace (delete every existing row, insert the submitted
    order) rather than an id-matched reconcile. Two reasons: an entry carries
    no state worth preserving beyond its type and position, and swapping two
    ranks with row-by-row UPDATEs transiently duplicates a rank, which trips
    the (capacity_group_id, rank) unique constraint.

    Validation runs in full before any write, and the ladder is checked against
    every stack the group is already bound to. message={"group", "warnings"}.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    _norm = normalize_ladder(desired=desired)
    if not _norm.success:
        return _norm
    _entries = _norm.message
    # Shape-level checks say nothing about how a shape is bought, so they run
    # over the distinct types.
    _types = ladder_types(entries=_entries)

    _refusal = _refuse_arch_conflict(instance_types=_types)
    if _refusal is not None:
        return _refusal

    _checked = _validate_ladder_for_bound_stacks(group=group, instance_types=_types)
    if not _checked.success:
        return _checked

    _reservations = validate_reservations(entries=_entries, group=group)
    if not _reservations.success:
        return _reservations

    try:
        # The side rows go first and by id: the entry delete below is a bulk
        # DELETE, which runs no ORM cascade, and SQLite does not enforce the
        # foreign key's ON DELETE CASCADE unless pragma foreign_keys is on.
        _entry_ids = [
            _e.id
            for _e in VirtualDesktopCapacityGroupEntries.query.filter_by(
                capacity_group_id=group_id
            ).all()
        ]
        if _entry_ids:
            VirtualDesktopCapacityGroupEntryOdcr.query.filter(
                VirtualDesktopCapacityGroupEntryOdcr.entry_id.in_(_entry_ids)
            ).delete(synchronize_session=False)
        VirtualDesktopCapacityGroupEntries.query.filter_by(
            capacity_group_id=group_id
        ).delete(synchronize_session=False)
        db.session.flush()
        for _rank, _entry in enumerate(_entries, start=1):
            _row = VirtualDesktopCapacityGroupEntries(
                capacity_group_id=group_id,
                instance_type=_entry["instance_type"],
                lifecycle=_entry["lifecycle"],
                rank=_rank,
            )
            if _entry.get("capacity_reservation_id"):
                _row.odcr = VirtualDesktopCapacityGroupEntryOdcr(
                    capacity_reservation_id=_entry["capacity_reservation_id"],
                    odcr_fallback_to_od_when_full=bool(
                        _entry.get("odcr_fallback_to_od_when_full")
                    ),
                )
            db.session.add(_row)
        group.updated_by = actor
        # Bumped explicitly: the entries are separate rows, so writing them
        # does not touch the parent. The placement-outcome history needs to
        # know when the order last changed, or a win rate measured under an
        # earlier order reads as evidence about the current one.
        group.updated_on = _now()
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="REPLACE virtual_desktop_capacity_group_entries",
            helper=f"Failed to set entries on CapacityGroup {group_id} due to {err}",
        )
    db.session.refresh(group)
    return SocaResponse(
        success=True,
        message={
            "group": _group_as_dict(group=group),
            "warnings": (_checked.message or []) + (_reservations.message or []),
        },
    )


def set_stack_binding(
    group_id: int, software_stack_id: int, bind: bool, actor: str
) -> SocaResponse:
    """Offer (bind=True) or stop offering (False) a group on a software stack.

    Binding validates the ladder against that stack, so a stack whose profile
    does not permit every rung is refused here rather than at launch.
    message={"group", "warnings"}.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None or not group.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    stack = db.session.get(SoftwareStacks, software_stack_id)
    if stack is None or not stack.is_active:
        return SocaError.GENERIC_ERROR(
            helper=f"SoftwareStack {software_stack_id} not found", status_code=404
        )

    _warnings = []
    if bind:
        # Distinct shapes: the binding checks are about architecture and
        # profile authorization, neither of which depends on lifecycle.
        _types = ladder_types(
            entries=[{"instance_type": e.instance_type} for e in group.entries]
        )
        # No minimum count. One type is a valid group and an empty one is
        # allowed too -- an empty group is skipped by the launch-side resolver
        # rather than refused here, so narrowing or emptying a group never
        # requires detaching it from its stacks first.
        if not _types:
            _warnings.append(
                f"capacity group '{group.group_name}' currently has no instance "
                f"types, so it will not be offered at launch until you add one."
            )
        _check = validate_ladder_for_stack(
            stack=stack,
            instance_types=_types,
            auto_permit=auto_permits(group=group),
        )
        if not _check.success:
            return _check
        # Extended, not replaced: the empty-group warning above is the one an
        # admin most needs and assigning here discarded it.
        _warnings.extend(_check.message or [])
        if stack not in group.software_stacks:
            group.software_stacks.append(stack)
    else:
        if stack in group.software_stacks:
            group.software_stacks.remove(stack)

    group.updated_by = actor
    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query="UPDATE software_stack_capacity_group",
            helper=(
                f"Failed to update the CapacityGroup {group_id} binding for "
                f"SoftwareStack {software_stack_id} due to {err}"
            )
        )
    return SocaResponse(
        success=True,
        message={"group": _group_as_dict(group=group), "warnings": _warnings},
    )


def revalidate_group(group_id: int) -> SocaResponse:
    """Re-check a saved group against every stack it is bound to.

    The admin UI calls this to surface a group that a later PROFILE edit has
    invalidated -- narrowing a profile's allowed_instance_types can strip a
    rung out from under a group that was valid when it was saved.
    message={"valid": bool, "error": str|None, "warnings": [str, ...]}.
    """
    group = db.session.get(VirtualDesktopCapacityGroups, group_id)
    if group is None:
        return SocaError.GENERIC_ERROR(
            helper=f"CapacityGroup {group_id} not found", status_code=404
        )
    _types = ladder_types(
        entries=[{"instance_type": e.instance_type} for e in group.entries]
    )
    if not _types:
        # Empty is a legitimate state, not an invalid one: the group is valid,
        # it just has nothing to offer yet, so the launch-side resolver skips
        # it. Reported as a warning so the admin sees it without the group
        # being flagged broken.
        return SocaResponse(
            success=True,
            message={
                "valid": True,
                "error": None,
                "warnings": [
                    "this group has no instance types, so it will not be "
                    "offered at launch until you add one"
                ],
            },
        )
    _checked = _validate_ladder_for_bound_stacks(group=group, instance_types=_types)
    if not _checked.success:
        return SocaResponse(
            success=True,
            message={
                "valid": False,
                "error": _checked.get("message"),
                "warnings": [],
            },
        )
    return SocaResponse(
        success=True,
        message={
            "valid": True,
            "error": None,
            "warnings": _checked.message or [],
        },
    )
