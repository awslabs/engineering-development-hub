# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
DCV async capacity-placement Lambda.

Moves the slow ODCR capacity check off the create_virtual_desktop API thread
so the WebUI returns immediately (state=placing). SQS-triggered, one message
per session.

Message body (JSON) enqueued by the create handler:
    {
      "session_uuid": "<uuid>",          # broker/SOCA session id
      "instance_type": "c8i.2xlarge",
      "instance_ami":  "ami-...",
      "subnet_ids":    ["subnet-a", ...], # candidates, in preference order
      "tenancy":       "default",
      "nonce":         "<hex>"            # replay dedup at controller
    }

Flow per message:
    1. Collapse the candidate subnets to one per Availability Zone -- two
       subnets in one AZ draw from the same capacity pool, so reserving in
       both is wasted work. Order them by
       /configuration/dcv/placement/az_order: "random" (the default) spreads
       launches across the AZs, "ordered" walks the cluster's configured
       subnet order for an admin who prefers one AZ.
    2. Reserve a REAL short-window ODCR, walking the candidate AZs in waves of
       /configuration/dcv/placement/concurrent_az_attempts (read here, per
       invocation). A real CreateCapacityReservation is the only authoritative
       capacity test: DryRun checks permissions only and returns
       DryRunOperation regardless of capacity, so a DryRun probe reports every
       authorized AZ as available. Within a wave the highest-ranked success
       wins and the other reservations are canceled; if a whole wave is out of
       capacity the next wave runs, so one full AZ never blocks the launch.
       ODCRs auto-expire (5 min end_date) -- a cancel that does not land leaks
       for minutes, not forever.
    3. Emit the result to the placement result queue:
         success -> {event_type:"placement_ready", subnet_id, capacity_reservation_id}
         failure -> {event_type:"placement_failed", reason}
       CapacityExecutor consumes it and advances the session (PLACED -> launches
       CFN with the known-good ODCR) or marks it failed and surfaces it on the
       timeline.

Stdlib + boto3 only (Lambda runtime provides boto3). Every call this Lambda
makes is to a public AWS endpoint (EC2, SQS, SSM) and it never reaches the
controller directly, which is why it needs no VPC attachment -- the result
queue is the seam, and VPC-attached CapacityExecutor does the private leg.
"""

import concurrent.futures
import json
import logging
import os
import random
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Hard ceiling on concurrent reservation attempts. The per-launch
# concurrent_az_attempts setting is clamped to this.
MAX_PLACEMENT_WORKERS = int(os.environ.get("EDH_PLACEMENT_MAX_WORKERS", "8"))
# Width used whenever the setting cannot be read or cannot be used. Serial,
# because each attempt holds a real reservation.
DEFAULT_CONCURRENT_AZ_ATTEMPTS = 1
# AZ attempt order. Random by default so launches spread across the AZs
# instead of every one of them starting at whichever subnet the cluster
# happens to list first.
DEFAULT_AZ_ORDER = "random"
_AZ_ORDER_VALUES = frozenset({"random", "ordered"})

# An SSM parameter is a string, so a boolean feature flag arrives as one.
_TRUE_SETTING_VALUES = frozenset({"true", "1", "yes"})

# CreateCapacityReservation accepts only these two. Mirrors
# ODCR_SUPPORTED_TENANCIES in utils/aws/odcr_helper.py, which this Lambda ships
# without and cannot import; tests/vdi_placement asserts the two agree.
ODCR_RESERVABLE_TENANCIES = frozenset({"default", "dedicated"})
RESULT_QUEUE_URL = os.environ["EDH_PLACEMENT_RESULT_QUEUE_URL"]
CLUSTER_ID = os.environ.get("EDH_CLUSTER_ID", "")

# Terminal for the WHOLE REQUEST: every instance type and every AZ will answer
# the same way, so there is nothing left to try.
_TERMINAL_ERROR_CODES = frozenset({
    # Authorization -- an SCP or IAM deny applies account-wide.
    "UnauthorizedOperation",
    "AccessDenied",
    "AccessDeniedException",
    # The account's reservation ceiling. The next instance type hits it too.
    "CapacityReservationLimitExceeded",
    # Malformed request -- the next AZ rejects it the same way.
    "InvalidParameterCombination",
    "MissingParameter",
    "InvalidAvailabilityZone",
})

# Terminal for ONE INSTANCE TYPE, but not for the request: a different type may
# well succeed, so the priority walk advances to the next candidate instead of
# giving up. Getting this split wrong in THIS direction costs a few hundred
# milliseconds per remaining candidate; getting it wrong the other way denies
# the user a desktop that was available, which is the failure this module
# exists to avoid.
#
#   InstanceLimitExceeded / VcpuLimitExceeded -- a quota is account-and-region
#     wide, so the remaining AZs answer the same way; a smaller type can still
#     fit the headroom this one exceeded.
_PER_TYPE_TERMINAL_ERROR_CODES = frozenset({
    "InstanceLimitExceeded",
    "VcpuLimitExceeded",
})

# Terminal for ONE (INSTANCE TYPE, AZ) PAIR: the walk advances to the next AZ
# and keeps the type.
#
#   InvalidParameterValue -- in practice how EC2 answers a type that is not
#     offered in the REQUESTED AZ, and a type absent from one AZ is routinely
#     offered in another.
#   Unsupported -- the type/platform/tenancy combination is not available
#     here; tenancy and platform support are both per-AZ facts.
_PER_AZ_TERMINAL_ERROR_CODES = frozenset({
    "InvalidParameterValue",
    "Unsupported",
})

# Transient -- retry the SAME AZ rather than moving on.
_THROTTLE_ERROR_CODES = frozenset({
    "RequestLimitExceeded",
    "Throttling",
    "ThrottlingException",
})

_THROTTLE_BACKOFF_SECONDS = 1.0
_THROTTLE_MAX_RETRIES = 2

# EC2 has no such reservation, as opposed to a lookup that could not be made.
# Duplicates CAPACITY_RESERVATION_ABSENT in cluster_manager/utils/aws/
# ec2_helper.py, because this Lambda is packaged standalone and cannot import
# from that tree. Keep the two in step.
CAPACITY_RESERVATION_ABSENT = (
    "InvalidCapacityReservationId.NotFound",
    "InvalidCapacityReservationId.Malformed",
)

_sqs = boto3.client("sqs")
_ec2 = boto3.client("ec2")
_ssm = boto3.client("ssm")
# Reservations go through their own client with retries OFF. EC2 answers
# InsufficientInstanceCapacity with HTTP 500, which botocore's default policy
# retries five times with exponential backoff: 9.5s per refusing AZ against
# 0.35s for one attempt, plus five junk failed-reservation records in the
# console. Re-asking one AZ is pointless here because the AZ walk IS the retry
# strategy; throttles are retried by _reserve_with_throttle_retry, which is
# now the only throttle protection on this call. total_max_attempts counts the
# initial request, so 1 means no retries -- max_attempts=1 would mean one
# RETRY, which is two attempts. Describes and cancels keep the default
# retries.
_ec2_reserve = boto3.client(
    "ec2", config=Config(retries={"total_max_attempts": 1, "mode": "standard"})
)


class TerminalPlacementError(Exception):
    """A reservation failure that will recur for every type in every AZ.

    `failures` carries the raising wave's (az_id, error_code) pairs, which the
    caller records; `attempts` is the probe list, set before it propagates.
    """

    def __init__(self, message, failures=None, attempts=None):
        super().__init__(message)
        self.failures = failures or []
        self.attempts = attempts or []


class PerTypeTerminalError(Exception):
    """A reservation failure terminal for ONE instance type, not the request.

    The priority walk advances to the next candidate on this; a quota a large
    type exceeded can still have room for a smaller one.

    `failures` carries the raising wave's (az_id, error_code) pairs.
    """

    def __init__(self, message, failures=None):
        super().__init__(message)
        self.failures = failures or []


class ExhaustedPlacement(Exception):
    """Every candidate was asked in every AZ and all refused.

    Carries the per-(instance type, AZ) probe list so the failure path records
    the same history a success does -- an exhausted walk is the most
    informative record there is about where capacity is not, and it would
    otherwise be the one outcome that reports nothing.
    """

    def __init__(self, message, attempts=None):
        super().__init__(message)
        self.attempts = attempts or []


def _emit_result(payload):
    """Send a placement result to the result queue."""
    _sqs.send_message(
        QueueUrl=RESULT_QUEUE_URL,
        MessageBody=json.dumps(payload),
        MessageGroupId=payload["session_uuid"],
        MessageDeduplicationId=payload["nonce"],
    )


def _candidate_azs(subnet_ids):
    """Collapse candidate subnets to one per AZ, in the caller's subnet order.

    That order is the CONFIGURED one, not necessarily the one attempted: the
    caller reorders the result per az_order. Subnets in the same AZ share one
    capacity pool, so reserving in both can only fail twice for the same
    reason. Resolves every subnet in ONE DescribeSubnets call, via a subnet-id
    FILTER rather than SubnetIds: the filter omits an id it cannot resolve,
    where SubnetIds raises InvalidSubnetID.NotFound for the whole call, so one
    stale id in the configured subnet list would fail every launch. The
    filter's result order is unspecified, which is why the order here comes
    from subnet_ids rather than from the response. Returns
    [(subnet_id, az_id), ...]."""
    resp = _ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": list(subnet_ids)}]
    )
    _az_by_subnet = {
        s["SubnetId"]: s["AvailabilityZoneId"] for s in resp.get("Subnets", [])
    }
    _candidates = []
    _seen_azs = set()
    for _subnet_id in subnet_ids:
        _az = _az_by_subnet.get(_subnet_id)
        if not _az:
            logger.warning(f"Subnet {_subnet_id} did not resolve to an AZ; skipping")
            continue
        if _az in _seen_azs:
            logger.info(f"Subnet {_subnet_id} shares AZ {_az} with an earlier candidate; skipping")
            continue
        _seen_azs.add(_az)
        _candidates.append((_subnet_id, _az))
    return _candidates


def _read_placement_setting(key, default):
    """Read /configuration/dcv/placement/<key> for this cluster."""
    return _read_cluster_setting(subpath=f"dcv/placement/{key}", default=default)


def _is_true(*, value):
    """Whether a flag value means true. An SSM parameter is a string and a
    message body carries a JSON bool, so both shapes arrive here."""
    if value is True or value is False:
        return value
    return str(value).strip().lower() in _TRUE_SETTING_VALUES


def _capacity_reservations_enabled(*, body):
    """Whether this launch may reserve capacity.

    The controller resolves the flag and sends it in the message, which needs
    no SSM grant; a message without it predates that and falls back to SSM.
    Unset or unreadable means enabled, matching the shipped default."""
    _from_body = body.get("capacity_reservation_enabled")
    if _from_body is not None:
        return _is_true(value=_from_body)
    _setting = _read_cluster_setting(
        subpath="FeatureFlags/EnableCapacityReservation", default=True
    )
    if _setting is None:
        return True
    return _is_true(value=_setting)


def _read_cluster_setting(*, subpath, default):
    """Read /edh/<cluster>/configuration/<subpath> for this cluster.

    Read per invocation rather than cached, so an edhctl config set takes effect
    on the next launch. Returns None if the value cannot be read for any reason,
    which the caller resolves to its default: a config read must never fail a
    launch, so a missing SSM endpoint or a timeout degrades to the default the
    same way an unset key does. `default` is used only to say in the log what
    the launch fell back to."""
    _name = f"/edh/{CLUSTER_ID}/configuration/{subpath}"
    try:
        return _ssm.get_parameter(Name=_name)["Parameter"]["Value"]
    except ClientError as e:
        _code = e.response["Error"]["Code"]
        if _code == "ParameterNotFound":
            logger.info(f"{_name} is unset; using default {default!r}")
        else:
            logger.warning(
                f"Could not read {_name} ({_code}); using default {default!r}"
            )
        return None
    except Exception as e:  # noqa: BLE001 - no endpoint, timeout, odd response
        logger.warning(
            f"Could not read {_name} ({type(e).__name__}: {e}); "
            f"using default {default!r}"
        )
        return None


def _resolve_az_order(setting):
    """"random" or "ordered", anything else being the default.

    "ordered" walks the cluster's configured subnet order, which is what an
    admin wants when one AZ is preferred -- a single-AZ FSx file system, for
    instance, where placing away from the storage AZ costs cross-AZ latency on
    every read."""
    if setting is None:
        return DEFAULT_AZ_ORDER
    _value = str(setting).strip().lower()
    if _value in _AZ_ORDER_VALUES:
        return _value
    logger.warning(
        f"az_order={setting!r} is neither 'random' nor 'ordered'; "
        f"using {DEFAULT_AZ_ORDER}"
    )
    return DEFAULT_AZ_ORDER


def _order_candidates(candidates, az_order, session_uuid):
    """Return the candidates in the order they should be attempted.

    A random order is SEEDED BY SESSION, not by the clock: the spread across
    launches is what the setting is for, but one launch must be reproducible so
    a failure can be replayed in the order it actually used."""
    if az_order != "random":
        return candidates
    _ordered = list(candidates)
    random.Random(session_uuid).shuffle(_ordered)
    return _ordered


def _resolve_concurrency(setting, candidate_count):
    """How many AZs to reserve in at once, clamped to the candidate count.

    "all" means every candidate, and keeps meaning that as subnets are added.
    Anything unusable means serial, since each attempt holds a real
    reservation."""
    if setting is None:
        return DEFAULT_CONCURRENT_AZ_ATTEMPTS
    _setting = str(setting).strip()
    if _setting.lower() == "all":
        return min(candidate_count, MAX_PLACEMENT_WORKERS)
    try:
        _width = int(_setting)
    except (TypeError, ValueError):
        logger.warning(
            f"concurrent_az_attempts={setting!r} is neither 'all' nor an "
            f"integer; placing serially"
        )
        return DEFAULT_CONCURRENT_AZ_ATTEMPTS
    if _width < 1:
        logger.warning(
            f"concurrent_az_attempts={_width} is below 1; placing serially"
        )
        return DEFAULT_CONCURRENT_AZ_ATTEMPTS
    return min(_width, candidate_count, MAX_PLACEMENT_WORKERS)


def _reserve_capacity(*, instance_type, subnet_id, az_id, tenancy, session_uuid, instance_platform, cluster_id="", custom_tags=None):
    """Create a real short-window ODCR (5 min expiry), tagged like the instance it backs."""
    from datetime import datetime, timedelta, timezone
    logger.info(f"Reserving capacity: {instance_type} platform={instance_platform} subnet={subnet_id} az={az_id} session={session_uuid}")
    end_time = datetime.now(timezone.utc) + timedelta(minutes=5)
    _tags = [{"Key": "edh:SessionUuid", "Value": session_uuid}]
    if cluster_id:
        _tags.append({"Key": "edh:ClusterId", "Value": cluster_id})
        _tags.append({"Key": "Name", "Value": f"{cluster_id}-dcv-odcr-{session_uuid[:8]}"})
    if custom_tags:
        # Skip custom keys colliding with reserved tags (AWS rejects duplicate keys).
        _reserved = {t["Key"] for t in _tags}
        _tags.extend(t for t in custom_tags if t.get("Key") not in _reserved)
    resp = _ec2_reserve.create_capacity_reservation(
        InstanceType=instance_type,
        InstancePlatform=instance_platform,
        AvailabilityZoneId=az_id,
        InstanceCount=1,
        Tenancy=tenancy if tenancy != "default" else "default",
        EndDateType="limited",
        EndDate=end_time.isoformat(),
        InstanceMatchCriteria="targeted",
        TagSpecifications=[{
            "ResourceType": "capacity-reservation",
            "Tags": _tags,
        }],
    )
    return resp["CapacityReservation"]["CapacityReservationId"]


def _cancel_reservation(odcr_id):
    """Release a reservation this launch is not going to use. Best effort: the
    5-minute end_date set in _reserve_capacity is the backstop if it fails."""
    try:
        _ec2.cancel_capacity_reservation(CapacityReservationId=odcr_id)
        logger.info(f"Canceled unused reservation {odcr_id}")
    except ClientError as e:
        logger.warning(
            f"Could not cancel unused reservation {odcr_id} "
            f"({e.response['Error']['Code']}); it expires within 5 minutes"
        )


def _reserve_with_throttle_retry(**kwargs):
    """_reserve_capacity, retrying the same AZ on a throttle.

    A throttle says nothing about capacity, so moving to the next AZ on one
    would skip an AZ that was never actually asked. Retries here rather than in
    botocore because the reservation client has its retries disabled: that
    stops the pointless re-asking of an AZ that is out of capacity, and a
    throttle is the one case on this call that is worth asking again."""
    for _attempt in range(_THROTTLE_MAX_RETRIES + 1):
        try:
            return _reserve_capacity(**kwargs)
        except ClientError as e:
            if e.response["Error"]["Code"] not in _THROTTLE_ERROR_CODES:
                raise
            if _attempt == _THROTTLE_MAX_RETRIES:
                raise
            _delay = _THROTTLE_BACKOFF_SECONDS * (2 ** _attempt)
            logger.warning(
                f"Throttled reserving in {kwargs.get('az_id')}; retry "
                f"{_attempt + 1} of {_THROTTLE_MAX_RETRIES} after {_delay}s"
            )
            time.sleep(_delay)


def _resolve_instance_platform(ami_id):
    """Return a CreateCapacityReservation InstancePlatform for an AMI.

    DescribeImages PlatformDetails is the BILLING vocabulary and is NOT the
    same list as the InstancePlatform enum: a BYOL image reports
    "Windows BYOL" or "Red Hat BYOL Linux", neither of which the API accepts,
    so passing one through fails the reservation with InvalidParameterValue.
    Map those onto the enum; everything else is identical in both lists and
    passes through unchanged.

    This duplicates ODCR_INSTANCE_PLATFORM_FROM_PLATFORM_DETAILS in
    cluster_manager/utils/aws/odcr_helper.py, because this Lambda is packaged
    standalone and cannot import from the cluster_manager tree. Keep the two
    in step.

    Returns None if the AMI cannot be described (deleted, cross-account, etc.).
    """
    _PLATFORM_FROM_PLATFORM_DETAILS = {
        "Windows BYOL": "Windows",
        "Red Hat BYOL Linux": "Red Hat Enterprise Linux",
    }
    logger.info(f"Resolving InstancePlatform from AMI {ami_id}")
    try:
        resp = _ec2.describe_images(ImageIds=[ami_id])
        images = resp.get("Images", [])
        if not images:
            logger.warning(f"No images returned for AMI {ami_id} (deleted or cross-account?)")
            return None
        platform_details = images[0].get("PlatformDetails", "")
    except ClientError as e:
        logger.error(f"DescribeImages failed for AMI {ami_id}: {e}")
        return None

    if not platform_details:
        logger.warning(f"AMI {ami_id} has no PlatformDetails")
        return None

    _mapped = _PLATFORM_FROM_PLATFORM_DETAILS.get(platform_details)
    if _mapped:
        logger.info(
            f"Mapping PlatformDetails {platform_details!r} to "
            f"InstancePlatform {_mapped!r} for AMI {ami_id}"
        )
        return _mapped

    logger.info(f"Resolved InstancePlatform for AMI {ami_id}: {platform_details}")
    return platform_details


def _reservation_slot(cr_id, instance_type, subnets, platform, tenancy):
    """Can this candidate's own reservation take the desktop right now?

    Returns (subnet_id, az_id, refusal, unknown). refusal is None when it is
    usable and subnet_id is one in its AZ. `unknown` is True when EC2 could not
    be asked, which is not a verdict about the capacity. A describe rather than
    a probe: the capacity is already held. The admin's reservation is never
    cancelled here.
    """
    try:
        _described = _ec2.describe_capacity_reservations(
            CapacityReservationIds=[cr_id]
        )
    except ClientError as e:
        _code = e.response["Error"]["Code"]
        logger.warning(f"reservation {cr_id} could not be described ({_code})")
        if _code in CAPACITY_RESERVATION_ABSENT:
            return "", "", "not found", False
        return "", "", f"describe failed ({_code})", True
    _rows = _described.get("CapacityReservations") or []
    if not _rows:
        return "", "", "not found", False
    _cr = _rows[0]
    _state = str(_cr.get("State") or "").lower()
    if _state not in ("active", "pending"):
        return "", "", f"state {_state}", False
    _cr_type = (_cr.get("InstanceType") or "").strip()
    if _cr_type and _cr_type != instance_type:
        return "", "", f"reserved for {_cr_type}", False
    # Platform and tenancy both fix which instances a reservation accepts, and
    # capacity-reservations-only has no fallback once the launch template
    # targets it, so a mismatch has to refuse here.
    _cr_platform = (_cr.get("InstancePlatform") or "").strip()
    if _cr_platform and _cr_platform != platform:
        return "", "", f"reserved for {_cr_platform}, not {platform}", False
    _cr_tenancy = (_cr.get("Tenancy") or "").strip().lower()
    _want_tenancy = (tenancy or "default").strip().lower()
    if _cr_tenancy and _cr_tenancy != _want_tenancy:
        return "", "", f"{_cr_tenancy} tenancy, launch is {_want_tenancy}", False
    _available = int(_cr.get("AvailableInstanceCount") or 0)
    if _available < 1:
        return "", "", "no free slots", False
    _az_id = _cr.get("AvailabilityZoneId") or ""
    _az_name = _cr.get("AvailabilityZone") or ""
    _subnet_id, _matched_az_id, _subnet_unknown = _subnet_in_az(
        subnets=subnets, az_id=_az_id, az_name=_az_name
    )
    if not _subnet_id:
        if _subnet_unknown:
            return "", "", "subnet lookup failed", True
        return "", "", f"no cluster subnet in {_az_name or _az_id}", False
    return _subnet_id, _matched_az_id, None, False


def _subnet_in_az(subnets, az_id, az_name):
    """One candidate subnet in that zone, as (subnet_id, az_id, unknown).

    Matched on the AZ ID first: a zone NAME is a per-account alias, so two
    accounts disagree about which physical zone us-east-2a is, while the ID is
    absolute. The name is the fallback for a describe that returns no ID.

    No subnet there answers ("", "", False); a describe that could not be made
    answers ("", "", True), which is not a verdict about the zone. A filter
    rather than SubnetIds for the reason _candidate_azs gives: one stale id in
    the configured list must not fail the whole describe.
    """
    if not az_id and not az_name:
        return "", "", False
    try:
        _described = _ec2.describe_subnets(
            Filters=[{"Name": "subnet-id", "Values": list(subnets)}]
        )
    except ClientError as e:
        logger.warning(
            f"could not describe subnets for zone {az_id or az_name} "
            f"({e.response['Error']['Code']})"
        )
        return "", "", True

    for _subnet_id in subnets:
        for _s in _described.get("Subnets", []):
            if _s.get("SubnetId") != _subnet_id:
                continue
            if az_id and _s.get("AvailabilityZoneId") == az_id:
                return _subnet_id, az_id, False
            if az_name and _s.get("AvailabilityZone") == az_name:
                return _subnet_id, _s.get("AvailabilityZoneId") or "", False
    return "", "", False


def _place_spot(subnets):
    """Spot is best-effort and cannot be reserved, so there is nothing to test or
    rank -- return the first candidate subnet and let RunInstances draw from the spot
    pool. The empty ODCR id makes the template's HasOdcr condition false, which
    omits CapacityReservationSpecification for this launch.
    Returns (subnet_id, "", "spot")."""
    return subnets[0], "", "spot"


# How a reservation attempt's EC2 error code maps to a recorded probe result.
# The placement-history store keeps per (instance type, AZ) outcomes, and
# "it refused" is not the same fact as "we are out of quota" or "we are not
# allowed" -- an admin reading the history needs them apart.
_PROBE_RESULT_BY_CODE = {
    "InsufficientInstanceCapacity": "insufficient_capacity",
    "InsufficientHostCapacity": "insufficient_capacity",
    "InsufficientReservedInstanceCapacity": "insufficient_capacity",
    "CapacityReservationLimitExceeded": "quota_exceeded",
    "InstanceLimitExceeded": "quota_exceeded",
    "VcpuLimitExceeded": "quota_exceeded",
    "UnauthorizedOperation": "not_authorized",
    "AccessDenied": "not_authorized",
    "AccessDeniedException": "not_authorized",
    "InvalidParameterValue": "unsupported",
    "Unsupported": "unsupported",
    "RequestLimitExceeded": "throttled",
    "Throttling": "throttled",
    "ThrottlingException": "throttled",
}
# Defensive cap on what one record carries: 8 candidates across a handful of
# AZs is well under this, so hitting it means something is wrong.
MAX_RECORDED_ATTEMPTS = 64


def _probe_result(code):
    """The recorded probe result for an EC2 error code."""
    return _PROBE_RESULT_BY_CODE.get(str(code), "error")


def _mint_wave(wave, *, reserve_kwargs):
    """Reserve concurrently across one wave of (subnet_id, az_id) candidates.

    Returns (winners, failures) where winners is [(rank, subnet_id, odcr_id,
    az_id)] sorted by rank -- the caller's candidate order, NOT completion
    order, so a faster-responding AZ cannot displace a preferred one. The AZ
    rides along because the placement-history record keeps per-AZ outcomes and
    the winning AZ is one of them. failures is [(az_id, error_code)]. Raises
    TerminalPlacementError only after the wave has drained and any reservations
    it did win have been released. A per-type verdict from one AZ never
    discards a reservation a sibling AZ won in the same wave: the win proves
    the type can be placed."""
    _winners = []
    _failures = []
    _terminal = None
    _per_type = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(wave)) as pool:
        _futures = {
            pool.submit(
                _reserve_with_throttle_retry,
                subnet_id=_subnet_id,
                az_id=_az,
                **reserve_kwargs,
            ): (_rank, _subnet_id, _az)
            for _rank, (_subnet_id, _az) in enumerate(wave)
        }
        for _fut in concurrent.futures.as_completed(_futures):
            _rank, _subnet_id, _az = _futures[_fut]
            try:
                _winners.append((_rank, _subnet_id, _fut.result(), _az))
            except ClientError as err:
                _code = err.response["Error"]["Code"]
                if _code in _TERMINAL_ERROR_CODES:
                    logger.warning(f"Terminal reservation error in {_az}: {_code}")
                    _failures.append((_az, _code))
                    if _terminal is None:
                        _terminal = TerminalPlacementError(f"{_code} ({_az})")
                    continue
                if _code in _PER_TYPE_TERMINAL_ERROR_CODES:
                    logger.warning(
                        f"Per-type terminal error in {_az}: {_code} -- this "
                        f"instance type cannot be placed, advancing the walk"
                    )
                    _failures.append((_az, _code))
                    if _per_type is None:
                        _per_type = PerTypeTerminalError(f"{_code} ({_az})")
                    continue
                if _code in _PER_AZ_TERMINAL_ERROR_CODES:
                    logger.info(
                        f"{_code} in {_az}: this instance type is not offered "
                        f"here, advancing to the next AZ"
                    )
                    _failures.append((_az, _code))
                    continue
                logger.info(f"No capacity in {_az} ({_subnet_id}): {_code}")
                _failures.append((_az, _code))
            except Exception as err:  # noqa: BLE001 - one AZ must not sink the wave
                logger.warning(f"Unexpected reservation error in {_az}: {err}")
                _failures.append((_az, type(err).__name__))
    _winners.sort(key=lambda w: w[0])
    # The caller only records failures this function RETURNS, so a raise has to
    # carry them or the AZ that gave the most diagnostic answer is the one
    # missing from the placement history.
    if _terminal is not None:
        # The whole request cannot proceed, so release anything the rest of the
        # wave reserved before giving up.
        for _, _, _odcr_id, _ in _winners:
            _cancel_reservation(_odcr_id)
        _terminal.failures = _failures
        raise _terminal
    if _per_type is not None and not _winners:
        _per_type.failures = _failures
        raise _per_type
    return _winners, _failures


def _format_skipped(skipped):
    """Human-readable trace of the candidates the walk passed over.

    e.g. "c8i.4xlarge[use2-az1=InsufficientInstanceCapacity,
    use2-az2=InsufficientInstanceCapacity]". Carried on the failure message and
    on placement_ready so an operator can see WHY a lower-ranked type won --
    which is also the data that would tell an admin their priority order is
    wrong.
    """
    if not skipped:
        return "nothing skipped"
    return "; ".join(
        f"{_t}[" + ",".join(f"{_k}={_v}" for _k, _v in (_codes or {}).items()) + "]"
        for _t, _codes in skipped
    )


def _candidate_plan(body):
    """The candidate types, their lifecycles and their reservations, together.

    Returns (types, lifecycles, reservations, odcr_fallbacks), the same length,
    index-aligned.

    Together rather than separately because a blank instance type has to be
    dropped WITH its own lifecycle. Filtering the types and then length-
    checking the lifecycles against the result meant one stray blank made the
    two disagree and reset EVERY lifecycle to the launch-wide default -- so a
    spot rung was walked as on-demand, probed and handed an ODCR, which is
    capacity the group asked to buy without one.

    A length mismatch in the INCOMING lists is different and still collapses
    to the default: that is a writer bug, and pairing a type with some other
    candidate's lifecycle would be worse than treating the walk as uniform.

    The scalar instance_type stays supported so an in-flight message from an
    older controller still places as a one-candidate walk.
    """
    _default_life = "spot" if body.get("spot") else "on-demand"
    _raw_types = body.get("instance_types") or []
    _raw_lives = body.get("lifecycles") or []
    _raw_crs = body.get("reservations") or []
    _raw_fallbacks = body.get("odcr_fallbacks") or []
    _paired = len(_raw_lives) == len(_raw_types)
    # A list that does not line up is dropped whole, as the lifecycles are.
    _cr_paired = len(_raw_crs) == len(_raw_types)
    _fallback_paired = len(_raw_fallbacks) == len(_raw_types)
    _plan = [
        (
            _t,
            str(_raw_lives[_i] or _default_life) if _paired else _default_life,
            str(_raw_crs[_i] or "") if _cr_paired else "",
            bool(_raw_fallbacks[_i]) if _fallback_paired else True,
        )
        for _i, _t in enumerate(_raw_types)
        if _t
    ]
    if not _plan:
        return [body["instance_type"]], [_default_life], [""], [True]
    return (
        [_t for _t, _, _, _ in _plan],
        [_l for _, _l, _, _ in _plan],
        [_c for _, _, _c, _ in _plan],
        [_f for _, _, _, _f in _plan],
    )


def _candidate_types(body):
    """The candidate list the walk uses: blanks dropped, scalar as fallback.

    Derived in one place because the rank the walk returns indexes THIS list.
    Deriving it twice let a blank entry make `requested_instance_type` empty
    and `candidate_count` disagree with `candidate_rank`.
    """
    return _candidate_plan(body=body)[0]


def _place_one(body):
    """Reserve a real ODCR for this session, walking instance types then AZs.

    Returns (subnet_id, capacity_reservation_id, source, instance_type, rank,
    az_id, attempts) or raises on no-capacity. `rank` is the 1-based position
    of the winning candidate in the caller's list, which is how
    CapacityExecutor indexes the parked per-candidate values: a capacity group
    may hold the same instance type twice, once on-demand and once on spot, so
    the type alone does not identify the candidate. `az_id` is where it placed
    and `attempts` is one entry per (instance type, AZ) asked, both of which
    the controller records as placement history.

    The caller may supply an ORDERED list of candidate instance types (a
    capacity group's priority list, rank 1 first) and a parallel `lifecycles`
    list. The walk is types-outer and AZs-inner, and SERIAL across types on
    purpose: every probe is a real CreateCapacityReservation against the
    account's reservation ceiling, and the whole walk has to finish inside the
    controller's 5-minute placing timeout. A refusing AZ costs ~0.35s, so 8
    types x 6 AZs is ~17s.

    A SPOT candidate is attempted WITHOUT a probe and ends the walk. Capacity
    reservations are on-demand capacity, so there is nothing to reserve and
    nothing to test: the outcome is only known once RunInstances runs inside
    the stack. The controller rejects a ladder with an on-demand entry below a
    spot one for exactly this reason, so reaching a spot candidate means every
    on-demand candidate has already refused.

    A candidate may name its OWN Capacity Reservation (a capacity group rung
    bound to one). That rung is answered by DescribeCapacityReservations rather
    than by a probe -- the capacity is already held, so AvailableInstanceCount
    is the whole question, and the subnet comes from the reservation's AZ. When
    the reservation cannot take it, `odcr_fallbacks` decides: True walks the
    same shape as ordinary on-demand capacity, False treats the reservation as
    that rung's cap and drops to the next priority.

    source is "admin" when the caller supplied a launch-wide
    capacity_reservation_id, or when the winning rung carried its own (the
    instance lands in the admin's reservation -- no reservation of our own),
    "spot" for a spot candidate (no reservation exists), "disabled" when
    EnableCapacityReservation is off, "tenancy" when the tenancy cannot back a
    reservation, or "auto" when this Lambda reserved a short-window per-session
    ODCR."""
    # Admin-supplied ODCR: AZ-locked and pre-validated by the controller, so
    # there is nothing to reserve. Pass it straight through on its own subnet.
    admin_cr = body.get("capacity_reservation_id")
    if admin_cr and not body.get("spot"):
        return (
            body["subnet_ids"][0], admin_cr, "admin", body["instance_type"],
            1, "", [],
        )

    subnets = body["subnet_ids"]
    # Ordered candidate types. The scalar instance_type stays supported so an
    # in-flight message from an older controller still places as a
    # one-candidate walk.
    # Types and lifecycles together, so dropping a blank type drops its
    # lifecycle with it. Absent lifecycles (older controller) means every
    # candidate follows the launch-wide spot flag, which is the old behavior.
    itypes, lifecycles, reservations, odcr_fallbacks = _candidate_plan(body=body)
    ami = body["ami_id"]
    tenancy = body.get("tenancy", "default")

    # Spot draws from a different pool than on-demand ODCR capacity and cannot be
    # reserved, so there is no ODCR to place -- pick a candidate subnet best-effort.
    if body.get("spot"):
        _subnet_id, _odcr_id, _source = _place_spot(subnets)
        return _subnet_id, _odcr_id, _source, itypes[0], 1, "", []

    # Reservations turned off cluster-wide: place without one, which is what the
    # synchronous path does on this flag. A spot ladder keeps its own source so
    # the result is still reported as spot.
    if not _capacity_reservations_enabled(body=body):
        if lifecycles[0] == "spot":
            _subnet_id, _odcr_id, _source = _place_spot(subnets)
            return _subnet_id, _odcr_id, _source, itypes[0], 1, "", []
        logger.info(
            "FeatureFlags/EnableCapacityReservation is false; "
            f"placing on {subnets[0]} without a reservation"
        )
        return subnets[0], "", "disabled", itypes[0], 1, "", []

    # A Dedicated Host is reserved capacity already, and
    # CreateCapacityReservation accepts only ODCR_RESERVABLE_TENANCIES, so
    # there is nothing to reserve. The synchronous path skips its probe for the
    # same reason; without this the reservation call fails on
    # InvalidParameterValue and a host-tenancy stack can never place here.
    if (tenancy or "default").strip().lower() not in ODCR_RESERVABLE_TENANCIES:
        logger.info(
            f"tenancy {tenancy!r} cannot back a capacity reservation; "
            f"placing on {subnets[0]} without one"
        )
        return subnets[0], "", "tenancy", itypes[0], 1, "", []

    # Resolved here rather than on entry: InstancePlatform is a
    # CreateCapacityReservation parameter, so only the paths that actually
    # reserve need it. Both returns above ignore it, and resolving it first
    # turned a DescribeImages miss into a RuntimeError that failed placements
    # which never needed a platform at all.
    platform = body.get("instance_platform")
    if platform:
        logger.info(f"Using caller-provided InstancePlatform: {platform}")
    else:
        platform = _resolve_instance_platform(ami)
    if not platform:
        raise RuntimeError(
            f"cannot determine InstancePlatform for AMI {ami} "
            f"(AMI not found or PlatformDetails empty)"
        )

    candidates = _candidate_azs(subnets)
    if not candidates:
        raise RuntimeError(
            f"none of the {len(subnets)} candidate subnet(s) resolved to an AZ"
        )
    az_order = _resolve_az_order(
        _read_placement_setting("az_order", DEFAULT_AZ_ORDER)
    )
    candidates = _order_candidates(candidates, az_order, body["session_uuid"])
    concurrent_az_attempts = _resolve_concurrency(
        _read_placement_setting(
            "concurrent_az_attempts", DEFAULT_CONCURRENT_AZ_ATTEMPTS
        ),
        len(candidates),
    )
    logger.info(
        f"Placing {len(itypes)} candidate type(s) "
        f"{','.join(f'{_t}/{_l}' for _t, _l in zip(itypes, lifecycles))}: "
        f"{len(candidates)} candidate AZ(s), "
        f"az_order={az_order}, "
        f"concurrent_az_attempts={concurrent_az_attempts}, "
        f"attempt order {','.join(_az for _, _az in candidates)}"
    )

    skipped = []
    # One entry per (instance type, AZ) actually asked, with what it answered.
    # The placement-history store keeps these so an operator can see that, say,
    # g6.2xlarge refuses in use2-az1 but not use2-az3 -- a fact no per-type
    # counter can express, and the reason per-AZ history was asked for.
    az_attempts = []

    def _note(itype, lifecycle, az, result):
        if len(az_attempts) < MAX_RECORDED_ATTEMPTS:
            az_attempts.append(
                {
                    "instance_type": itype,
                    "lifecycle": lifecycle,
                    "az": az,
                    "result": result,
                }
            )

    for _rank, (itype, _lifecycle, _cr_id, _cr_fallback) in enumerate(
        zip(itypes, lifecycles, reservations, odcr_fallbacks), start=1
    ):
        if _cr_id and _lifecycle != "spot":
            _cr_subnet, _cr_az, _cr_refusal, _cr_unknown = _reservation_slot(
                cr_id=_cr_id,
                instance_type=itype,
                subnets=subnets,
                platform=platform,
                tenancy=tenancy,
            )
            if _cr_refusal is None:
                _note(itype, _lifecycle, _cr_az, "reserved")
                logger.info(
                    f"candidate {_rank}/{len(itypes)} ({itype}) placed in "
                    f"reservation {_cr_id} on {_cr_subnet} after "
                    f"{_format_skipped(skipped)}"
                )
                return (
                    _cr_subnet, _cr_id, "admin", itype, _rank, _cr_az,
                    az_attempts,
                )
            # An unreadable reservation is not a verdict that it is full, so
            # overflow does not apply: minting capacity the admin did not ask
            # for is worse than trying the next priority.
            _overflow = _cr_fallback and not _cr_unknown
            _note(
                itype,
                _lifecycle,
                _cr_az or "n/a",
                "reservation_unreadable" if _cr_unknown
                else "reservation_unavailable",
            )
            logger.info(
                f"candidate {_rank}/{len(itypes)} ({itype}) reservation "
                f"{_cr_id} unusable: {_cr_refusal}"
                + (
                    "; overflowing to on-demand capacity for the same shape"
                    if _overflow
                    else "; the reservation is this rung's cap, moving on"
                )
            )
            if not _overflow:
                skipped.append((itype, {"reservation": _cr_refusal}))
                continue
        if _lifecycle == "spot":
            # Nothing to reserve and nothing to probe. Hand the first subnet
            # over and let RunInstances draw from the spot pool.
            _subnet_id, _odcr_id, _source = _place_spot(subnets)
            logger.info(
                f"candidate {_rank}/{len(itypes)} ({itype}) is spot: "
                f"attempting without a capacity probe after "
                f"{_format_skipped(skipped)}"
            )
            return (
                _subnet_id, _odcr_id, _source, itype, _rank, "", az_attempts,
            )
        reserve_kwargs = {
            "instance_type": itype,
            "tenancy": tenancy,
            "session_uuid": body["session_uuid"],
            "instance_platform": platform,
            "cluster_id": body.get("cluster_id", ""),
            "custom_tags": body.get("custom_tags") or [],
        }
        failures = []
        try:
            for _start in range(0, len(candidates), concurrent_az_attempts):
                _wave = candidates[_start:_start + concurrent_az_attempts]
                _winners, _wave_failures = _mint_wave(
                    _wave, reserve_kwargs=reserve_kwargs
                )
                failures.extend(_wave_failures)
                for _faz, _fcode in _wave_failures:
                    _note(itype, _lifecycle, _faz, _probe_result(_fcode))
                if _winners:
                    _, _subnet_id, _odcr_id, _win_az = _winners[0]
                    _note(itype, _lifecycle, _win_az, "reserved")
                    for _, _, _loser_odcr, _loser_az in _winners[1:]:
                        # Reserved but not used: still a real answer from that
                        # AZ, so the history records it as capacity found.
                        _note(itype, _lifecycle, _loser_az, "reserved")
                        _cancel_reservation(_loser_odcr)
                    if _rank > 1:
                        logger.info(
                            f"placed on candidate {_rank}/{len(itypes)} "
                            f"({itype}) after {_format_skipped(skipped)}"
                        )
                    return (
                        _subnet_id, _odcr_id, "auto", itype, _rank, _win_az,
                        az_attempts,
                    )
                logger.info(
                    f"{itype}: wave {_start // concurrent_az_attempts + 1} found "
                    f"no capacity; "
                    f"{len(candidates) - _start - len(_wave)} AZ(s) remaining"
                )
        except PerTypeTerminalError as err:
            # Terminal for this type only -- a smaller one may fit the quota
            # headroom this one exceeded, so keep walking.
            _carried = list(err.failures)
            for _faz, _fcode in _carried:
                _note(itype, _lifecycle, _faz, _probe_result(_fcode))
            failures.extend(_carried)
            skipped.append((itype, dict(failures)))
            continue
        except TerminalPlacementError as err:
            # Terminal for the whole request. Record the wave that ended it,
            # then hand the probe list up: _handle_record reads e.attempts and
            # would otherwise report this failure with no per-AZ detail.
            for _faz, _fcode in err.failures:
                _note(itype, _lifecycle, _faz, _probe_result(_fcode))
            err.attempts = az_attempts
            raise
        skipped.append((itype, dict(failures)))

    # Every candidate type was asked in every candidate AZ and all refused.
    raise ExhaustedPlacement(
        f"no capacity for any of {len(itypes)} instance type(s) in "
        f"{len(candidates)} AZ(s): {_format_skipped(skipped)}",
        attempts=az_attempts,
    )


def _handle_record(rec):
    body = json.loads(rec["body"])
    suid = body["session_uuid"]
    try:
        (
            subnet_id, odcr_id, source, _placed_type, _rank, _placed_az,
            _attempts,
        ) = _place_one(body)
        _candidates = _candidate_types(body=body)
        _requested = _candidates[0]
        _lifecycle = "spot" if source == "spot" else "on-demand"
        logger.info(
            f"placement_ready session={suid} subnet={subnet_id} odcr={odcr_id} "
            f"source={source} type={_placed_type} lifecycle={_lifecycle} "
            f"rank={_rank} az={_placed_az or 'n/a'} "
            f"probes={len(_attempts)}"
            + ("" if _placed_type == _requested else f" (requested {_requested})")
        )
        _emit_result({
            "success": True,
            "event_type": "placement_ready",
            "session_uuid": suid,
            "subnet_id": subnet_id,
            "odcr_id": odcr_id,
            "capacity_reservation_source": source,
            "instance_type": _placed_type,
            "requested_instance_type": _requested,
            # Which candidate won, 1-based. CapacityExecutor indexes the parked
            # per-candidate list with it, because a priority list may hold one
            # instance type twice (once on-demand, once on spot).
            "candidate_rank": _rank,
            "candidate_count": len(_candidates),
            "lifecycle": _lifecycle,
            # Where it placed, and what every (type, AZ) pair answered. The
            # controller writes both into the placement history.
            "placed_az": _placed_az,
            "attempts": _attempts,
            "attempt": body.get("attempt", 1),
            "nonce": body["nonce"],
        })
    except Exception as e:
        _attempts = list(getattr(e, "attempts", []) or [])
        logger.warning(
            f"placement_failed session={suid}: {e} (probes={len(_attempts)})"
        )
        _emit_result({
            "success": False,
            "event_type": "placement_failed",
            "session_uuid": suid,
            "error": str(e),
            # An exhausted walk is the most informative history record there
            # is about where capacity is not, so the failure path carries the
            # same per-AZ detail the success path does.
            "attempts": _attempts,
            "nonce": body["nonce"],
        })


def lambda_handler(event, context):
    for rec in event.get("Records", []):
        try:
            _handle_record(rec)
        except Exception as e:
            # Never raise: a poison message must not block the queue. The
            # controller's own placement-timeout reconciler is the backstop.
            logger.exception(f"unhandled placement error: {e}")
    return {"ok": True}
