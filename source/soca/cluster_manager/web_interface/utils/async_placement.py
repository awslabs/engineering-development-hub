# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Async placement enqueue helper (Step 2 of the serverless placement pipeline).

Called by create_virtual_desktop.py when the async_placement feature flag is
enabled. Instead of probing ODCR inline (2.3s) and calling CreateStack, this:
  1. Parks the full launch context (template, tags, params) on the session row
  2. Writes the session to the DB with state=placing
  3. Enqueues a lightweight SQS message to the PLACEMENT_REQUEST_QUEUE
  4. Returns immediately (~50ms total)

The DcvPlacement Lambda (Step 1) picks up the SQS message, reserves a real
short-window ODCR in the first candidate AZ that has capacity, and emits the
result to PLACEMENT_RESULT_QUEUE.

The CapacityExecutor Lambda (Step 3) reads the result, fetches placement_context
from the DB row, and calls CreateStack.
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone

from models import db, VirtualDesktopSessions
from utils.aws import boto3_wrapper as utils_boto3
from utils.aws.ec2_helper import describe_images
from utils.aws.odcr_helper import ODCR_INSTANCE_PLATFORM_FROM_PLATFORM_DETAILS
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

_CLUSTER_ID = os.environ.get("EDH_CLUSTER_ID", "")


def enqueue_placement(
    session_uuid: str,
    stack_name: str,
    template_body: str,
    cfn_tags: list,
    cfn_notification_arns: list,
    instance_type: str,
    ami_id: str,
    subnet_ids: list,
    tenancy: str,
    session_row: VirtualDesktopSessions,
    instance_platform: str = "",
    capacity_reservation_id: str = "",
    spot: bool = False,
    instance_types: list = None,
    candidates: list = None,
    lifecycles: list = None,
    reservations: list = None,
    odcr_fallbacks: list = None,
    capacity_group_id=None,
) -> SocaResponse:
    """
    Park launch context on the session row + enqueue SQS placement request.

    `instance_types` is the ordered candidate list when the launch came from a
    capacity group (rank 1 first); it defaults to [instance_type] so a plain
    per-type launch is a one-candidate walk and behaves exactly as before. It
    MAY repeat a type, because a capacity group entry is a shape plus a
    lifecycle and the same shape can appear once each way.

    `lifecycles` is the parallel ordered list of "on-demand" / "spot", one per
    candidate. It defaults to the launch-wide `spot` flag for every candidate,
    which is what a non-group launch means.

    `reservations` is the parallel list of Capacity Reservation ids, "" where
    a rung is not reservation-backed, and `odcr_fallbacks` is the parallel
    overflow rule. Both default to no reservation.

    `candidates` is the parallel ORDERED LIST of per-candidate values the
    template now takes as CFN parameters:

        [{"instance_type": "c8i.2xlarge", "lifecycle": "on-demand",
          "cores": 4, "threads": 1, "hibernate": true}, ...]

    A list, not a map keyed by type: with two entries for one shape a map
    could not tell them apart. DcvPlacement reports the winning rank and
    CapacityExecutor indexes candidates[rank - 1], falling back to a type
    lookup for a context parked by an older controller. cores=0 means omit
    CpuOptions (what resolve_cpu_options returning None means), so one
    template serves a list mixing Windows, Graviton and SMT-capable types.

    Returns SocaResponse(success=True) or SocaError on failure -- intentionally
    WITHOUT .as_flask(). This is a utility helper, not a route handler; the
    caller in create_virtual_desktop.py inspects .get("success")/.get("message")
    directly and builds its own Flask response. Calling .as_flask() here would
    turn the return into a (dict, status_code) tuple and break that caller.
    """
    # 0. Resolve instance_platform from the AMI if not explicitly provided.
    if not instance_platform:
        _img_resp = describe_images(image_ids=[ami_id])
        if _img_resp.get("success"):
            _images = _img_resp.get("message", {}).get("Images", [])
            if _images:
                instance_platform = _images[0].get("PlatformDetails", "")
        if not instance_platform:
            logger.error(
                f"async_placement: cannot resolve InstancePlatform for AMI {ami_id}"
            )
            return SocaError.GENERIC_ERROR(
                helper=f"Cannot determine InstancePlatform for AMI {ami_id}"
            )

    # PlatformDetails is the billing vocabulary, InstancePlatform is a closed
    # enum, and they differ for every BYOL image ("Windows BYOL" is not a member).
    # Map before the value is parked on the session row, so the placement Lambda
    # reads an already-valid platform.
    _mapped_platform = ODCR_INSTANCE_PLATFORM_FROM_PLATFORM_DETAILS.get(
        instance_platform
    )
    if _mapped_platform:
        logger.info(
            f"async_placement: mapping PlatformDetails {instance_platform!r} to "
            f"InstancePlatform {_mapped_platform!r}"
        )
        instance_platform = _mapped_platform

    # 1. Build the full launch context. Only IDs travel through SQS;
    #    passwords/template stay in the DB and in the DDB park below.
    _candidate_types = [t for t in (instance_types or [instance_type]) if t]
    if not _candidate_types:
        _candidate_types = [instance_type]
    # One lifecycle per candidate. A non-group launch carries the launch-wide
    # spot flag, so every candidate (there is only one) inherits it.
    _default_lifecycle = "spot" if spot else "on-demand"
    _lifecycles = [str(l or _default_lifecycle) for l in (lifecycles or [])]
    if not Validators.is_list_length_equal_of(
        value=_lifecycles, number=len(_candidate_types)
    ):
        _lifecycles = [_default_lifecycle] * len(_candidate_types)
    # A list that does not line up with the candidates is discarded whole, and
    # so is one carrying an id that will not cast.
    _reservations = []
    for _r in reservations or []:
        _cast = SocaCastEngine(data=_r or "").cast_as(expected_type=str)
        if not _cast.success:
            _reservations = []
            break
        _reservations.append(_cast.message)
    if not Validators.is_list_length_equal_of(
        value=_reservations, number=len(_candidate_types)
    ):
        _reservations = [""] * len(_candidate_types)
    _odcr_fallbacks = []
    for _f in odcr_fallbacks or []:
        _cast = SocaCastEngine(data=_f).cast_as(expected_type=bool)
        if not _cast.success:
            _odcr_fallbacks = []
            break
        _odcr_fallbacks.append(_cast.message)
    if not Validators.is_list_length_equal_of(
        value=_odcr_fallbacks, number=len(_candidate_types)
    ):
        _odcr_fallbacks = [True] * len(_candidate_types)
    placement_ctx = {
        "stack_name": stack_name,
        "template_body": template_body,
        "cfn_tags": cfn_tags,
        "cfn_notification_arns": cfn_notification_arns,
        # Per-candidate CFN parameter values, in walk order. Always present,
        # even for a single-type launch, so CapacityExecutor has one code path.
        "candidates": candidates if candidates is not None else [],
        "instance_types": _candidate_types,
        "lifecycles": _lifecycles,
        "reservations": _reservations,
        "odcr_fallbacks": _odcr_fallbacks,
        # Which capacity group (if any) produced this candidate list. Parked
        # rather than sent through SQS and echoed back: the placement Lambdas
        # have no use for it, and the controller is the only writer of the
        # placement-outcome history, so it reads this back on the `placed`
        # event instead of asking the Lambda to carry it both ways.
        "capacity_group_id": capacity_group_id,
        # Retry context for spot AZ-fallback: DcvEventRelay reads this on a
        # terminal stack failure to re-enqueue the next candidate subnet.
        "retry": {
            "instance_type": instance_type,
            "ami_id": ami_id,
            "subnet_ids": subnet_ids,
            "tenancy": tenancy or "default",
            "instance_platform": instance_platform or "",
            "spot": bool(spot),
            "attempt": 1,
        },
    }

    # 2. Resolve the queue URL. Done BEFORE the session row is written: a
    #    cluster with no PlacementRequestQueueUrl cannot place anything, and
    #    a row committed as `placing` ahead of that check is a desktop the
    #    user watches until the session_state_watcher backstop expires it
    #    five minutes later. Nothing is persisted yet, so returning here
    #    fails the request cleanly and leaves no session behind.
    _queue_url = os.environ.get("PLACEMENT_REQUEST_QUEUE_URL", "")
    if not _queue_url:
        # Fallback: read from SSM (cold path, only on first call)
        from utils.config import SocaConfig
        _resp = SocaConfig(
            key="/configuration/PlacementRequestQueueUrl"
        ).get_value(default="", allow_unknown_key=True)
        _queue_url = _resp.message if _resp.success else ""

    if not _queue_url:
        logger.error("async_placement: PLACEMENT_REQUEST_QUEUE_URL not configured")
        return SocaError.GENERIC_ERROR(helper="Queue URL not configured")

    # 3. Park placement_context in DDB BEFORE enqueueing, so the executor
    #    cannot read it before it exists. DcvPlacement has been observed
    #    placing in 279ms, so the window between send and park is a real race:
    #    CapacityExecutor turns a missing context into placement_failed, which
    #    kills the user's desktop even though the context was on its way.
    #    A failure here is FATAL on purpose -- without the context the launch
    #    cannot proceed, and failing inside the request gives the user a clean
    #    error instead of a desktop that dies seconds later.
    #
    #    This also runs before the DB write, for the same reason as the queue
    #    lookup: a transient DDB fault must not leave a committed `placing`
    #    row behind. The item it writes carries a 1h TTL and is read only by
    #    CapacityExecutor, which is reached only through the SQS message
    #    below, so an item parked for a launch that then fails to start is
    #    unreferenced and expires on its own.
    try:
        from utils.dcv_event_store import _ddb, _NOTIFICATIONS_TABLE
        import time as _time
        _epoch = SocaCastEngine(data=_time.time()).cast_as(expected_type=int)
        _ttl = (_epoch.message if _epoch.success else 0) + 3600  # 1h expiry
        _ddb().put_item(
            TableName=_NOTIFICATIONS_TABLE,
            Item={
                "scope": {"S": f"placement_ctx#{session_uuid}"},
                "id": {"S": "context"},
                "envelope": {"S": json.dumps(placement_ctx)},
                "ttl": {"N": str(_ttl)},
            },
        )
    except Exception as err:
        logger.error(f"async_placement: DDB context park failed: {err}")
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to park the launch context for placement: {err}"
        )

    # 4. Write the session row as `placing`. Last of the steps that can fail
    #    before the launch is genuinely in flight, so by the time the row
    #    exists the only thing left is the SQS send -- which undoes the row
    #    if it fails. The row cannot be written any later, though: the
    #    message below names session_uuid and DcvPlacement's result
    #    handler resolves that row, so a send ahead of the commit is the same
    #    race in the other direction.
    session_row.placement_context = json.dumps(placement_ctx)
    session_row.session_state = "placing"
    session_row.session_state_latest_change_time = datetime.now(timezone.utc)

    try:
        db.session.add(session_row)
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        logger.error(f"async_placement: DB write failed: {err}")
        return SocaError.GENERIC_ERROR(helper=f"DB error: {err}")

    # 5. Enqueue a lightweight message to the PLACEMENT_REQUEST_QUEUE.
    #    The Lambda only needs enough to place the session -- no secrets.
    #
    # Resolve the cluster's custom tags so the ODCR the DcvPlacement Lambda
    # mints carries the same custom tag set as the instance it backs. The
    # Lambda cannot read SSM, so we resolve here and pass them in the body.
    try:
        from utils.aws.odcr_helper import get_cluster_custom_tags
        _custom_tags = get_cluster_custom_tags()
    except Exception as err:
        logger.warning(
            f"async_placement: custom tag resolve failed (non-fatal): {err}"
        )
        _custom_tags = []

    # Resolved here for the same reason as the custom tags: the Lambda's SSM
    # grant reaches /configuration/dcv/placement/* and not the feature flags,
    # and an existing cluster never gets a widened grant because EDH does not
    # update stacks. Left out of the message when it cannot be read, which
    # leaves the Lambda's own fallback to decide rather than placing on a
    # guess. Non-fatal: this is a placement input, never a launch gate.
    _odcr_enabled = None
    try:
        from utils.config import SocaConfig
        _odcr_flag = SocaConfig(
            key="/configuration/FeatureFlags/EnableCapacityReservation"
        ).get_value(return_as=bool)
        if _odcr_flag.success:
            _odcr_enabled = _odcr_flag.message is True
    except Exception as err:
        logger.warning(
            f"async_placement: EnableCapacityReservation resolve failed "
            f"(non-fatal): {err}"
        )

    msg_body = {
        "session_uuid": session_uuid,
        "instance_type": instance_type,
        # Ordered candidate list for the priority walk. The scalar above stays
        # for one release so an in-flight message from an older controller
        # still places; DcvPlacement normalizes to instance_types or [scalar].
        "instance_types": _candidate_types,
        # Parallel to instance_types: how each candidate is bought. A spot
        # candidate cannot be reserved, so the walk attempts it without a
        # probe and reports no ODCR for it.
        "lifecycles": _lifecycles,
        # Parallel: the rung's reservation and its overflow rule.
        "reservations": _reservations,
        "odcr_fallbacks": _odcr_fallbacks,
        "ami_id": ami_id,
        "subnet_ids": subnet_ids,
        "tenancy": tenancy or "default",
        "instance_platform": instance_platform or "",
        "cluster_id": _CLUSTER_ID,
        "custom_tags": _custom_tags,
        # Admin-supplied ODCR (empty = reserve our own). When set, DcvPlacement
        # reserves nothing and passes this id straight through so the
        # instance lands in the admin's reservation, not a fresh per-session one.
        "capacity_reservation_id": capacity_reservation_id or "",
        "spot": bool(spot),
        "attempt": 1,
        "nonce": uuid.uuid4().hex,
    }
    if _odcr_enabled is not None:
        msg_body["capacity_reservation_enabled"] = _odcr_enabled

    try:
        sqs = utils_boto3.get_boto(service_name="sqs").message
        sqs.send_message(
            QueueUrl=_queue_url,
            MessageBody=json.dumps(msg_body),
            MessageGroupId=session_uuid,
            MessageDeduplicationId=msg_body["nonce"],
        )
    except Exception as err:
        logger.error(f"async_placement: SQS send failed: {err}")
        # No message left the controller, so no Lambda will ever resolve this
        # row: left alone it is a desktop stuck on `placing` until the
        # session_state_watcher backstop flips it to error five minutes later.
        # Drop it and let the caller report the failure in this request, the
        # same bargain the sync path makes when it deletes the CloudFormation
        # stack it created after the row write fails. If the delete itself
        # fails the backstop is still there as the last resort, which is why
        # this cannot swallow the original error.
        try:
            db.session.delete(session_row)
            db.session.commit()
        except Exception as _cleanup_err:
            db.session.rollback()
            logger.error(
                f"async_placement: could not remove the placing row for "
                f"{session_uuid} after the SQS send failed, leaving it for "
                f"the session_state_watcher backstop: {_cleanup_err}"
            )
        return SocaError.AWS_API_ERROR(
            service_name="sqs", helper=f"SQS error: {err}"
        )

    logger.info(
        f"async_placement: enqueued placement for {session_uuid} "
        f"({len(_candidate_types)} candidate type(s) starting {_candidate_types[0]}, "
        f"{len(subnet_ids)} subnets)"
    )
    return SocaResponse(success=True, message="Placement enqueued")
