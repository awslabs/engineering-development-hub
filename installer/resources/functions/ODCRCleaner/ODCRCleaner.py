# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import os
import sys
from datetime import datetime, timezone
from botocore.exceptions import ClientError
import boto3
import logging

"""
This function cancel orphaned ODCR requested via SOCA if the capacity is manually deleted directly from the AWS console.
This function is managed by AWS StepFunction:
    - called via AWS EventBridge when a CloudFormation Stack change state (event stack_name) will be received
    - also called via Schedule to recycle all orphaned ODCR
"""

cfn_client = boto3.client("cloudformation")
ec2_client = boto3.client("ec2")

logging.getLogger().setLevel(logging.INFO)

# Must exceed the worst-case activation wait plus settle buffer.
GRACE_PERIOD_SECONDS_DEFAULT = 1800


class CleanupFailed(Exception):
    pass


def grace_period_seconds() -> int:
    _raw = os.environ.get("EDH_ODCR_GRACE_PERIOD_SECONDS")
    if not _raw:
        return GRACE_PERIOD_SECONDS_DEFAULT
    try:
        _value = int(_raw)
    except (TypeError, ValueError):
        logging.warning(
            f"EDH_ODCR_GRACE_PERIOD_SECONDS={_raw} is not an integer, using {GRACE_PERIOD_SECONDS_DEFAULT}"
        )
        return GRACE_PERIOD_SECONDS_DEFAULT
    if _value < 0:
        logging.warning(
            f"EDH_ODCR_GRACE_PERIOD_SECONDS={_raw} is negative, using {GRACE_PERIOD_SECONDS_DEFAULT}"
        )
        return GRACE_PERIOD_SECONDS_DEFAULT
    return _value


def is_within_grace_period(reservation: dict) -> bool:
    _reservation_id = reservation.get("CapacityReservationId")
    _create_date = reservation.get("CreateDate")
    if not _create_date:
        # Fail closed: a wrong cancel kills a live launch.
        logging.warning(
            f"Reservation {_reservation_id} has no CreateDate, treating it as within the grace period"
        )
        return True

    if getattr(_create_date, "tzinfo", None) is None:
        _create_date = _create_date.replace(tzinfo=timezone.utc)

    _grace = grace_period_seconds()
    _age_seconds = (datetime.now(timezone.utc) - _create_date).total_seconds()
    if _age_seconds < _grace:
        logging.info(
            f"Reservation {_reservation_id} is {int(_age_seconds)}s old, within the {_grace}s grace period"
        )
        return True
    return False


def cancel_reservation(reservation_id: str) -> bool:
    try:
        logging.info(f"Canceling Capacity Reservation {reservation_id}")
        ec2_client.cancel_capacity_reservation(
            CapacityReservationId=reservation_id,
        )
        logging.info(f"Capacity Reservation {reservation_id} cancelled successfully.")
    except ClientError as e:
        if e.response["Error"]["Code"] == "CapacityReservationNotFound":
            logging.info(f"Capacity Reservation {reservation_id} not found.")
        else:
            logging.fatal(f"Unable to cancel capacity reservation: {e}")
            return False

    return True


def clean_odcr_assigned_to_stack(stack_name: str) -> bool:
    _success = True
    try:
        logging.info(
            f"Cleaning SOCA ODCRs associated to tag:edh:AssociatedStackId = {stack_name}..."
        )

        reservations = ec2_client.describe_capacity_reservations(
            Filters=[
                {"Name": "state", "Values": ["active"]},
                {
                    "Name": "tag:edh:AssociatedStackId",
                    "Values": [stack_name],
                },
            ]
        )
        logging.info(
            f"Found {len(reservations.get('CapacityReservations'))} ODCRs with tag:edh:AssociatedStackId = {stack_name}"
        )

        for res in reservations.get("CapacityReservations", []):
            logging.info(f"Processing {res} ... ")
            _reservation_id = res.get("CapacityReservationId")
            if not cancel_reservation(reservation_id=_reservation_id):
                _success = False

    except Exception as e:
        exc_type, exc_obj, exc_tb = sys.exc_info()
        fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
        logging.fatal(f"Error: {e}, {exc_type}, {fname}, {exc_tb.tb_lineno}")
        _success = False

    return _success


def clean_orphaned_odcr_on_schedule() -> bool:
    _success = True
    try:
        _cluster_id = os.environ.get("EDH_CLUSTER_ID", None)
        if not _cluster_id:
            logging.fatal(
                "EDH_CLUSTER_ID is not defined, unable to proceed. Verify your configuration."
            )
            return False
        logging.info(
            f"Retrieving all ODCR for {_cluster_id} and deleting inactive reservations"
        )
        reservations = ec2_client.describe_capacity_reservations(
            Filters=[
                {"Name": "state", "Values": ["active"]},
                {
                    "Name": "tag:edh:ClusterId",
                    "Values": [_cluster_id],
                },
            ]
        )
        logging.info(
            f"Found {len(reservations.get('CapacityReservations'))} reservations in active state for {_cluster_id}"
        )

        for res in reservations.get("CapacityReservations", []):
            _reservation_id = res.get("CapacityReservationId")
            _tags = res.get("Tags", [])
            _stack_name_tag = next(
                (
                    tag["Value"]
                    for tag in _tags
                    if tag["Key"] == "edh:AssociatedStackId"
                ),
                None,
            )

            _available_instance_count = res.get("AvailableInstanceCount")
            _total_instance_count = res.get("TotalInstanceCount")

            if _stack_name_tag:
                logging.info(
                    f"ODCR {_reservation_id} has tag edh:AssociatedStackId set to {_stack_name_tag}"
                )
                try:
                    _check_stack = cfn_client.describe_stacks(StackName=_stack_name_tag)
                    logging.debug(f"{_check_stack=}")
                    _stack_status = _check_stack["Stacks"][0]["StackStatus"]
                    logging.debug(f"Stack Status; {_stack_status}")
                    if _stack_status == "CREATE_IN_PROGRESS":
                        # we do not cancel reservation is the associated cloudformation stack is active/being provisioned
                        logging.info(
                            f"Associated CloudFormation stack state being created, waiting ... "
                        )
                        continue
                    elif _stack_status == "CREATE_COMPLETE":
                        if _available_instance_count == 0:
                            logging.info(
                                f"Reservation capacity is fully claimed: {_available_instance_count=} / {_total_instance_count=}, cancelling"
                            )
                            if (
                                cancel_reservation(reservation_id=_reservation_id)
                                is False
                            ):
                                _success = False
                        else:
                            logging.info(
                                f"Reservation capacity is not fully claimed: {_available_instance_count=} / {_total_instance_count=}, keeping"
                            )
                    elif _stack_status.startswith("DELETE_"):
                        logging.info(
                            f"Associated CloudFormation stack is being deleted {_stack_status=}, cancelling reservation "
                        )
                        if not cancel_reservation(reservation_id=_reservation_id):
                            _success = False
                    elif _stack_status.endswith("_IN_PROGRESS"):
                        logging.info(
                            f"Associated CloudFormation stack is mid-transition {_stack_status=}, waiting ... "
                        )
                        continue
                    else:
                        logging.info(
                            f"Associated CloudFormation stack is not active {_stack_status=}, cancelling reservation "
                        )
                        if not cancel_reservation(reservation_id=_reservation_id):
                            _success = False

                except ClientError as e:
                    error_code = e.response["Error"]["Code"]
                    if (
                        error_code == "ValidationError"
                        and "does not exist" in e.response["Error"]["Message"]
                    ):
                        if is_within_grace_period(reservation=res):
                            logging.info(
                                f"{_stack_name_tag} does not exist yet, keeping ODCR {_reservation_id}, skipping ..."
                            )
                            continue
                        logging.info(
                            f"{_stack_name_tag} does NOT exist. Cancelling ODCR {_reservation_id}..."
                        )
                        if not cancel_reservation(reservation_id=_reservation_id):
                            _success = False
                    else:
                        logging.fatal(f"Error checking stack: {e}")
                        _success = False
            else:
                logging.info(
                    f"ODCR {_reservation_id} does NOT have the tag 'edh:AssociatedStackId', skipping"
                )

    except Exception as e:
        exc_type, exc_obj, exc_tb = sys.exc_info()
        fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
        logging.fatal(f"Error: {e}, {exc_type}, {fname}, {exc_tb.tb_lineno}")
        _success = False

    return _success


def lambda_handler(event, context):

    _stack_id = event.get(
        "stack_id", None
    )  # EventBridge return the entire ARN e.g: arn:aws:cloudformation:us-west-1:123456789012:stack/stack_name/stack_uuid
    if _stack_id is not None:
        _stack_name = _stack_id.split("/")[-2]  # get stack_name, not stack_uuid
        logging.info(f"Stack name is {_stack_name}")
    else:
        _stack_name = None

    _status = event.get("status", None)
    logging.info(f"Received event Stack name: {_stack_name}, Status: {_status}")

    if _status in ["CREATE_COMPLETE", "CREATE_IN_PROGRESS"]:
        # EventBridge EventPattern  does not include CREATE_COMPLETE / CREATE_IN_PROGRESS.
        # We add this extra check to ensure we don't cancel the ODCR if there any mis-configuration post-deployment to the EventBridge event
        # if the stack is in active state.
        logging.info(f"Received CloudFormation Stack is in active state, skipping ...")
    else:
        if _stack_name is not None:
            logging.info(
                f"Stack name is not empty, lambda triggered from EventBridge EventPattern, checking ODCR for {_stack_name=}"
            )
            if not clean_odcr_assigned_to_stack(stack_name=_stack_name):
                raise CleanupFailed(
                    "Un-recoverable errors detected during clean_odcr_assigned_to_stack"
                )
        else:
            logging.info(
                "Stack name not provisioned, lambda triggered from EventBridge Schedule, iterating through all ODCR and cancelling orphaned ones"
            )
            if not clean_orphaned_odcr_on_schedule():
                raise CleanupFailed(
                    "Un-recoverable errors detected during clean_orphaned_odcr_on_schedule"
                )

    logging.info("Lambda execution complete")
