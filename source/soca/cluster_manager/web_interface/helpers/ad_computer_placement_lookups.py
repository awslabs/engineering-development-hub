# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Instance to capacity stack, through AWS's own service metadata.

ad_computer_placement needs to know which launch produced an instance, and the
answer must not be forgeable by that instance. Auto Scaling group membership and
CloudFormation resource ownership are both maintained by the service that owns
them, so neither can be written by a node -- unlike a tag, which is why this
takes two API calls rather than reading one.

Kept apart from the resolver so the resolver's own tests need no AWS.
"""

import logging
from typing import Optional

from utils.aws import boto3_wrapper as utils_boto3
from utils.error import SocaError
from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")


def _autoscaling_group_for_instance(instance_id: str) -> Optional[str]:
    """The ASG that owns this instance, or None when it is not in one."""
    _boto = utils_boto3.get_boto(service_name="autoscaling")
    if not _boto.get("success"):
        logger.error("get_boto(autoscaling) failed: %s", _boto.get("message"))
        return None
    try:
        _resp = _boto.get("message").describe_auto_scaling_instances(
            InstanceIds=[instance_id]
        )
    except Exception as _exc:  # noqa: BLE001 -- placement falls back, join proceeds
        logger.error("describe_auto_scaling_instances(%s): %s", instance_id, _exc)
        return None
    for _row in _resp.get("AutoScalingInstances", []):
        _name = _row.get("AutoScalingGroupName")
        if _name:
            return _name
    return None


def _stack_for_physical_resource(physical_id: str) -> Optional[str]:
    """The stack that declares this physical resource.

    DescribeStackResources accepts a physical id directly, so this is one call
    rather than a search over stacks.
    """
    _boto = utils_boto3.get_boto(service_name="cloudformation")
    if not _boto.get("success"):
        logger.error("get_boto(cloudformation) failed: %s", _boto.get("message"))
        return None
    try:
        _resp = _boto.get("message").describe_stack_resources(
            PhysicalResourceId=physical_id
        )
    except Exception as _exc:  # noqa: BLE001 -- placement falls back, join proceeds
        # A resource outside any stack raises ValidationError, which is an
        # answer ("not ours"), not a failure to report upward.
        logger.warning("describe_stack_resources(%s): %s", physical_id, _exc)
        return None
    for _row in _resp.get("StackResources", []):
        _name = _row.get("StackName")
        if _name:
            return _name
    return None


def capacity_stack_for_instance(instance_id: str) -> SocaResponse:
    """Name of the CloudFormation stack whose capacity this instance belongs to.

    An ASG-launched node is not itself a stack resource -- the group is -- so the
    group is resolved first and the stack from the group. A node launched as a
    plain stack resource is found by the direct lookup.

    SocaResponse(message={"stack_name": <name>}) when the instance maps to a
    stack. An instance outside any stack is an error rather than an empty
    success: the caller treats it as "class unknown" and falls back to the
    class default.
    """
    _asg = _autoscaling_group_for_instance(instance_id=instance_id)
    _stack = None
    if _asg:
        _stack = _stack_for_physical_resource(physical_id=_asg)
    if not _stack:
        _stack = _stack_for_physical_resource(physical_id=instance_id)
    if not _stack:
        return SocaError.GENERIC_ERROR(
            helper=f"instance {instance_id} does not belong to any stack"
        )
    return SocaResponse(success=True, message={"stack_name": _stack})
