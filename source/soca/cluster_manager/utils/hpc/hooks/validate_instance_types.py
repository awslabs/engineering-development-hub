# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations


import logging
from typing import Collection, Optional
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.error import SocaError
from utils.aws.ec2_helper import describe_instance_types

logger = logging.getLogger("soca_logger")


def is_allowed_instance_type(
    instance_type: str,
    allowed_instance_types: Collection[str],
    excluded_instance_types: Collection[str],
) -> bool:

    # Sanity check
    if "." not in instance_type:
        return False

    family = instance_type.split(".", 1)[0]

    # Global exclusion
    if "*" in excluded_instance_types:
        return False

    # Exact exclusions
    if instance_type in excluded_instance_types:
        return False

    if family in excluded_instance_types:
        return False

    # Global allow
    if "*" in allowed_instance_types:
        return True

    # Exact allows
    if instance_type in allowed_instance_types:
        return True

    if family in allowed_instance_types:
        return True

    # Default False
    return False


def _effective_instance_types(
    obj: "SocaHpcHooksValidator", instance_types: Optional[str]
) -> SocaResponse | SocaError:
    """
    The instance types the job will actually run on.

    A job that names none runs on the queue default, applied later by
    apply_default_queue_values, so reading only the submitted value leaves the
    default validated by nothing.
    """
    _raw = (
        instance_types
        if instance_types is not None
        else obj.queue_config.get("instance_types")
    )
    if _raw is None:
        return SocaResponse(success=True, message=[])

    _as_text = SocaCastEngine(data=_raw).cast_as(expected_type=str)
    if _as_text.get("success") is not True:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read the requested instance types: {_raw}"
        )

    return SocaResponse(
        success=True,
        message=[_type for _type in _as_text.get("message").split("+") if _type],
    )


def _effective_efa_support(
    obj: "SocaHpcHooksValidator", efa_support: Optional[str]
) -> SocaResponse | SocaError:
    """
    Whether the job will run with EFA, submitted value or queue default.
    """
    _raw = (
        efa_support if efa_support is not None else obj.queue_config.get("efa_support")
    )
    if _raw is None:
        return SocaResponse(success=True, message=False)

    _as_bool = SocaCastEngine(data=_raw).cast_as(expected_type=bool)
    if _as_bool.get("success") is not True:
        return SocaError.GENERIC_ERROR(
            helper=f"efa_support must be true or false. Detected: {_raw}"
        )

    return SocaResponse(success=True, message=_as_bool.get("message"))


def main(
    obj: "SocaHpcHooksValidator",
    instance_types: Optional[str] = None,
    efa_support: Optional[str] = None,
) -> SocaResponse | SocaError:
    """
    Validate if instance type is valid
    """
    logger.debug("Validating instance types %s / efa_support %s", instance_types, efa_support)

    if obj.queue_config is None:
        return SocaError.GENERIC_ERROR(
            helper=f"Queue {obj.job_queue} is not defined in {obj.queue_settings_file}. Contact your SOCA administrator."
        )

    _resolved_instance_types = _effective_instance_types(
        obj=obj, instance_types=instance_types
    )
    if _resolved_instance_types.get("success") is False:
        return _resolved_instance_types

    _resolved_efa_support = _effective_efa_support(obj=obj, efa_support=efa_support)
    if _resolved_efa_support.get("success") is False:
        return _resolved_efa_support

    instance_types = _resolved_instance_types.get("message")
    _efa_support = _resolved_efa_support.get("message")

    if not instance_types:
        # No submitted value and no queue default. Nothing to validate, and an
        # empty list sent to DescribeInstanceTypes would describe every type.
        return SocaResponse(
            success=True, message="No instance type to validate for this queue"
        )

    allowed_instance_types = (
        []
        if not obj.queue_config.get("allowed_instance_types")
        else obj.queue_config.get("allowed_instance_types")
    )
    excluded_instance_types = (
        []
        if not obj.queue_config.get("excluded_instance_types")
        else obj.queue_config.get("excluded_instance_types")
    )

    # ensure expected keys are valid lists
    if isinstance(allowed_instance_types, list) is not True:
        return SocaError.GENERIC_ERROR(
            helper=f"allowed_instance_types on {obj.queue_settings_file} must be a list. Detected: {allowed_instance_types}"
        )
    if isinstance(excluded_instance_types, list) is not True:
        return SocaError.GENERIC_ERROR(
            helper=f"excluded_instance_types on {obj.queue_settings_file} must be a list. Detected: {excluded_instance_types}"
        )

    for instance in instance_types:
        logger.debug(f"Validating {instance}")
        if (
            is_allowed_instance_type(
                instance_type=instance,
                allowed_instance_types=allowed_instance_types,
                excluded_instance_types=excluded_instance_types,
            )
            is False
        ):
            if not "." in instance:
                return SocaError.GENERIC_ERROR(
                    helper=f"{instance} is not a valid instance type."
                )
            else:
                return SocaError.GENERIC_ERROR(
                    helper=f"{instance} is not allowed for {obj.job_queue}. Allowed instance types/families {allowed_instance_types}, Excluded instance types/families {excluded_instance_types}.  Contact your SOCA administrator and update {obj.queue_settings_file} if needed."
                )

    # Instance Types is valid per queue_settings_file, now verifying if they are real instance type
    # We keep this check at the end to avoid unnecessary AWS API calls
    _describe_instance_types = describe_instance_types(instance_types=instance_types)
    if _describe_instance_types.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"{instance_types} is not a valid instance type."
        )

    if _efa_support is True:
        # Every candidate must support EFA, not just one: instance_types are
        # alternatives and EC2 Fleet may pick any of them.
        for _instance_info in _describe_instance_types.get("message").get(
            "InstanceTypes", []
        ):
            if _instance_info.get("NetworkInfo", {}).get("EfaSupported") is not True:
                return SocaError.GENERIC_ERROR(
                    helper=f"efa_support was requested but {_instance_info.get('InstanceType')} does not support EFA. Remove efa_support or request an EFA-capable instance type."
                )

    return SocaResponse(success=True, message="Validated Instance Type")
