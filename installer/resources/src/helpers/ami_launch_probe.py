#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
RunInstances DryRun probe for an AMI / instance type / root volume triple.

One call answers what describe_instance_types cannot: whether the AMI permits
this instance type (vendor allow-list, boot mode, TPM, architecture), whether
the subscription is in place, and whether the root volume clears the AMI's
snapshot floor.

Dependency-free apart from botocore, so the classification and the floor parsing
unit-test without AWS credentials.
"""

from __future__ import annotations

import logging
import re
from typing import Optional

logger = logging.getLogger("soca_logger")

PROBE_OK = "ok"
PROBE_REJECTED = "rejected"
PROBE_INCONCLUSIVE = "inconclusive"

# DryRun's own success code. EC2 returns it as an error.
_DRY_RUN_OK_CODE = "DryRunOperation"

# A denial of the probe itself says nothing about the AMI. Treating one as a
# rejection is the trap V2342022259 fixed for the runtime probe.
_INCONCLUSIVE_CODES = frozenset(
    {
        "UnauthorizedOperation",
        "AccessDenied",
        "AccessDeniedException",
        "RequestExpired",
        "AuthFailure",
    }
)

# "Volume of size 50GB is smaller than snapshot 'snap-x', expect size >= 100GB"
_ROOT_FLOOR_PATTERN = re.compile(r"expect size >=\s*(?P<gib>\d+)\s*GB", re.IGNORECASE)


def root_device_for_base_os(base_os: str) -> str:
    """
    The root device name an EDH AMI uses for a base OS.

    Single implementation: SOCAInstall.return_ebs_volume_name() delegates here, so
    the probe's BlockDeviceMappings and the launch template cannot disagree.
    """
    if (base_os or "").lower() in {
        "amazonlinux2",
        "amazonlinux2023",
        "amazonlinux2027",
    }:
        return "/dev/xvda"
    return "/dev/sda1"


def classify_probe_code(code: str) -> str:
    """
    Verdict for an EC2 error code returned by the DryRun probe.

    DryRunOperation is the only success. An authorization failure is
    inconclusive. Every other code is a rejection, which is what makes an
    unknown vendor code correct without a lookup table.
    """
    if code == _DRY_RUN_OK_CODE:
        return PROBE_OK
    if code in _INCONCLUSIVE_CODES:
        return PROBE_INCONCLUSIVE
    return PROBE_REJECTED


def required_root_gib(message: str) -> Optional[int]:
    """
    The snapshot floor EC2 names in an InvalidBlockDeviceMapping message, or None.
    """
    _match = _ROOT_FLOOR_PATTERN.search(message or "")
    if not _match:
        return None
    return int(_match.group("gib"))


def probe_ami_launch(
    ec2_client,
    image_id: str,
    instance_type: str,
    root_device_name: str = "",
    volume_size: int = 0,
) -> dict:
    """
    Probe one AMI / instance type pair, optionally at a root volume size.

    Carries no SubnetId, SecurityGroupIds, IamInstanceProfile or KeyName: none of
    them exist during the TUI, and EC2 evaluates the AMI without them.

    Returns {"verdict", "code", "message", "required_root_gib"}.
    """
    _params: dict = {
        "ImageId": image_id,
        "InstanceType": instance_type,
        "MinCount": 1,
        "MaxCount": 1,
        "DryRun": True,
    }
    if root_device_name and volume_size:
        _params["BlockDeviceMappings"] = [
            {
                "DeviceName": root_device_name,
                "Ebs": {"VolumeSize": int(volume_size)},
            }
        ]

    try:
        ec2_client.run_instances(**_params)
    except Exception as err:
        _code = ""
        _message = str(err)
        _response = getattr(err, "response", None)
        if isinstance(_response, dict):
            _code = _response.get("Error", {}).get("Code", "")
            _message = _response.get("Error", {}).get("Message", _message)
        if not _code:
            # Not a ClientError: a transport or credential failure proves nothing
            # about the AMI.
            logger.warning(
                f"AMI launch probe for {image_id} / {instance_type} could not run: {err}"
            )
            return {
                "verdict": PROBE_INCONCLUSIVE,
                "code": "ProbeFailed",
                "message": _message,
                "required_root_gib": None,
            }
        return {
            "verdict": classify_probe_code(code=_code),
            "code": _code,
            "message": _message,
            "required_root_gib": required_root_gib(message=_message),
        }

    # run_instances returning is not reachable with DryRun=True, but a stubbed or
    # future client that does so has not refused anything.
    return {
        "verdict": PROBE_OK,
        "code": _DRY_RUN_OK_CODE,
        "message": "",
        "required_root_gib": None,
    }


def resolve_launch(
    ec2_client,
    image_id: str,
    instance_type: str,
    root_device_name: str = "",
    volume_size: int = 0,
) -> dict:
    """
    Probe a triple, raising the root volume to the AMI's floor and probing that
    same candidate once more rather than discarding it over a volume number.

    Returns the probe result plus "volume_size", the size that should be
    deployed.
    """
    _result = probe_ami_launch(
        ec2_client=ec2_client,
        image_id=image_id,
        instance_type=instance_type,
        root_device_name=root_device_name,
        volume_size=volume_size,
    )
    _effective_size = int(volume_size) if volume_size else 0
    _floor = _result.get("required_root_gib")

    if _result.get("verdict") == PROBE_REJECTED and _floor and _floor > _effective_size:
        logger.warning(
            f"Root volume for {image_id} raised from {_effective_size} GB to {_floor} GB, "
            f"the AMI's root snapshot size"
        )
        _effective_size = _floor
        _result = probe_ami_launch(
            ec2_client=ec2_client,
            image_id=image_id,
            instance_type=instance_type,
            root_device_name=root_device_name,
            volume_size=_effective_size,
        )

    _result["volume_size"] = _effective_size
    return _result


def probe_candidates(
    ec2_client,
    image_id_for_instance,
    instance_types: list,
    root_device_name: str = "",
    volume_size: int = 0,
) -> dict:
    """
    Walk candidate instance types and return the first the AMI accepts.

    image_id_for_instance is called with one keyword argument, instance_type, so
    a caller whose AMI depends on the candidate's architecture resolves it per
    candidate.

    Returns {"instance_type", "image_id", "volume_size", "attempts"}, with
    instance_type empty when every candidate was refused. An inconclusive probe
    counts as accepted: a denial of the probe must not reject a candidate.
    """
    _attempts: list = []
    for _candidate in instance_types:
        _image_id = image_id_for_instance(instance_type=_candidate)
        if not _image_id:
            _attempts.append(
                {
                    "instance_type": _candidate,
                    "image_id": "",
                    "code": "NoAmi",
                    "message": "No AMI is mapped for this instance type's architecture",
                    "verdict": PROBE_REJECTED,
                }
            )
            continue

        _result = resolve_launch(
            ec2_client=ec2_client,
            image_id=_image_id,
            instance_type=_candidate,
            root_device_name=root_device_name,
            volume_size=volume_size,
        )
        _attempts.append(
            {
                "instance_type": _candidate,
                "image_id": _image_id,
                "code": _result.get("code"),
                "message": _result.get("message"),
                "verdict": _result.get("verdict"),
            }
        )
        if _result.get("verdict") in (PROBE_OK, PROBE_INCONCLUSIVE):
            return {
                "instance_type": _candidate,
                "image_id": _image_id,
                "volume_size": _result.get("volume_size"),
                "attempts": _attempts,
            }

    return {
        "instance_type": "",
        "image_id": "",
        "volume_size": int(volume_size) if volume_size else 0,
        "attempts": _attempts,
    }


# The infrastructure roles the installer launches directly, as
# (role, config path) pairs. Compute and VDI nodes launch at runtime, where the
# cluster manager already enforces the root floor.
INFRASTRUCTURE_ROLES = (
    ("controller", "Config.controller"),
    ("login_node", "Config.login_node"),
    ("dcv_gateway", "Config.dcv.gateway"),
    ("dcv_broker", "Config.dcv.broker"),
)


def _config_at(install_properties: dict, path: str) -> dict:
    """
    The dict a dotted config path points at, or an empty dict.
    """
    _node = install_properties or {}
    for _part in path.split("."):
        if not isinstance(_node, dict):
            return {}
        _node = _node.get(_part, {})
    return _node if isinstance(_node, dict) else {}


def infrastructure_probe_targets(install_properties: dict) -> list:
    """
    Role targets for the pre-flight gate, read from the merged config layers.

    Each target carries the configured candidate instance types, the root volume
    size and any per-architecture AMI override. Roles with no candidate list are
    dropped, since there is nothing to probe.
    """
    _targets: list = []
    for _role, _path in INFRASTRUCTURE_ROLES:
        _role_config = _config_at(install_properties=install_properties, path=_path)
        _instance_types = _role_config.get("instance_type") or []
        if isinstance(_instance_types, str):
            _instance_types = [_instance_types]
        if not _instance_types:
            continue
        _volume_size = _role_config.get("volume_size") or 0
        _ami_overrides = _role_config.get("ami") or {}
        _targets.append(
            {
                "role": _role,
                "config_path": _path,
                "instance_types": list(_instance_types),
                "volume_size": int(_volume_size) if _volume_size else 0,
                "ami_overrides": _ami_overrides if isinstance(_ami_overrides, dict) else {},
            }
        )
    return _targets


def all_rejected_choice_rows(config_path: str) -> list:
    """
    The (title, value, description) rows offered when an AMI refuses every
    configured candidate. Built here so the prompt unit-tests without a TTY.
    """
    return [
        (
            "Enter an instance type to probe",
            "enter_instance_type",
            "Re-probes the type you enter and continues if the AMI accepts it",
        ),
        (
            "Use a different AMI for this role",
            "enter_ami",
            f"Sets {config_path}.ami.<arch> for this install",
        ),
        (
            "Abort and fix the configuration file",
            "abort",
            f"Stops before any AWS resource is created so {config_path} can be corrected",
        ),
    ]


def instance_architecture(ec2_client, instance_type: str, cache: Optional[dict] = None) -> str:
    """
    The first supported architecture of an instance type, or "" when it cannot be
    read. A cache dict, when supplied, is reused across candidates.
    """
    if cache is not None and instance_type in cache:
        return cache[instance_type]

    _arch = ""
    try:
        _response = ec2_client.describe_instance_types(InstanceTypes=[instance_type])
        _types = _response.get("InstanceTypes") or []
        if _types:
            _architectures = (
                _types[0].get("ProcessorInfo", {}).get("SupportedArchitectures") or []
            )
            if _architectures:
                _arch = _architectures[0]
    except Exception as err:
        logger.warning(
            f"Unable to read the architecture of {instance_type}: {err}"
        )

    if cache is not None:
        cache[instance_type] = _arch
    return _arch


def format_attempts(attempts: list) -> str:
    """
    The per-candidate attempt table printed when every candidate is refused.
    """
    _lines: list = []
    for _attempt in attempts:
        _lines.append(
            f"  {_attempt.get('instance_type', ''):<18} "
            f"{_attempt.get('code', ''):<26} {_attempt.get('message', '')}"
        )
    return "\n".join(_lines)
