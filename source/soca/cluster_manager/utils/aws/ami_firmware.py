# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Single source of truth for AMI firmware requirements and the instance types
that can satisfy them.

An AMI can demand UEFI firmware and a TPM. EC2 enforces both at RunInstances,
so an incompatible instance type is not a degraded launch, it is a hard refusal:

    UnsupportedOperation: The t2.micro instance type does not support an AMI
    with TPM version v2.0. Specify an instance type that supports TPM version
    v2.0, and try again.

Windows 11 is the case that makes this reachable in EDH -- its AMIs carry
BootMode=uefi and TpmSupport=v2.0 -- but the constraint belongs to the AMI, not
to any base OS, so everything here keys off the image's own fields.

The two EC2 spellings do NOT match and must be normalized. An AMI reports
TpmSupport as "v2.0" (describe_images); an instance type reports
NitroTpmInfo.SupportedVersions as ["2.0"] (describe_instance_types). Comparing
them raw never matches, which would silently block every instance type.

Everything here FAILS OPEN. A field absent from either API means "no constraint
known", never "incompatible": a data gap must not hide instance types from a
user. EC2 remains the enforcement point, and it is the only one that cannot be
wrong.

These are pure functions -- no boto call and no request context -- so the
launch path and the admin path share one answer. Reason values are
machine-readable CODES, not prose, because the caller holding the request
context is the one that can translate them.
"""

from utils.cast import SocaCastEngine
from utils.response import SocaResponse

# Reason codes returned by instance_type_firmware_block(). Callers map these to
# translated text; _firmware_block_text() in api/v1/dcv/instance_type_specs.py
# holds the WebUI wording.
FIRMWARE_BLOCK_NEEDS_UEFI = "needs_uefi"
FIRMWARE_BLOCK_NEEDS_TPM = "needs_tpm"


def _comparable_text(value) -> str:
    """Stripped, lower-cased text for comparing one EC2 field against another.

    "" for a value that will not cast, which every caller already treats as
    "not declared" and therefore no constraint.
    """
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return _cast.message.strip().lower() if _cast.success else ""


def normalize_tpm_version(value) -> str:
    """Reduce either EC2 spelling of a TPM version to a bare comparable form.

    describe_images gives "v2.0"; describe_instance_types gives "2.0". Returns
    "" for anything empty so callers can treat it as "not declared".
    """
    if not value:
        return ""
    _text = _comparable_text(value=value)
    return _text[1:] if _text.startswith("v") else _text


NO_FIRMWARE_CONSTRAINT = {"boot_mode": None, "tpm_support": None}


def ami_firmware_requirements(image: dict) -> SocaResponse:
    """SocaResponse(message={"boot_mode", "tpm_support"}) for one AMI.

    Either field is None when the AMI does not declare it, which is the common
    case: a Windows Server 2022 base AMI declares neither, and an Amazon Linux
    2023 AMI declares BootMode=uefi-preferred with no TpmSupport.

    None is stored as NULL on the software stack row, where it is deliberately
    indistinguishable from "this row predates the column" -- both mean no known
    constraint, and both are safe because both fail open. Callers unwrap with
    `.get("message", default_if_false=NO_FIRMWARE_CONSTRAINT)` so a response
    that ever does fail keeps failing open rather than inventing a constraint.
    """
    if not image:
        return SocaResponse(success=True, message=dict(NO_FIRMWARE_CONSTRAINT))
    return SocaResponse(
        success=True,
        message={
            "boot_mode": image.get("BootMode") or None,
            "tpm_support": image.get("TpmSupport") or None,
        },
    )


def instance_type_firmware_block(
    ami_boot_mode,
    ami_tpm_support,
    instance_boot_modes,
    instance_nitro_tpm,
    instance_nitro_tpm_support=None,
) -> SocaResponse:
    """SocaResponse(message=reason code) when this type cannot run this AMI.

    message is None when the pair is compatible OR when the data needed to
    decide is missing, so a caller reads `.message is None` as "no known
    constraint". Arguments:

      ami_boot_mode        AMI BootMode: "uefi" | "uefi-preferred" |
                           "legacy-bios" | None
      ami_tpm_support      AMI TpmSupport: "v2.0" | None
      instance_boot_modes  instance type SupportedBootModes, e.g.
                           ["legacy-bios", "uefi"], or None when not declared
      instance_nitro_tpm   instance type NitroTpmInfo.SupportedVersions, e.g.
                           ["2.0"], or None when not declared
      instance_nitro_tpm_support
                           instance type NitroTpmSupport: "supported" |
                           "unsupported" | None

    Only a literal "uefi" boot mode constrains the catalog. "uefi-preferred"
    boots on either firmware and "legacy-bios" runs anywhere, so neither
    narrows anything.

    The TPM check needs BOTH instance fields, because EC2 omits NitroTpmInfo
    entirely on a type that has no TPM: t2.micro answers
    NitroTpmSupport="unsupported" with no NitroTpmInfo at all. Reading only the
    version list would see None, fail open, and offer the one type already
    proven to fail at RunInstances. So "unsupported" is an explicit refusal,
    and only a genuinely absent NitroTpmSupport is treated as a data gap.
    """
    _boot_mode = (ami_boot_mode or "").strip().lower()
    if _boot_mode == "uefi" and instance_boot_modes:
        _supported = {_comparable_text(value=_m) for _m in instance_boot_modes}
        if "uefi" not in _supported:
            return SocaResponse(success=True, message=FIRMWARE_BLOCK_NEEDS_UEFI)

    _required_tpm = normalize_tpm_version(value=ami_tpm_support)
    if _required_tpm:
        _tpm_support = (instance_nitro_tpm_support or "").strip().lower()
        if _tpm_support == "unsupported":
            return SocaResponse(success=True, message=FIRMWARE_BLOCK_NEEDS_TPM)
        if instance_nitro_tpm:
            _available = {normalize_tpm_version(value=_v) for _v in instance_nitro_tpm}
            if _required_tpm not in _available:
                return SocaResponse(success=True, message=FIRMWARE_BLOCK_NEEDS_TPM)

    return SocaResponse(success=True, message=None)
