# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Stage 1 of software stack registration: read an AMI and report what it decides.

The registration form used to ask an administrator to type ten fields blind and
only validated at the end, so a single mistake lost every one of them (the
handler flashes and redirects to a fresh GET, and nothing in the markup echoes a
prior submission). Six of those ten values are facts the AMI already carries, so
the form should never have asked for them.

This module answers "what is this image" in one place. It returns FACTS plus
ADVISORY CODES, never prose: the caller holding the request context renders the
wording, so the same answer serves the admin page, the API and any future CLI.

The advisory codes are advice, not enforcement:

  tenancy_client_os   The base OS is a Windows client OS. Microsoft's VDA terms
                      require dedicated infrastructure, so dedicated is the
                      right default -- but whether a given customer's agreement
                      demands it is a fact about their license that this code
                      cannot read, so it is a default and a warning, never a
                      refusal.
  byol_on_server_os   PlatformDetails says "Windows BYOL" while the chosen base
                      OS is a server OS. Worth a look, but legitimate: a
                      Windows Server BYOL image can run shared tenancy under
                      License Mobility. BYOL does NOT imply dedicated -- EC2
                      also reports "Red Hat BYOL Linux", which constrains
                      nothing.
  license_included_on_client_os
                      The reverse, and the more likely mistake: a
                      license-included image registered under a client base OS.
  needs_uefi_tpm      The image requires UEFI and a TPM, so part of the
                      instance catalog cannot run it. Informational here; the
                      launch picker greys the specific types.

Only the Windows CLIENT OS case is strong enough to drive a default, because it
is the one case where the requirement is unambiguous on EC2.
"""

import logging
import re

from utils.aws.ami_firmware import NO_FIRMWARE_CONSTRAINT, ami_firmware_requirements
from utils.aws.ec2_helper import describe_images
from utils.aws.ssm_helper import get_ami_id_from_alias
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from helpers.launch_tenancy import is_windows_client_base_os
from helpers.vdi_root_volume import ami_root_snapshot_size

logger = logging.getLogger("soca_logger")

ADVISORY_TENANCY_CLIENT_OS = "tenancy_client_os"
ADVISORY_BYOL_ON_SERVER_OS = "byol_on_server_os"
ADVISORY_LICENSE_INCLUDED_ON_CLIENT_OS = "license_included_on_client_os"
ADVISORY_NEEDS_UEFI_TPM = "needs_uefi_tpm"

# PlatformDetails value EC2 uses for a bring-your-own-license Windows image.
# The paired UsageOperation is RunInstances:0800 -- the same row of the AMI
# billing table, so reading either one tells you nothing the other does not.
PLATFORM_DETAILS_WINDOWS_BYOL = "Windows BYOL"

# The only alias shape the create path accepts (api/v1/dcv/software_stacks.py),
# so stage 1 accepts exactly the same set and no more.
SSM_ALIAS_PREFIX = "/aws/service/"

_SEP = r"[\s_-]*"
_START = r"(?<![a-z])"
_END = r"(?![0-9])"


def _os_pattern(alternatives: tuple):
    return re.compile("|".join(alternatives), re.IGNORECASE)


WINDOWS_BASE_OS_PATTERNS = (
    ("windows2019", _os_pattern(alternatives=(rf"windows{_SEP}server{_SEP}2019{_END}",))),
    ("windows2022", _os_pattern(alternatives=(rf"windows{_SEP}server{_SEP}2022{_END}",))),
    ("windows2025", _os_pattern(alternatives=(rf"windows{_SEP}server{_SEP}2025{_END}",))),
    ("windows2028", _os_pattern(alternatives=(rf"windows{_SEP}server{_SEP}2028{_END}",))),
    ("windows11", _os_pattern(alternatives=(rf"{_START}win(dows)?{_SEP}11{_END}",))),
)

LINUX_BASE_OS_PATTERNS = (
    ("amazonlinux2023", _os_pattern(alternatives=(rf"amazon{_SEP}linux{_SEP}2023{_END}", rf"{_START}al2023{_END}",))),
    ("amazonlinux2027", _os_pattern(alternatives=(rf"amazon{_SEP}linux{_SEP}2027{_END}", rf"{_START}al2027{_END}",))),
    ("amazonlinux2", _os_pattern(alternatives=(rf"amazon{_SEP}linux{_SEP}2{_END}", rf"{_START}amzn2-",))),
    ("rhel10", _os_pattern(alternatives=(rf"{_START}rhel{_SEP}10{_END}", rf"red{_SEP}hat{_SEP}enterprise{_SEP}linux{_SEP}10{_END}",))),
    ("rhel9", _os_pattern(alternatives=(rf"{_START}rhel{_SEP}9{_END}", rf"red{_SEP}hat{_SEP}enterprise{_SEP}linux{_SEP}9{_END}",))),
    ("rhel8", _os_pattern(alternatives=(rf"{_START}rhel{_SEP}8{_END}", rf"red{_SEP}hat{_SEP}enterprise{_SEP}linux{_SEP}8{_END}",))),
    ("rocky10", _os_pattern(alternatives=(rf"{_START}rocky{_SEP}(linux{_SEP})?10{_END}",))),
    ("rocky9", _os_pattern(alternatives=(rf"{_START}rocky{_SEP}(linux{_SEP})?9{_END}",))),
    ("rocky8", _os_pattern(alternatives=(rf"{_START}rocky{_SEP}(linux{_SEP})?8{_END}",))),
    ("ubuntu2604", _os_pattern(alternatives=(rf"{_START}ubuntu.*?(?<![0-9.])26\.04{_END}",))),
    ("ubuntu2404", _os_pattern(alternatives=(rf"{_START}ubuntu.*?(?<![0-9.])24\.04{_END}",))),
    ("ubuntu2204", _os_pattern(alternatives=(rf"{_START}ubuntu.*?(?<![0-9.])22\.04{_END}",))),
)


def _suggest_base_os(name: str, description: str, is_windows: bool):
    """The base OS an AMI's name or description names, or None."""
    _patterns = WINDOWS_BASE_OS_PATTERNS if is_windows else LINUX_BASE_OS_PATTERNS
    for _text in (name or "", description or ""):
        for _base_os, _pattern in _patterns:
            if _pattern.search(_text):
                return _base_os
    return None


def resolve_ami_reference(ami_reference: str) -> SocaResponse:
    """SocaResponse(message={"ami_id", "ami_alias"}): an ami- id for a reference.

    ami_alias is None unless an SSM alias was supplied. Mirrors what the create
    path does, so stage 1 describes exactly the image stage 2 will register.

    An unsuccessful response names WHICH step failed -- nothing supplied, the
    alias not reading back from SSM, or an alias holding something that is not
    an AMI id -- because the administrator fixes a different thing in each
    case. The caller holding the request context renders the wording.
    """
    _ref = (ami_reference or "").strip()
    if not _ref:
        return SocaResponse(success=False, message="No AMI id or SSM alias supplied")

    if _ref.startswith("ami-"):
        return SocaResponse(success=True, message={"ami_id": _ref, "ami_alias": None})

    # Anything else went straight to SSM, so a mistyped id such as "aml-0123"
    # came back as a parameter-store failure and sent the administrator
    # looking for a parameter they never meant to reference.
    if not _ref.startswith(SSM_ALIAS_PREFIX):
        return SocaResponse(
            success=False,
            message=(
                f"{_ref!r} is neither an AMI id (ami-...) nor an SSM alias "
                f"({SSM_ALIAS_PREFIX}...)"
            ),
        )

    _resolved = get_ami_id_from_alias(alias_name=_ref)
    if _resolved.get("success") is not True:
        return SocaResponse(
            success=False,
            message=f"Unable to read {_ref!r} from SSM: {_resolved.get('message')}",
        )

    _id_cast = SocaCastEngine(data=_resolved.get("message")).cast_as(
        expected_type=str
    )
    _id = _id_cast.message if _id_cast.success else ""
    if not _id.startswith("ami-"):
        # get_ami_id_from_alias already rejects a non-AMI value, so this guards
        # the module boundary rather than a path reachable today.
        return SocaResponse(
            success=False,
            message=f"SSM alias {_ref!r} holds {_id!r}, which is not an AMI id",
        )

    return SocaResponse(success=True, message={"ami_id": _id, "ami_alias": _ref})


def _as_text(value) -> str:
    """A failure message as text, converted through SocaCastEngine.

    Both failure branches below need the same conversion, so they share one
    helper rather than each calling a bare str(): fixing one site and not its
    sibling is how these two drifted apart in the first place.
    """
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return _cast.get("message") if _cast.get("success") is True else ""


def describe_ami_for_registration(
    ami_reference: str, base_os: str = None
) -> SocaResponse:
    """SocaResponse(message=<facts dict>): facts and advisory codes for one AMI.

    base_os is optional: pass the value currently selected in the form to get
    the advisories that depend on the pairing. Without it, only the facts and
    the AMI-only advisories come back.

    describe_images is already Valkey-cached for an hour and only caches an
    available image, so repeated lookups of the same AMI cost nothing and a
    deregistered image is not served from cache.
    """
    _resolved = resolve_ami_reference(ami_reference=ami_reference)
    if _resolved.get("success") is not True:
        return SocaResponse(
            success=False, message=_as_text(value=_resolved.get("message"))
        )

    _reference = _resolved.get("message")
    _ami_id = _reference["ami_id"]
    _alias = _reference["ami_alias"]

    _resp = describe_images(image_ids=[_ami_id])
    if _resp.get("success") is not True:
        return SocaResponse(
            success=False, message=_as_text(value=_resp.get("message"))
        )

    _images = (_resp.get("message") or {}).get("Images", [])
    if not _images:
        return SocaResponse(
            success=False,
            message=f"{_ami_id} not found, not available, or not visible to this account",
        )

    _img = _images[0]
    _firmware = ami_firmware_requirements(image=_img).get(
        "message", default_if_false=NO_FIRMWARE_CONSTRAINT
    )
    _platform_details = _img.get("PlatformDetails") or ""
    _is_byol = _platform_details == PLATFORM_DETAILS_WINDOWS_BYOL
    _is_windows = bool(_img.get("Platform"))

    _root_size = ami_root_snapshot_size(image=_img).get("message")

    _facts = {
        "ami_id": _ami_id,
        "ami_alias": _alias,
        "name": _img.get("Name") or "",
        "description": _img.get("Description") or "",
        "owner_id": _img.get("OwnerId") or "",
        "creation_date": _img.get("CreationDate") or "",
        "architecture": _img.get("Architecture") or "",
        "platform_details": _platform_details,
        "usage_operation": _img.get("UsageOperation") or "",
        "is_byol": _is_byol,
        "is_windows": _is_windows,
        "os_family": "windows" if _is_windows else "linux",
        "suggested_base_os": _suggest_base_os(
            name=_img.get("Name"),
            description=_img.get("Description"),
            is_windows=_is_windows,
        ),
        "boot_mode": _firmware["boot_mode"],
        "tpm_support": _firmware["tpm_support"],
        "root_snapshot_size_gb": _root_size,
        "advisories": [],
        "suggested_tenancy": None,
    }

    _base_os = (base_os or "").strip().lower()
    _is_client_os = is_windows_client_base_os(base_os=base_os)

    if _is_client_os:
        _facts["advisories"].append(ADVISORY_TENANCY_CLIENT_OS)
        _facts["suggested_tenancy"] = "dedicated"
    if _is_byol and _base_os and not _is_client_os:
        _facts["advisories"].append(ADVISORY_BYOL_ON_SERVER_OS)
    if _is_client_os and _is_windows and not _is_byol:
        _facts["advisories"].append(ADVISORY_LICENSE_INCLUDED_ON_CLIENT_OS)
    if _firmware["boot_mode"] == "uefi" or _firmware["tpm_support"]:
        _facts["advisories"].append(ADVISORY_NEEDS_UEFI_TPM)

    logger.info(
        f"AMI discovery for {_ami_id}: arch={_facts['architecture']} "
        f"platform_details={_platform_details!r} boot_mode={_facts['boot_mode']} "
        f"tpm={_facts['tpm_support']} advisories={_facts['advisories']}"
    )
    return SocaResponse(success=True, message=_facts)
