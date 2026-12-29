# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Golden Image Lock -- a nominated saved desktop leaves its owner's control.

A saved desktop's AMI becomes the shared stack's AMI the moment it is published,
and the lineage copy is what gives the stack an image the platform owns. Between
nomination and that copy the stack depends on a user-owned, single-use AMI, so
every owner mutation that can destroy it (resume -> consume_on_success, recycle
-> reap_recycled_images) is refused for that window.

The lock is DERIVED, never stored: no column, nothing to keep in step.

  * GoldenImageNomination.status in pending | approved | publishing
  * SoftwareStackVersion.source_ami_id == the saved image's AMI, while that
    version has not reached an EDH-owned copy (lineage_status 'owned' with an
    owned_ami_id other than the saved image's). Covers the direct publish path,
    which writes no nomination row, and superseded versions a rollback can
    reactivate.

A failed publish holds no lock: the stack was never repointed. The nomination
reverts to 'approved', which locks on the first clause until an admin retries or
rejects it.
"""

import logging

from models import GoldenImageNomination, SoftwareStackVersion, VdiSavedImages
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Nomination states that still expect the saved image's AMI to exist.
_NOMINATION_LOCK_STATUSES = ("pending", "approved", "publishing")

_NOMINATION_STATUS_LABEL = {
    "pending": "nominated",
    "approved": "approved",
    "publishing": "publishing",
}

_LINEAGE_STATUS_LABEL = {
    "copying": "copying",
    "copy_failed": "copy_failed",
}

_STATUS_TEXT = {
    "nominated": "Nominated as a golden image; awaiting admin review.",
    "approved": "Approved as a golden image; awaiting publish.",
    "publishing": "Publishing as a golden image.",
    "copying": "Published; copying the image to cluster ownership.",
    "copy_failed": "Published; image copy failed. Admin action required.",
}

_DEFAULT_STATUS = "publishing"


def status_text(status: str) -> str:
    """One terse line for a lock status, for the Saved Desktops card."""
    return _STATUS_TEXT.get(status, _STATUS_TEXT[_DEFAULT_STATUS])


def _version_holds(version, image_id: str) -> bool:
    """True while this published version still depends on image_id."""
    if version.sysprep_status == "failed":
        return False
    _owned = version.owned_ami_id
    if version.lineage_status == "owned" and _owned and _owned != image_id:
        return False
    return True


def golden_lock_states(saved_images: list) -> SocaResponse:
    """Lock state for a batch of VdiSavedImages rows.

    message is {saved_image_id: {"locked": bool, "status": str}}, one entry per
    row given. Two queries regardless of batch size.
    """
    _states = {}
    if not Validators.is_list(value=saved_images):
        return SocaResponse(success=True, message=_states)

    _by_id = {}
    for _row in saved_images:
        _rid = getattr(_row, "id", None)
        if _rid is None:
            continue
        _by_id[_rid] = getattr(_row, "image_id", None)
        _states[_rid] = {"locked": False, "status": ""}
    if not _by_id:
        return SocaResponse(success=True, message=_states)

    try:
        _nominations = (
            GoldenImageNomination.query.filter(
                GoldenImageNomination.saved_image_id.in_(list(_by_id.keys())),
                GoldenImageNomination.status.in_(_NOMINATION_LOCK_STATUSES),
            )
            .order_by(GoldenImageNomination.id.asc())
            .all()
        )
    except Exception as err:
        return SocaError.DB_ERROR(
            query="golden_image_nominations lock scan", helper=f"{err}"
        )

    for _nom in _nominations:
        _entry = _states.get(_nom.saved_image_id)
        if _entry is None:
            continue
        _entry["locked"] = True
        _entry["status"] = _NOMINATION_STATUS_LABEL.get(_nom.status, _DEFAULT_STATUS)

    _amis = [_ami for _ami in _by_id.values() if _ami]
    if not _amis:
        return SocaResponse(success=True, message=_states)

    try:
        _versions = SoftwareStackVersion.query.filter(
            SoftwareStackVersion.source_ami_id.in_(_amis)
        ).all()
    except Exception as err:
        return SocaError.DB_ERROR(
            query="software_stack_versions lock scan", helper=f"{err}"
        )

    _held = {}
    for _version in _versions:
        if not _version_holds(version=_version, image_id=_version.source_ami_id):
            continue
        _held.setdefault(
            _version.source_ami_id,
            _LINEAGE_STATUS_LABEL.get(_version.lineage_status, _DEFAULT_STATUS),
        )

    for _rid, _ami in _by_id.items():
        if _ami in _held:
            _states[_rid]["locked"] = True
            # A published version outranks the nomination row it came from.
            _states[_rid]["status"] = _held[_ami]

    return SocaResponse(success=True, message=_states)


def golden_lock_state(saved_image_id: int, row=None) -> SocaResponse:
    """Lock state for one saved image: {"locked": bool, "status": str}."""
    _row = row
    if _row is None:
        _row = VdiSavedImages.query.filter_by(id=saved_image_id).first()
    if _row is None:
        return SocaResponse(success=True, message={"locked": False, "status": ""})
    _states = golden_lock_states(saved_images=[_row])
    if _states.get("success") is False:
        return _states
    return SocaResponse(
        success=True,
        message=(_states.get("message") or {}).get(
            saved_image_id, {"locked": False, "status": ""}
        ),
    )


def ensure_golden_unlocked(saved_image_id: int, row=None) -> SocaResponse:
    """SocaResponse(success=True) when the owner may mutate this saved image,
    SocaError while a golden image nomination or publish holds it."""
    _state = golden_lock_state(saved_image_id=saved_image_id, row=row)
    if _state.get("success") is False:
        # A lock read that failed must not be read as unlocked.
        return SocaError.GENERIC_ERROR(
            helper="Golden image status unavailable; try again shortly."
        )
    _message = _state.get("message") or {}
    if _message.get("locked") is not True:
        return SocaResponse(success=True, message=saved_image_id)
    logger.info(
        "Saved image id=%s is golden-image locked (%s)",
        saved_image_id,
        _message.get("status"),
    )
    return SocaError.GENERIC_ERROR(
        helper=f"{status_text(status=_message.get('status'))} "
        f"It is unavailable until the cluster owns its image."
    )
