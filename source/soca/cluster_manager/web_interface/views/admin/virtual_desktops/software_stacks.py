######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################

import logging
import config
from flask import render_template, Blueprint, request, redirect, session, flash, jsonify
from flask_babel import gettext as _
from decorators import login_required, admin_only
from sqlalchemy import or_

from models import SoftwareStacks, SoftwareStackVersion, VdiSavedImages
from utils.http_client import SocaHttpClient
from helpers.vdi_root_volume import root_size_defaults
from helpers.ami_discovery import (
    ADVISORY_BYOL_ON_SERVER_OS,
    ADVISORY_LICENSE_INCLUDED_ON_CLIENT_OS,
    ADVISORY_NEEDS_UEFI_TPM,
    ADVISORY_TENANCY_CLIENT_OS,
    describe_ami_for_registration,
)
from utils.aws.boto3_wrapper import get_boto_session_region
from utils.aws.ec2_helper import search_images

logger = logging.getLogger("soca_logger")
admin_virtual_desktops_software_stacks = Blueprint(
    "software_stacks", __name__, template_folder="templates"
)


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/instance_types", methods=["GET"]
)
@login_required
@admin_only
def instance_types_search():
    """Session-authed instance-type typeahead for the pool-config form
    (browser fetch). Returns matches + spec hints from the Valkey-cached
    catalog. Header-authed callers can use the /api Resource instead."""
    from api.v1.dcv.instance_type_search import search_instance_types

    _results = search_instance_types(
        request.args.get("q") or "",
        request.args.get("limit") or 25,
        request.args.get("arch") or None,
    )
    return jsonify({"success": True, "message": _results})


# Advisory wording for the stage-1 lookup. The codes come from
# helpers/ami_discovery.py, which stays prose-free so one answer can serve the
# page, the API and a CLI; the text lives here because this is the layer with a
# request context to translate in.
def _advisory_text(code: str, facts: dict) -> dict:
    if code == ADVISORY_TENANCY_CLIENT_OS:
        return {
            "code": code,
            "level": "warning",
            "text": _(
                "A Windows client OS is normally licensed per user through a VDA "
                "subscription, and Microsoft's terms for that route require "
                "dedicated infrastructure. Tenancy has been set to Dedicated. "
                "Change it only if your own license agreement permits shared "
                "tenancy."
            ),
        }
    if code == ADVISORY_BYOL_ON_SERVER_OS:
        return {
            "code": code,
            "level": "info",
            "text": _(
                "This image is billed as bring-your-own-license (PlatformDetails "
                "%(platform)s). That is legitimate on a server OS and does not by "
                "itself require dedicated tenancy, but check it matches how you "
                "intend to license it."
            )
            % {"platform": facts.get("platform_details") or "Windows BYOL"},
        }
    if code == ADVISORY_LICENSE_INCLUDED_ON_CLIENT_OS:
        return {
            "code": code,
            "level": "warning",
            "text": _(
                "This image is NOT bring-your-own-license (PlatformDetails "
                "%(platform)s) but you selected a Windows client base OS. A "
                "license-included client image is unusual -- check you picked the "
                "right AMI."
            )
            % {"platform": facts.get("platform_details") or "unknown"},
        }
    if code == ADVISORY_NEEDS_UEFI_TPM:
        return {
            "code": code,
            "level": "info",
            "text": _(
                "This image requires BootMode=%(boot)s and TpmSupport=%(tpm)s. "
                "Instance types that cannot provide both are shown grayed out on "
                "the launch form, with the reason."
            )
            % {
                "boot": facts.get("boot_mode") or "-",
                "tpm": facts.get("tpm_support") or "none",
            },
        }
    return {"code": code, "level": "info", "text": code}


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/ami_describe", methods=["GET"]
)
@login_required
@admin_only
def ami_describe():
    """Stage 1: read an AMI and return the facts stage 2 should not ask for.

    Session-authed so the registration page can call it from the browser with
    no API token, matching instance_types_search above.
    """
    _ref = request.args.get("ami_id") or ""
    if not _ref.strip():
        return jsonify({"success": False, "message": _("No AMI id supplied")})

    _result = describe_ami_for_registration(
        ami_reference=_ref, base_os=request.args.get("base_os") or None
    )
    if _result.get("success") is not True:
        return jsonify({"success": False, "message": _result.get("message")})

    _facts = _result.get("message")
    _facts["advisory_details"] = [
        _advisory_text(code=_c, facts=_facts) for _c in _facts.get("advisories", [])
    ]
    return jsonify({"success": True, "message": _facts})


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/ami_search", methods=["GET"]
)
@login_required
@admin_only
def ami_search():
    """Stage 1 browse: AMIs this account owns, newest first.

    Owned images only, by design -- see utils/aws/ec2_helper.search_images for
    why the wider "shared with me" scope is not browsable. Shared and
    Marketplace images are registered by ID through ami_describe instead.

    Each row carries what an admin actually decides on: whether EDH already
    knows this image, what OS and architecture it is, how big its root volume
    is and whether it has more than one, and whether its firmware requirements
    will restrict the instance catalog. A bare id and a date told them none of
    that.
    """
    _include_backup = (request.args.get("include_backup") or "").lower() in (
        "1",
        "true",
        "yes",
    )
    _resp = search_images(
        name_contains=request.args.get("q") or "",
        limit=request.args.get("limit") or 50,
        platform=request.args.get("platform") or None,
        include_backup_images=_include_backup,
    )
    if _resp.get("success") is not True:
        return jsonify({"success": False, "message": str(_resp.get("message"))})

    # What EDH already knows about these images. Three different kinds of
    # "known", because they mean different things to an admin: a registered
    # stack is already usable and re-registering it is probably a mistake, a
    # golden image version is a published lineage, and a saved desktop is a
    # user capture that may not be meant as a shared stack.
    _payload = _resp.get("message") or {}

    # Scoped to the AMIs this page actually returned, and projected to the id
    # columns, so the cost follows the page rather than the table. The earlier
    # form hydrated three whole tables of ORM objects per browse request, and
    # vdi_saved_images grows with every saved or recycled desktop, so that read
    # had no upper bound over a cluster's life.
    _page_ami_ids = [
        _img.get("ImageId") for _img in _payload.get("returned", []) if _img.get("ImageId")
    ]

    _registered = {}
    _golden = set()
    _saved = set()
    if _page_ami_ids:
        try:
            for _ami_id, _stack_name in (
                SoftwareStacks.query.with_entities(
                    SoftwareStacks.ami_id, SoftwareStacks.stack_name
                )
                .filter(
                    SoftwareStacks.is_active.is_(True),
                    SoftwareStacks.ami_id.in_(_page_ami_ids),
                )
                .all()
            ):
                if _ami_id:
                    _registered[_ami_id] = _stack_name
            for _row in (
                SoftwareStackVersion.query.with_entities(
                    SoftwareStackVersion.ami_id,
                    SoftwareStackVersion.owned_ami_id,
                    SoftwareStackVersion.source_ami_id,
                )
                .filter(
                    or_(
                        SoftwareStackVersion.ami_id.in_(_page_ami_ids),
                        SoftwareStackVersion.owned_ami_id.in_(_page_ami_ids),
                        SoftwareStackVersion.source_ami_id.in_(_page_ami_ids),
                    )
                )
                .all()
            ):
                _golden.update(_a for _a in _row if _a)
            for (_image_id,) in (
                VdiSavedImages.query.with_entities(VdiSavedImages.image_id)
                .filter(VdiSavedImages.image_id.in_(_page_ami_ids))
                .all()
            ):
                if _image_id:
                    _saved.add(_image_id)
        except Exception as _e:
            # A browse that cannot annotate is still a usable browse. Never
            # fail the listing because the local bookkeeping read went wrong.
            logger.warning("ami_search: unable to annotate known images: %s", _e)
    _rows = []
    for _img in _payload.get("returned", []):
        _ami = _img.get("ImageId")
        _bdm = _img.get("BlockDeviceMappings") or []
        _ebs = [_d for _d in _bdm if _d.get("Ebs")]
        _root_name = _img.get("RootDeviceName")
        _root_gb = None
        for _d in _ebs:
            if _d.get("DeviceName") == _root_name:
                _root_gb = (_d.get("Ebs") or {}).get("VolumeSize")
                break
        if _root_gb is None and _ebs:
            _root_gb = (_ebs[0].get("Ebs") or {}).get("VolumeSize")

        _known = None
        if _ami in _registered:
            _known = "registered"
        elif _ami in _golden:
            _known = "golden"
        elif _ami in _saved:
            _known = "saved"

        _rows.append(
            {
                "ami_id": _ami,
                "name": _img.get("Name") or "",
                "description": _img.get("Description") or "",
                "creation_date": _img.get("CreationDate") or "",
                "architecture": _img.get("Architecture") or "",
                "platform_details": _img.get("PlatformDetails") or "",
                "usage_operation": _img.get("UsageOperation") or "",
                "is_byol": (_img.get("PlatformDetails") or "") == "Windows BYOL",
                "os_family": "windows" if _img.get("Platform") else "linux",
                "boot_mode": _img.get("BootMode") or None,
                "tpm_support": _img.get("TpmSupport") or None,
                "root_gb": _root_gb,
                "volume_count": len(_ebs),
                "deprecation_time": _img.get("DeprecationTime") or "",
                "is_backup": (_img.get("Name") or "").startswith("AwsBackup_"),
                "known": _known,
                "known_label": _registered.get(_ami) or "",
            }
        )
    return jsonify(
        {
            "success": True,
            "message": {
                "total_owned": _payload.get("total_owned", 0),
                "backup_images": _payload.get("backup_images", 0),
                "backup_excluded": _payload.get("backup_excluded", 0),
                "total_matched": _payload.get("total_matched", 0),
                "truncated": _payload.get("truncated", False),
                "returned": _rows,
            },
        }
    )


def get_root_defaults():
    """Per-OS cluster default and minimum root sizes, shown on the stack forms."""
    _root_size_defaults = root_size_defaults()
    if _root_size_defaults.get("success") is True:
        return _root_size_defaults.get("message")
    logger.warning(f"Unable to read VDI root volume defaults: {_root_size_defaults.message}")
    return {"linux": None, "windows": None, "min_linux": None, "min_windows": None}


def get_region():
    """The cluster's region, shown on the stack forms.

    Read through the boto3 wrapper rather than by building a session here. A
    direct boto3 import outside utils/aws/boto3_wrapper.py skips the wrapper's
    error handling, and the local name also shadowed the Flask `session` this
    module imports, so a reader of this function saw two different `session`
    objects with the same name.

    Returns the region string, or None when it cannot be read, which is what
    the previous implementation returned when boto3 had no region configured.
    """
    _region = get_boto_session_region()
    if _region.get("success") is True:
        return _region.get("message")
    logger.warning(
        f"Unable to read the AWS region for the software stack forms: "
        f"{_region.get('message')}"
    )
    return None


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks", methods=["GET"]
)
@login_required
@admin_only
def index():
    logger.info(f"List all DCV images registered to EDH")
    _list_software_stacks = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/software_stacks",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).get()

    _list_profiles = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/profiles",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).get()

    _list_hardware_profiles = SocaHttpClient(
        endpoint="/api/dcv/hardware_profiles",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).get()
    _hardware_profiles = (
        _list_hardware_profiles.get("message")
        if _list_hardware_profiles.get("success") is True
        else []
    )

    # One-shot: the values from a submission the server rejected, so the form
    # can be re-rendered with them instead of empty. Popped on read so a later
    # plain visit to the page starts clean.
    _resubmit = session.pop("software_stack_form", {})

    if _list_software_stacks.get("success") is True:
        return render_template(
            "admin/virtual_desktops/software_stacks.html",
            profiles=_list_profiles.get("message"),
            hardware_profiles=_hardware_profiles,
            supported_base_os=config.Config.DCV_BASE_OS.keys(),
            software_stacks=_list_software_stacks.get("message"),
            region_name=get_region(),
            root_defaults=get_root_defaults(),
            resubmit=_resubmit,
        )
    else:
        flash(_(
            f"Unable to list EDH Software Stacks because of {_list_software_stacks.get('message')}"),
            "error",
        )
        return render_template(
            "admin/virtual_desktops/software_stacks.html",
            user=session["user"],
            profiles={},
            hardware_profiles=[],
            # The template iterates this, so omitting it made the error page
            # raise instead of showing the flash message above.
            supported_base_os=config.Config.DCV_BASE_OS.keys(),
            software_stacks={},
            region_name=get_region(),
            root_defaults=get_root_defaults(),
            resubmit=_resubmit,
        )


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks/create", methods=["POST"]
)
@login_required
@admin_only
def software_stack_create():
    logger.info(
        f"Received following parameters {request.form} to create software stack image"
    )
    _form_data = request.form.to_dict()
    _thumbnail = request.files.get("thumbnail")
    _files = (
        {"thumbnail": (_thumbnail.filename, _thumbnail.stream, _thumbnail.mimetype)}
        if _thumbnail
        else None
    )
    _create_software_stack = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/software_stacks",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).post(data=request.form.to_dict(), files=_files)

    if _create_software_stack.get("success") is True:
        session.pop("software_stack_form", None)
        flash(_(
            f"Your software stack {_create_software_stack.get('message')} has been registered successfully. Add it to at least one of your EDH project before being able to use it."),
            "success",
        )
    else:
        # Keep what the admin typed so a rejection costs one correction rather
        # than the whole form. The handler redirects to a fresh GET, and nothing
        # in the markup echoed a prior submission, so every one of the ten
        # fields was lost on any server-side error -- a bad AMI id, an AMI in
        # another account, a duplicate stack name, a root size below the
        # snapshot. The thumbnail is deliberately NOT stashed: a browser will
        # not let the server repopulate a file input, so it has to be re-picked
        # regardless, and holding image bytes in the session would be waste.
        _resubmit = {
            _k: _v for _k, _v in _form_data.items() if _k not in ("csrf_token",)
        }
        session["software_stack_form"] = _resubmit
        flash(_(
            f"Unable to register your image because of {_create_software_stack.get('message')}"),
            "error",
        )

    return redirect("/admin/virtual_desktops/software_stacks")


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks/delete", methods=["POST"]
)
@login_required
@admin_only
def software_stack_delete():
    logger.info(
        f"Received following parameters {request.form} to create software stack image"
    )
    logger.info(f"Received following parameters {request.form} to delete DCV image")

    _delete_software_stack = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/software_stacks",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).delete(data=request.form.to_dict())

    if _delete_software_stack.get("success") is True:
        flash(_(
            f"Your software stack has been removed  successfully"),
            "success",
        )
    else:
        flash(_(
            f"Unable to remove your software stack because of {_delete_software_stack.get('message')}"),
            "error",
        )

    return redirect("/admin/virtual_desktops/software_stacks")


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks/edit", methods=["POST", "GET"]
)
@login_required
@admin_only
def software_stack_edit():
    if request.method == "GET":
        return redirect("/admin/virtual_desktops/software_stacks")

    logger.info(
        f"Received following parameters {request.form} to edit software stack image"
    )
    _software_stack_to_modify = request.form.get("software_stack_id", None)
    if _software_stack_to_modify is None:
        flash(_("Missing software_stack_id"), "error")
        return redirect("/admin/virtual_desktops/software_stacks")

    _get_software_stack_info = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/software_stacks",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).get(params={"software_stack_id": request.form.get("software_stack_id")})

    _list_profiles = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/profiles",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).get()

    if _get_software_stack_info.get("success") is True:
        _pool_config = SocaHttpClient(
            endpoint=f"/api/dcv/virtual_desktops/software_stacks/{_software_stack_to_modify}/pool",
            headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
        ).get()
        _list_hardware_profiles = SocaHttpClient(
            endpoint="/api/dcv/hardware_profiles",
            headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
        ).get()
        return render_template(
            "admin/virtual_desktops/software_stacks_edit.html",
            profiles=_list_profiles.get("message"),
            hardware_profiles=(
                _list_hardware_profiles.get("message")
                if _list_hardware_profiles.get("success") is True
                else []
            ),
            supported_base_os=config.Config.DCV_BASE_OS.keys(),
            software_stack_info=_get_software_stack_info.get("message").get(
                _software_stack_to_modify
            ),
            pool_config=(
                _pool_config.get("message")
                if _pool_config.get("success") is True
                else None
            ),
            region_name=get_region(),
            root_defaults=get_root_defaults(),
        )
    else:
        flash(_(
            f"Unable to list EDH Software Stacks because of {_get_software_stack_info.get('message')}"),
            "error",
        )
        return redirect("/admin/virtual_desktops/software_stacks")


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks/edit/update", methods=["POST"]
)
@login_required
@admin_only
def software_stack_update():
    logger.info(
        f"Received following parameters {request.form} to edit software stack image"
    )
    _thumbnail = request.files.get("thumbnail", None)
    _files = (
        {"thumbnail": (_thumbnail.filename, _thumbnail.stream, _thumbnail.mimetype)}
        if _thumbnail
        else None
    )
    _software_stack_to_modify = request.form.get("software_stack_id", None)
    if _software_stack_to_modify is None:
        flash(_("Missing software_stack_id"), "error")
        return redirect("/admin/virtual_desktops/software_stacks")

    _modify_software_stack = SocaHttpClient(
        endpoint="/api/dcv/virtual_desktops/software_stacks",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).put(data=request.form.to_dict(), files=_files)

    if _modify_software_stack.get("success") is True:
        flash(_(
            f"Your Software Stack has been updated successfully"),
            "success",
        )
    else:
        flash(_(
            f"{_modify_software_stack.get('message')}"),
            "error",
        )
    return redirect("/admin/virtual_desktops/software_stacks")


@admin_virtual_desktops_software_stacks.route(
    "/admin/virtual_desktops/software_stacks/edit/pool", methods=["POST"]
)
@login_required
@admin_only
def software_stack_pool_update():
    """Save the VDI pool config for a software stack. Thin proxy: forwards the
    `pool_config` JSON form field to the pool admin API (PUT), which owns the
    shared validation + persistence. WebUI never validates/persists itself."""
    _stack_id = request.form.get("software_stack_id", None)
    if _stack_id is None:
        flash(_("Missing software_stack_id"), "error")
        return redirect("/admin/virtual_desktops/software_stacks")

    _resp = SocaHttpClient(
        endpoint=f"/api/dcv/virtual_desktops/software_stacks/{_stack_id}/pool",
        headers={"X-EDH-USER": session["user"], "X-EDH-TOKEN": session["api_key"]},
    ).put(data={"pool_config": request.form.get("pool_config", "")})

    if _resp.get("success") is True:
        flash(_("Pool configuration saved (pending apply)."), "success")
    else:
        flash(_(f"{_resp.get('message')}"), "error")
    return redirect("/admin/virtual_desktops/software_stacks")
