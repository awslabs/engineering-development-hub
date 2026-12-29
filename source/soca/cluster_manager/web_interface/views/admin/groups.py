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
from urllib.parse import quote
import config
from flask import render_template, Blueprint, request, redirect, session, flash
from flask_babel import gettext as _
from utils.http_client import SocaHttpClient
from utils.validators import Validators
from decorators import login_required, admin_only, feature_flag, directory_writable, directory_is_externally_owned

logger = logging.getLogger("soca_logger")
admin_groups = Blueprint("admin_groups", __name__, template_folder="templates")


def _group_api() -> SocaHttpClient:
    """Client for /api/ldap/group acting as the signed-in admin, so the API runs
    its own authorization against them rather than the cluster root key."""
    return SocaHttpClient(
        endpoint="/api/ldap/group",
        headers={"X-EDH-TOKEN": session["api_key"], "X-EDH-USER": session["user"]},
    )


@admin_groups.route("/admin/groups", methods=["GET"])
@login_required
@admin_only
@feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="view")
def index():
    # Create / Delete / Check / Manage pickers use on-demand bounded
    # typeaheads against /api/ldap/users?q= and /api/ldap/groups?q=, so this
    # view no longer fetches the full user/group lists (which at scale shipped
    # thousands of <option> nodes per page).
    _checked_group = request.args.get("checked_group")
    _group_dn = None
    _members = None

    if Validators.is_string_not_empty(value=_checked_group):
        _group = _group_api().get(params={"group": _checked_group})
        if _group.get("success") is not True:
            flash(
                _(
                    "Could not read membership of %(group)s: %(reason)s",
                    group=_checked_group,
                    reason=_group.get("message"),
                ),
                "error",
            )
            _checked_group = None
        else:
            _payload = _group.get("message")
            _group_dn = _payload.get("group_dn")
            _members = _payload.get("member_details") or []

    return render_template(
        "admin/groups.html",
        page="admin_groups",
        directory=config.Config.DIRECTORY_AUTH_PROVIDER,
        directory_read_only=directory_is_externally_owned(),
        active_tab="check" if _checked_group else "create",
        checked_group=_checked_group,
        checked_group_dn=_group_dn,
        group_members=_members,
    )


@admin_groups.route("/admin/create_group", methods=["POST"])
@login_required
@admin_only
@feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="view")
@directory_writable(mode="view")
def create_group():
    _group_name = request.form.get("group_name")
    _members = request.form.getlist("members")
    _create = _group_api().post(
        data={"group": _group_name, "members": ",".join(_members)}
    )

    if _create.get("success") is not True:
        flash(
            _(
                "Could not create group %(group)s: %(reason)s",
                group=_group_name,
                reason=_create.get("message"),
            ),
            "error",
        )
    else:
        flash(_("Group %(group)s created", group=_group_name), "success")

    return redirect("/admin/groups")


@admin_groups.route("/admin/delete_group", methods=["POST"])
@login_required
@admin_only
@feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="view")
@directory_writable(mode="view")
def delete_group():
    _group = request.form.get("group_to_delete")
    # A user's own group owns their home directory and their primary GID.
    _own_group = f"{session['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
    if _group in [session["user"], _own_group]:
        flash(_("You cannot delete your own group."), "error")
        return redirect("/admin/groups")

    _delete = _group_api().delete(data={"group": _group})

    if _delete.get("success") is not True:
        flash(
            _(
                "Could not delete group %(group)s: %(reason)s",
                group=_group,
                reason=_delete.get("message"),
            ),
            "error",
        )
    else:
        flash(_("Group %(group)s deleted", group=_group), "success")

    return redirect("/admin/groups")


@admin_groups.route("/admin/check_group", methods=["POST"])
@login_required
@admin_only
@feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="view")
def check_group():
    # Membership is a result set, not a notification, so the lookup lands on a
    # GET the admin can refresh and bookmark and index() renders it as a table.
    _group = request.form.get("group") or ""
    return redirect(f"/admin/groups?checked_group={quote(_group)}")


@admin_groups.route("/admin/manage_group", methods=["POST"])
@login_required
@admin_only
@feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="view")
@directory_writable(mode="view")
def manage_group():
    _group = request.form.get("group")
    _user = request.form.get("user")
    _action = request.form.get("action")
    _update = _group_api().put(
        data={"group": _group, "user": _user, "action": _action}
    )

    if _update.get("success") is not True:
        flash(
            _(
                "Could not update %(group)s: %(reason)s",
                group=_group,
                reason=_update.get("message"),
            ),
            "error",
        )
    elif _action == "remove":
        flash(_("%(user)s removed from %(group)s", user=_user, group=_group), "success")
    else:
        flash(_("%(user)s added to %(group)s", user=_user, group=_group), "success")

    # Returning to the membership table keeps the admin on the result they were
    # working from instead of resetting the page.
    if request.form.get("return_to") == "check":
        return redirect(f"/admin/groups?checked_group={quote(_group or '')}")

    return redirect("/admin/groups")
