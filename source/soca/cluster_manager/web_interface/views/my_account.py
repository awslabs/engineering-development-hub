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
from flask import render_template, Blueprint, request, redirect, session, flash
from flask_babel import gettext as _
from requests import get, post, put
from decorators import login_required, feature_flag, validate_password
import string
import secrets
from utils.error import SocaError
from utils.identity_provider_client import SocaIdentityProviderClient
from utils.response import SocaResponse
from utils.config import SocaConfig
from utils.http_client import SocaHttpClient
from utils.token_service import (
    revoke_all_user_tokens,
    revoke_other_user_tokens,
    revoke_user_api_keys,
)

logger = logging.getLogger("soca_logger")
my_account = Blueprint("my_account", __name__, template_folder="templates")


def _password_login_session() -> bool:
    """Whether this session signed in with a directory password.

    A single sign-on session holds the provider's ID token and no password EDH
    can verify, so the current-password check applies to the password path
    only.
    """
    from oidc_auth import SESSION_ID_TOKEN

    return not session.get(SESSION_ID_TOKEN)


@my_account.route("/my_account", methods=["GET"])
@login_required
@feature_flag(flag_name="MY_ACCOUNT_MANAGEMENT", mode="view")
def index():
    group_name = f"{session['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
    _get_user_ldap_group = SocaHttpClient(
        endpoint="/api/ldap/group", headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY}
    ).get(params={"group": group_name})
    # Add-user picker uses /api/ldap/users?q= typeahead; no full fetch here.
    group_members = []

    if _get_user_ldap_group.get("success") is True:
        # member_details carries the account name. The raw members list holds
        # whatever the directory stores -- a DN on Active Directory -- which is
        # neither readable here nor accepted by /manage_group. The owner is
        # always in their own group, so drop them from the list they act on.
        for _member in _get_user_ldap_group.get("message").get("member_details") or []:
            if _member.get("username", "").lower() != session["user"].lower():
                group_members.append(_member)

    # Resolved user preferences for the generic Preferences panel (one control
    # per catalog pref). Best-effort: a store error yields an empty list and the
    # panel simply renders nothing. (The add-user picker uses the /api/ldap/users
    # ?q= typeahead from the ldap-paging change merged here -- no eager full-user
    # fetch -- so all_users stays empty.)
    _prefs_view = []
    try:
        from utils import user_pref_store as _user_prefs
        from utils import user_pref_catalog as _user_pref_catalog
        from utils.datamodels.soca_user_preferences import ResolvedPrefView

        _resolved_resp = _user_prefs.resolve_all(session["user"])
        _resolved = _resolved_resp.message if _resolved_resp.success else {}
        for _key in _user_pref_catalog._all_keys():
            _spec = _user_pref_catalog._spec(_key) or {}
            _meta = _resolved.get(_key, {})
            _prefs_view.append(
                ResolvedPrefView(
                    key=_key,
                    type=_spec.get("type"),
                    value=_meta.get("value"),
                    is_set=_meta.get("is_set", False),
                    source=_meta.get("source"),
                    allowed=_meta.get("allowed"),
                    min=_meta.get("min"),
                    max=_meta.get("max"),
                ).model_dump()
            )
    except Exception as _pref_err:
        logger.warning(f"user preferences panel resolve failed: {_pref_err}")
        _prefs_view = []

    return render_template(
        "my_account.html",
        group_members=group_members,
        user_preferences=_prefs_view,
        password_login_session=_password_login_session(),
    )


@my_account.route("/manage_group", methods=["POST"])
@login_required
@feature_flag(flag_name="MY_ACCOUNT_MANAGEMENT", mode="view")
def manage_group():
    group_name = f"{session['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
    user = request.form.get("user")
    action = request.form.get("action")
    _update_group = SocaHttpClient(
        endpoint="/api/ldap/group", headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY}
    ).put(data={"group": group_name, "user": user, "action": action})

    if _update_group.get("success") is not True:
        flash(
            _(
                "Could not update your group: %(reason)s",
                reason=_update_group.get("message"),
            ),
            "error",
        )
    elif action == "remove":
        flash(_("%(user)s removed from your group", user=user), "success")
    else:
        flash(_("%(user)s added to your group", user=user), "success")

    return redirect("/my_account")


@my_account.route("/reset_password", methods=["POST"])
@login_required
@feature_flag(flag_name="MY_ACCOUNT_MANAGEMENT", mode="view")
def reset_key():
    password = request.form.get("password", None)
    password_verif = request.form.get("password_verif", None)
    admin_reset = request.form.get("admin_reset", None)
    if admin_reset == "yes":
        # Admin can generate a temp password on behalf of the user.
        # This route is open to every user (self-service reset below), so the
        # admin branch must check sudo itself. session["sudoers"] is refreshed
        # from LDAP by @login_required on every request.
        if session.get("sudoers", False) is not True:
            flash(_("Sorry this page requires admin privileges."), "error")
            return redirect("/")
        user = request.form.get("user", None)
        if user is None:
            return redirect("/admin/users")
        elif user == session["user"]:
            flash(_(
                "You can not reset your own password using this tool. Please visit 'My Account' section for that"),
                "error",
            )
            return redirect("/admin/users")
        else:
            password = "".join(
                secrets.choice(
                    string.ascii_lowercase + string.ascii_uppercase + string.digits
                )
                for _i in range(25)
            )
            change_password = post(
                config.Config.FLASK_ENDPOINT + "/api/user/reset_password",
                headers={
                    "X-EDH-TOKEN": session["api_key"],
                    "X-EDH-USER": session["user"],
                },
                data={"user": user, "password": password},
                verify=False,
            )  # nosec
            if change_password.status_code == 200:
                # An admin resets a password to end someone else's access, so
                # every credential the account holds goes with it.
                _revoked_tokens = revoke_all_user_tokens(user=user)
                if _revoked_tokens.success is not True:
                    logger.error(
                        "Password reset for %s but its tokens are still active: %s",
                        user,
                        _revoked_tokens.message,
                    )
                _revoked_keys = revoke_user_api_keys(user=user)
                if _revoked_keys.success is not True:
                    logger.error(
                        "Password reset for %s but its API keys are still active: %s",
                        user,
                        _revoked_keys.message,
                    )
                flash(
                    _(
                        "Password for %(user)s has been changed. User is recommended to change it using the My Account section.",
                        user=user,
                    ),
                    "success",
                )
                flash(password, "temp_password")
                return redirect("/admin/users")
            else:
                flash(_(
                    "Unable to reset password. Error: ") + str(change_password._content),
                    "error",
                )
                return redirect("/admin/users")
    else:
        if password is not None:
            # User can change their own password
            if password == password_verif:
                if _password_login_session():
                    current_password = request.form.get("current_password", None)
                    if not current_password:
                        flash(_("Enter your current password."), "error")
                        return redirect("/my_account")
                    _current_bind = validate_password(user=session["user"], password=current_password).success
                    if not _current_bind:
                        logger.warning(
                            "Refused a password change for %s: wrong current password",
                            session["user"],
                        )
                        flash(_("Your current password is not correct."), "error")
                        return redirect("/my_account")
                change_password = post(
                    config.Config.FLASK_ENDPOINT + "/api/user/reset_password",
                    headers={
                        "X-EDH-TOKEN": config.Config.API_ROOT_KEY,
                        "X-EDH-USER": session["user"],
                    },
                    data={"user": session["user"], "password": password},
                    verify=False,
                )  # nosec

                if change_password.status_code == 200:
                    _revoked = revoke_other_user_tokens(
                        user=session["user"],
                        keep_token_id=session.get("session_token_id"),
                    )
                    if _revoked.success is not True:
                        logger.error(
                            "Password changed for %s but its other tokens are still valid: %s",
                            session["user"],
                            _revoked.message,
                        )
                    _revoked_keys = revoke_user_api_keys(user=session["user"])
                    if _revoked_keys.success is not True:
                        logger.error(
                            "Password changed for %s but its API keys are still active: %s",
                            session["user"],
                            _revoked_keys.message,
                        )
                    flash(_("Your password has been changed successfully."), "success")
                    return redirect("/my_account")
                else:
                    flash(_(
                        "Unable to reset your password. Error: ")
                        + str(change_password._content),
                        "error",
                    )
                    return redirect("/my_account")
            else:
                flash(_("Password does not match"), "error")
                return redirect("/my_account")
        else:
            return redirect("/my_account")
