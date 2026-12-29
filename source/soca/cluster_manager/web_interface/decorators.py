# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


import urllib
from functools import wraps
import config
from flask import request, redirect, session, flash, abort, g
from flask_babel import gettext as _
import logging
from typing import Optional
from utils.error import SocaError
from utils.http_client import SocaHttpClient
from utils.identity_provider_client import BIND_FAILED_MESSAGE
from utils.response import SocaResponse
from utils import auth_response_deadline
import feature_flags
from utils.token_service import (
    validate_token as _validate_token_v2,
    get_or_rotate_session_token,
    revoke_session_token_record,
    session_login_expired,
    stamp_session_login,
)

logger = logging.getLogger("soca_logger")

# Directory providers EDH connects to but does not own. EDH reads identities
# from them and must never create, modify or delete them: the customer's own
# tooling is the source of truth. The bootstrap already skips admin group and
# default admin creation for these (controller/03_setup.sh.j2); this is the
# matching runtime guard, so the rule holds for the API and the web interface
# rather than only at install time.
EXTERNAL_DIRECTORY_PROVIDERS = frozenset(
    {"existing_active_directory", "existing_openldap"}
)


def directory_is_externally_owned() -> bool:
    return config.Config.DIRECTORY_AUTH_PROVIDER in EXTERNAL_DIRECTORY_PROVIDERS


def directory_writable(mode: str):
    """
    Refuse any directory WRITE when the cluster is connected to a directory it
    does not own. mode="api" returns 403, mode="view" flashes and redirects.
    """

    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not directory_is_externally_owned():
                return f(*args, **kwargs)

            _message = _(
                "This EDH cluster is connected to an existing directory that it does not manage. "
                "Users and groups must be administered in that directory. "
                "Detected provider: %(provider)s"
            ) % {"provider": config.Config.DIRECTORY_AUTH_PROVIDER}
            logger.info(
                f"Refusing directory write: provider "
                f"{config.Config.DIRECTORY_AUTH_PROVIDER} is externally owned"
            )
            if mode == "view":
                flash(_message, "error")
                return redirect("/")
            return SocaResponse(
                success=False, message=_message, status_code=403
            ).as_flask()

        return wrapped

    return decorator


def validate_api_key(
    user: Optional[str] = None, token: Optional[str] = None, check_sudo: bool = False
) -> bool:
    """Validate a legacy API key (plain hex token from the ApiKeys table).
    This will be removed in a future release; new code should use validate_api_token instead.
    """
    logger.debug(
        "Validate if token supplied is used by Flask or if the pair of username/api_key is valid"
    )
    if token == config.Config.API_ROOT_KEY:
        return True

    if user is None or token is None:
        logger.debug("No user or token supplied")
        return False

    from models import ApiKeys

    record = ApiKeys.query.filter_by(user=user, token=token, is_active=True).first()
    if not record:
        return False
    if getattr(record, "suspended_at", None):
        logger.warning("Refusing a suspended API key for %s", user)
        g.auth_denied_reason = "suspended"
        return False
    if check_sudo:
        from utils.group_resolver import is_sudoer

        if not is_sudoer(user):
            return False
    return True


def account_refused(user: Optional[str] = None) -> bool:
    """Whether the directory reports this account missing or disabled. Cached
    300s. Call only after a credential was accepted, so an unauthenticated
    header cannot drive a lookup. An unknown state never refuses."""
    if not Validators.is_string_not_empty(value=user) or user == "_root":
        return False
    from utils.account_state import account_blocks_access

    return account_blocks_access(user=user).get("message") is True


def validate_api_token(
    user: Optional[str] = None, token: Optional[str] = None, check_sudo: bool = False
) -> bool:
    """Validate a scoped API token (edh_ prefix, stored as hash in ApiTokens table)."""
    logger.debug("Validate if pair of username/api_token is valid")
    if token == config.Config.API_ROOT_KEY:
        return True

    if user is None or token is None:
        logger.debug("No user or token supplied")
        return False

    path = request.path if request else "/api/unknown"
    method = request.method if request else "GET"

    authorized, reason = _validate_token_v2(
        user=user, token=token, path=path, method=method, check_sudo=check_sudo
    )

    if not authorized:
        logger.debug(f"Token validation failed for {user=}: {reason}")
        g.auth_denied_reason = reason

    return authorized


def validate_token(
    user: Optional[str] = None, token: Optional[str] = None, check_sudo: bool = False
) -> bool:
    """Dispatch to validate_api_token or validate_api_key based on the token prefix."""
    if token == config.Config.API_ROOT_KEY:
        return True

    if user is None or token is None:
        return False

    if token.startswith("edh_"):
        return validate_api_token(user=user, token=token, check_sudo=check_sudo)

    # Legacy API key validation (plain hex token from the ApiKeys table). 
    # This will be removed in a future release.
    return validate_api_key(user=user, token=token, check_sudo=check_sudo)


def validate_password(
    user: Optional[str] = None, password: Optional[str] = None
) -> SocaResponse:
    """Verify a username/password pair against the directory.

    Does NOT time the attempt. The hold belongs to the
    constant_time_auth_response decorator on whichever route is being served,
    so a route that returns before reaching this helper is held on the same
    deadline as one that reaches it.

    A failure carries BIND_FAILED_MESSAGE rather than anything the directory
    said, so a caller that surfaces the message cannot leak which usernames
    exist. Callers MUST test `.success`: a SocaError is a truthy object, so
    using the result for truthiness reads a failed bind as a pass.

    On success the message is the canonical directory name for the account.
    """
    logger.debug("Validate if pair or username/password is valid for %s", user)
    if user is None or password is None:
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=BIND_FAILED_MESSAGE)
    else:
        # password are not stored in DB. We determine successfully login via LDAP bind
        # Not bounded to the deadline: the endpoint's post-bind work needs
        # valid credentials and may take seconds. The bind is bounded inside
        # the endpoint.
        check_auth = SocaHttpClient(
            endpoint="/api/ldap/authenticate",
            headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
        ).post(data={"user": user, "password": password})

        if check_auth.get("success") is True:
            logger.debug(f"Valid login received for {user}")
            _resolved = check_auth.get("message")
            _canonical = (
                _resolved.get("user") if Validators.is_dict(value=_resolved) else None
            )
            if not _canonical:
                logger.warning(
                    "Authenticate did not resolve a canonical name for %s; falling back to the posted login",
                    user,
                )
                _canonical = user.lower()
            return SocaResponse(success=True, message=_canonical)
        else:
            logger.error(f"Invalid login received for {user}")
            return SocaError.IDENTITY_PROVIDER_ERROR(helper=BIND_FAILED_MESSAGE)


from utils.validators import Validators


def _feature_flag_member_of_any(login, group_refs):
    """True if `login` resolves as a member of ANY ref in `group_refs`.

    Group refs resolve via utils.group_resolver.resolve_membership (sudoers
    today; ldap:/posix: are documented fail-closed extension points). FAIL
    CLOSED: a resolver error, an unwired ref, or a non-member verdict all
    count as NOT a member -- a lookup blip never falls open to grant access.
    """
    if not login or not group_refs:
        return False
    from utils.group_resolver import resolve_membership

    for _group_ref in group_refs:
        _member = resolve_membership(login=login, group_ref=_group_ref)
        if _member.get("success") is True and _member.get("message") is True:
            return True
    return False


# Enable/Disable feature
# pre_auth=True reads only the global switch and the dependency chain: before
# authentication the per-user rules can only be read off the X-EDH-USER
# header, and their reply tells an anonymous caller which names are listed.
def feature_flag(flag_name, mode, pre_auth=False):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):

            def _deny_access(message):
                if mode == "view":
                    flash(message, "error")
                    return redirect("/")
                return {"success": False, "message": message}, 400

            _ff = feature_flags.get_flag(flag_name)
            if _ff.get("success") is not True:
                return _deny_access(_("Invalid feature flag configuration"))
            _feature = _ff.get("message")
            # The authenticated identity first: a raw header is whatever the
            # caller typed, and the directory resolves it to another spelling.
            # The header names the user only after a root key authenticated, or pre-auth.
            _authenticated = g.get("authenticated_user")
            _header_trusted = pre_auth or _authenticated == "_root"
            if _authenticated == "_root":
                _authenticated = None
            _current_user = (
                _authenticated
                or session.get("user")
                or (request.headers.get("X-EDH-USER") if _header_trusted else None)
            )
            logger.debug("Checking %s permission to %s", _current_user, _feature)

            if not Validators.is_dict(_feature):
                return _deny_access(_("Invalid feature flag configuration"))

            # Global flag
            if not _feature.get("enabled", False):
                return _deny_access(
                    _(
                        "Feature not available on this EDH cluster. Please contact your Administrator to enable it."
                    )
                )

            # Dependency chain. A feature may declare `depends_on` in
            # FEATURE_FLAGS as either:
            #   * a single string:  "depends_on": "FILE_BROWSER"
            #   * a list of strings: "depends_on": ["FILE_BROWSER", "HPC"]
            # ALL listed parents must be enabled (AND semantics) for the
            # dependent feature to be accessible. Each parent's own
            # depends_on is walked transitively. Cycle-protected.
            def _as_dep_list(_dep):
                if _dep is None:
                    return []
                if Validators.is_string(_dep):
                    return [_dep]
                if Validators.is_list(_dep):
                    return [_d for _d in _dep if Validators.is_string(_d)]
                return []

            _visited = {flag_name}
            _deps_to_check = [
                d for d in _as_dep_list(_feature.get("depends_on")) if d not in _visited
            ]
            while _deps_to_check:
                _parent_name = _deps_to_check.pop(0)
                if _parent_name in _visited:
                    continue
                _visited.add(_parent_name)
                _pff = feature_flags.get_flag(_parent_name)
                _parent = _pff.get("message") if _pff.get("success") is True else None
                if not Validators.is_dict(_parent):
                    logger.warning(
                        f"feature_flag: parent flag {_parent_name} is not a dict; denying {flag_name}"
                    )
                    return _deny_access(
                        _(
                            "Feature not available on this EDH cluster. Please contact your Administrator to enable it."
                        )
                    )
                if not _parent.get("enabled", False):
                    logger.debug(
                        f"feature_flag: {flag_name} denied because parent flag {_parent_name} is disabled"
                    )
                    return _deny_access(
                        _(
                            "Feature not available on this EDH cluster. Please contact your Administrator to enable it."
                        )
                    )
                # Enqueue any transitive deps this parent has, eagerly
                # filtering out anything we've already visited. This
                # bounds queue growth for repeated references (e.g. a
                # large depends_on list that names the same parent many
                # times, or a diamond where two branches meet).
                _deps_to_check.extend(
                    d
                    for d in _as_dep_list(_parent.get("depends_on"))
                    if d not in _visited
                )

            if pre_auth:
                return f(*args, **kwargs)

            _denied_users = _feature.get("denied_users", []) or []
            _allowed_users = _feature.get("allowed_users", []) or []
            _denied_groups = _feature.get("denied_groups", []) or []
            _allowed_groups = _feature.get("allowed_groups", []) or []

            # Explicit deny by user (deny always wins over any allow)
            if feature_flags.user_denied(
                user=_current_user, denied_users=_denied_users
            ):
                return _deny_access(
                    _(
                        "Feature not available for you on this EDH cluster. Please contact your Administrator to enable it."
                    )
                )

            # Explicit deny by group membership (fail-closed resolver)
            if _feature_flag_member_of_any(
                login=_current_user, group_refs=_denied_groups
            ):
                return _deny_access(
                    _(
                        "Feature not available for you on this EDH cluster. Please contact your Administrator to enable it."
                    )
                )

            # Allow-list gate. Open to everyone ONLY when BOTH allow lists are
            # empty; otherwise the user must be named in allowed_users OR be a
            # member of one of allowed_groups.
            if _allowed_users or _allowed_groups:
                _permitted = feature_flags.user_listed(
                    user=_current_user, users=_allowed_users
                ) or _feature_flag_member_of_any(
                    login=_current_user, group_refs=_allowed_groups
                )
                if not _permitted:
                    return _deny_access(
                        _(
                            "Feature not available for you on this EDH cluster. Please contact your Administrator to enable it."
                        )
                    )

            # All other use cases, return True
            return f(*args, **kwargs)

        return wrapped

    return decorator


# Session-cookie auth path only: handlers read X-EDH-USER after auth, so a
# header naming another user would let a logged-in user act as someone else.
# Absent header is fine (browser AJAX never sends it).
def _header_user_matches_session(header_user: Optional[str], session_user: str) -> bool:
    if header_user is not None and header_user != session_user:
        logger.warning(
            "Rejected request: X-EDH-USER %s does not match session user %s",
            header_user,
            session_user,
        )
        return False
    return True


# Restricted API can only be accessed using Flask Root API key
# In other words, @restricted_api can only be triggered by the web application
def restricted_api(f):
    @wraps(f)
    def restricted_resource(*args, **kwargs):
        token = request.headers.get("X-EDH-TOKEN", None)
        if validate_token("", token):
            g.authenticated_user = "_root"
            return f(*args, **kwargs)
        else:
            return {"success": False, "message": _("Not authorized")}, 401

    return restricted_resource


# --- Route-scoped service auth for the AD OTP ODJ endpoint (design 10.7) -------
# Accepts ONLY the dedicated route token (X-EDH-TOKEN), never the root API key,
# so a compromise of this single caller (the authority Lambda) cannot reach any
# other restricted route. Token lives in Secrets Manager (BSC5); resolved via the
# ARN SSM param and cached briefly so rotation propagates without a restart.
import hmac as _hmac
import time as _time
from utils.config import SocaConfig, get_optional_config
from utils.error import SocaError
from utils.aws.secretsmanager_client import SocaSecret

_AD_OTP_WEB_TOKEN_CACHE = {
    "tokens": [],
    "expires": 0.0,
    "miss_window_start": 0.0,
    "miss_refreshes": 0,
}
_AD_OTP_WEB_TOKEN_TTL = 300
# Empty results expire on this instead of the full TTL: a Secrets Manager
# failure must not persist a no-tokens state for five minutes, and must not
# leave every request re-reading either.
_AD_OTP_WEB_TOKEN_EMPTY_TTL = 30
# Refreshes allowed per window on the miss path. A budget rather than one
# timestamp, so a caller presenting a wrong token cannot starve a legitimate
# caller presenting a just-promoted one, and rather than a per-token key,
# because the key space belongs to the caller and would lift the ceiling
# entirely.
_AD_OTP_WEB_TOKEN_MISS_WINDOW = 30
_AD_OTP_WEB_TOKEN_MISS_BUDGET = 3


def _ad_otp_web_tokens(after_miss: bool = False) -> list:
    # Return the currently-valid route tokens. During a secret rotation BOTH
    # AWSCURRENT and AWSPREVIOUS are accepted, so an in-flight caller still
    # presenting the not-yet-refreshed token is not spuriously rejected (BSC5
    # rotation overlap). AWSPREVIOUS is absent before the first rotation --
    # that is expected and simply yields a single-token list.
    #
    # after_miss re-reads the secret while the cache is still live. Rotation
    # promotes AWSPENDING to AWSCURRENT, and that token is in neither half of a
    # cache filled before the promotion, so the authority would be rejected for
    # the rest of the TTL. The re-read is budgeted so a caller presenting a
    # wrong token cannot drive one Secrets Manager call per request.
    _now = _time.time()
    if after_miss:
        _window_age = _now - _AD_OTP_WEB_TOKEN_CACHE["miss_window_start"]
        if _window_age >= _AD_OTP_WEB_TOKEN_MISS_WINDOW:
            _AD_OTP_WEB_TOKEN_CACHE["miss_window_start"] = _now
            _AD_OTP_WEB_TOKEN_CACHE["miss_refreshes"] = 0
        if _AD_OTP_WEB_TOKEN_CACHE["miss_refreshes"] >= _AD_OTP_WEB_TOKEN_MISS_BUDGET:
            return []
        _AD_OTP_WEB_TOKEN_CACHE["miss_refreshes"] += 1
    elif _now < _AD_OTP_WEB_TOKEN_CACHE["expires"]:
        # Served even when empty: a read that yielded nothing is an answer, and
        # without this every request on that path re-reads the secret twice.
        return _AD_OTP_WEB_TOKEN_CACHE["tokens"]
    _arn_result = get_optional_config(
        key="/configuration/UserDirectory/ad_otp_join/web_api_token_secret_arn"
    )
    if not _arn_result.success:
        logger.error(
            "Unable to read web_api_token_secret_arn: %s", _arn_result.message
        )
    _arn = _arn_result.message if _arn_result.success else None
    _tokens = []
    if _arn:
        for _stage in ("AWSCURRENT", "AWSPREVIOUS"):
            _resp = SocaSecret(
                secret_id=_arn, secret_id_prefix="", version_stage=_stage
            ).get_secret()
            if _resp.get("success"):
                _tok = (_resp.get("message") or {}).get("token")
                if _tok and Validators.is_string(value=_tok):
                    _tokens.append(_tok)
    _AD_OTP_WEB_TOKEN_CACHE["tokens"] = _tokens
    _AD_OTP_WEB_TOKEN_CACHE["expires"] = _now + (
        _AD_OTP_WEB_TOKEN_TTL if _tokens else _AD_OTP_WEB_TOKEN_EMPTY_TTL
    )
    return _tokens


def web_service_token(f):
    @wraps(f)
    def _guarded(*args, **kwargs):
        _presented = request.headers.get("X-EDH-TOKEN", None)
        if not _presented:
            return SocaError.CLIENT_MISSING_HEADER(
                header="X-EDH-TOKEN",
                helper="This route accepts only its own service token",
                status_code=401,
            ).as_flask()
        # Compared as bytes: compare_digest rejects a str carrying any
        # non-ASCII codepoint, which a client controls through the header.
        _probe = _presented.encode()
        for _after_miss in (False, True):
            for _token in _ad_otp_web_tokens(after_miss=_after_miss):
                if _hmac.compare_digest(_probe, _token.encode()):
                    return f(*args, **kwargs)
        return SocaError.API_KEY_ERROR(
            helper="The presented token is not the route token for this endpoint",
            status_code=401,
        ).as_flask()

    return _guarded


# Admin API: same auth paths as private_api, but every path additionally
# requires sudo. Accepts (0) the Flask root API key, (1) an X-EDH-USER +
# X-EDH-TOKEN pair belonging to a sudoer (validated via /api/ldap/sudo), or
# (2) a server-signed Flask session cookie whose "sudoers" flag is True
# (browser admin pages). The session path mirrors private_api so browser AJAX
# works; the sudo gate keeps it admin-only. Before this, admin_api only
# honored the token-header path, so browser fetches (cookie, no token header)
# always 401'd -- forcing admin AJAX endpoints onto private_api + a hand-rolled
# session["sudoers"] check, which silently grants every authenticated user if
# the manual check is ever omitted.
def admin_api(f):
    @wraps(f)
    def admin_resource(*args, **kwargs):
        _token = request.headers.get("X-EDH-TOKEN", None)

        # Path 0: root API key (internal service-to-service, admin-equivalent)
        if _token == config.Config.API_ROOT_KEY:
            g.authenticated_user = "_root"
            return f(*args, **kwargs)

        # Path 1: explicit user + token header, must be a sudoer
        _user = request.headers.get("X-EDH-USER", None)
        if _user and _token:
            if validate_token(user=_user, token=_token, check_sudo=True):
                if account_refused(user=_user):
                    return {"success": False, "message": _("Not authorized")}, 401
                g.authenticated_user = _user
                return f(*args, **kwargs)
            return {"success": False, "message": _("Not authorized")}, 401

        # Path 2: Flask session cookie (browser AJAX, same-origin).
        if (
            session.get("user")
            and session.get("api_key")
            and session.get("sudoers") is True
        ):
            _sess_user = session["user"]
            _sess_token = session["api_key"]
            if not _header_user_matches_session(_user, _sess_user):
                return {"success": False, "message": _("Not authorized")}, 401
            if session_login_expired(flask_session=session).get("message") is True:
                return {"success": False, "message": _("Not authorized")}, 401
            if validate_token(user=_sess_user, token=_sess_token, check_sudo=True):
                if account_refused(user=_sess_user):
                    return {"success": False, "message": _("Not authorized")}, 401
                g.authenticated_user = _sess_user
                return f(*args, **kwargs)
            return {"success": False, "message": _("Not authorized")}, 401

        return {"success": False, "message": _("Not authorized")}, 401

    return admin_resource


# This is the only decorator that accept X-EDH-PASSWORD.
#  Used to query /api/user/api_key
def retrieve_api_key(f):
    @wraps(f)
    def get_key(*args, **kwargs):
        user = request.headers.get("X-EDH-USER", None)
        password = request.headers.get("X-EDH-PASSWORD", None)
        token = request.headers.get("X-EDH-TOKEN", None)
        if token == config.Config.API_ROOT_KEY:
            g.authenticated_user = "_root"
            auth_response_deadline.release_without_hold()
            return f(*args, **kwargs)

        from utils.oidc_provider import password_login_allowed

        if password_login_allowed().get("message") is not True:
            auth_response_deadline.release_without_hold()
            return SocaError.SSO_REQUIRED().as_flask()

        # Ensure requester can only retrieve her/his own key
        get_key_for_user = request.args.get("user", None)
        if get_key_for_user != user:
            logger.error(
                f"{user=} is not authorized to retrieve {get_key_for_user=} key"
            )
            return {"success": False, "message": _("Not authorized")}, 401
        else:
            if (_bind := validate_password(user=user, password=password)).success:
                # The key is stored under the name in the query string, so that
                # name must be the one the bind resolved to and not another
                # spelling of it.
                if _bind.message.lower() != get_key_for_user.lower():
                    logger.error(
                        "Refusing an API key request for %s: the credential belongs to %s",
                        get_key_for_user,
                        _bind.message,
                    )
                    return {"success": False, "message": _("Not authorized")}, 401
                g.authenticated_user = _bind.message
                auth_response_deadline.release_without_hold()
                return f(*args, **kwargs)

        return {"success": False, "message": _("Not authorized")}, 401

    return get_key


# Private API can only be accessed with a valid pair of token
def private_api(f):
    @wraps(f)
    def private_resource(*args, **kwargs):
        _token = request.headers.get("X-EDH-TOKEN", None)

        # Path 0: root API key (internal service-to-service calls, no user needed)
        if _token == config.Config.API_ROOT_KEY:
            g.authenticated_user = "_root"
            return f(*args, **kwargs)

        # Path 1: explicit user + token header (CLI, programmatic callers)
        _user = request.headers.get("X-EDH-USER", None)
        if _user and _token:
            if validate_token(user=_user, token=_token, check_sudo=False):
                if account_refused(user=_user):
                    return {"success": False, "message": _("Not authorized")}, 401
                g.authenticated_user = _user
                return f(*args, **kwargs)
            return {"success": False, "message": _("Not authorized")}, 401

        # Path 2: Flask session cookie (browser AJAX with credentials: 'same-origin').
        if session.get("user") and session.get("api_key"):
            _sess_user = session["user"]
            _sess_token = session["api_key"]
            if not _header_user_matches_session(_user, _sess_user):
                return {"success": False, "message": _("Not authorized")}, 401
            if session_login_expired(flask_session=session).get("message") is True:
                return {"success": False, "message": _("Not authorized")}, 401
            if validate_token(user=_sess_user, token=_sess_token, check_sudo=False):
                if account_refused(user=_sess_user):
                    return {"success": False, "message": _("Not authorized")}, 401
                g.authenticated_user = _sess_user
                return f(*args, **kwargs)
            return {"success": False, "message": _("Not authorized")}, 401

        return {"success": False, "message": _("Not authorized")}, 401

    return private_resource


# Views require a valid login
def login_required(f):
    @wraps(f)
    def validate_account(*args, **kwargs):

        if "user" in session:
            stamp_session_login(flask_session=session)
            if session_login_expired(flask_session=session).get("message") is True:
                logger.info(
                    "Ending the web session for %s: maximum lifetime reached",
                    session["user"],
                )
                revoke_session_token_record(flask_session=session)
                session.clear()
                flash(_("Session ended. Sign in again."), "error")
                return redirect("/login")

            _session_token = get_or_rotate_session_token(
                flask_session=session, user=session["user"]
            )
            if _session_token.success is not True:
                logger.info(
                    "Ending the web session for %s: %s",
                    session["user"],
                    _session_token.message,
                )
                session.clear()
                flash(_("Session ended. Sign in again."), "error")
                return redirect("/login")

            if account_refused(user=session["user"]):
                logger.warning(
                    "Ending the web session for %s: the directory no longer accepts it",
                    session["user"],
                )
                revoke_session_token_record(flask_session=session)
                session.clear()
                flash(_("Session ended. Sign in again."), "error")
                return redirect("/login")

            # Sync sudoers status from LDAP. Cached 60s (utils.group_resolver.is_sudoer):
            # calling /api/ldap/sudo on every page view hammered the directory.
            from utils.group_resolver import is_sudoer

            session["sudoers"] = is_sudoer(session["user"])

            return f(*args, **kwargs)
        else:
            from utils.oidc_provider import sso_enabled

            if sso_enabled().get("message") is True:
                import oidc_auth

                _redirect = oidc_auth.authorization_redirect(next_path=request.path)
                if _redirect.get("success") is not True:
                    logger.error(
                        "Unable to start single sign-on: %s", _redirect.get("message")
                    )
                    flash(
                        _("Single sign-on is unavailable."),
                        "error",
                    )
                    return redirect("/login")
                return redirect(_redirect.get("message"))
            else:
                request_to_forward = request.path
                if request_to_forward == "/":
                    return redirect("/login")
                else:
                    return redirect("/login?fwd=" + request_to_forward)

    return validate_account


# Views restricted to admin
def admin_only(f):
    @wraps(f)
    def check_admin(*args, **kwargs):
        if "sudoers" in session:
            if session.get("sudoers", False) is True:
                return f(*args, **kwargs)
            else:
                flash(_("Sorry this page requires admin privileges."), "error")
                return redirect("/")
        else:
            return redirect("/login")

    return check_admin
