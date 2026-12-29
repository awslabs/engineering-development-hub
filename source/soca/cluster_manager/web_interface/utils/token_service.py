# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import secrets
import string
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from flask import request, g
from extensions import db
from models import ApiTokens, ApiAuditLog
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators
import config

logger = logging.getLogger("soca_logger")

SESSION_TOKEN_LIFETIME_HOURS = 24
TOKEN_PREFIX = "edh_"
TOKEN_RANDOM_BYTES = 48
TOKEN_CHARS = string.ascii_letters + string.digits + "!@#$%^&*-_=+"

# Token types that carry a scope of their own and so may not mint a token.
SCOPED_TOKEN_TYPES = frozenset({"user"})

DEFAULT_POLICY = {
    "max_tokens_per_user": 5,
    "max_lifetime_hours": 720,
    "default_lifetime_hours": 24,
    "max_renewals": 1000,
    "renewal_allowed": True,
    "require_expiration": False,
    "global_deny": {
        # "/api/admin/*": ["*"],
    },
}


# Denied to scoped tokens and never stored, so a global_deny edit cannot drop it.
# Every route that issues, renews or governs a token, or rewrites cluster
# configuration, is listed: a scoped token that reaches one escapes its own scope.
SYSTEM_DENY = {
    "/api/user/tokens": ["POST"],
    "/api/user/tokens/*": ["POST"],
    "/api/user/api_key": ["*"],
    "/api/admin/tokens": ["POST"],
    "/api/admin/tokens/*": ["POST", "PUT"],
    "/api/user/webshell/validate": ["*"],
    "/api/admin/config/batch": ["POST"],
}

TOKEN_POLICY_KEY = "/configuration/Security/api_token_policy"

_policy_cache = {"policy": None, "expires": 0}
_POLICY_CACHE_TTL = 60

# Absolute web-session lifetime. The Flask session slides on every request, so
# without this a browser session never ends.
SESSION_MAX_LIFETIME_KEY = "/configuration/Security/web_session_max_lifetime_hours"
DEFAULT_SESSION_MAX_LIFETIME_HOURS = 12
SESSION_MAX_LIFETIME_CEILING_HOURS = 720
SESSION_LOGIN_AT = "login_at"

_session_lifetime_cache = {"hours": None, "expires": 0}
_SESSION_LIFETIME_CACHE_TTL = 60


def session_max_lifetime_hours() -> int:
    """Hours a web session may live, counted from login."""
    import time
    from utils.config import SocaConfig

    now = time.monotonic()
    if (
        _session_lifetime_cache["hours"] is not None
        and now < _session_lifetime_cache["expires"]
    ):
        return _session_lifetime_cache["hours"]

    hours = DEFAULT_SESSION_MAX_LIFETIME_HOURS
    _default = SocaCastEngine(data=DEFAULT_SESSION_MAX_LIFETIME_HOURS).cast_as(
        expected_type=str
    )
    try:
        _stored = SocaConfig(key=SESSION_MAX_LIFETIME_KEY).get_value(
            default=_default.message if _default.success else None,
            allow_unknown_key=True,
        )
        _raw = (
            _stored.get("message")
            if _stored.get("success")
            else DEFAULT_SESSION_MAX_LIFETIME_HOURS
        )
        _cast = SocaCastEngine(data=_raw).cast_as(expected_type=int)
        if _cast.success and Validators.is_positive_int(value=_cast.message):
            hours = min(_cast.message, SESSION_MAX_LIFETIME_CEILING_HOURS)
        else:
            logger.warning(
                "Invalid %s (%s), using %s",
                SESSION_MAX_LIFETIME_KEY,
                _raw,
                DEFAULT_SESSION_MAX_LIFETIME_HOURS,
            )
    except Exception as err:
        logger.warning(
            "Could not read %s, using %s: %s",
            SESSION_MAX_LIFETIME_KEY,
            DEFAULT_SESSION_MAX_LIFETIME_HOURS,
            err,
        )

    _session_lifetime_cache["hours"] = hours
    _session_lifetime_cache["expires"] = now + _SESSION_LIFETIME_CACHE_TTL
    return hours


def stamp_session_login(flask_session: dict) -> SocaResponse:
    """Record when this session began, once. message is the stamp."""
    import time

    _existing = flask_session.get(SESSION_LOGIN_AT)
    _cast = SocaCastEngine(data=_existing).cast_as(expected_type=float)
    if _cast.success:
        return SocaResponse(success=True, message=_cast.message)
    _now = time.time()
    flask_session[SESSION_LOGIN_AT] = _now
    return SocaResponse(success=True, message=_now)


def session_login_expired(flask_session: dict) -> SocaResponse:
    """Whether the session passed its absolute lifetime, as message=<bool>.

    An unstamped session is not expired: the stamp is written on the first
    request that reaches stamp_session_login.
    """
    _hours = session_max_lifetime_hours()
    if not Validators.is_int_greater_than(value=_hours, other=0):
        return SocaResponse(success=True, message=False)
    _cast = SocaCastEngine(data=flask_session.get(SESSION_LOGIN_AT)).cast_as(
        expected_type=float
    )
    if not _cast.success:
        return SocaResponse(success=True, message=False)

    import time

    return SocaResponse(
        success=True, message=time.time() > _cast.message + (_hours * 3600)
    )


def parse_token_policy(raw) -> dict:
    """
    Parse a stored token policy (JSON string or dict) and keep only the known policy keys.
    Raises ValueError if the value is not a JSON object.
    """
    policy = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(policy, dict):
        raise ValueError(f"token policy must be a JSON object, got {type(policy).__name__}")
    return {k: v for k, v in policy.items() if k in DEFAULT_POLICY}


def load_token_policy() -> dict:
    import time
    from utils.config import SocaConfig

    now = time.monotonic()
    if _policy_cache["policy"] and now < _policy_cache["expires"]:
        return _policy_cache["policy"]

    # Read the value directly from SocaConfig. /api/admin/config/param returns the config
    # editor metadata row ({"key", "value", "version", ...}), not the policy itself.
    try:
        _stored = SocaConfig(key=TOKEN_POLICY_KEY).get_value(allow_unknown_key=True)
        if _stored.get("success") and _stored.get("message"):
            merged = {**DEFAULT_POLICY, **parse_token_policy(_stored.get("message"))}
            _policy_cache["policy"] = merged
            _policy_cache["expires"] = now + _POLICY_CACHE_TTL
            return merged
    except ValueError as err:
        # json.JSONDecodeError is a ValueError
        logger.warning(
            "Invalid token policy stored in %s, using defaults: %s", TOKEN_POLICY_KEY, err
        )
    except Exception as err:
        logger.warning(
            "Could not load token policy from %s, using defaults: %s", TOKEN_POLICY_KEY, err
        )

    result = DEFAULT_POLICY.copy()
    _policy_cache["policy"] = result
    _policy_cache["expires"] = now + _POLICY_CACHE_TTL
    return result


def _generate_token() -> str:
    random_part = "".join(
        secrets.choice(TOKEN_CHARS) for _ in range(TOKEN_RANDOM_BYTES)
    )
    return f"{TOKEN_PREFIX}{random_part}"


def _make_hint(token: str) -> str:
    return f"{token[:8]}...{token[-3:]}"


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _path_matches(path: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def _path_method_matches(path: str, method: str, rules: dict) -> bool:
    # HEAD runs the route's GET handler, so a GET rule has to decide it as well.
    _method = (method or "").upper()
    if _method == "HEAD":
        _method = "GET"
    for pattern, methods in rules.items():
        if _path_matches(path, pattern):
            if "*" in methods or _method in methods:
                return True
    return False


def _path_matches_any(path: str, rules: dict) -> bool:
    return any(_path_matches(path, pattern) for pattern in rules)


def _session_token_outlived(record) -> bool:
    """Whether a session token is older than the web session's absolute lifetime."""
    _created = getattr(record, "created_at", None)
    if _created is None:
        return False
    if _created.tzinfo is None:
        _created = _created.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - _created > timedelta(hours=session_max_lifetime_hours())


def validate_token(
    user: Optional[str] = None,
    token: Optional[str] = None,
    path: Optional[str] = None,
    method: Optional[str] = None,
    check_sudo: bool = False,
) -> Tuple[bool, str]:
    """
    Validate a token against path+method permissions.
    Returns (authorized, reason).
    Sets g.token_id, g.token_name, g.token_type for audit logging.
    """
    if token == config.Config.API_ROOT_KEY:
        g.token_id = None
        g.token_name = "_root"
        g.token_type = "root"
        return True, "root"

    if user is None or token is None:
        return False, "missing_credentials"

    token_hash = _hash_token(token)
    record = ApiTokens.query.filter_by(token_hash=token_hash, user=user).first()

    if not record:
        return False, "invalid_token"
    if record.revoked_at:
        return False, "revoked"
    if record.is_expired:
        return False, "expired"
    # Suspension is reversible, so it is read off the record rather than
    # folded into revoked_at, which the cleanup task deletes.
    if getattr(record, "suspended_at", None):
        return False, "suspended"
    if record.token_type == "session" and _session_token_outlived(record=record):
        return False, "session_expired"

    g.token_id = record.id
    g.token_name = record.name
    g.token_type = record.token_type

    permissions = json.loads(record.permissions)

    if record.token_type in SCOPED_TOKEN_TYPES and _path_method_matches(
        path=path or "", method=method or "", rules=SYSTEM_DENY
    ):
        return False, "system_deny"

    # Global deny -- skipped for session tokens (web UI acting as user)
    if record.token_type != "session":
        policy = load_token_policy()
        if _path_method_matches(path, method, policy.get("global_deny", {})):
            return False, "global_deny"

    # Sudo check for admin endpoints.
    if check_sudo:
        from utils.group_resolver import is_sudoer

        if not is_sudoer(user):
            return False, "not_sudoer"

    # Token deny
    deny_rules = permissions.get("deny", {})
    if deny_rules and _path_method_matches(path, method, deny_rules):
        return False, "path_denied"

    # Token allow -- must match at least one entry
    allow_rules = permissions.get("allow", {})
    if not _path_method_matches(path, method, allow_rules):
        if _path_matches_any(path, allow_rules):
            return False, "method_not_allowed"
        return False, "path_not_allowed"

    # Mark token_id on g so after_request can update last_used
    g._authorized_token_id = record.id

    return True, "ok"


def create_token(
    user: str,
    name: str,
    permissions: dict,
    lifetime_hours: int,
    created_by: str,
    renewable: bool = True,
    max_renewals: Optional[int] = None,
    token_type: str = "user",
) -> Tuple[str, ApiTokens]:
    """
    Create a new API token. Returns (plaintext_token, record).
    The plaintext is only available at creation time.
    """
    plaintext = _generate_token()
    now = datetime.now(timezone.utc)

    if lifetime_hours > 0:
        expires_at = now + timedelta(hours=lifetime_hours)
    else:
        expires_at = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)

    record = ApiTokens(
        user=user,
        name=name,
        token_type=token_type,
        token_hint=_make_hint(plaintext),
        token_hash=_hash_token(plaintext),
        permissions=json.dumps(permissions),
        expires_at=expires_at,
        renewable=renewable,
        max_renewals=max_renewals,
        renewal_count=0,
        created_at=now,
        created_by=created_by,
    )

    db.session.add(record)
    db.session.commit()

    return plaintext, record


def create_session_token(user: str) -> Tuple[str, ApiTokens]:
    """Create a session token for the web UI (full /api/* access, lifetime
    SESSION_TOKEN_LIFETIME_HOURS, not renewable: rotated by
    get_or_rotate_session_token on expiry)."""
    permissions = {"allow": {"/api/*": ["*"]}}
    return create_token(
        user=user,
        name="_session",
        permissions=permissions,
        lifetime_hours=SESSION_TOKEN_LIFETIME_HOURS,
        created_by="_system",
        renewable=False,
        token_type="session",
    )


def revoke_session_token_record(flask_session) -> SocaResponse:
    """Revoke the API token behind a web session that is ending."""
    token_id = flask_session.get("session_token_id")
    if not token_id:
        return SocaResponse(success=True, message="no session token")
    record = db.session.get(ApiTokens, token_id)
    if record is None or record.revoked_at:
        return SocaResponse(success=True, message="already revoked")
    record.revoked_at = datetime.now(timezone.utc)
    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        logger.error("Unable to revoke session token %s: %s", token_id, err)
        return SocaError.DB_ERROR(query="revoke session token", helper=str(err))
    return SocaResponse(success=True, message="revoked")


def get_or_rotate_session_token(flask_session: dict, user: str) -> SocaResponse:
    """Return a valid session token. A revoked, missing or expired record is an error."""
    token_id = flask_session.get("session_token_id")

    if token_id:
        record = db.session.get(ApiTokens, token_id)
        if record is None:
            return SocaError.API_KEY_ERROR(
                helper="No record for this session token",
                status_code=401,
            )
        if record.revoked_at:
            return SocaError.API_KEY_ERROR(
                helper="This session token has been revoked",
                status_code=401,
            )
        if getattr(record, "suspended_at", None):
            return SocaError.API_KEY_ERROR(
                helper="This session token is suspended",
                status_code=401,
            )
        if not record.is_expired and flask_session.get("api_key"):
            return SocaResponse(success=True, message=flask_session.get("api_key"))

        record.revoked_at = datetime.now(timezone.utc)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()

        # An expired session token is the end of the session, not a reason to
        # mint another one: re-minting renewed full /api/* access with no
        # credential ever re-presented.
        if record.is_expired:
            return SocaError.API_KEY_ERROR(
                helper="This session token has expired",
                status_code=401,
            )

    plaintext, new_record = create_session_token(user=user)
    flask_session["api_key"] = plaintext
    flask_session["session_token_id"] = new_record.id
    return SocaResponse(success=True, message=plaintext)


def mint_allowed_for_token_type(token_type: Optional[str]) -> SocaResponse:
    """Whether the authenticating credential may mint a token. Scoped tokens may not."""
    if token_type in SCOPED_TOKEN_TYPES:
        return SocaError.API_KEY_ERROR(
            helper=(
                "A scoped API token cannot create another token. Create it from "
                "the web portal, or with POST /api/user/tokens/authenticate."
            ),
            status_code=403,
        )
    return SocaResponse(success=True, message="mint allowed")


def interactive_shell_allowed_for_token_type(token_type: Optional[str]) -> SocaResponse:
    """Whether the authenticating credential may open a shell. Scoped tokens may not."""
    if token_type in SCOPED_TOKEN_TYPES:
        return SocaError.API_KEY_ERROR(
            helper=(
                "A scoped API token cannot open a webshell session. Open the "
                "terminal from the web portal."
            ),
            status_code=403,
        )
    return SocaResponse(success=True, message="webshell allowed")


def revoke_other_user_tokens(
    user: str, keep_token_id: Optional[int] = None
) -> SocaResponse:
    """Revoke every active token a user holds except one.

    Called when the account's password changes: the sessions and API tokens
    issued under the old credential must not outlive it, while the session
    doing the change keeps working.
    """
    now = datetime.now(timezone.utc)
    query = ApiTokens.query.filter_by(user=user).filter(ApiTokens.revoked_at.is_(None))
    if keep_token_id is not None:
        query = query.filter(ApiTokens.id != keep_token_id)

    tokens = query.all()
    for t in tokens:
        t.revoked_at = now

    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query=user, helper=f"Unable to revoke the other tokens of {user}: {err}"
        )
    return SocaResponse(success=True, message=len(tokens))


def revoke_user_api_keys(user: str) -> SocaResponse:
    """Deactivate every legacy API key a user holds.

    A legacy key has no expiry, no path scope and no revocation of its own, so
    a password change that leaves one active leaves a full-access credential
    issued under the old password.
    """
    from models import ApiKeys

    now = datetime.now(timezone.utc)
    keys = ApiKeys.query.filter_by(user=user, is_active=True).all()
    for key in keys:
        key.is_active = False
        key.deactivated_on = now

    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query=user, helper=f"Unable to deactivate the API keys of {user}: {err}"
        )
    return SocaResponse(success=True, message=len(keys))


def suspend_user_credentials(user: str) -> SocaResponse:
    """Suspend every live token and legacy key of `user`.

    Reversible, unlike revocation: a temporarily disabled account may hold a
    key its owner cannot retrieve again, so the credential is refused while
    suspended and works again once the account is back.
    """
    from models import ApiKeys

    now = datetime.now(timezone.utc)
    tokens = (
        ApiTokens.query.filter_by(user=user)
        .filter(ApiTokens.revoked_at.is_(None))
        .filter(ApiTokens.suspended_at.is_(None))
        .all()
    )
    for t in tokens:
        t.suspended_at = now

    keys = (
        ApiKeys.query.filter_by(user=user, is_active=True)
        .filter(ApiKeys.suspended_at.is_(None))
        .all()
    )
    for key in keys:
        key.suspended_at = now

    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query=user, helper=f"Unable to suspend the credentials of {user}: {err}"
        )
    return SocaResponse(
        success=True, message={"tokens": len(tokens), "api_keys": len(keys)}
    )


def lift_user_credential_suspension(user: str) -> SocaResponse:
    """Clear the suspension on every token and legacy key of `user`."""
    from models import ApiKeys

    tokens = (
        ApiTokens.query.filter_by(user=user)
        .filter(ApiTokens.suspended_at.isnot(None))
        .all()
    )
    for t in tokens:
        t.suspended_at = None

    keys = ApiKeys.query.filter_by(user=user).filter(
        ApiKeys.suspended_at.isnot(None)
    ).all()
    for key in keys:
        key.suspended_at = None

    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query=user,
            helper=f"Unable to lift the credential suspension of {user}: {err}",
        )
    return SocaResponse(
        success=True, message={"tokens": len(tokens), "api_keys": len(keys)}
    )


def users_holding_credentials() -> SocaResponse:
    """Every user with a non-revoked token or a legacy key. message is a sorted list."""
    from models import ApiKeys

    _users = {
        _row[0]
        for _row in db.session.query(ApiTokens.user)
        .filter(ApiTokens.revoked_at.is_(None))
        .distinct()
        .all()
        if _row[0]
    }
    _users.update(
        _row[0]
        for _row in db.session.query(ApiKeys.user).distinct().all()
        if _row[0]
    )
    return SocaResponse(success=True, message=sorted(_users))


def revoke_all_user_tokens(user: str, token_type: Optional[str] = None) -> SocaResponse:
    """Revoke all active tokens for a user. Optionally filter by type."""
    now = datetime.now(timezone.utc)
    query = ApiTokens.query.filter_by(user=user).filter(ApiTokens.revoked_at.is_(None))
    if token_type:
        query = query.filter_by(token_type=token_type)

    tokens = query.all()
    for t in tokens:
        t.revoked_at = now

    try:
        db.session.commit()
    except Exception as err:
        db.session.rollback()
        return SocaError.DB_ERROR(
            query=f"revoke all {token_type or 'active'} tokens for {user}",
            helper=f"Unable to revoke tokens for {user} due to {err}",
        )
    return SocaResponse(success=True, message=len(tokens))


def count_active_user_tokens(user: str) -> int:
    """Count active (non-revoked, non-expired) user tokens (excludes session tokens)."""
    now = datetime.now(timezone.utc)
    return (
        ApiTokens.query.filter_by(user=user, token_type="user")
        .filter(ApiTokens.revoked_at.is_(None))
        .filter(ApiTokens.expires_at > now)
        .count()
    )


def write_audit_log(
    user: str,
    status_code: int,
    denied_reason: Optional[str] = None,
):
    """Write an audit log entry for the current request and update last_used on authorized tokens."""
    try:
        # Update last_used for the token that authorized this request
        authorized_token_id = g.get("_authorized_token_id")
        if authorized_token_id:
            record = db.session.get(ApiTokens, authorized_token_id)
            if record:
                record.last_used_at = datetime.now(timezone.utc)
                record.last_used_ip = request.remote_addr or None

        _actor_type = g.get("actor_type")
        if not _actor_type:
            if user == "_root" or g.get("token_type") == "root":
                _actor_type = "service"
            elif user and user != "anonymous":
                _actor_type = "user"
            else:
                _actor_type = "anonymous"
        _source_ref = g.get("source_ref")
        if not _source_ref:
            _tt = g.get("token_type")
            if _tt == "session":
                _source_ref = "webui"
            elif user == "_root" or _tt == "root":
                _source_ref = "internal"
            elif user and user != "anonymous":
                _source_ref = "api"
        _on_behalf_of = g.get("on_behalf_of")
        if not _on_behalf_of and (_actor_type == "service" or user == "_root"):
            _obo = request.headers.get("X-EDH-USER") or request.values.get("user")
            if _obo and _obo != "_root":
                _on_behalf_of = _obo[:255]
        _xff = request.headers.get("X-Forwarded-For")
        _client_ip = _xff.split(",")[-1].strip() if _xff else (request.remote_addr or "unknown")
        entry = ApiAuditLog(
            timestamp=datetime.now(timezone.utc),
            user=user or "anonymous",
            token_id=g.get("token_id"),
            token_name=g.get("token_name"),
            token_type=g.get("token_type"),
            method=request.method,
            path=request.path,
            status_code=status_code,
            ip=_client_ip,
            user_agent=(request.headers.get("User-Agent", "") or "")[:512],
            request_id=g.get("request_id"),
            duration_ms=g.get("request_duration_ms"),
            denied_reason=denied_reason,
            actor_type=_actor_type,
            source_ref=_source_ref,
            on_behalf_of=_on_behalf_of,
            via_ip=request.remote_addr or None,
        )
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.debug("Failed to write audit log entry")


def validate_permissions_structure(permissions: dict) -> Tuple[bool, str]:
    """Validate that a permissions dict has the expected structure."""
    if not isinstance(permissions, dict):
        return False, "permissions must be a JSON object"

    allow = permissions.get("allow")
    if not allow or not isinstance(allow, dict):
        return False, "permissions.allow is required and must be a non-empty object"

    valid_methods = {"GET", "POST", "PUT", "DELETE", "*"}

    for path, methods in allow.items():
        if not isinstance(path, str) or not path.startswith("/api/"):
            return False, f"Invalid allow path: {path} (must start with /api/)"
        if not isinstance(methods, list) or not methods:
            return False, f"Methods for path {path} must be a non-empty list"
        for m in methods:
            if m not in valid_methods:
                return False, f"Invalid method '{m}' for path {path}"

    deny = permissions.get("deny")
    if deny is not None:
        if not isinstance(deny, dict):
            return False, "permissions.deny must be an object if provided"
        for path, methods in deny.items():
            if not isinstance(path, str) or not path.startswith("/api/"):
                return False, f"Invalid deny path: {path} (must start with /api/)"
            if not isinstance(methods, list) or not methods:
                return False, f"Methods for deny path {path} must be a non-empty list"
            for m in methods:
                if m not in valid_methods:
                    return False, f"Invalid method '{m}' for deny path {path}"

    return True, "ok"
