# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import os
import pwd
import secrets
from urllib.parse import urlencode, urljoin

from authlib.integrations.requests_client import OAuth2Session
from flask import current_app, session
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError

import config
from api.v1.ldap.user import (
    adopt_home,
    check_ad_authentication_groups,
    create_home,
)
from utils.error import SocaError
from utils.identity_provider_client import resolve_login_name
from utils.oidc_provider import (
    SIGNING_ALGORITHMS,
    provider_metadata,
    provider_settings,
)
from utils.oidc_provider import signing_keys as _signing_keys
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

SESSION_STATE = "sso_state"
SESSION_NONCE = "sso_nonce"
SESSION_VERIFIER = "sso_verifier"
SESSION_NEXT = "sso_next"
SESSION_ID_TOKEN = "sso_id_token"

_CLOCK_LEEWAY = 60
_TOKEN_TIMEOUT = 10
_REJECTED = "Not authorized on this cluster."


def _oauth_session(settings: dict) -> OAuth2Session:
    return OAuth2Session(
        client_id=settings["client_id"],
        client_secret=settings["client_secret"],
        scope=settings["scopes"],
        redirect_uri=settings["redirect_uri"],
        code_challenge_method="S256",
        token_endpoint_auth_method=(
            "client_secret_basic" if settings["client_secret"] else "none"
        ),
        default_timeout=_TOKEN_TIMEOUT,
    )


def _ready() -> SocaResponse:
    _settings = provider_settings()
    if _settings.get("success") is not True:
        return _settings
    _metadata = provider_metadata(issuer=_settings.get("message")["issuer"])
    if _metadata.get("success") is not True:
        return _metadata
    return SocaResponse(
        success=True,
        message={
            "settings": _settings.get("message"),
            "metadata": _metadata.get("message"),
        },
    )


def authorization_redirect(next_path: str = "/") -> SocaResponse:
    _ready_response = _ready()
    if _ready_response.get("success") is not True:
        return _ready_response

    _settings = _ready_response.get("message")["settings"]
    _metadata = _ready_response.get("message")["metadata"]

    _state = secrets.token_urlsafe(32)
    _nonce = secrets.token_urlsafe(32)
    _verifier = secrets.token_urlsafe(64)

    _url, _issued_state = _oauth_session(settings=_settings).create_authorization_url(
        _metadata["authorization_endpoint"],
        state=_state,
        code_verifier=_verifier,
        nonce=_nonce,
    )

    session[SESSION_STATE] = _issued_state
    session[SESSION_NONCE] = _nonce
    session[SESSION_VERIFIER] = _verifier
    session[SESSION_NEXT] = next_path

    return SocaResponse(success=True, message=_url)


def _consume(key: str):
    _value = session.get(key)
    session.pop(key, None)
    return _value


def _decode_id_token(id_token: str, settings: dict, metadata: dict, nonce: str):
    _claims_registry = jwt.JWTClaimsRegistry(
        leeway=_CLOCK_LEEWAY,
        iss={"essential": True, "values": [metadata["issuer"]]},
        aud={"essential": True, "values": [settings["client_id"]]},
        exp={"essential": True},
        nonce={"essential": True, "value": nonce},
        token_use={"value": "id"},
    )

    _keys = _signing_keys(jwks_uri=metadata["jwks_uri"])
    if _keys.get("success") is not True:
        return SocaError.GENERIC_ERROR(
            helper=f"ID token rejected: {_keys.get('message')}"
        )

    _token = None
    _last_error = None
    try:
        _token = jwt.decode(
            id_token, _keys.get("message"), algorithms=SIGNING_ALGORITHMS
        )
    except InvalidKeyIdError as _err:
        # An unknown key id is the only failure a rotated signing key produces.
        # A malformed, forged or replayed token raises DecodeError,
        # BadSignatureError or UnsupportedAlgorithmError instead and keeps the
        # cached key set, so it cannot force a request to the provider.
        _last_error = f"{type(_err).__name__}: {_err}"
        _refreshed = _signing_keys(jwks_uri=metadata["jwks_uri"], refresh=True)
        if _refreshed.get("success") is not True:
            _last_error = _refreshed.get("message")
        else:
            try:
                _token = jwt.decode(
                    id_token, _refreshed.get("message"), algorithms=SIGNING_ALGORITHMS
                )
            except Exception as _retry_err:
                _last_error = f"{type(_retry_err).__name__}: {_retry_err}"
    except Exception as _err:
        _last_error = f"{type(_err).__name__}: {_err}"

    if _token is None:
        return SocaError.GENERIC_ERROR(helper=f"ID token rejected: {_last_error}")

    try:
        _claims_registry.validate(_token.claims)
    except Exception as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"ID token rejected: {type(_err).__name__}: {_err}"
        )

    return SocaResponse(success=True, message=_token.claims)


def _username_from_claims(claims: dict, settings: dict) -> SocaResponse:
    _claim_name = settings["username_claim"]
    _raw = claims.get(_claim_name)
    if not Validators.is_string_not_empty(value=_raw):
        return SocaError.GENERIC_ERROR(
            helper=f"No {_claim_name} claim in the ID token"
        )

    _verified = claims.get(f"{_claim_name}_verified")
    _is_verified = (
        _verified is True
        or (Validators.is_int(value=_verified) and _verified == 1)
        or (
            Validators.is_string(value=_verified)
            and _verified.strip().lower() in ("true", "1")
        )
    )
    # email_verified is the one standard flag; an absent one fails closed unless the operator opts out.
    _must_be_verified = _claim_name == "email" and settings.get(
        "username_claim_require_verified", True
    )
    if not _is_verified and (_verified is not None or _must_be_verified):
        logger.error("%s claim is not marked verified by the provider", _claim_name)
        return SocaError.GENERIC_ERROR(helper=_REJECTED)

    _value = _raw.strip()
    # The domain follows the LAST @.
    _local, _at, _domain = _value.rpartition("@")
    _permitted = settings["username_claim_domains"]
    if _permitted and (not _at or _domain.lower() not in _permitted):
        logger.error(
            "%s claim domain %s is not in username_claim_domains",
            _claim_name,
            _domain if _at else "(none)",
        )
        return SocaError.GENERIC_ERROR(helper=_REJECTED)
    if settings["username_claim_strip_domain"] and _at:
        if not _permitted:
            # Stripping with no allowlist maps any domain the provider asserts
            # onto a directory account by local part.
            logger.error(
                "%s claim carries a domain, username_claim_strip_domain is on and "
                "username_claim_domains is empty. Set that key to the domains this "
                "provider owns",
                _claim_name,
            )
            return SocaError.GENERIC_ERROR(helper=_REJECTED)
        _value = _local

    if not Validators.is_string_not_empty(value=_value):
        return SocaError.GENERIC_ERROR(
            helper=f"{_claim_name} claim is empty after stripping the domain"
        )
    return SocaResponse(success=True, message=_value)


def _ensure_home(username: str) -> SocaResponse:
    _group = f"{username}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
    _home = f"{config.Config.USER_HOME}/{username}"
    if os.path.lexists(_home):
        _adopted = adopt_home(username=username, group=_group)
        if _adopted.success is False:
            logger.error("%s unusable as a home for %s", _home, username)
            return SocaError.IDENTITY_PROVIDER_ERROR(helper=_REJECTED)
        return SocaResponse(success=True, message=_adopted.message)
    if not create_home(username=username, group=_group).success:
        logger.error("Unable to create %s for %s", _home, username)
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=_REJECTED)
    return SocaResponse(success=True, message="created")


def complete_authorization(code: str, state: str) -> SocaResponse:
    _expected_state = _consume(key=SESSION_STATE)
    _nonce = _consume(key=SESSION_NONCE)
    _verifier = _consume(key=SESSION_VERIFIER)
    _next = _consume(key=SESSION_NEXT) or "/"

    if not Validators.is_string_not_empty(value=code):
        return SocaError.GENERIC_ERROR(helper="No code in callback")

    if not Validators.is_string_not_empty(value=_expected_state):
        return SocaError.GENERIC_ERROR(
            helper="No SSO request in session"
        )

    if not Validators.is_string_not_empty(
        value=state
    ) or not secrets.compare_digest(state, _expected_state):
        logger.error("SSO state mismatch")
        return SocaError.GENERIC_ERROR(helper="SSO state mismatch")

    _ready_response = _ready()
    if _ready_response.get("success") is not True:
        return _ready_response

    _settings = _ready_response.get("message")["settings"]
    _metadata = _ready_response.get("message")["metadata"]

    try:
        _token_response = _oauth_session(settings=_settings).fetch_token(
            url=_metadata["token_endpoint"],
            grant_type="authorization_code",
            code=code,
            code_verifier=_verifier,
            redirect_uri=_settings["redirect_uri"],
        )
    except Exception as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"Token exchange refused: {type(_err).__name__}: {_err}"
        )

    if not Validators.is_dict(value=_token_response):
        return SocaError.GENERIC_ERROR(helper="No token payload")

    _id_token = _token_response.get("id_token")
    if not Validators.is_string_not_empty(value=_id_token):
        return SocaError.GENERIC_ERROR(
            helper="No id_token. Check the openid scope on this client"
        )

    _claims = _decode_id_token(
        id_token=_id_token, settings=_settings, metadata=_metadata, nonce=_nonce
    )
    if _claims.get("success") is not True:
        return _claims

    _claimed = _username_from_claims(
        claims=_claims.get("message"), settings=_settings
    )
    if _claimed.get("success") is not True:
        return _claimed

    _resolved = resolve_login_name(login=_claimed.get("message"))
    if _resolved.get("success") is not True:
        logger.error(
            "Claim not resolved: %s",
            _resolved.get("message"),
        )
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=_REJECTED)

    _user = _resolved.get("message")["username"]

    _groups = check_ad_authentication_groups(username=_user)
    if _groups.get("success") is not True:
        logger.error(
            "%s not in an authorized group: %s",
            _user,
            _groups.get("message"),
        )
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=_REJECTED
        )

    try:
        pwd.getpwnam(_user)
    except KeyError:
        logger.error("No POSIX entry for %s", _user)
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=_REJECTED)

    _home_result = _ensure_home(username=_user)
    if _home_result.get("success") is not True:
        return _home_result

    current_app.session_interface.regenerate(session)
    session["user"] = _user
    session[SESSION_ID_TOKEN] = _id_token

    logger.info("SSO login accepted for %s from issuer %s", _user, _metadata["issuer"])
    return SocaResponse(success=True, message={"user": _user, "next": _next})


def logout_redirect(post_logout_path: str = "/login") -> SocaResponse:
    """
    End-session URL at the provider, or success=False when there is none.

    Read BEFORE the local session is cleared: the hint comes from it.
    """
    _id_token = session.get(SESSION_ID_TOKEN)

    _ready_response = _ready()
    if _ready_response.get("success") is not True:
        return _ready_response

    _settings = _ready_response.get("message")["settings"]
    _metadata = _ready_response.get("message")["metadata"]

    _endpoint = _metadata.get("end_session_endpoint")
    if not Validators.is_string_not_empty(value=_endpoint):
        return SocaError.GENERIC_ERROR(
            helper="No end_session_endpoint"
        )

    _target = urljoin(_settings["redirect_uri"], post_logout_path)
    _params = {
        "client_id": _settings["client_id"],
        "logout_uri": _target,
        "post_logout_redirect_uri": _target,
    }
    if Validators.is_string_not_empty(value=_id_token):
        _params["id_token_hint"] = _id_token

    return SocaResponse(
        success=True, message=f"{_endpoint}?{urlencode(_params)}"
    )
