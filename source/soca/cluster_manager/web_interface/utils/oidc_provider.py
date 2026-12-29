# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import time
from typing import Any, Optional

from joserfc.jwk import KeySet

from utils.aws.secretsmanager_client import SocaSecret
from utils.config import CONFIG_KEY_NOT_FOUND_MESSAGE, SocaConfig
from utils.error import SocaError
from utils.http_client import SocaHttpClient
from utils.cache.decorator import soca_cache
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

SSO_CONFIG_PREFIX = "/configuration/WebInterface/Sso"
DISCOVERY_PATH = "/.well-known/openid-configuration"
SIGNING_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]
DEFAULT_SCOPES = "openid email profile"
DEFAULT_USERNAME_CLAIM = "email"

# username_claim_domains value meaning "accept any domain". SSM refuses an
# empty parameter value, so the key carries this instead. Written by
# edhctl sso configure (tools/edhctl/commands/sso.py NO_CLAIM_DOMAINS).
NO_CLAIM_DOMAINS = "none"

_METADATA_TTL = 3600
_KEYS_TTL = 3600
_EMPTY_TTL = 30
_SECRET_TTL = 300
_REFRESH_COOLDOWN = 60
_HTTP_TIMEOUT = 10

_CACHE: dict = {"keys": {}, "secret": {}}
_UNREADABLE = object()

# Last value this process read for each security switch, so a transient config
# failure keeps the real answer instead of falling back to the closed default.
_LAST_KNOWN: dict = {}

# When each key set was last fetched, so a refresh has a floor between attempts.
_LAST_FETCH: dict = {}


def _config_string(key: str, default: Optional[str] = None) -> Optional[str]:
    _read = SocaConfig(key=f"{SSO_CONFIG_PREFIX}/{key}").get_value(
        default=default, allow_unknown_key=True
    )
    if _read.get("success") is not True:
        return default
    _value = _read.get("message")
    if not Validators.is_string_not_empty(value=_value):
        return default
    return _value.strip()


def _switch(key: str) -> Optional[bool]:
    """A security switch, or None when it could not be read.

    Read with no default on purpose: get_value folds BOTH a missing key and an
    arbitrary SSM error into the default when one is supplied, and answers
    success=True, so a default makes an unreadable switch indistinguishable
    from one that is off.
    """
    _read = SocaConfig(key=f"{SSO_CONFIG_PREFIX}/{key}").get_value(
        allow_unknown_key=True
    )
    if _read.get("success") is True:
        _cast = SocaCastEngine(data=_read.get("message")).cast_as(expected_type=bool)
        if _cast.get("success") is not True:
            # A switch holding something that is not a bool is a misconfigured
            # switch, not an off one.
            return _LAST_KNOWN.get(key)
        _LAST_KNOWN[key] = _cast.get("message")
        return _cast.get("message")
    if _read.get("message") == CONFIG_KEY_NOT_FOUND_MESSAGE:
        _LAST_KNOWN[key] = False
        return False
    return _LAST_KNOWN.get(key)


def sso_enabled() -> SocaResponse:
    """Whether single sign-on is on. message is always a bool.

    Callers MUST test `message is True`: a SocaResponse object is truthy, so a
    bare truth test on the return value reads as enabled whatever it holds.
    """
    return SocaResponse(success=True, message=_switch(key="enabled") is True)


def password_login_allowed() -> SocaResponse:
    """Whether the password form may be used. message is always a bool.

    Callers MUST test `message is True` and treat anything else as not
    allowed, so an unexpected value closes the gate rather than opening it.
    """
    _enabled = _switch(key="enabled")
    # Unreadable and never read in this process. Refusing the password path is
    # the safe side: admitting it reopens the form on a cluster that turned it
    # off, and a cluster that never configured SSO answers False here instead,
    # because its key is absent rather than unreadable.
    if _enabled is None:
        return SocaResponse(success=True, message=False)
    if _enabled is False:
        return SocaResponse(success=True, message=True)
    return SocaResponse(
        success=True, message=_switch(key="allow_password_fallback") is True
    )


def _client_secret(secret_arn: str) -> SocaResponse:
    """The client secret, cached in this process only.

    Never in the shared cache: a serialized entry puts the secret in that
    backend in plaintext, readable by anything holding access to it.
    """
    _hit = _cached(bucket="secret", key=secret_arn)
    if _hit is _UNREADABLE:
        return SocaError.GENERIC_ERROR(
            helper=f"Client secret unreadable: {secret_arn}"
        )
    if _hit is not None:
        return SocaResponse(success=True, message=_hit)

    _read = SocaSecret(secret_id=secret_arn, secret_id_prefix="").get_secret()
    if _read.get("success") is not True:
        _store(bucket="secret", key=secret_arn, value=_UNREADABLE, ttl=_EMPTY_TTL)
        return SocaError.GENERIC_ERROR(
            helper=f"Client secret unreadable: {secret_arn}"
        )
    _payload = _read.get("message")
    if not Validators.is_dict(value=_payload):
        _store(bucket="secret", key=secret_arn, value=_UNREADABLE, ttl=_EMPTY_TTL)
        return SocaError.GENERIC_ERROR(
            helper="Client secret is not a JSON object"
        )
    _secret = _payload.get("client_secret")
    if not Validators.is_string_not_empty(value=_secret):
        _store(bucket="secret", key=secret_arn, value=_UNREADABLE, ttl=_EMPTY_TTL)
        return SocaError.GENERIC_ERROR(
            helper="Client secret has no client_secret key"
        )
    _store(bucket="secret", key=secret_arn, value=_secret, ttl=_SECRET_TTL)
    return SocaResponse(success=True, message=_secret)


def provider_settings() -> SocaResponse:
    _issuer = _config_string(key="issuer")
    _client_id = _config_string(key="client_id")
    _redirect_uri = _config_string(key="redirect_uri")
    _secret_arn = _config_string(key="client_secret_secret_arn")

    for _name, _value in (
        ("issuer", _issuer),
        ("client_id", _client_id),
        ("redirect_uri", _redirect_uri),
    ):
        if not Validators.is_string_not_empty(value=_value):
            return SocaError.GENERIC_ERROR(
                helper=f"SSO is enabled but {SSO_CONFIG_PREFIX}/{_name} is not set"
            )

    if not _issuer.startswith("https://"):
        return SocaError.GENERIC_ERROR(
            helper=f"{SSO_CONFIG_PREFIX}/issuer must be an https URL"
        )

    # Cached per worker process. Without it every unauthenticated request to a
    # protected page drives a GetSecretValue call, because the authorization
    # redirect resolves settings on each hit.
    _secret = None
    if Validators.is_string_not_empty(value=_secret_arn):
        _read = _client_secret(secret_arn=_secret_arn)
        if _read.get("success") is not True:
            return _read
        _secret = _read.get("message")

    return SocaResponse(
        success=True,
        message={
            "issuer": _issuer.rstrip("/"),
            "client_id": _client_id,
            "client_secret": _secret,
            "redirect_uri": _redirect_uri,
            "scopes": _config_string(key="scopes", default=DEFAULT_SCOPES),
            "username_claim": _config_string(
                key="username_claim", default=DEFAULT_USERNAME_CLAIM
            ),
            "username_claim_strip_domain": _config_string(
                key="username_claim_strip_domain", default="true"
            ).lower()
            == "true",
            "username_claim_domains": _claim_domains(),
            "username_claim_require_verified": _config_string(
                key="username_claim_require_verified", default="true"
            ).lower()
            != "false",
        },
    )


def _fetch_json(url: str) -> SocaResponse:
    _response = SocaHttpClient(
        endpoint=url, timeout=_HTTP_TIMEOUT, verify=True
    ).get()
    if _response.get("success") is not True:
        return SocaError.HTTP_ERROR(
            endpoint=url,
            method="get",
            helper=f"Unable to read {url}: {_response.get('message')}",
        )
    _payload = _response.get("message")
    if not Validators.is_dict(value=_payload):
        return SocaError.HTTP_ERROR(
            endpoint=url, method="get", helper=f"{url} did not answer a JSON object"
        )
    return SocaResponse(success=True, message=_payload)


def _cached(bucket: str, key: str) -> Optional[Any]:
    """In-process TTL lookup for the key set and the client secret.

    soca_cache covers the metadata read. It cannot cover the key set: it caches
    successful responses only, so a broken key set would be refetched on every
    request, which is the amplification the decode path already guards against;
    its key includes every argument, so the refresh flag would address a second
    entry rather than bypass the first; and a KeySet is not JSON-safe, so the
    json serializer would decline to store it and pickle is not acceptable for
    a value fetched from a remote provider.

    It must not cover the client secret: any serialized entry puts the secret in
    the shared cache backend in plaintext. The cost is one read per worker
    process per TTL rather than one per cluster.
    """
    _entry = _CACHE[bucket].get(key)
    if _entry and time.time() < _entry["expires"]:
        return _entry["value"]
    return None


def _store(bucket: str, key: str, value: Any, ttl: int) -> None:
    _CACHE[bucket][key] = {"value": value, "expires": time.time() + ttl}


def _claim_domains() -> frozenset:
    """Domains the username claim may carry, lower-cased. Empty accepts any domain."""
    _raw = _config_string(key="username_claim_domains", default="")
    if _raw.strip().lower() == NO_CLAIM_DOMAINS:
        return frozenset()
    return frozenset(
        _d.strip().lower().lstrip("@") for _d in _raw.split(",") if _d.strip()
    )


@soca_cache(prefix="oidc_metadata", ttl=_METADATA_TTL, serializer="json")
def provider_metadata(issuer: str) -> SocaResponse:
    _read = _fetch_json(url=f"{issuer}{DISCOVERY_PATH}")
    if _read.get("success") is not True:
        return _read

    _metadata = _read.get("message")
    for _required in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not Validators.is_string_not_empty(value=_metadata.get(_required)):
            return SocaError.GENERIC_ERROR(
                helper=f"Discovery document has no {_required}"
            )

    if _metadata.get("issuer").rstrip("/") != issuer:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"Discovery issuer {_metadata.get('issuer')} does not match {issuer}"
            )
        )

    return SocaResponse(success=True, message=_metadata)


def _after_failed_fetch(jwks_uri: str, cached: Any, failure: SocaResponse) -> SocaResponse:
    """Keep a good key set through a failed refetch rather than evicting it."""
    if cached is not None and cached is not _UNREADABLE:
        logger.warning(
            "Key set refetch failed for %s, keeping the cached one", jwks_uri
        )
        return SocaResponse(success=True, message=cached)
    _store(bucket="keys", key=jwks_uri, value=_UNREADABLE, ttl=_EMPTY_TTL)
    return failure


def signing_keys(jwks_uri: str, refresh: bool = False) -> SocaResponse:
    _hit = _cached(bucket="keys", key=jwks_uri)

    # An unknown key id is attacker-reachable: joserfc resolves the kid before
    # it verifies the signature, so a token carrying any random kid and no
    # valid signature reaches the refresh path. Bound how often that leaves
    # this host.
    _last = _LAST_FETCH.get(jwks_uri)
    if refresh and _last is not None and (time.time() - _last) < _REFRESH_COOLDOWN:
        refresh = False

    if not refresh:
        if _hit is _UNREADABLE:
            return SocaError.GENERIC_ERROR(
                helper=f"Key set unreadable: {jwks_uri}"
            )
        if _hit is not None:
            return SocaResponse(success=True, message=_hit)

    _LAST_FETCH[jwks_uri] = time.time()
    _read = _fetch_json(url=jwks_uri)
    if _read.get("success") is not True:
        return _after_failed_fetch(jwks_uri=jwks_uri, cached=_hit, failure=_read)

    try:
        _key_set = KeySet.import_key_set(_read.get("message"))
    except Exception as _err:
        return _after_failed_fetch(
            jwks_uri=jwks_uri,
            cached=_hit,
            failure=SocaError.GENERIC_ERROR(
                helper=f"Key set parse failed for {jwks_uri}: {_err}"
            ),
        )

    _store(bucket="keys", key=jwks_uri, value=_key_set, ttl=_KEYS_TTL)
    return SocaResponse(success=True, message=_key_set)
