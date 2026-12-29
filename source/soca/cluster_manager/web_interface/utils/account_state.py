# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Directory account state, read back for the auth decorators and the daily
credential reconciliation. A verdict is one of:

    "active"    resolves and carries no disable marker
    "disabled"  resolves and is disabled
    "missing"   nothing under the people search base matches the name
    "unknown"   the lookup itself did not complete

"unknown" is never cached and never blocks: a directory outage must not
suspend credentials or end sessions cluster-wide.
"""

import logging

import config
from utils.cache.decorator import soca_cache
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.identity_provider_client import SocaIdentityProviderClient
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

ACCOUNT_ACTIVE = "active"
ACCOUNT_DISABLED = "disabled"
ACCOUNT_MISSING = "missing"
ACCOUNT_UNKNOWN = "unknown"

_AD_PROVIDERS = frozenset(
    {"existing_active_directory", "aws_ds_managed_activedirectory"}
)

# userAccountControl bit 2, [MS-ADTS] 2.2.16.
_ACCOUNTDISABLE = 0x0002

# OpenLDAP and its derivatives carry no single disable flag. These are the two
# markers a directory server sets for an administratively locked account.
_OPENLDAP_LOCK_ATTRIBUTES = ("nsAccountLock", "pwdAccountLockedTime")

_AD_ATTRIBUTES = ["sAMAccountName", "userAccountControl"]
_OPENLDAP_ATTRIBUTES = ["uid"] + list(_OPENLDAP_LOCK_ATTRIBUTES)


def _first_value(attrs: dict, key: str):
    """The first value the directory returned for `key`, or None."""
    for _key, _values in (attrs or {}).items():
        if _key.lower() != key.lower():
            continue
        if Validators.is_list_not_empty(value=_values):
            return _values[0]
        return _values
    return None


def _is_ad(provider: str) -> bool:
    return Validators.is_string(value=provider) and provider.lower() in _AD_PROVIDERS


def _ad_is_disabled(attrs: dict) -> bool:
    _raw = _first_value(attrs=attrs, key="userAccountControl")
    if _raw is None:
        return False
    _cast = SocaCastEngine(data=_raw).cast_as(expected_type=int)
    if not _cast.success:
        logger.warning("userAccountControl %s is not an integer", _raw)
        return False
    return bool(_cast.message & _ACCOUNTDISABLE)


def _openldap_is_disabled(attrs: dict) -> bool:
    for _attribute in _OPENLDAP_LOCK_ATTRIBUTES:
        _raw = _first_value(attrs=attrs, key=_attribute)
        if _raw is None:
            continue
        if Validators.is_string(value=_raw) and _raw.strip().lower() == "false":
            continue
        return True
    return False


def resolve_account_state(user: str) -> SocaResponse:
    """Read `user` back from the directory. Uncached.

    message is "active", "disabled" or "missing". A SocaError means the lookup
    did not complete and the caller must treat the state as unknown.
    """
    _name = user.strip() if Validators.is_string(value=user) else user
    if not Validators.is_string_not_empty(value=_name):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="An account state lookup needs a user name"
        )

    _provider = config.Config.DIRECTORY_AUTH_PROVIDER
    _search_base = config.Config.DIRECTORY_PEOPLE_SEARCH_BASE
    if not Validators.is_string_not_empty(value=_search_base):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="people_search_base is not set, account state is unknown"
        )

    _escaped = SocaIdentityProviderClient.escape_filter_value(value=_name)
    if _is_ad(provider=_provider):
        _filter = (
            f"(&(objectCategory=person)(objectClass=user)"
            f"(sAMAccountName={_escaped}))"
        )
        _attributes = _AD_ATTRIBUTES
    else:
        _filter = f"(&(objectClass=person)(uid={_escaped}))"
        _attributes = _OPENLDAP_ATTRIBUTES

    _client = SocaIdentityProviderClient()
    _initialized = _client.initialize()
    if not _initialized.success:
        return _initialized
    _bound = _client.bind_as_service_account()
    if not _bound.success:
        return _bound

    _search = _client.search(
        base=_search_base, filter=_filter, attr_list=_attributes
    )
    if not _search.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to read the state of {user}: {_search.message}"
        )

    # A zero-result search is success=True with an empty list, so emptiness is
    # tested on its own or "not found" reads as "found".
    if not _search.message:
        return SocaResponse(success=True, message=ACCOUNT_MISSING)

    _dn, _attrs = _search.message[0]
    if _is_ad(provider=_provider):
        _disabled = _ad_is_disabled(attrs=_attrs)
    else:
        _disabled = _openldap_is_disabled(attrs=_attrs)

    return SocaResponse(
        success=True, message=ACCOUNT_DISABLED if _disabled else ACCOUNT_ACTIVE
    )


@soca_cache(prefix="edh:webui:account_state", ttl=300)
def _cached_account_state(user: str) -> SocaResponse:
    """resolve_account_state behind the request-path cache.

    @soca_cache stores successful responses only, so a definitive verdict is
    cached for 300s and a lookup failure is re-tried on the next request.
    """
    return resolve_account_state(user=user)


def account_state(user: str) -> SocaResponse:
    """Cached (300s) account state. message is one of the four verdicts."""
    try:
        _state = _cached_account_state(user=user)
    except Exception as err:
        logger.warning("Account state lookup failed for %s: %s", user, err)
        return SocaResponse(success=True, message=ACCOUNT_UNKNOWN)
    if _state.get("success") is not True:
        logger.warning(
            "Account state for %s is unknown: %s", user, _state.get("message")
        )
        return SocaResponse(success=True, message=ACCOUNT_UNKNOWN)
    _verdict = _state.get("message")
    if _verdict not in (ACCOUNT_ACTIVE, ACCOUNT_DISABLED, ACCOUNT_MISSING):
        return SocaResponse(success=True, message=ACCOUNT_UNKNOWN)
    return SocaResponse(success=True, message=_verdict)


def account_blocks_access(user: str) -> SocaResponse:
    """Whether `user` must be refused, as SocaResponse(message=<bool>).

    True only for a DEFINITIVE missing or disabled verdict. An unknown state
    never blocks, so a directory outage cannot lock every user out at once.
    """
    _verdict = account_state(user=user).get("message")
    if _verdict in (ACCOUNT_DISABLED, ACCOUNT_MISSING):
        logger.warning("Refusing %s: the directory reports %s", user, _verdict)
        return SocaResponse(success=True, message=True)
    return SocaResponse(success=True, message=False)
