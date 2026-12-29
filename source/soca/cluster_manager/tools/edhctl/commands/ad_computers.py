# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
`edhctl ad computers` -- inspect and prune the AD computer objects EDH creates.
"""

from __future__ import annotations

import datetime
import hashlib
import re
from typing import Optional

import click
from botocore.exceptions import ClientError

from commands.common import confirm, is_controller_instance, print_output
from utils.aws.boto3_wrapper import get_boto
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.identity_provider_client import SocaIdentityProviderClient
from utils.response import SocaResponse
from utils.validators import Validators

EDH_COMPUTER_NAME = re.compile(r"^EDH-[0-9A-F]{10}$")
SECONDS_PER_DAY = 86400
# edhctl ad verify names its throwaway objects with this prefix. Deliberately
# not EDH_COMPUTER_NAME's shape, so a probe can never be read as a node.
PROBE_OBJECT_PREFIX = "EDHVFY"

# Read off the client once, so a caller never imports python-ldap and a test
# that substitutes the client class does not take the constants with it.
_SCOPE_BASE = SocaIdentityProviderClient.SCOPE_BASE
_SCOPE_ONELEVEL = SocaIdentityProviderClient.SCOPE_ONELEVEL
_SCOPE_SUBTREE = SocaIdentityProviderClient.SCOPE_SUBTREE
_OPT_REFERRALS = SocaIdentityProviderClient.OPT_REFERRALS

DELETE_ENABLED = False

# Windows FILETIME ticks since 1601-01-01; 0 and 0x7FFFFFFFFFFFFFFF mean never.
_FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
_FILETIME_NEVER = (0, 0x7FFFFFFFFFFFFFFF)

_UAC_FLAGS = {
    0x0002: "ACCOUNTDISABLE",
    0x0020: "PASSWD_NOTREQD",
    0x0080: "ENCRYPTED_TEXT_PWD_ALLOWED",
    0x0200: "NORMAL_ACCOUNT",
    0x0800: "INTERDOMAIN_TRUST_ACCOUNT",
    0x1000: "WORKSTATION_TRUST_ACCOUNT",
    0x2000: "SERVER_TRUST_ACCOUNT",
    0x10000: "DONT_EXPIRE_PASSWORD",
    0x40000: "SMARTCARD_REQUIRED",
    0x80000: "TRUSTED_FOR_DELEGATION",
    0x100000: "NOT_DELEGATED",
    0x200000: "USE_DES_KEY_ONLY",
    0x400000: "DONT_REQ_PREAUTH",
    0x800000: "PASSWORD_EXPIRED",
    0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    0x4000000: "PARTIAL_SECRETS_ACCOUNT",
}

_DEFAULT_ATTRS = [
    "sAMAccountName",
    "distinguishedName",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "servicePrincipalName",
    "userAccountControl",
    "whenCreated",
    "whenChanged",
    "pwdLastSet",
    "lastLogonTimestamp",
    "description",
    "memberOf",
]

_USER_ATTRS = _DEFAULT_ATTRS + [
    "displayName",
    "userPrincipalName",
    "mail",
    "cn",
    "givenName",
    "sn",
    "uid",
    "uidNumber",
    "gidNumber",
    "loginShell",
    "unixHomeDirectory",
    "homeDirectory",
    "primaryGroupID",
]

ALL_ATTRS = ["*"]

OBJECT_CLASS_COMPUTER = "computer"
OBJECT_CLASS_USER = "user"
OBJECT_CLASS_GROUP = "group"

_GROUP_ATTRS = [
    "sAMAccountName",
    "distinguishedName",
    "cn",
    "description",
    "member",
    "memberOf",
    "gidNumber",
    "groupType",
    "whenCreated",
    "whenChanged",
]

_GROUP_FILTER = "(objectClass=group)"

# objectClass=computer inherits from user; only objectCategory separates them.
_USER_FILTER = "(&(objectCategory=person)(objectClass=user))"



def _cluster_id() -> str:
    _resp = SocaConfig(key="/configuration/ClusterId").get_value()
    if _resp.get("success") is False:
        print_output(message=f"Unable to retrieve ClusterId: {_resp}", error=True)
    return _resp.get("message")


def _region() -> str:
    _resp = SocaConfig(key="/configuration/Region").get_value()
    if _resp.get("success") is False:
        print_output(message=f"Unable to retrieve Region: {_resp}", error=True)
    return _resp.get("message")


def _provider() -> str:
    _resp = SocaConfig(key="/configuration/UserDirectory/provider").get_value()
    if _resp.get("success") is False:
        print_output(message=f"Unable to retrieve UserDirectory provider: {_resp}", error=True)
    return _resp.get("message")


def _config_value(key: str) -> Optional[str]:
    """One config value, or None when the key is unset.

    An absent key answers success=False with the SSM error text in message.
    """
    _resp = SocaConfig(key=key).get_value()
    if not _resp.get("success"):
        return None
    return _resp.get("message")


def computer_name_for(
    cluster_id: str, region: str, instance_id: str
) -> SocaResponse:
    """The AD computer name a node derives for itself."""
    _payload = f"{cluster_id}-{region}-{instance_id}\n"
    return SocaResponse(
        success=True,
        message=f"EDH-{hashlib.sha1(_payload.encode()).hexdigest()[-10:].upper()}",
    )


def _default_search_base() -> str:
    """Where EDH puts its computer objects: OU=<short_name>,<domain_base>."""
    _short_name = _config_value(key="/configuration/UserDirectory/short_name")
    _domain_base = _config_value(key="/configuration/UserDirectory/domain_base")
    if not _short_name or not _domain_base:
        print_output(
            message="Unable to derive the default search base from "
            "/configuration/UserDirectory/{short_name,domain_base}. "
            "Pass --ou with the distinguished name to search.",
            error=True,
        )
    return f"OU={_short_name},{_domain_base}"


def _filetime(value: Optional[str]) -> Optional[str]:
    """Render a Windows FILETIME attribute as ISO 8601, or None for never."""
    if value in (None, ""):
        return None
    _cast = SocaCastEngine(data=value).cast_as(expected_type=int)
    if not _cast.success:
        return _as_text(value=value)
    _ticks = _cast.message
    if _ticks in _FILETIME_NEVER:
        return None
    try:
        return (
            _FILETIME_EPOCH + datetime.timedelta(microseconds=_ticks // 10)
        ).isoformat()
    except OverflowError:
        return _as_text(value=value)


def _generalized_time(value: Optional[str]) -> Optional[str]:
    """Render an AD generalizedTime (YYYYMMDDHHMMSS.0Z) as ISO 8601."""
    if not value:
        return None
    try:
        return (
            datetime.datetime.strptime(value.split(".")[0], "%Y%m%d%H%M%S")
            .replace(tzinfo=datetime.timezone.utc)
            .isoformat()
        )
    except ValueError:
        return _as_text(value=value)


def _decode_uac(value: Optional[str]) -> dict:
    if value in (None, ""):
        return {"raw": None, "flags": []}
    _cast = SocaCastEngine(data=value).cast_as(expected_type=int)
    if not _cast.success:
        return {"raw": value, "flags": []}
    _bits = _cast.message
    return {
        "raw": _bits,
        "flags": sorted(name for bit, name in _UAC_FLAGS.items() if _bits & bit),
    }


def _as_text(value) -> str:
    """A directory value or a count as text, through the cast engine."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.success:
        return _cast.message
    return ""


def _stripped_strings(entries: list) -> SocaResponse:
    """Each entry as trimmed text, dropping the empties. Message is the list."""
    return SocaResponse(
        success=True,
        message=[
            _as_text(value=_entry).strip()
            for _entry in entries
            if _as_text(value=_entry).strip()
        ],
    )


def _within(base: str, container: str) -> bool:
    """Is base the container itself, or below it? Suffix match, as elsewhere."""
    if not base or not container:
        return False
    return _as_text(value=base).lower().endswith(_as_text(value=container).lower())


def _first(attrs: dict, key: str) -> Optional[str]:
    _values = attrs.get(key) or []
    return _values[0] if _values else None


def _age_days(iso_timestamp: Optional[str]) -> SocaResponse:
    """Whole days since iso_timestamp. Unreadable or absent is a failure."""
    _seconds = _age_seconds(iso_timestamp=iso_timestamp)
    if not _seconds.success:
        return SocaResponse(success=False, message=None)
    _days = SocaCastEngine(data=_seconds.message // SECONDS_PER_DAY).cast_as(
        expected_type=int
    )
    if not _days.success:
        return SocaResponse(success=False, message=None)
    return SocaResponse(success=True, message=_days.message)


def _age_days_or_none(iso_timestamp: Optional[str]) -> Optional[int]:
    """Row fields carry a number or None, so the response is unwrapped here."""
    _days = _age_days(iso_timestamp=iso_timestamp)
    return _days.message if _days.success else None


def _age_seconds(iso_timestamp: Optional[str]) -> SocaResponse:
    """Seconds since iso_timestamp. Unreadable or absent is a failure."""
    if not iso_timestamp:
        return SocaResponse(success=False, message=None)
    try:
        _then = datetime.datetime.fromisoformat(iso_timestamp)
    except ValueError:
        return SocaResponse(success=False, message=None)
    if _then.tzinfo is None:
        _then = _then.replace(tzinfo=datetime.timezone.utc)
    return SocaResponse(
        success=True,
        message=(datetime.datetime.now(datetime.timezone.utc) - _then).total_seconds(),
    )


def _instance_index(cluster_id: str, region: str) -> SocaResponse:
    """Map every expected AD computer name in this cluster to its instance.

    Deliberately unfiltered by instance state: a recently terminated instance
    still answers here and holds its object back from the orphan set.
    """
    _index = {}
    _client = get_boto(service_name="ec2", region_name=region)
    if _client.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=f"Unable to get an EC2 client: {_client.get('message')}",
        )
    try:
        _ec2 = _client.get("message")
        _paginator = _ec2.get_paginator("describe_instances")
        # An EDH instance carries edh:* tags, never soca:*.
        for _page in _paginator.paginate(
            Filters=[{"Name": "tag:edh:ClusterId", "Values": [cluster_id]}]
        ):
            for _reservation in _page.get("Reservations", []):
                for _instance in _reservation.get("Instances", []):
                    _instance_id = _instance.get("InstanceId")
                    _tags = {
                        _t.get("Key"): _t.get("Value")
                        for _t in _instance.get("Tags", [])
                    }
                    _record = {
                        "instance_id": _instance_id,
                        "instance_state": (_instance.get("State") or {}).get("Name"),
                        "instance_name": _tags.get("Name"),
                        "node_type": _tags.get("edh:NodeType"),
                    }
                    _index[
                        computer_name_for(
                            cluster_id=cluster_id,
                            region=region,
                            instance_id=_instance_id,
                        ).message
                    ] = _record
                    _tagged = _tags.get("edh:ADComputerName")
                    if _tagged:
                        _index[_tagged.upper()] = _record
    except ClientError as err:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=f"Unable to list EC2 instances for cluster {cluster_id}: {err}. "
            f"Without the instance list an orphan cannot be told from a live "
            f"node, so this command will not guess.",
        )
    if not _index:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=f"No EC2 instances found tagged edh:ClusterId={cluster_id} in "
            f"{region}. Refusing to continue: with no instance list every "
            f"computer object would be reported as an orphan.",
        )
    return SocaResponse(success=True, message=_index)


def _require_active_directory() -> None:
    if not is_controller_instance():
        print_output(
            message="This command must run on the controller: it reads the directory "
            "service-account secret and binds to the directory from inside the "
            "VPC.",
            error=True,
        )
    _detected = _provider()
    if _detected not in ("aws_ds_managed_activedirectory", "existing_active_directory"):
        print_output(
            message=f"UserDirectory provider is {_detected}; computer objects exist only "
            f"on an Active Directory provider.",
            error=True,
        )


def _bind() -> SocaResponse:
    """A bound directory client. Message is the client, never a bare exit:
    the full-screen browser reports a bind failure on its status line."""
    _client = SocaIdentityProviderClient()
    # Referrals off: python-ldap chases them on a new unbound connection.
    _init = _client.initialize(options=[(_OPT_REFERRALS, 0)])
    if not _init.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to initialize the directory client: {_init}"
        )
    _bound = _client.bind_as_service_account()
    if not _bound.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to bind as the service account: {_bound}"
        )
    return SocaResponse(success=True, message=_client)


def _fetch(
    client: SocaIdentityProviderClient,
    base: str,
    name_filter: Optional[str] = None,
    scope: int = _SCOPE_SUBTREE,
    attr_list: Optional[list] = None,
) -> SocaResponse:
    """Computer objects under base. Message is the entry list.

    A failed search is returned, not exited: the browser reads through this
    on reload and widen, where exiting would end the full-screen session.
    """
    _filter = "(objectClass=computer)"
    if name_filter:
        _escaped = SocaIdentityProviderClient.escape_filter_value(
            value=name_filter
        )
        _filter = f"(&(objectClass=computer)(sAMAccountName={_escaped}))"
    _result = client.search(
        base=base, scope=scope, filter=_filter, attr_list=attr_list or _DEFAULT_ATTRS
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Directory search failed: {_result.message}"
        )
    return SocaResponse(success=True, message=_result.message)


def _fetch_users(
    client: SocaIdentityProviderClient,
    base: str,
    scope: int = _SCOPE_SUBTREE,
    attr_list: Optional[list] = None,
) -> SocaResponse:
    """Real user accounts under base, with computer accounts excluded."""
    _result = client.search(
        base=base, scope=scope, filter=_USER_FILTER,
        attr_list=attr_list or _USER_ATTRS,
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Directory user search failed: {_result.message}"
        )
    return SocaResponse(success=True, message=_result.message)


def _fetch_groups(
    client: SocaIdentityProviderClient,
    base: str,
    scope: int = _SCOPE_SUBTREE,
    attr_list: Optional[list] = None,
) -> SocaResponse:
    """Groups under base. Same shape as _fetch, so callers can concatenate."""
    _result = client.search(
        base=base,
        scope=scope,
        filter=_GROUP_FILTER,
        attr_list=attr_list or _GROUP_ATTRS,
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Directory group search failed: {_result.message}"
        )
    return SocaResponse(success=True, message=_result.message)


def _describe_group(dn: str, attrs: dict) -> dict:
    """A group in the same key set computers and users use."""
    _sam = (
        _first(attrs=attrs, key="sAMAccountName")
        or _first(attrs=attrs, key="cn")
        or ""
    ).rstrip("$")
    _members = [_as_text(value=_m) for _m in (attrs.get("member") or [])]
    return {
        "object_class": OBJECT_CLASS_GROUP,
        "name": _sam,
        "dn": dn,
        "edh_named": False,
        "instance_id": None,
        "instance_state": None,
        "instance_name": None,
        "node_type": None,
        "orphan": False,
        "dns_host_name": None,
        "operating_system": None,
        "operating_system_version": None,
        "service_principal_names": [],
        "user_account_control": {"raw": None, "flags": []},
        "when_created": _generalized_time(value=_first(attrs=attrs, key="whenCreated")),
        "when_changed": _generalized_time(value=_first(attrs=attrs, key="whenChanged")),
        "password_last_set": None,
        "password_age_days": None,
        "last_logon": None,
        "last_logon_age_days": None,
        "description": _first(attrs=attrs, key="description"),
        "member_of": attrs.get("memberOf") or [],
        "display_name": None,
        "user_principal_name": None,
        "mail": None,
        "enabled": True,
        "uid": None,
        "uid_number": None,
        "gid_number": _first(attrs=attrs, key="gidNumber"),
        "login_shell": None,
        "home_directory": None,
        "given_name": None,
        "surname": None,
        "primary_group_id": None,
        "members": _members,
        "group_type": _first(attrs=attrs, key="groupType"),
        "all_attributes": _all_attributes(attrs=attrs),
        "all_attrs_complete": False,
    }


def _all_attributes(attrs: dict) -> dict:
    """Every attribute the search returned, decoded, for the detail views."""
    _out = {}
    for _key, _values in (attrs or {}).items():
        _decoded = []
        for _v in _values or []:
            if Validators.is_bytes(value=_v):
                try:
                    _decoded.append(_v.decode("utf-8"))
                except UnicodeDecodeError:
                    # objectSid and objectGUID are binary.
                    _decoded.append(f"<{len(_v)} bytes, not text>")
            else:
                _decoded.append(_as_text(value=_v))
        _out[_key] = _decoded
    return _out


def _describe_user(dn: str, attrs: dict) -> dict:
    """A user account in the same key set a computer row uses."""
    _sam = (_first(attrs=attrs, key="sAMAccountName") or "").rstrip("$")
    _created = _generalized_time(value=_first(attrs=attrs, key="whenCreated"))
    _changed = _generalized_time(value=_first(attrs=attrs, key="whenChanged"))
    _pwd_set = _filetime(value=_first(attrs=attrs, key="pwdLastSet"))
    _last_logon = _filetime(value=_first(attrs=attrs, key="lastLogonTimestamp"))
    _uac = _decode_uac(value=_first(attrs=attrs, key="userAccountControl"))
    return {
        "object_class": OBJECT_CLASS_USER,
        "name": _sam,
        "dn": dn,
        "edh_named": False,
        "instance_id": None,
        "instance_state": None,
        "instance_name": None,
        "node_type": None,
        "orphan": False,
        "dns_host_name": None,
        "operating_system": None,
        "operating_system_version": None,
        "service_principal_names": attrs.get("servicePrincipalName") or [],
        "user_account_control": _uac,
        "when_created": _created,
        "when_changed": _changed,
        "password_last_set": _pwd_set,
        "password_age_days": _age_days_or_none(iso_timestamp=_pwd_set),
        "last_logon": _last_logon,
        "last_logon_age_days": _age_days_or_none(iso_timestamp=_last_logon),
        "description": _first(attrs=attrs, key="description"),
        "member_of": attrs.get("memberOf") or [],
        "display_name": _first(attrs=attrs, key="displayName"),
        "user_principal_name": _first(attrs=attrs, key="userPrincipalName"),
        "mail": _first(attrs=attrs, key="mail"),
        "enabled": "ACCOUNTDISABLE" not in (_uac.get("flags") or []),
        # unixHomeDirectory on AD, homeDirectory on the OpenLDAP path.
        "uid": _first(attrs=attrs, key="uid"),
        "uid_number": _first(attrs=attrs, key="uidNumber"),
        "gid_number": _first(attrs=attrs, key="gidNumber"),
        "login_shell": _first(attrs=attrs, key="loginShell"),
        "home_directory": (
            _first(attrs=attrs, key="unixHomeDirectory")
            or _first(attrs=attrs, key="homeDirectory")
        ),
        "given_name": _first(attrs=attrs, key="givenName"),
        "surname": _first(attrs=attrs, key="sn"),
        "primary_group_id": _first(attrs=attrs, key="primaryGroupID"),
        "members": [],
        "group_type": None,
        "all_attributes": _all_attributes(attrs=attrs),
        "all_attrs_complete": False,
    }


def _describe(dn: str, attrs: dict, instance_index: dict) -> dict:
    _sam = (_first(attrs=attrs, key="sAMAccountName") or "").rstrip("$")
    _created = _generalized_time(value=_first(attrs=attrs, key="whenCreated"))
    _changed = _generalized_time(value=_first(attrs=attrs, key="whenChanged"))
    _pwd_set = _filetime(value=_first(attrs=attrs, key="pwdLastSet"))
    _last_logon = _filetime(value=_first(attrs=attrs, key="lastLogonTimestamp"))
    _match = instance_index.get(_sam.upper())
    _is_edh_named = bool(EDH_COMPUTER_NAME.match(_sam.upper()))
    _uac = _decode_uac(value=_first(attrs=attrs, key="userAccountControl"))
    return {
        "object_class": OBJECT_CLASS_COMPUTER,
        "name": _sam,
        "dn": dn,
        "edh_named": _is_edh_named,
        "instance_id": (_match or {}).get("instance_id"),
        "instance_state": (_match or {}).get("instance_state"),
        "instance_name": (_match or {}).get("instance_name"),
        "node_type": (_match or {}).get("node_type"),
        # Orphan means EDH-named with no instance behind it.
        "orphan": _is_edh_named and _match is None,
        "dns_host_name": _first(attrs=attrs, key="dNSHostName"),
        "operating_system": _first(attrs=attrs, key="operatingSystem"),
        "operating_system_version": _first(attrs=attrs, key="operatingSystemVersion"),
        "service_principal_names": attrs.get("servicePrincipalName") or [],
        "user_account_control": _uac,
        "when_created": _created,
        "when_changed": _changed,
        "password_last_set": _pwd_set,
        "password_age_days": _age_days_or_none(iso_timestamp=_pwd_set),
        "last_logon": _last_logon,
        "last_logon_age_days": _age_days_or_none(iso_timestamp=_last_logon),
        "description": _first(attrs=attrs, key="description"),
        "member_of": attrs.get("memberOf") or [],
        # Present and empty so every object class is one row shape.
        "display_name": None,
        "user_principal_name": None,
        "mail": None,
        "enabled": "ACCOUNTDISABLE" not in (_uac.get("flags") or []),
        "uid": None,
        "uid_number": None,
        "gid_number": None,
        "login_shell": None,
        "home_directory": None,
        "given_name": None,
        "surname": None,
        "primary_group_id": None,
        "members": [],
        "group_type": None,
        "all_attributes": _all_attributes(attrs=attrs),
        "all_attrs_complete": False,
    }


def directory_context() -> SocaResponse:
    """Cluster id, region and cluster OU, for callers outside this module.

    Returns the failure rather than exiting, which the browser's reload path
    needs: exiting there tears the full-screen app down mid-session.
    """
    if not is_controller_instance():
        return SocaError.GENERIC_ERROR(
            helper="This must run on the controller: it reads the directory "
            "service-account secret and binds to the directory from inside "
            "the VPC."
        )
    _detected = _provider()
    if _detected not in ("aws_ds_managed_activedirectory", "existing_active_directory"):
        return SocaError.GENERIC_ERROR(
            helper=f"UserDirectory provider is {_detected}; computer objects "
            f"exist only on an Active Directory provider."
        )
    _values = {}
    for _field, _key in (
        ("cluster_id", "/configuration/ClusterId"),
        ("region", "/configuration/Region"),
        ("short_name", "/configuration/UserDirectory/short_name"),
        ("domain_base", "/configuration/UserDirectory/domain_base"),
    ):
        _value = _config_value(key=_key)
        if not _value:
            return SocaError.SOCA_CONFIG_KEY_VERIFIER(
                helper=f"Unable to read {_key}."
            )
        _values[_field] = _value
    return SocaResponse(
        success=True,
        message={
            "cluster_id": _values["cluster_id"],
            "region": _values["region"],
            "search_base": f"OU={_values['short_name']},{_values['domain_base']}",
        },
    )


def describe_entries(
    computers: list, users: list, groups: list, instance_index: dict
) -> SocaResponse:
    """One row per directory entry, in the shared key set. Message is the list."""
    _rows = [
        _describe(dn=_dn, attrs=_attrs, instance_index=instance_index)
        for _dn, _attrs in computers or []
    ]
    _rows += [_describe_user(dn=_dn, attrs=_attrs) for _dn, _attrs in users or []]
    _rows += [_describe_group(dn=_dn, attrs=_attrs) for _dn, _attrs in groups or []]
    return SocaResponse(success=True, message=_rows)


def decode_attributes(attrs: dict) -> SocaResponse:
    """Every attribute the search returned, decoded. Message is the mapping."""
    return SocaResponse(success=True, message=_all_attributes(attrs=attrs))


def is_within(base: str, container: str) -> SocaResponse:
    """Is base the container itself, or below it? Message is the answer."""
    return SocaResponse(
        success=True, message=_within(base=base, container=container)
    )


def _text_table(rows: list) -> str:
    if not rows:
        return "No computer objects matched."
    _headers = ["NAME", "ORIGIN", "STATE", "INSTANCE", "NODE TYPE", "PWD AGE", "DN"]
    _table = [
        [
            _row["name"],
            "EDH" if _row["edh_named"] else "foreign",
            (
                "ORPHAN"
                if _row["orphan"]
                else (_row["instance_state"] or ("-" if _row["edh_named"] else "n/a"))
            ),
            _row["instance_id"] or "-",
            _row["node_type"] or "-",
            "-" if _row["password_age_days"] is None else f"{_row['password_age_days']}d",
            _row["dn"],
        ]
        for _row in rows
    ]
    _widths = [
        max(len(_headers[_i]), max(len(_r[_i]) for _r in _table))
        for _i in range(len(_headers))
    ]
    _lines = ["  ".join(_h.ljust(_widths[_i]) for _i, _h in enumerate(_headers))]
    _lines.append("  ".join("-" * _w for _w in _widths))
    for _r in _table:
        _lines.append("  ".join(_c.ljust(_widths[_i]) for _i, _c in enumerate(_r)))
    return "\n".join(_lines)


@click.group()
def computers():
    """Inspect and prune the AD computer objects EDH creates."""
    pass


@computers.command(name="list")
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to search. Defaults to "
    "OU=<short_name>,<domain_base> from the cluster configuration.",
)
@click.option(
    "--one-level",
    is_flag=True,
    default=False,
    help="Search only the named OU, not its children.",
)
@click.option(
    "--name",
    default=None,
    help="Exact sAMAccountName to match. The trailing $ is added for you. "
    "The value is escaped, so wildcards match literally rather than globbing.",
)
@click.option(
    "--orphans-only",
    is_flag=True,
    default=False,
    help="Only EDH-named objects with no matching EC2 instance in this cluster.",
)
@click.option(
    "--stale-days",
    type=int,
    default=None,
    help="Only objects whose machine password is at least this many days old. "
    "A live node rotates roughly every 30 days.",
)
@click.option("--long", "long_form", is_flag=True, default=False, help="Every attribute read.")
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def list_computers(ctx, ou, one_level, name, orphans_only, stale_days, long_form, output):
    """
    List AD computer objects and map them back to EC2 instances.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _cid = _cluster_id()
    _reg = _region()
    _base = ou or _default_search_base()
    _name_filter = f"{name.rstrip('$')}$" if name else None
    _logger.info(f"Listing computer objects under {_base} (name={_name_filter})")

    _index_result = _instance_index(cluster_id=_cid, region=_reg)
    if not _index_result.success:
        print_output(message=_index_result.message, error=True)
    _index = _index_result.message
    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _fetched = _fetch(
        client=_bound.message,
        base=_base,
        name_filter=_name_filter,
        scope=_SCOPE_ONELEVEL if one_level else _SCOPE_SUBTREE,
    )
    if not _fetched.success:
        print_output(message=_fetched.message, error=True)
    _entries = _fetched.message
    _rows = [_describe(dn=_dn, attrs=_attrs, instance_index=_index) for _dn, _attrs in _entries]

    if orphans_only:
        _rows = [_r for _r in _rows if _r["orphan"]]
    if stale_days is not None:
        _rows = [
            _r
            for _r in _rows
            if _r["password_age_days"] is not None
            and _r["password_age_days"] >= stale_days
        ]
    _rows.sort(key=lambda _r: _r["name"])

    if output == "text" and not long_form:
        print_output(message=_text_table(rows=_rows))
    else:
        print_output(
            message={"search_base": _base, "count": len(_rows), "computers": _rows},
            output=output if output != "text" else "json",
        )


@computers.command(name="show")
@click.argument("name", required=False, default=None)
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to search. Defaults to the cluster OU.",
)
@click.option("--output", default="json", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def show_computer(ctx, name, ou, output):
    """
    Show every attribute read for one computer object, or for all of them.

    With no NAME, shows full detail for every computer object in the OU.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _cid = _cluster_id()
    _reg = _region()
    _base = ou or _default_search_base()
    _name_filter = f"{name.rstrip('$')}$" if name else None
    _logger.info(f"Describing computer object(s) {name or '(all)'} under {_base}")

    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _client = _bound.message
    _fetched = _fetch(
        client=_client, base=_base, name_filter=_name_filter
    )
    if not _fetched.success:
        print_output(message=_fetched.message, error=True)
    _entries = _fetched.message
    if not _entries:
        print_output(
            message=(
                f"No computer object named {name} under {_base}. "
                f"Pass --ou if it lives outside the cluster OU."
                if name
                else f"No computer objects under {_base}. "
                f"Pass --ou if this cluster places them elsewhere."
            ),
            error=True,
        )
    _index_result = _instance_index(cluster_id=_cid, region=_reg)
    if not _index_result.success:
        print_output(message=_index_result.message, error=True)
    _index = _index_result.message
    _rows = [_describe(dn=_dn, attrs=_attrs, instance_index=_index) for _dn, _attrs in _entries]
    _rows.sort(key=lambda _r: _r["name"])

    if name and Validators.is_list_length_equal_of(value=_rows, number=1):
        _payload = _rows[0]
    else:
        _payload = {
            "search_base": _base,
            "count": len(_rows),
            "orphan_count": sum(1 for _r in _rows if _r["orphan"]),
            "computers": _rows,
        }
    print_output(message=_payload, output=output if output != "text" else "json")


@computers.command(name="expected-name")
@click.argument("instance_id")
@click.pass_context
def expected_name(ctx, instance_id):
    """
    Print the AD computer name an instance id derives, without touching AD.

    The name is a one-way hash, so matching an object back to an instance
    means deriving the name for the candidate and comparing.
    """
    _cid = _cluster_id()
    _reg = _region()
    print_output(
        message={
            "cluster_id": _cid,
            "region": _reg,
            "instance_id": instance_id,
            "computer_name": computer_name_for(
                cluster_id=_cid, region=_reg, instance_id=instance_id
            ).message,
        },
        output="json",
    )


@computers.command(name="explore")
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to walk. Defaults to the cluster OU. Pass a "
    "domain root to survey the whole directory.",
)
@click.option(
    "--depth",
    type=int,
    default=3,
    help="How many OU levels below --ou to report. Defaults to 3.",
)
@click.option(
    "--empty/--no-empty",
    "show_empty",
    default=False,
    help="Include OUs holding no computer objects. Off by default.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def explore_ous(ctx, ou, depth, show_empty, output):
    """
    Survey the OU tree and say which computer objects are EDH's and which are not.

    Read-only. Only EDH-named objects are called orphans.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _cid = _cluster_id()
    _reg = _region()
    _base = ou or _default_search_base()
    _logger.info(f"Exploring OU tree under {_base} to depth {depth}")

    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _client = _bound.message
    _index_result = _instance_index(cluster_id=_cid, region=_reg)
    if not _index_result.success:
        print_output(message=_index_result.message, error=True)
    _index = _index_result.message
    _fetched = _fetch(client=_client, base=_base)
    if not _fetched.success:
        print_output(message=_fetched.message, error=True)

    _rows = [
        _describe(dn=_dn, attrs=_attrs, instance_index=_index)
        for _dn, _attrs in _fetched.message
    ]

    _by_parent = {}
    for _row in _rows:
        _parent = _row["dn"].split(",", 1)[1] if "," in _row["dn"] else _row["dn"]
        _bucket = _by_parent.setdefault(
            _parent,
            {"dn": _parent, "total": 0, "edh": 0, "foreign": 0, "orphans": 0, "names": []},
        )
        _bucket["total"] += 1
        _bucket["edh" if _row["edh_named"] else "foreign"] += 1
        if _row["orphan"]:
            _bucket["orphans"] += 1
        _bucket["names"].append(_row["name"])

    # --depth counts OU levels, not DN components.
    _ou_result = _client.search(
        base=_base,
        scope=_SCOPE_SUBTREE,
        filter="(objectClass=organizationalUnit)",
        attr_list=["distinguishedName", "description"],
    )
    _ous = {_base: {"dn": _base, "description": None}}
    if _ou_result.success:
        for _dn, _attrs in _ou_result.message:
            _ous[_dn] = {"dn": _dn, "description": _first(attrs=_attrs, key="description")}

    def _relative_depth(dn: str) -> int:
        _extra = dn.lower().replace(_base.lower(), "")
        return _extra.count("ou=") if _extra else 0

    _report = []
    for _dn, _meta in _ous.items():
        if _relative_depth(_dn) > depth:
            continue
        _counts = _by_parent.get(
            _dn, {"total": 0, "edh": 0, "foreign": 0, "orphans": 0, "names": []}
        )
        if _counts["total"] == 0 and not show_empty:
            continue
        _report.append(
            {
                "ou": _dn,
                "depth": _relative_depth(_dn),
                "description": _meta.get("description"),
                "computers": _counts["total"],
                "edh_named": _counts["edh"],
                "foreign": _counts["foreign"],
                "edh_orphans": _counts["orphans"],
                "names": sorted(_counts["names"]),
            }
        )
    # CN=Computers is a container, not an OU, and holds computers. --depth
    # bounds it the same way it bounds the OUs above.
    for _dn, _counts in _by_parent.items():
        if _dn not in _ous and _relative_depth(_dn) <= depth:
            _report.append(
                {
                    "ou": _dn,
                    "depth": _relative_depth(_dn),
                    "description": "(container, not an organizationalUnit)",
                    "computers": _counts["total"],
                    "edh_named": _counts["edh"],
                    "foreign": _counts["foreign"],
                    "edh_orphans": _counts["orphans"],
                    "names": sorted(_counts["names"]),
                }
            )
    _report.sort(key=lambda _r: (_r["depth"], _r["ou"]))

    if output != "text":
        print_output(
            message={
                "search_base": _base,
                "depth": depth,
                "total_computers": len(_rows),
                "total_edh_named": sum(1 for _r in _rows if _r["edh_named"]),
                "total_foreign": sum(1 for _r in _rows if not _r["edh_named"]),
                "total_edh_orphans": sum(1 for _r in _rows if _r["orphan"]),
                "organizational_units": _report,
            },
            output=output,
        )
        return

    if not _report:
        print_output(message=f"No computer objects found under {_base}. "
            f"Pass --empty to list the OUs anyway.")
        return
    _headers = ["COMPUTERS", "EDH", "FOREIGN", "EDH ORPHANS", "OU"]
    _table = [
        [
            _as_text(value=_r["computers"]),
            _as_text(value=_r["edh_named"]),
            _as_text(value=_r["foreign"]),
            _as_text(value=_r["edh_orphans"]),
            ("  " * _r["depth"]) + _r["ou"],
        ]
        for _r in _report
    ]
    _widths = [
        max(len(_headers[_i]), max(len(_r[_i]) for _r in _table))
        for _i in range(len(_headers))
    ]
    _lines = ["  ".join(_h.ljust(_widths[_i]) for _i, _h in enumerate(_headers))]
    _lines.append("  ".join("-" * _w for _w in _widths))
    for _r in _table:
        _lines.append("  ".join(_c.ljust(_widths[_i]) for _i, _c in enumerate(_r)))
    _lines.append("")
    _lines.append(
        f"{len(_rows)} computer object(s) under {_base}: "
        f"{sum(1 for _r in _rows if _r['edh_named'])} EDH-named "
        f"({sum(1 for _r in _rows if _r['orphan'])} orphaned), "
        f"{sum(1 for _r in _rows if not _r['edh_named'])} not EDH's."
    )
    print_output(message="\n".join(_lines))


@computers.command(name="prune")
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to prune. Defaults to the cluster OU.",
)
@click.option(
    "--stale-days",
    type=int,
    default=1,
    help="Only prune an orphan whose machine password is at least this many "
    "days old. Defaults to 1, which holds back a node still bootstrapping. It "
    "does not protect a long-running node that lost its edh:ClusterId tag, "
    "whose password is older than any useful floor.",
)
@click.option(
    "--limit",
    type=int,
    default=25,
    help="Refuse to delete more than this many objects in one run.",
)
@click.option(
    "--apply",
    "apply_changes",
    is_flag=True,
    default=False,
    help="Actually delete. Without it this is a dry run.",
)
@click.option("--yes", is_flag=True, default=False, help="Skip the confirmation prompt.")
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def prune_computers(ctx, ou, stale_days, limit, apply_changes, yes, output):
    """
    Delete EDH-named computer objects whose EC2 instance no longer exists.

    Dry run unless --apply is passed. Considers objects matching EDH-<10 hex>
    inside the named OU, and EDHVFY objects an interrupted edhctl ad verify
    run left behind.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _cid = _cluster_id()
    _reg = _region()
    _cluster_ou = _default_search_base()
    _base = ou or _cluster_ou
    # Orphan status is derived from instances tagged for this cluster only, so
    # outside its OU another cluster's objects would all read as orphans.
    if not _within(base=_base, container=_cluster_ou):
        print_output(
            message=f"--ou {_base} is outside this cluster's OU {_cluster_ou}. "
            f"An orphan here means no instance tagged edh:ClusterId={_cid}, "
            f"which is not a statement about objects belonging to another "
            f"cluster. Prune those from their own cluster.",
            error=True,
        )

    _index_result = _instance_index(cluster_id=_cid, region=_reg)
    if not _index_result.success:
        print_output(message=_index_result.message, error=True)
    _index = _index_result.message
    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _client = _bound.message
    _fetched = _fetch(client=_client, base=_base)
    if not _fetched.success:
        print_output(message=_fetched.message, error=True)
    _rows = [
        _describe(dn=_dn, attrs=_attrs, instance_index=_index)
        for _dn, _attrs in _fetched.message
    ]

    _candidates = [
        _r
        for _r in _rows
        if _r["orphan"]
        and _r["password_age_days"] is not None
        and _r["password_age_days"] >= stale_days
    ]
    # A verify probe has no EC2 instance and no machine password, so the gates
    # above never reach it. Age comes from whenCreated, and an unreadable one
    # is left alone rather than read as age 0.
    _candidates += [
        _r
        for _r in _rows
        if _r["name"].startswith(PROBE_OBJECT_PREFIX)
        and not _r["edh_named"]
        and (_probe_age := _age_days(iso_timestamp=_r["when_created"])).success
        and _probe_age.message >= stale_days
    ]
    _candidates.sort(key=lambda _r: _r["name"])
    _skipped_young = [
        _r
        for _r in _rows
        if _r["orphan"]
        and (
            _r["password_age_days"] is None or _r["password_age_days"] < stale_days
        )
    ]

    if not _candidates:
        print_output(
            message=f"No orphaned computer objects under {_base} with a machine password "
            f"at least {stale_days} day(s) old. "
            f"{len(_skipped_young)} orphan(s) held back as too recent."
        )
        return

    if Validators.is_list_length_greater_than(
        value=_candidates, number=limit
    ):
        print_output(
            message=f"{len(_candidates)} orphan(s) matched but --limit is {limit}. "
            f"Raise --limit deliberately, or narrow with --ou: a run this large "
            f"is more often a wrong OU than a real backlog.",
            error=True,
        )

    print_output(
        message=(
            _text_table(rows=_candidates)
            if output == "text"
            else {"candidates": _candidates}
        ),
        output=output if output != "text" else "text",
    )

    if not apply_changes:
        print_output(
            message=f"\nDry run: {len(_candidates)} object(s) would be deleted. "
            f"Re-run with --apply to delete them."
        )
        return

    if not DELETE_ENABLED:
        return print_output(
            message=f"\nDeletion is disabled: {len(_candidates)} object(s) matched and "
            f"none were touched. The listing above is what --apply would have "
            f"deleted. Set DELETE_ENABLED in commands/ad_computers.py to "
            f"re-enable it.",
            error=True,
        )

    if not yes and not confirm(
        prompt=f"Delete {len(_candidates)} computer object(s) from {_base}?"
    ):
        print_output(message="Aborted; nothing was deleted.")
        return

    _deleted, _failed = [], []
    for _row in _candidates:
        # Re-checked against the object actually about to be deleted. A verify
        # probe is deliberately not EDH_COMPUTER_NAME-shaped, so it needs its
        # own arm here or the guard rejects every one of them.
        if not (
            EDH_COMPUTER_NAME.match(_row["name"].upper())
            or _row["name"].startswith(PROBE_OBJECT_PREFIX)
        ):
            _failed.append({"name": _row["name"], "error": "not an EDH-derived name"})
            continue
        _logger.info(f"Deleting {_row['dn']}")
        _result = _client.delete(dn=_row["dn"])
        if _result.success:
            _deleted.append(_row["name"])
        else:
            _failed.append(
                {"name": _row["name"], "error": _as_text(value=_result.message)}
            )

    print_output(
        message={
            "search_base": _base,
            "deleted": _deleted,
            "deleted_count": len(_deleted),
            "failed": _failed,
            "held_back_as_too_recent": [_r["name"] for _r in _skipped_young],
        },
        output="json" if output == "text" else output,
    )
    if _failed:
        print_output(
            message=f"{len(_failed)} deletion(s) failed; see the failed list above.",
            error=True,
        )


def _domain_name() -> str:
    return _config_value(key="/configuration/UserDirectory/domain_name") or ""


def _config_list(key: str) -> list:
    """A config value that may arrive as a list or as a stringified list."""
    _value = _config_value(key=key)
    _items = []
    if Validators.is_list(value=_value):
        for _entry in _value:
            _cast = SocaCastEngine(data=_entry).cast_as(expected_type=str)
            if _cast.success:
                _items.append(_cast.message)
    elif Validators.is_string(value=_value):
        # "['10.0.0.1', '10.0.0.2']" and "10.0.0.1,10.0.0.2" both arrive here.
        _items = _value.strip().strip("[]").split(",")
    else:
        return []
    _out = []
    for _item in _items:
        _clean = _item.strip().strip("'\"").strip()
        if _clean:
            _out.append(_clean)
    return _out


def _gc_candidates(explicit: Optional[str]) -> list:
    """Global Catalog endpoints to try, TLS first: the bind carries a password."""
    if explicit:
        return [explicit]
    _hosts = []
    for _ip in _config_list(key="/configuration/UserDirectory/domain_controller_ips"):
        if _ip not in _hosts:
            _hosts.append(_ip)
    _endpoint = _config_value(key="/configuration/UserDirectory/endpoint") or ""
    _host = _endpoint.split("://", 1)[-1].split("/")[0].split(":")[0]
    if _host and _host not in _hosts:
        _hosts.append(_host)
    # Scheme outermost: every host's TLS port is tried before any plaintext
    # one, so the service-account password is never sent in the clear while a
    # TLS endpoint is still untried.
    return [
        f"{_s}://{_h}:{_p}"
        for _s, _p in (("ldaps", 3269), ("ldap", 3268))
        for _h in _hosts
    ]


def _bind_global_catalog(explicit: Optional[str] = None) -> tuple:
    """Bind a Global Catalog. Returns (client, endpoint, failed_attempts)."""
    _attempts = []
    for _endpoint in _gc_candidates(explicit=explicit):
        _client = SocaIdentityProviderClient(ldap_endpoint=_endpoint)
        _init = _client.initialize(options=[(_OPT_REFERRALS, 0)])
        if not _init.success:
            _attempts.append(f"{_endpoint} initialize: {_init.get('message')}")
            continue
        _bound = _client.bind_as_service_account()
        if not _bound.success:
            _attempts.append(f"{_endpoint} bind: {_bound.get('message')}")
            continue
        # A base read proves this port answers LDAP, not merely TCP.
        _probe = _client.search(
            base="", scope=_SCOPE_BASE, filter="(objectClass=*)", attr_list=["1.1"]
        )
        if not _probe.success:
            _attempts.append(f"{_endpoint} probe: {_probe.get('message')}")
            continue
        return _client, _endpoint, _attempts
    return None, None, _attempts


def _naming_contexts(client: SocaIdentityProviderClient) -> list:
    """The partitions to search, read from the root DSE."""
    _dse = client.search(
        base="",
        scope=_SCOPE_BASE,
        filter="(objectClass=*)",
        attr_list=["namingContexts", "rootDomainNamingContext"],
    )
    if not _dse.success or not _dse.message:
        return []
    _dn, _attrs = _dse.message[0]
    _keep = [
        _context
        for _context in (_attrs.get("namingContexts") or [])
        if Validators.is_string_not_empty(value=_context)
        and not _context.upper().startswith(("CN=CONFIGURATION,", "CN=SCHEMA,"))
    ]
    if _keep:
        return _keep
    return [
        _context
        for _context in (_attrs.get("rootDomainNamingContext") or [])
        if Validators.is_string_not_empty(value=_context)
    ]


def _expected_spns(name: str, domain: str) -> list:
    """The values a realm join creates, bare and domain-qualified."""
    _spns = []
    for _svc in ("host", "RestrictedKrbHost"):
        _spns.append(f"{_svc}/{name}")
        if domain:
            _spns.append(f"{_svc}/{name}.{domain}")
    return _spns


def _spn_holder(dn: str, attrs: dict) -> dict:
    _uac = _decode_uac(value=_first(attrs=attrs, key="userAccountControl"))
    return {
        "dn": dn,
        "name": (_first(attrs=attrs, key="sAMAccountName") or "").rstrip("$"),
        "dns_host_name": _first(attrs=attrs, key="dNSHostName"),
        "operating_system": _first(attrs=attrs, key="operatingSystem"),
        "user_principal_name": _first(attrs=attrs, key="userPrincipalName"),
        "user_account_control": _uac,
        "enabled": "ACCOUNTDISABLE" not in (_uac.get("flags") or []),
        "when_created": _generalized_time(value=_first(attrs=attrs, key="whenCreated")),
        "when_changed": _generalized_time(value=_first(attrs=attrs, key="whenChanged")),
        "last_logon": _filetime(value=_first(attrs=attrs, key="lastLogonTimestamp")),
        "service_principal_names": attrs.get("servicePrincipalName") or [],
    }


_SPN_LIST_LIMIT = 12

_SPN_CONFLICT_ATTRS = [
    "distinguishedName",
    "sAMAccountName",
    "dNSHostName",
    "servicePrincipalName",
    "userPrincipalName",
    "userAccountControl",
    "operatingSystem",
    "whenCreated",
    "whenChanged",
    "lastLogonTimestamp",
]


@computers.command(name="spn-conflict")
@click.argument("name", required=False)
@click.option(
    "--spn",
    "spns",
    multiple=True,
    help="Check this exact servicePrincipalName instead of deriving them.",
)
@click.option(
    "--gc",
    default=None,
    help="Global Catalog endpoint, ldaps://host:3269. Defaults to the "
    "configured domain controllers, then the directory endpoint.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def spn_conflict(ctx, name, spns, gc, output):
    """
    Find which object in the forest holds the service principals of a join.

    NAME is a computer name or an instance id. Read-only. Searches the Global
    Catalog, so it sees objects in other domains and outside the cluster OU.
    """
    _require_active_directory()

    if not name and not spns:
        print_output(
            message="Pass a computer name, an instance id, or at least one --spn.",
            error=True,
        )

    _domain = _domain_name()
    _instance_id = None
    _targets = list(spns)
    _name = None
    if name:
        if name.startswith("i-"):
            _name = computer_name_for(
                cluster_id=_cluster_id(), region=_region(), instance_id=name
            ).message
            _instance_id = name
        else:
            _name = name.rstrip("$")
        _targets = _expected_spns(name=_name, domain=_domain) + _targets

    _client, _endpoint, _attempts = _bind_global_catalog(explicit=gc)
    if _client is None:
        print_output(
            message="\n".join(
                [
                    "No Global Catalog answered. The service principals were "
                    "NOT checked; this is not evidence that they are free.",
                ]
                + [f"  {_attempt}" for _attempt in _attempts]
            ),
            error=True,
        )

    _bases = _naming_contexts(client=_client) or [""]

    _checked = []
    for _spn in _targets:
        _holders, _errors, _searched = [], [], 0
        for _base in _bases:
            _result = _client.search(
                base=_base,
                scope=_SCOPE_SUBTREE,
                filter=f"(servicePrincipalName="
                f"{SocaIdentityProviderClient.escape_filter_value(value=_spn)})",
                attr_list=_SPN_CONFLICT_ATTRS,
            )
            if not _result.success:
                _errors.append(f"{_base or '<root>'}: {_result.get('message')}")
                continue
            _searched += 1
            _holders.extend(_spn_holder(dn=_dn, attrs=_attrs) for _dn, _attrs in _result.message)
        if not _searched:
            _checked.append(
                {
                    "spn": _spn,
                    "status": "UNCHECKED",
                    "error": "; ".join(_errors),
                    "holders": [],
                    "foreign_holders": [],
                }
            )
            continue
        # 000021C7 comes from a holder with another name, not from this one.
        _foreign = [
            _h
            for _h in _holders
            if not _name or (_h["name"] or "").upper() != _name.upper()
        ]
        _checked.append(
            {
                "spn": _spn,
                "status": "CONFLICT" if _foreign else ("SELF" if _holders else "FREE"),
                "error": "; ".join(_errors) or None,
                "holders": _holders,
                "foreign_holders": _foreign,
            }
        )

    _conflicts = [_c for _c in _checked if _c["status"] == "CONFLICT"]
    _unchecked = [_c for _c in _checked if _c["status"] == "UNCHECKED"]

    if output != "text":
        print_output(
            message={
                "computer_name": _name,
                "instance_id": _instance_id,
                "domain": _domain,
                "global_catalog": _endpoint,
                "searched_bases": _bases,
                "conflict": bool(_conflicts),
                "unchecked": len(_unchecked),
                "results": _checked,
            },
            output=output,
        )
        ctx.exit(1 if _conflicts or _unchecked else 0)

    _width = max([len(_c["spn"]) for _c in _checked] + [3])
    _lines = [f"GLOBAL CATALOG  {_endpoint}"]
    _lines += [f"SEARCHED        {_base or '<root>'}" for _base in _bases]
    _lines += ["", f"{'SPN'.ljust(_width)}  STATUS     HOLDER"]
    for _c in _checked:
        _holder = _c["holders"][0]["dn"] if _c["holders"] else "-"
        _lines.append(f"{_c['spn'].ljust(_width)}  {_c['status'].ljust(9)}  {_holder}")

    _by_dn = {}
    for _c in _conflicts:
        for _h in _c["foreign_holders"]:
            _by_dn.setdefault(_h["dn"], {"holder": _h, "blocking": []})[
                "blocking"
            ].append(_c["spn"])

    for _dn, _entry in _by_dn.items():
        _h = _entry["holder"]
        _spns = sorted(_h["service_principal_names"])
        _lines += [
            "",
            f"{_dn}",
            f"  sAMAccountName          {_h['name'] or '-'}",
            f"  dNSHostName             {_h['dns_host_name'] or '-'}",
            f"  operatingSystem         {_h['operating_system'] or '-'}",
            f"  userPrincipalName       {_h['user_principal_name'] or '-'}",
            f"  userAccountControl      "
            f"{', '.join(_h['user_account_control'].get('flags') or []) or '-'}",
            f"  whenCreated             {_h['when_created'] or '-'}",
            f"  whenChanged             {_h['when_changed'] or '-'}",
            f"  lastLogonTimestamp      {_h['last_logon'] or '-'}",
            f"  blocking                ({len(_entry['blocking'])})",
        ]
        _lines += [f"    {_value}" for _value in _entry["blocking"]]
        _lines.append(f"  servicePrincipalName    ({len(_spns)})")
        _lines += [f"    {_value}" for _value in _spns[:_SPN_LIST_LIMIT]]
        if Validators.is_list_length_greater_than(
            value=_spns, number=_SPN_LIST_LIMIT
        ):
            _lines.append(
                f"    ... {len(_spns) - _SPN_LIST_LIMIT} more, see --output json"
            )

    for _c in _unchecked:
        _lines += ["", f"{_c['spn']} was not checked: {_c['error']}"]

    print_output(message="\n".join(_lines))
    ctx.exit(1 if _conflicts or _unchecked else 0)
