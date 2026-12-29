# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import datetime
import os
import re
import time
from typing import Optional

import click

from commands import ad_dns
from commands.ad_browser import write_export
from commands.ad_computers import (
    EDH_COMPUTER_NAME,
    PROBE_OBJECT_PREFIX,
    _SCOPE_BASE,
    _SCOPE_ONELEVEL,
    _SCOPE_SUBTREE,
    _OPT_REFERRALS,
    _age_days_or_none,
    _age_seconds,
    _cluster_id,
    _region,
    _generalized_time,
    _config_value,
    _decode_uac,
    _default_search_base,
    _filetime,
    _first,
    _provider,
    _as_text,
    _stripped_strings,
)
from commands.common import is_controller_instance, print_output
from commands.config import set as config_set
from utils.aws.boto3_wrapper import get_boto
from utils.aws.secretsmanager_client import SocaSecret
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.identity_provider_client import (
    SocaIdentityProviderClient,
    directory_ca_file,
    probe_bind_methods,
)
from utils.response import SocaResponse
from utils.validators import Validators

AD_PROVIDERS = ("aws_ds_managed_activedirectory", "existing_active_directory")

# Read off the client, so this module never imports python-ldap.
_MOD_REPLACE = SocaIdentityProviderClient.MOD_REPLACE

PORT_LDAP = 389
PORT_LDAPS = 636
PORT_KERBEROS = 88
PORT_KPASSWD = 464
PORT_GC = 3268

SRV_PREFIXES = (
    ("ldap", "_ldap._tcp"),
    ("kerberos", "_kerberos._tcp"),
    ("kpasswd", "_kpasswd._tcp"),
    ("gc", "_gc._tcp"),
)

COMPUTER_OU_PREFIX = "/configuration/UserDirectory/computer_ou"
# resolve_computer_ou's own last two steps for every node class.
COMPUTER_OU_FALLBACKS = ("default",)

KERBEROS_SKEW_SECONDS = 300
# YYYYMMDDHHMMSS, the part of a generalized time the skew is read from.
GENERALIZED_TIME_LENGTH = 14
PASSWORD_EXPIRY_WARN_DAYS = 14
FILETIME_DAY = 864000000000
_FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
_FILETIME_NO_EXPIRY = (0, 0x7FFFFFFFFFFFFFFF)
PROBE_PREFIX = PROBE_OBJECT_PREFIX
# A computer's sAMAccountName, trailing $ included.
SAM_MAX_LENGTH = 20
PROBE_INDEX_DIGITS = 4
# A probe younger than this may belong to a run in flight somewhere else.
PROBE_SWEEP_AGE_SECONDS = 900
ROOTDSE_ATTRS = [
    "currentTime",
    "dnsHostName",
    "serverName",
    "isSynchronized",
    "isGlobalCatalogReady",
    "highestCommittedUSN",
    "configurationNamingContext",
    "supportedSASLMechanisms",
    "domainControllerFunctionality",
]


def _require_active_directory() -> None:
    if not is_controller_instance():
        print_output(
            message="This command must run on the controller: it reads the directory "
            "service-account secret and binds to the directory from inside the VPC.",
            error=True,
        )
    _detected = _provider()
    if _detected not in AD_PROVIDERS:
        print_output(
            message=f"UserDirectory provider is {_detected}.", error=True
        )


def _domain_name() -> str:
    _value = _config_value(key="/configuration/UserDirectory/domain_name")
    if not _value:
        print_output(
            message="/configuration/UserDirectory/domain_name is unset.", error=True
        )
    return _value


def _configured_dcs() -> list:
    _raw = _config_value(key="/configuration/UserDirectory/domain_controller_ips")
    if not _raw:
        return []
    _cast = SocaCastEngine(data=_raw).cast_as(expected_type=list)
    if _cast.success and Validators.is_list(value=_cast.message):
        return _stripped_strings(entries=_cast.message).message
    return [_raw.strip()] if _raw.strip() else []


def _whole(value) -> int:
    """A float rounded down to an int, through the cast engine."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=int)
    return _cast.message if _cast.success else 0


def _elapsed_ms(started: float) -> int:
    """Milliseconds since a monotonic start."""
    return _whole(value=(time.monotonic() - started) * 1000)


def _bind_to(endpoint: str, timeout: int = 8) -> SocaResponse:
    """A client bound to one named endpoint. Message is the client."""
    _client = SocaIdentityProviderClient(ldap_endpoint=endpoint)
    _init = _client.initialize(
        options=[(_OPT_REFERRALS, 0)], bind_timeout_seconds=timeout
    )
    if not _init.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=f"{_init.message}")
    _bound = _client.bind_as_service_account()
    if not _bound.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=f"{_bound.message}")
    return SocaResponse(success=True, message=_client)


def _root_dse(client) -> SocaResponse:
    _result = client.search(
        base="", scope=_SCOPE_BASE, filter="(objectClass=*)", attr_list=ROOTDSE_ATTRS
    )
    if not _result.success or not _result.message:
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=f"{_result.message}")
    return SocaResponse(success=True, message=_result.message[0][1])


def _site_from_server_name(server_name: Optional[str]) -> Optional[str]:
    """The site RDN out of a serverName DN."""
    if not server_name:
        return None
    _parts = [_p.strip() for _p in server_name.split(",")]
    for _index, _part in enumerate(_parts):
        if _part.upper() == "CN=SITES" and _index > 0:
            return _parts[_index - 1].split("=", 1)[-1]
    return None


def _skew_seconds(current_time: Optional[str]) -> Optional[float]:
    """Controller clock minus DC clock, from the rootDSE generalized time."""
    if not current_time or Validators.is_string_length_lower_than(
        value=current_time, number=GENERALIZED_TIME_LENGTH
    ):
        return None
    try:
        _dc = datetime.datetime.strptime(
            current_time[:GENERALIZED_TIME_LENGTH], "%Y%m%d%H%M%S"
        ).replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return None
    return (datetime.datetime.now(datetime.timezone.utc) - _dc).total_seconds()


def _discover(domain: str) -> SocaResponse:
    """SRV targets per service, plus the resolvers used. Message is a dict."""
    _resolvers = ad_dns.nameservers()
    if not _resolvers.success:
        return SocaResponse(success=False, message=f"{_resolvers.message}")
    _servers = _resolvers.message
    _services = {}
    for _label, _prefix in SRV_PREFIXES:
        _answer = ad_dns.srv(name=f"{_prefix}.{domain}", servers=_servers)
        _services[_label] = {
            "state": "ok" if _answer.success else "failed",
            "detail": "" if _answer.success else _as_text(value=_answer.message),
            "targets": _answer.message if _answer.success else [],
        }
    return SocaResponse(
        success=True, message={"resolvers": _servers, "services": _services}
    )


def _probe_host(host: str, address: str) -> dict:
    """Port states and latency for one directory host."""
    _row = {"host": host, "address": address}
    for _label, _port in (
        ("ldap", PORT_LDAP),
        ("kerberos", PORT_KERBEROS),
        ("kpasswd", PORT_KPASSWD),
        ("gc", PORT_GC),
    ):
        _probe = ad_dns.tcp_probe(host=address, port=_port)
        _row[_label] = _probe.message.get("state")
        if _label == "ldap":
            _row["ldap_ms"] = _probe.message.get("ms")
    _tls = ad_dns.tls_probe(host=address, port=PORT_LDAPS)
    _row["ldaps"] = _tls.message.get("state")
    return _row


def _inspect_dc(address: str) -> dict:
    """Bind latency, clock skew and rootDSE facts for one DC."""
    _facts = {
        "bind_ms": None,
        "skew": None,
        "site": None,
        "is_synchronized": None,
        "is_gc_ready": None,
        "usn": None,
        "functional_level": None,
        "sasl": None,
        "bind_state": None,
        "configuration_nc": None,
    }
    _started = time.monotonic()
    _bound = _bind_to(endpoint=f"ldap://{address}")
    if not _bound.success:
        _facts["bind_state"] = "failed"
        return _facts
    _facts["bind_ms"] = _elapsed_ms(started=_started)
    _facts["bind_state"] = "ok"
    _client = _bound.message
    _root = _root_dse(client=_client)
    if not _root.success:
        return _facts
    _attrs = _root.message
    _facts["skew"] = _skew_seconds(current_time=_first(attrs=_attrs, key="currentTime"))
    _facts["site"] = _site_from_server_name(
        server_name=_first(attrs=_attrs, key="serverName")
    )
    _facts["is_synchronized"] = _first(attrs=_attrs, key="isSynchronized")
    _facts["is_gc_ready"] = _first(attrs=_attrs, key="isGlobalCatalogReady")
    _facts["usn"] = _first(attrs=_attrs, key="highestCommittedUSN")
    _facts["functional_level"] = _first(
        attrs=_attrs, key="domainControllerFunctionality"
    )
    _facts["configuration_nc"] = _first(attrs=_attrs, key="configurationNamingContext")
    _mechanisms = _attrs.get("supportedSASLMechanisms") or []
    _facts["sasl"] = ",".join(
        _m if Validators.is_string(value=_m) else _m.decode("utf-8", "replace")
        for _m in _mechanisms
    )
    return _facts


def _subnets(client, configuration_nc: str) -> SocaResponse:
    """Subnet-to-site mappings. Message is the list."""
    _result = client.search(
        base=f"CN=Subnets,CN=Sites,{configuration_nc}",
        scope=_SCOPE_ONELEVEL,
        filter="(objectClass=subnet)",
        attr_list=["cn", "siteObject"],
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(helper=f"{_result.message}")
    _entries = []
    for _dn, _attrs in _result.message:
        _cidr = _first(attrs=_attrs, key="cn")
        _site_dn = _first(attrs=_attrs, key="siteObject")
        if not _cidr:
            continue
        _entries.append(
            {
                "cidr": _cidr,
                "site": _site_dn.split(",")[0].split("=", 1)[-1] if _site_dn else None,
            }
        )
    return SocaResponse(success=True, message=_entries)


def _base_present(client, base: str) -> str:
    """Whether a configured search base resolves."""
    if not base:
        return "unset"
    _result = client.search(
        base=base, scope=_SCOPE_BASE, filter="(objectClass=*)", attr_list=["objectClass"]
    )
    if not _result.success:
        return "absent"
    return "present" if _result.message else "absent"


def _password_policy(client, domain_base: str) -> dict:
    """The domain defaults. A per-user policy can override every one of them."""
    _result = client.search(
        base=domain_base,
        scope=_SCOPE_BASE,
        filter="(objectClass=*)",
        attr_list=["maxPwdAge", "lockoutThreshold", "minPwdLength"],
    )
    if not _result.success or not _result.message:
        return {"max_pwd_age_days": None, "lockout_threshold": None}
    _attrs = _result.message[0][1]
    _raw = _first(attrs=_attrs, key="maxPwdAge")
    _days = None
    if _raw:
        _cast = SocaCastEngine(data=_raw).cast_as(expected_type=int)
        if _cast.success and _cast.message:
            _days = abs(_cast.message) // FILETIME_DAY
    return {
        "max_pwd_age_days": _days,
        "lockout_threshold": _first(attrs=_attrs, key="lockoutThreshold"),
        "min_pwd_length": _first(attrs=_attrs, key="minPwdLength"),
    }


def _expiry_days(raw: Optional[str]) -> SocaResponse:
    """Days until msDS-UserPasswordExpiryTimeComputed. Message is int or None.

    AD computes that attribute from the domain default, any resultant PSO and
    DONT_EXPIRE_PASSWORD, so it is the effective answer where maxPwdAge is only
    the domain default. 0x7FFFFFFFFFFFFFFF and 0 mean no expiry.
    """
    if not raw:
        return SocaResponse(success=False, message=None)
    _cast = SocaCastEngine(data=raw).cast_as(expected_type=int)
    if not _cast.success:
        return SocaResponse(success=False, message=None)
    if _cast.message in _FILETIME_NO_EXPIRY:
        return SocaResponse(success=True, message=None)
    _when = _FILETIME_EPOCH + datetime.timedelta(microseconds=_cast.message // 10)
    return SocaResponse(
        success=True,
        message=(_when - datetime.datetime.now(datetime.timezone.utc)).days,
    )


def _service_account(client, domain_base: str, policy: dict) -> dict:
    """The bind account's own object, and when its password expires."""
    _facts = {"dn": None, "uac": None, "flags": [], "password_age_days": None,
              "expires_in_days": None, "expiry_source": None, "resultant_pso": None}
    _arn = client.service_account_secret_arn
    _secret = SocaSecret(
        secret_id=_arn or "UserDirectoryServiceAccount",
        secret_id_prefix="" if _arn else None,
    ).get_secret()
    if not _secret.success:
        return _facts
    _name = _as_text(value=_secret.message.get("username") or "").split("@")[0]
    if not _name:
        return _facts
    _escaped = SocaIdentityProviderClient.escape_filter_value(value=_name)
    _result = client.search(
        base=domain_base,
        scope=_SCOPE_SUBTREE,
        filter=f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={_escaped}))",
        attr_list=[
            "distinguishedName",
            "pwdLastSet",
            "userAccountControl",
            "msDS-UserPasswordExpiryTimeComputed",
            "msDS-ResultantPSO",
        ],
    )
    if not _result.success or not _result.message:
        return _facts
    _dn, _attrs = _result.message[0]
    _facts["dn"] = _dn
    _uac = _decode_uac(value=_first(attrs=_attrs, key="userAccountControl"))
    _facts["uac"] = _uac.get("raw")
    _facts["flags"] = _uac.get("flags") or []
    _facts["password_age_days"] = _age_days_or_none(
        iso_timestamp=_filetime(value=_first(attrs=_attrs, key="pwdLastSet"))
    )
    _pso = _first(attrs=_attrs, key="msDS-ResultantPSO")
    _facts["resultant_pso"] = _pso.split(",")[0].split("=", 1)[-1] if _pso else None
    _computed = _expiry_days(
        raw=_first(attrs=_attrs, key="msDS-UserPasswordExpiryTimeComputed")
    )
    if _computed.success:
        _facts["expires_in_days"] = _computed.message
        _facts["expiry_source"] = "msDS-UserPasswordExpiryTimeComputed"
    elif (
        policy.get("max_pwd_age_days")
        and _facts["password_age_days"] is not None
        and "DONT_EXPIRE_PASSWORD" not in _facts["flags"]
    ):
        _facts["expires_in_days"] = (
            policy["max_pwd_age_days"] - _facts["password_age_days"]
        )
        _facts["expiry_source"] = "maxPwdAge"
    return _facts


def _base36(value: int) -> str:
    _digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    if value <= 0:
        return "0"
    _out = ""
    while value:
        value, _remainder = divmod(value, 36)
        _out = _digits[_remainder] + _out
    return _out


def _probe_name(index: Optional[int] = None) -> str:
    """A probe name that fits sAMAccountName.

    A computer's sAMAccountName is at most SAM_MAX_LENGTH characters with its
    trailing $, so the name itself has one fewer. The run stamp is base36 to
    keep room for the index: a decimal epoch plus a three-digit index overruns
    the limit, and AD answers that with SysErr problem 22, not a name error.
    """
    _seconds = SocaCastEngine(data=time.time()).cast_as(expected_type=int)
    _stamp = _base36(value=_seconds.message if _seconds.success else 0)
    if index is None:
        return f"{PROBE_PREFIX}{_stamp}"
    return f"{PROBE_PREFIX}{_stamp}{index:0{PROBE_INDEX_DIGITS}d}"


def _probe_capacity() -> int:
    """How many objects a batch can name without overrunning sAMAccountName."""
    # The trailing $ AD appends is the +1.
    if Validators.is_string_length_greater_than(
        value=f"{_probe_name(index=0)}$", number=SAM_MAX_LENGTH
    ):
        return 0
    return 10**PROBE_INDEX_DIGITS


def _managed_directory(domain: str, region: str) -> dict:
    """What AWS Directory Service reports about the directory behind this domain.

    EDH records ad_aws_directory_service_id only on the managed provider, so
    the directory is found by matching its Name against domain_name. Every
    call degrades to a state string: a self-managed directory matches nothing,
    and a call can be unsupported on this edition or outside the role's policy.
    """
    _facts = {"state": "not an AWS managed directory", "directory_id": None}
    _response = get_boto(service_name="ds", region_name=region)
    if _response.get("success") is False:
        return {"state": f"ds client unavailable: {_response.get('message')}"}
    _client = _response.message
    # Paginated: in an account with enough directories the match lands on a
    # later page, and a single call would report it as not managed.
    _entry = None
    try:
        for _page in _client.get_paginator("describe_directories").paginate():
            for _candidate in _page.get("DirectoryDescriptions", []):
                if (_candidate.get("Name") or "").lower() == domain.lower():
                    _entry = _candidate
                    break
            if _entry is not None:
                break
    except Exception as _err:
        return {"state": f"DescribeDirectories {_aws_error(err=_err)}"}
    if _entry is None:
        return _facts

    _regions = _entry.get("RegionsInfo") or {}
    _facts = {
        "state": "ok",
        "directory_id": _entry.get("DirectoryId"),
        "edition": _entry.get("Edition"),
        "type": _entry.get("Type"),
        "stage": _entry.get("Stage"),
        "desired_domain_controllers": _entry.get(
            "DesiredNumberOfDomainControllers"
        ),
        "dns_addresses": _entry.get("DnsIpAddrs") or [],
        "primary_region": _regions.get("PrimaryRegion"),
        "additional_regions": _regions.get("AdditionalRegions") or [],
    }
    _directory_id = _facts["directory_id"]

    def _call(label, fn):
        try:
            return fn()
        except Exception as _err:
            _facts[f"{label}_state"] = _aws_error(err=_err)
            return None

    _controllers = _call(
        label="domain_controllers",
        fn=lambda: _client.describe_domain_controllers(DirectoryId=_directory_id),
    )
    if _controllers is not None:
        _facts["domain_controllers"] = [
            {
                "id": _dc.get("DomainControllerId"),
                "address": _dc.get("DnsIpAddr"),
                "availability_zone": _dc.get("AvailabilityZone"),
                "subnet": _dc.get("SubnetId"),
                "status": _dc.get("Status"),
                "status_changed": _as_text(value=_dc.get("StatusLastUpdatedDateTime") or ""),
            }
            for _dc in _controllers.get("DomainControllers", [])
        ]

    _ldaps = _call(
        label="ldaps",
        fn=lambda: _client.describe_ldaps_settings(DirectoryId=_directory_id),
    )
    if _ldaps is not None:
        _settings = _ldaps.get("LDAPSSettingsInfo") or []
        _facts["ldaps"] = [
            {
                "type": _s.get("LDAPSStatus"),
                "reason": _s.get("LDAPSStatusReason") or "",
            }
            for _s in _settings
        ] or "not configured"

    _regions_out = _call(
        label="regions",
        fn=lambda: _client.describe_regions(DirectoryId=_directory_id),
    )
    if _regions_out is not None:
        _facts["regions"] = [
            {
                "name": _r.get("RegionName"),
                "type": _r.get("RegionType"),
                "status": _r.get("Status"),
            }
            for _r in _regions_out.get("RegionsDescription", [])
        ]

    # Account-level directory counts, not this directory's object count: the
    # ds API exposes no object count, and the edition's object cap is not
    # readable here.
    _limits = _call(label="limits", fn=lambda: _client.get_directory_limits())
    if _limits is not None:
        _l = _limits.get("DirectoryLimits") or {}
        _facts["account_directory_limits"] = {
            "microsoft_ad_used": _l.get("CloudOnlyMicrosoftADCurrentCount"),
            "microsoft_ad_limit": _l.get("CloudOnlyMicrosoftADLimit"),
            "microsoft_ad_limit_reached": _l.get("CloudOnlyMicrosoftADLimitReached"),
        }
    return _facts


def _ldaps_text(managed: dict) -> str:
    """The LDAPS line. A degraded call leaves no ldaps key, only a state."""
    _ldaps = managed.get("ldaps")
    if Validators.is_string(value=_ldaps):
        return _ldaps
    if _ldaps:
        return " ".join(f"{_entry['type']}" for _entry in _ldaps)
    return managed.get("ldaps_state", "-")


def _aws_error(err) -> str:
    _response = getattr(err, "response", None)
    if Validators.is_dict(value=_response):
        return (_response.get("Error") or {}).get("Code") or type(err).__name__
    return type(err).__name__


def _placement_map() -> dict:
    """Every configured computer_ou key. Node class decides which one applies."""
    _found = {}
    for _suffix in (
        "default",
        "login_node",
        "storage",
        "hpc/default",
        "hpc/alwayson",
        "hpc/ephemeral",
        "hpc/pcs",
        "vdi/default",
        "vdi/linux",
        "vdi/windows",
    ):
        _value = _config_value(key=f"{COMPUTER_OU_PREFIX}/{_suffix}")
        if _value and _value.lower() != "none":
            _found[_suffix] = _value.strip()
    return _found


def _computer_container(client, domain_base: str, override: Optional[str]) -> SocaResponse:
    """Where a node's computer object is created on this cluster.

    computer_ou is a hierarchy, not a scalar: resolve_computer_ou reads
    computer_ou/<class> and falls back to computer_ou/default, so the bare
    computer_ou key never holds a value. An override wins, then the same
    fallback the join path uses. Only with nothing configured does this count
    existing EDH-named objects per container, because an unset computer_ou
    means the directory's own default container and that is worth confirming
    against where the objects actually are.
    """
    if override:
        return SocaResponse(success=True, message={"ou": override, "source": "--ou"})
    for _suffix in COMPUTER_OU_FALLBACKS:
        _configured = _config_value(
            key=f"{COMPUTER_OU_PREFIX}/{_suffix}"
        )
        if _configured and _configured.lower() != "none":
            return SocaResponse(
                success=True,
                message={
                    "ou": _configured.strip(),
                    "source": f"computer_ou/{_suffix}",
                },
            )
    _result = client.search(
        base=domain_base,
        scope=_SCOPE_SUBTREE,
        filter="(objectClass=computer)",
        attr_list=["distinguishedName", "sAMAccountName"],
    )
    if not _result.success:
        return SocaResponse(success=False, message=f"{_result.message}")
    _counts = {}
    for _dn, _attrs in _result.message:
        _sam = (_first(attrs=_attrs, key="sAMAccountName") or "").rstrip("$")
        if not EDH_COMPUTER_NAME.match(_sam) or "," not in _dn:
            continue
        _parent = _dn.split(",", 1)[1]
        _counts[_parent] = _counts.get(_parent, 0) + 1
    if not _counts:
        return SocaResponse(
            success=False,
            message="no EDH-named computer object found, pass --ou",
        )
    _ou = max(_counts.items(), key=lambda _i: (_i[1], _i[0]))[0]
    return SocaResponse(
        success=True,
        message={"ou": _ou, "source": f"derived from {_counts[_ou]} objects"},
    )


def _create_probe_object(client, ou: str, name: str) -> SocaResponse:
    """One computer object with nothing but its class and name.

    Only objectClass and sAMAccountName: AD rejects an add that also carries
    description with CONSTRAINT_ATT_TYPE, and rejects an explicit superclass
    chain with WILL_NOT_PERFORM.
    """
    return client.add(
        dn=f"CN={name},{ou}",
        mod_list=[
            ("objectClass", [b"computer"]),
            ("sAMAccountName", [f"{name}$".encode()]),
        ],
    )


def _find_probe_object(client, ou: str, name: str, attrs: list) -> SocaResponse:
    return client.search(
        base=ou,
        scope=_SCOPE_SUBTREE,
        filter=f"(&(objectClass=computer)(sAMAccountName={name}$))",
        attr_list=attrs,
    )


def _sweep_abandoned_probes(client, ou: str) -> SocaResponse:
    """Remove probe objects an earlier run left behind. Message is a dict.

    Runs without being asked, because a run killed outright leaves objects no
    EventBridge event ever reaches: ADComputerCleaner fires on an EC2
    shutting-down event and derives the name it deletes from instance
    metadata, so a probe has neither a trigger nor a matching name.

    Only objects older than PROBE_SWEEP_AGE_SECONDS are touched, so a probe
    belonging to a run happening right now on another host is left alone. An
    object with no readable whenCreated is left alone for the same reason.
    """
    _result = client.search(
        base=ou,
        scope=_SCOPE_SUBTREE,
        filter=f"(&(objectClass=computer)(sAMAccountName={PROBE_PREFIX}*))",
        attr_list=["distinguishedName", "sAMAccountName", "whenCreated"],
    )
    if not _result.success:
        return SocaResponse(success=False, message=f"{_result.message}")
    _removed = []
    _failed = []
    _too_recent = 0
    for _dn, _attrs in _result.message:
        _age = _age_seconds(
            iso_timestamp=_generalized_time(
                value=_first(attrs=_attrs, key="whenCreated")
            )
        )
        if not _age.success or _age.message < PROBE_SWEEP_AGE_SECONDS:
            _too_recent += 1
            continue
        _deleted = client.delete(dn=_dn)
        _name = (_first(attrs=_attrs, key="sAMAccountName") or "").rstrip("$")
        if _deleted.success:
            _removed.append({"name": _name, "age_seconds": _whole(value=_age.message)})
        else:
            _failed.append(f"{_name} {_ldap_reason(message=_deleted.message)}")
    return SocaResponse(
        success=True,
        message={
            "removed": _removed,
            "failed": _failed,
            "left_recent": _too_recent,
        },
    )


def _remove_probe_objects(client, items: list, announce: bool = False) -> list:
    """Delete every probe object. Returns the ones that would not delete."""
    _failures = []
    for _item in items:
        _removed = client.delete(dn=_item["dn"])
        if not _removed.success:
            _failures.append(f"{_item['name']} {_ldap_reason(message=_removed.message)}")
    if announce and items:
        print_output(
            message=f"cleanup    removed {len(items) - len(_failures)}/{len(items)} "
            f"after interrupt"
        )
        for _failure in _failures:
            print_output(message=f"  {_failure}")
    return _failures


def _write_probe(client, ou: str, announce: bool = False) -> list:
    """Create, read, modify, delete one computer object. Returns step rows."""

    _name = _probe_name()
    _dn = f"CN={_name},{ou}"
    _steps = []
    _started = time.monotonic()

    def _step(action, state, detail=""):
        _elapsed = _elapsed_ms(started=_started)
        _steps.append(
            {"action": action, "state": state, "detail": detail, "ms": _elapsed}
        )
        if announce:
            print_output(
                message=f"t={_elapsed:>5}ms  {action:<16} {state:<7} {detail}"
            )

    # The create is inside the try: an interrupt between a successful create
    # and entering the block would otherwise leave the object behind, and
    # nothing in EDH removes a probe object later.
    _exists = False
    try:
        _added = _create_probe_object(client=client, ou=ou, name=_name)
        if not _added.success:
            _step(
                action="create",
                state="failed",
                detail=_ldap_reason(message=_added.message),
            )
            return _steps
        _exists = True
        _step(action="create", state="ok", detail=_dn)

        _read = _find_probe_object(
            client=client, ou=ou, name=_name, attrs=["distinguishedName"]
        )
        _step(
            action="read",
            state="ok" if _read.success and _read.message else "failed",
            detail=_dn,
        )

        _modified = client.modify(
            dn=_dn,
            mod_list=[
                (_MOD_REPLACE, "description", [f"{_name}-modify".encode()])
            ],
        )
        _step(
            action="modify",
            state="ok" if _modified.success else "failed",
            detail=(
                "description"
                if _modified.success
                else _ldap_reason(message=_modified.message)
            ),
        )
    finally:
        if _exists:
            _deleted = client.delete(dn=_dn)
            _step(
                action="delete",
                state="ok" if _deleted.success else "failed",
                detail=(
                    _dn
                    if _deleted.success
                    else _ldap_reason(message=_deleted.message)
                ),
            )

    _gone = _find_probe_object(
        client=client, ou=ou, name=_name, attrs=["distinguishedName"]
    )
    _absent = _gone.success and not _gone.message
    _step(
        action="confirm-deleted",
        state="ok" if _absent else "failed",
        detail="" if _absent else _dn,
    )
    return _steps


def _ldap_reason(message) -> str:
    """The directory's own error text, without the wrapper prose."""
    _text = _as_text(value=message)
    # The problem text is not always an upper-case token: a SysErr reports
    # "Invalid argument", which an upper-case-only pattern skips, leaving the
    # generic desc and hiding the cause.
    _match = re.search(r"problem \d+ \(([^)]+)\)", _text)
    if _match:
        return _match.group(1)
    _match = re.search(r"'desc': '([^']+)'", _text)
    return _match.group(1) if _match else _text[:120]


def _table(headers: list, rows: list, empty: str) -> str:
    if not rows:
        return empty
    _widths = [
        max(len(headers[_i]), max(len(_r[_i]) for _r in rows))
        for _i in range(len(headers))
    ]
    _lines = ["  ".join(headers[_i].ljust(_widths[_i]) for _i in range(len(headers)))]
    _lines.append("  ".join("-" * _w for _w in _widths))
    for _row in rows:
        _lines.append("  ".join(_row[_i].ljust(_widths[_i]) for _i in range(len(_row))))
    return "\n".join(_lines)


def _fmt_skew(skew) -> str:
    if skew is None:
        return "-"
    return f"{skew:+.1f}s"


def _fmt_ms(value) -> str:
    return "-" if value is None else f"{value}ms"


@click.group(invoke_without_command=True)
@click.pass_context
def verify(ctx):
    """
    Check the Active Directory the cluster depends on.

    With no subcommand this runs `directory`, which includes the write probe.
    `directory --read-only` skips the write. `replication` times an object's
    arrival on every other controller. Pass options to the subcommand, not to
    this group.
    """
    if ctx.invoked_subcommand is not None:
        return
    ctx.invoke(verify_directory)


@verify.command(name="directory")
@click.option(
    "--ou",
    default=None,
    help="Computer OU for the write probe. Defaults to computer_ou, else the "
    "container holding the most EDH-named computer objects.",
)
@click.option(
    "--write/--read-only",
    "write_probe_enabled",
    default=True,
    help="Create, read, modify and delete one throwaway computer object. "
    "--read-only attempts no write.",
)
@click.option(
    "--export",
    "export_result",
    is_flag=True,
    default=False,
    help="Write the result to a 0600 JSON file and print its path.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def verify_directory(ctx, ou, write_probe_enabled, export_result, output):
    """
    Reachability, latency, clock, site and directory capability.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _domain = _domain_name()
    _domain_base = _config_value(key="/configuration/UserDirectory/domain_base")
    _configured = _configured_dcs()
    _controller_ip = os.environ.get("EDH_CONTROLLER_IP")
    _logger.info(f"Verifying directory {_domain}")

    _found = _discover(domain=_domain)
    if not _found.success:
        print_output(message=f"dns: {_found.message}", error=True)
    _resolvers = _found.message["resolvers"]
    _services = _found.message["services"]

    _hosts = {}
    for _label, _service in _services.items():
        for _target in _service["targets"]:
            _hosts.setdefault(_target["target"], set()).add(_label)

    _rows = []
    _addresses = []
    for _host in sorted(_hosts):
        _answer = ad_dns.a_records(name=_host, servers=_resolvers)
        if not _answer.success or not _answer.message:
            _rows.append({"host": _host, "address": None, "ldap": "no-a-record"})
            continue
        _address = _answer.message[0]
        _addresses.append(_address)
        _row = _probe_host(host=_host, address=_address)
        _row.update(_inspect_dc(address=_address))
        _rows.append(_row)

    _controller_site = None
    _subnet_entries = []
    # Any controller can answer the subnet question, so a failed bind on the
    # first one moves to the next rather than leaving the site unresolved.
    for _row in _rows:
        if not (_row.get("configuration_nc") and _row.get("bind_state") == "ok"):
            continue
        _client = _bind_to(endpoint=f"ldap://{_row['address']}")
        if not _client.success:
            continue
        _found_subnets = _subnets(
            client=_client.message, configuration_nc=_row["configuration_nc"]
        )
        if not _found_subnets.success:
            continue
        _subnet_entries = _found_subnets.message
        if _controller_ip:
            _site = ad_dns.longest_prefix_site(
                address=_controller_ip, subnets=_subnet_entries
            )
            _controller_site = _site.message if _site.success else None
        break

    _bases = {}
    _policy = {}
    _account = {}
    _probe_steps = []
    _probe_ou = {"ou": None, "source": None}
    _sweep = {"removed": [], "failed": [], "left_recent": 0}
    _placement = _placement_map()
    _managed = _managed_directory(domain=_domain, region=_region())
    _reachable = [_r for _r in _rows if _r.get("bind_state") == "ok"]
    if _reachable:
        _client = _bind_to(endpoint=f"ldap://{_reachable[0]['address']}")
        if _client.success:
            for _key in (
                "people_search_base",
                "group_search_base",
                "admins_search_base",
            ):
                _value = _config_value(key=f"/configuration/UserDirectory/{_key}")
                _bases[_key] = {
                    "value": _value or "",
                    "state": _base_present(client=_client.message, base=_value),
                }
            if _domain_base:
                _policy = _password_policy(
                    client=_client.message, domain_base=_domain_base
                )
                _account = _service_account(
                    client=_client.message, domain_base=_domain_base, policy=_policy
                )
            if write_probe_enabled:
                _container = _computer_container(
                    client=_client.message,
                    domain_base=_domain_base,
                    override=ou,
                )
                if not _container.success:
                    _reason = _as_text(value=_container.message)
                    _probe_ou = {"ou": None, "source": _reason}
                    _probe_steps = [
                        {
                            "action": "container",
                            "state": "failed",
                            "detail": _reason,
                        }
                    ]
                else:
                    _probe_ou = _container.message
                    _swept = _sweep_abandoned_probes(
                        client=_client.message, ou=_probe_ou["ou"]
                    )
                    if _swept.success:
                        _sweep = _swept.message
                    if output == "text":
                        print_output(
                            message=f"write probe in {_probe_ou['ou']}"
                        )
                        if _sweep.get("removed") or _sweep.get("failed"):
                            print_output(
                                message=f"swept      {len(_sweep['removed'])} "
                                f"abandoned probe object(s) from an earlier run"
                            )
                            for _failure in _sweep["failed"]:
                                print_output(message=f"  {_failure}")
                    _probe_steps = _write_probe(
                        client=_client.message,
                        ou=_probe_ou["ou"],
                        announce=output == "text",
                    )

    _srv_addresses = sorted(set(_addresses))
    _drift = {
        "configured_not_in_srv": sorted(set(_configured) - set(_srv_addresses)),
        "srv_not_configured": sorted(set(_srv_addresses) - set(_configured)),
    }

    _payload = {
        "cluster_id": _cluster_id(),
        "domain": _domain,
        "resolvers": _resolvers,
        "controller_address": _controller_ip,
        "controller_site": _controller_site,
        "configured_domain_controllers": _configured,
        "srv": {
            _label: {
                "state": _service["state"],
                "detail": _service["detail"],
                "targets": [
                    f"{_t['target']}:{_t['port']}" for _t in _service["targets"]
                ],
            }
            for _label, _service in _services.items()
        },
        "domain_controllers": _rows,
        "search_bases": _bases,
        "password_policy": _policy,
        "service_account": _account,
        "managed_directory": _managed,
        "computer_ou": _placement,
        "computer_container": _probe_ou,
        "swept_probes": _sweep,
        "write_probe": _probe_steps,
        "sites": sorted({_e["site"] for _e in _subnet_entries if _e["site"]}),
    }

    _failed = _verdict_failures(payload=_payload, write_probe_enabled=write_probe_enabled)
    _payload["failures"] = _failed

    _export_path = None
    if export_result:
        _written = write_export(
            payload=_payload, label=f"ad-verify-directory-{_cluster_id()}"
        )
        if not _written.success:
            print_output(message=f"export failed {_written.message}", error=True)
        _export_path = _written.message

    if output != "text":
        if _export_path:
            _payload["export_path"] = _export_path
        print_output(message=_payload, output=output)
        ctx.exit(1 if _failed else 0)

    print_output(message=f"domain                {_domain}")
    print_output(message=f"resolvers             {' '.join(_resolvers)}")
    print_output(message=f"controller address    {_controller_ip or '-'}")
    print_output(message=f"controller site       {_controller_site or '-'}")
    print_output(message=f"configured dcs        {' '.join(_configured) or '-'}")
    print_output(message=f"srv dcs               {' '.join(_srv_addresses) or '-'}")
    print_output(
        message="config drift          "
        + (
            "none"
            if not _drift["configured_not_in_srv"] and not _drift["srv_not_configured"]
            else f"configured-only={' '.join(_drift['configured_not_in_srv']) or '-'} "
            f"srv-only={' '.join(_drift['srv_not_configured']) or '-'}"
        )
    )
    print_output(message="")
    print_output(
        message=_table(
            headers=["SERVICE", "STATE", "TARGETS"],
            rows=[
                [
                    _label,
                    _service["state"],
                    " ".join(f"{_t['target']}:{_t['port']}" for _t in _service["targets"])
                    or _service["detail"],
                ]
                for _label, _service in _services.items()
            ],
            empty="No SRV records.",
        )
    )
    print_output(message="")
    print_output(
        message=_table(
            headers=[
                "HOST", "ADDRESS", "LDAP", "LDAPS", "KRB", "KPASSWD", "GC",
                "BIND", "SKEW", "SYNC", "SITE",
            ],
            rows=[
                [
                    _r.get("host") or "-",
                    _r.get("address") or "-",
                    f"{_r.get('ldap') or '-'} {_fmt_ms(value=_r.get('ldap_ms'))}",
                    _r.get("ldaps") or "-",
                    _r.get("kerberos") or "-",
                    _r.get("kpasswd") or "-",
                    _r.get("gc") or "-",
                    _fmt_ms(value=_r.get("bind_ms")),
                    _fmt_skew(skew=_r.get("skew")),
                    _r.get("is_synchronized") or "-",
                    _r.get("site") or "-",
                ]
                for _r in _rows
            ],
            empty="No directory hosts resolved.",
        )
    )
    if _bases:
        print_output(message="")
        print_output(
            message=_table(
                headers=["SEARCH BASE", "VALUE", "STATE"],
                rows=[
                    [_key, _entry["value"] or "-", _entry["state"]]
                    for _key, _entry in _bases.items()
                ],
                empty="",
            )
        )
    if _managed.get("state") == "ok":
        print_output(message="")
        print_output(message=f"directory id          {_managed['directory_id']}")
        print_output(
            message=f"edition               {_managed.get('edition')} "
            f"({_managed.get('type')})"
        )
        print_output(message=f"directory stage       {_managed.get('stage')}")
        print_output(
            message=f"desired dcs           "
            f"{_managed.get('desired_domain_controllers')}"
        )
        print_output(
            message=f"primary region        {_managed.get('primary_region')}"
        )
        print_output(
            message="additional regions    "
            + (" ".join(_managed.get("additional_regions") or []) or "none")
        )
        print_output(message=f"ldaps                 {_ldaps_text(managed=_managed)}")
        _limits = _managed.get("account_directory_limits") or {}
        if _limits:
            print_output(
                message=f"account directories   "
                f"{_limits.get('microsoft_ad_used')}/"
                f"{_limits.get('microsoft_ad_limit')} MicrosoftAD in this account"
            )
        if _managed.get("domain_controllers"):
            print_output(message="")
            print_output(
                message=_table(
                    headers=["DC", "ADDRESS", "AZ", "SUBNET", "STATUS", "CHANGED"],
                    rows=[
                        [
                            _dc["id"] or "-",
                            _dc["address"] or "-",
                            _dc["availability_zone"] or "-",
                            _dc["subnet"] or "-",
                            _dc["status"] or "-",
                            (_dc["status_changed"] or "-")[:19],
                        ]
                        for _dc in _managed["domain_controllers"]
                    ],
                    empty="",
                )
            )
        if _managed.get("regions"):
            print_output(message="")
            print_output(
                message=_table(
                    headers=["REGION", "TYPE", "REPLICATION"],
                    rows=[
                        [_r["name"] or "-", _r["type"] or "-", _r["status"] or "-"]
                        for _r in _managed["regions"]
                    ],
                    empty="",
                )
            )
        for _key in ("domain_controllers", "ldaps", "regions", "limits"):
            _state = _managed.get(f"{_key}_state")
            if _state:
                print_output(message=f"{_key:<21} {_state}")
    else:
        print_output(message="")
        print_output(message=f"managed directory     {_managed.get('state')}")
    print_output(message="")
    print_output(
        message=_table(
            headers=["COMPUTER_OU", "VALUE"],
            rows=[[_key, _value] for _key, _value in _placement.items()],
            empty="computer_ou unset, nodes land in the directory default container",
        )
    )
    if _account.get("dn"):
        print_output(message="")
        print_output(message=f"service account dn    {_account['dn']}")
        print_output(
            message=f"service account uac   {_account['uac']} "
            f"{','.join(_account['flags']) or '-'}"
        )
        print_output(
            message=f"password age          "
            f"{_account['password_age_days'] if _account['password_age_days'] is not None else '-'}d"
        )
        print_output(
            message="domain max pwd age    "
            + (
                f"{_policy['max_pwd_age_days']}d"
                if _policy.get("max_pwd_age_days")
                else "unlimited"
            )
        )
        print_output(
            message=f"resultant pso         {_account.get('resultant_pso') or 'none'}"
        )
        print_output(
            message="password expires in   "
            + (
                f"{_account['expires_in_days']}d"
                if _account.get("expires_in_days") is not None
                else "never"
            )
            + f" ({_account.get('expiry_source') or 'not reported'})"
        )
    print_output(message="")
    if write_probe_enabled:
        print_output(message=f"computer container    {_probe_ou['ou'] or '-'}")
        print_output(message=f"container source      {_probe_ou['source'] or '-'}")
        print_output(message="")
        print_output(
            message=_table(
                headers=["WRITE PROBE", "STATE", "ELAPSED", "DETAIL"],
                rows=[
                    [
                        _s["action"],
                        _s["state"],
                        f"{_s.get('ms', 0)}ms",
                        _s["detail"],
                    ]
                    for _s in _probe_steps
                ],
                empty="Write probe produced no steps.",
            )
        )
    else:
        print_output(message="write probe           not run, --read-only")
    print_output(message="")
    if _failed:
        print_output(message=f"failures {len(_failed)}")
        for _item in _failed:
            print_output(message=f"  {_item}")
    else:
        print_output(message="failures 0")
    if _export_path:
        print_output(message=f"export {_export_path}")
    ctx.exit(1 if _failed else 0)


def _verdict_failures(payload: dict, write_probe_enabled: bool) -> list:
    """Every checked condition that did not hold. Each entry is one fact."""
    _failures = []
    for _label, _service in payload.get("srv", {}).items():
        if _service["state"] != "ok":
            _failures.append(f"srv {_label} {_service['detail']}")
    for _row in payload.get("domain_controllers", []):
        _host = _row.get("host") or "-"
        if not _row.get("address"):
            _failures.append(f"dns {_host} no-a-record")
            continue
        for _label in ("ldap", "kerberos", "kpasswd", "gc"):
            if _row.get(_label) not in (None, "open"):
                _failures.append(f"port {_host} {_label} {_row[_label]}")
        if _row.get("bind_state") != "ok":
            _failures.append(f"bind {_host} failed")
        _skew = _row.get("skew")
        if _skew is not None and abs(_skew) >= KERBEROS_SKEW_SECONDS:
            _failures.append(f"clock {_host} {_skew:+.1f}s")
        if _row.get("is_synchronized") and _row["is_synchronized"].upper() != "TRUE":
            _failures.append(f"sync {_host} {_row['is_synchronized']}")
    for _key, _entry in payload.get("search_bases", {}).items():
        if _entry["state"] == "absent":
            _failures.append(f"search base {_key} absent {_entry['value']}")
    _managed = payload.get("managed_directory") or {}
    for _dc in _managed.get("domain_controllers") or []:
        # Updating is what an edition upgrade or a patch cycle looks like, and
        # the controller still answers during it.
        if _dc.get("status") not in ("Active", "Updating", None):
            _failures.append(f"domain controller {_dc.get('id')} {_dc.get('status')}")
    if (_managed.get("account_directory_limits") or {}).get(
        "microsoft_ad_limit_reached"
    ):
        _failures.append("account MicrosoftAD directory limit reached")
    _expires = payload.get("service_account", {}).get("expires_in_days")
    if _expires is not None and _expires <= PASSWORD_EXPIRY_WARN_DAYS:
        _failures.append(f"service account password expires in {_expires}d")
    if write_probe_enabled:
        for _step in payload.get("write_probe", []):
            if _step["state"] != "ok":
                _failures.append(f"write probe {_step['action']} {_step['detail']}")
    return _failures


@verify.command(name="bind")
@click.option(
    "--allow-plaintext",
    is_flag=True,
    default=False,
    help="Accept a plaintext simple bind when nothing stronger works.",
)
@click.option(
    "--apply",
    "apply_result",
    is_flag=True,
    default=False,
    help="Write the selected method to ldap_auth_method.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def verify_bind(ctx, allow_plaintext, apply_result, output):
    """
    Which bind methods the directory accepts, strongest first.
    """
    _require_active_directory()
    _domain = _domain_name()
    _configured = _configured_dcs()
    _endpoint = f"ldap://{_configured[0]}" if _configured else f"ldap://{_domain}"

    _secret_arn = _config_value(
        key="/configuration/UserDirectory/service_account_secret_arn"
    )
    _secret = SocaSecret(
        secret_id=_secret_arn if _secret_arn else "UserDirectoryServiceAccount",
        secret_id_prefix="" if _secret_arn else None,
    ).get_secret()
    if not _secret.success:
        print_output(message=f"{_secret.message}", error=True)

    _ca = directory_ca_file()
    if not _ca.success:
        print_output(message=f"{_ca.message}", error=True)

    _probe = probe_bind_methods(
        endpoint=_endpoint,
        principal=_secret.message.get("username"),
        password=_secret.message.get("password"),
        ca_cert_file=_ca.message,
        allow_plaintext=allow_plaintext,
    )
    if not _probe.success:
        print_output(message=f"{_probe.message}", error=True)

    _result = _probe.message
    _rows = [
        {
            "method": _attempt["method"],
            "accepted": "yes" if _attempt["success"] else "no",
        }
        for _attempt in _result["attempts"]
    ]
    print_output(
        message={
            "endpoint": _endpoint,
            "selected": _result["selected"],
            "attempts": _rows,
            "server_certificate": _result["server_certificate"],
        },
        output=output,
    )

    if apply_result:
        _selected = _result["selected"]
        # ldap_auth_method names the bind, not the transport. An ldaps rung is a
        # statement about the endpoint, so writing simple while endpoint stays
        # ldap:// would put the service account password on the wire.
        if _selected not in ("gssapi", "simple"):
            _verify = (
                "demand"
                if Validators.is_string_equal(value=_selected, other="ldaps_verified")
                else "never"
            )
            return print_output(
                message=(
                    f"{_selected} needs an ldaps:// endpoint, so ldap_auth_method "
                    "alone cannot express it. Set endpoint to ldaps://<host>, "
                    f"ldap_auth_method to simple and ldap_tls_verify to {_verify}. "
                    "Nothing was applied."
                ),
                error=True,
            )
        ctx.invoke(
            config_set,
            key="/configuration/UserDirectory/ldap_auth_method",
            value=_selected,
        )


@verify.command(name="replication")
@click.option(
    "--ou",
    default=None,
    help="Computer OU for the probe object. Defaults to computer_ou, else the "
    "container holding the most EDH-named computer objects.",
)
@click.option(
    "--timeout",
    type=int,
    default=300,
    help="Seconds to wait for every domain controller to converge.",
)
@click.option(
    "--interval",
    type=float,
    default=2.0,
    help="Seconds between polls.",
)
@click.option(
    "--count",
    type=int,
    default=1,
    help="Objects to write at once. Each is created, marked and timed "
    "separately, so a per-object spread is reported.",
)
@click.option(
    "--export",
    "export_result",
    is_flag=True,
    default=False,
    help="Write the result to a 0600 JSON file and print its path.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def verify_replication(ctx, ou, timeout, interval, count, export_result, output):
    """
    Write objects on a domain controller and time their arrival on the others.
    """
    if count < 1:
        print_output(message="--count must be at least 1", error=True)
    _capacity = _probe_capacity()
    if count > _capacity:
        print_output(
            message=f"--count {count} exceeds {_capacity}, the most this names "
            f"within a {SAM_MAX_LENGTH} character sAMAccountName",
            error=True,
        )

    _logger = ctx.obj["logger"]
    _require_active_directory()
    _domain = _domain_name()
    _found = _discover(domain=_domain)
    if not _found.success:
        print_output(message=f"dns: {_found.message}", error=True)
    _resolvers = _found.message["resolvers"]
    _targets = _found.message["services"].get("ldap", {}).get("targets", [])
    if not _targets:
        print_output(message="srv ldap no targets", error=True)

    _hosts = []
    for _target in _targets:
        _answer = ad_dns.a_records(name=_target["target"], servers=_resolvers)
        if _answer.success and _answer.message:
            _hosts.append({"host": _target["target"], "address": _answer.message[0]})
    if Validators.is_int_lower_than(value=len(_hosts), other=2):
        print_output(
            message=f"domain controllers resolved {len(_hosts)}, replication needs 2",
            error=True,
        )

    _origin = _hosts[0]
    _peers = _hosts[1:]

    _bound = _bind_to(endpoint=f"ldap://{_origin['address']}")
    if not _bound.success:
        print_output(message=f"bind {_origin['host']} failed", error=True)
    _writer = _bound.message

    _domain_base = _config_value(key="/configuration/UserDirectory/domain_base")
    _container = _computer_container(
        client=_writer, domain_base=_domain_base, override=ou
    )
    if not _container.success:
        print_output(message=f"computer container {_container.message}", error=True)
    _ou = _container.message["ou"]
    _swept = _sweep_abandoned_probes(client=_writer, ou=_ou)
    _sweep = _swept.message if _swept.success else {
        "removed": [], "failed": [], "left_recent": 0
    }
    if output == "text" and (_sweep.get("removed") or _sweep.get("failed")):
        print_output(
            message=f"swept      {len(_sweep['removed'])} abandoned probe "
            f"object(s) from an earlier run"
        )
        for _failure in _sweep["failed"]:
            print_output(message=f"  {_failure}")
    _batch = [
        {"name": _probe_name(index=_index), "index": _index}
        for _index in range(count)
    ]
    for _item in _batch:
        _item["dn"] = f"CN={_item['name']},{_ou}"
        _item["marker"] = f"{_item['name']}-mark"
    _logger.info(
        f"Replication probe of {count} object(s) in {_ou} from {_origin['address']}"
    )

    if output == "text":
        print_output(message=f"origin     {_origin['host']} {_origin['address']}")
        print_output(
            message=f"peers      {' '.join(_p['host'] for _p in _peers)}"
        )
        print_output(message=f"container  {_ou} ({_container.message['source']})")
        print_output(message=f"objects    {count}")
        print_output(message=f"timeout    {timeout}s")
        print_output(message=f"interval   {interval}s")
        print_output(message="")

    _created = []
    _write_failures = []
    _write_started = time.monotonic()
    _written_at = None
    try:
        for _item in _batch:
            _added = _create_probe_object(client=_writer, ou=_ou, name=_item["name"])
            if not _added.success:
                _write_failures.append(
                    f"create {_item['name']} {_ldap_reason(message=_added.message)}"
                )
                continue
            _created.append(_item)
            _marked = _writer.modify(
                dn=_item["dn"],
                mod_list=[
                    (_MOD_REPLACE, "description", [_item["marker"].encode()])
                ],
            )
            if not _marked.success:
                _write_failures.append(
                    f"marker {_item['name']} {_ldap_reason(message=_marked.message)}"
                )
    except BaseException:
        # Interrupted mid-batch. Every object already created is removed before
        # the exception continues: nothing in EDH prunes a probe object later,
        # so an abandoned batch would sit in the container indefinitely.
        _remove_probe_objects(
            client=_writer, items=_created, announce=output == "text"
        )
        raise
    _written_at = time.monotonic()
    if output == "text":
        print_output(
            message=f"t=   0.0s  wrote {len(_created)}/{count} on "
            f"{_origin['host']} in {_whole(value=(_written_at - _write_started) * 1000)}ms"
        )
    if not _created:
        for _item in _write_failures:
            print_output(message=f"  {_item}")
        print_output(message="no object was written", error=True)

    # One entry per peer: the names it has not matched yet.
    _pending = {
        _p["address"]: {"peer": _p, "waiting": {_i["name"] for _i in _created}}
        for _p in _peers
    }
    _converged = {}
    _arrivals = {}
    _polls = []
    try:
        # The first look happens before any sleep, so a peer that already has
        # the object is distinguishable from one that received it within the
        # interval. Sleeping first reports every same-site convergence as
        # exactly one interval, which is the poll rate, not a measurement.
        _first_pass = True
        while any(_e["waiting"] for _e in _pending.values()) and (
            time.monotonic() - _written_at
        ) < timeout:
            if not _first_pass:
                time.sleep(interval)
            _first_pass = False
            _elapsed = time.monotonic() - _written_at
            for _address, _entry in _pending.items():
                if not _entry["waiting"]:
                    continue
                _peer = _entry["peer"]
                _matched = _poll_peer_batch(
                    address=_address, ou=_ou, items=_created
                )
                if Validators.is_string(value=_matched):
                    _polls.append(
                        {
                            "t": round(_elapsed, 1),
                            "host": _peer["host"],
                            "state": _matched,
                        }
                    )
                    if output == "text":
                        print_output(
                            message=f"t={_elapsed:>6.1f}s  {_peer['host']} {_matched}"
                        )
                    continue
                _new = _entry["waiting"] & _matched
                for _name in _new:
                    _arrivals.setdefault(_peer["host"], {})[_name] = round(_elapsed, 1)
                _entry["waiting"] -= _matched
                _seen = len(_created) - len(_entry["waiting"])
                _polls.append(
                    {
                        "t": round(_elapsed, 1),
                        "host": _peer["host"],
                        "state": f"{_seen}/{count}",
                    }
                )
                if output == "text":
                    print_output(
                        message=f"t={_elapsed:>6.1f}s  {_peer['host']} "
                        f"{_seen}/{count} present"
                    )
                if not _entry["waiting"]:
                    _converged[_peer["host"]] = round(_elapsed, 1)
    finally:
        _delete_failures = _remove_probe_objects(client=_writer, items=_created)
        if output == "text":
            print_output(message="")
            print_output(
                message=f"cleanup    deleted "
                f"{len(_created) - len(_delete_failures)}/{count}"
            )
            for _item in _delete_failures:
                print_output(message=f"  {_item}")

    _timed_out = sorted(
        _e["peer"]["host"] for _e in _pending.values() if _e["waiting"]
    )
    _spread = {}
    for _host, _times in _arrivals.items():
        _values = sorted(_times.values())
        _spread[_host] = {
            "first": _values[0],
            "last": _values[-1],
            "objects": len(_values),
        }
    _payload = {
        "cluster_id": _cluster_id(),
        "domain": _domain,
        "origin": _origin,
        "peers": _peers,
        "container": _ou,
        "container_source": _container.message["source"],
        "swept_probes": _sweep,
        "objects": [_i["name"] for _i in _created],
        "requested": count,
        "write_failures": _write_failures,
        "write_ms": _whole(value=(_written_at - _write_started) * 1000),
        "timeout_seconds": timeout,
        "interval_seconds": interval,
        "converged_seconds": _converged,
        "arrival_spread": _spread,
        "not_converged": _timed_out,
        "polls": _polls,
        "cleanup": "ok" if not _delete_failures else "failed",
        "cleanup_failures": _delete_failures,
    }
    _export_path = None
    if export_result:
        _written = write_export(
            payload=_payload, label=f"ad-verify-replication-{_cluster_id()}"
        )
        if not _written.success:
            print_output(message=f"export failed {_written.message}", error=True)
        _export_path = _written.message

    if output != "text":
        if _export_path:
            _payload["export_path"] = _export_path
        print_output(message=_payload, output=output)
        ctx.exit(1 if _timed_out or _delete_failures or _write_failures else 0)

    for _host, _seconds in sorted(_converged.items()):
        _s = _spread.get(_host) or {}
        if _s.get("objects", 0) > 1:
            print_output(
                message=f"converged  {_host} {_s['objects']}/{count} "
                f"first {_s['first']}s last {_s['last']}s"
            )
        else:
            print_output(message=f"converged  {_host} {_seconds}s")
    for _host in _timed_out:
        print_output(message=f"pending    {_host} after {timeout}s")
    _failures = (
        len(_timed_out) + len(_delete_failures) + len(_write_failures)
    )
    print_output(message=f"failures {_failures}")
    for _item in _write_failures:
        print_output(message=f"  {_item}")
    if _export_path:
        print_output(message=f"export     {_export_path}")
    ctx.exit(1 if _failures else 0)


def _poll_peer_batch(address: str, ou: str, items: list):
    """Names whose object and marker have both arrived on one peer.

    Returns a set on success, or a state string when the peer itself could not
    be read, so a bind failure is reported rather than counted as absent.
    """
    _bound = _bind_to(endpoint=f"ldap://{address}", timeout=5)
    if not _bound.success:
        return "bind-failed"
    _result = _bound.message.search(
        base=ou,
        scope=_SCOPE_SUBTREE,
        filter=f"(&(objectClass=computer)(sAMAccountName={PROBE_PREFIX}*))",
        attr_list=["sAMAccountName", "description"],
    )
    if not _result.success:
        return "search-failed"
    _by_name = {}
    for _dn, _attrs in _result.message:
        _sam = (_first(attrs=_attrs, key="sAMAccountName") or "").rstrip("$")
        _by_name[_sam] = _first(attrs=_attrs, key="description")
    return {
        _item["name"]
        for _item in items
        if _by_name.get(_item["name"]) == _item["marker"]
    }
