#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Directory domain name derivation and validation.

Deliberately free of aws_cdk imports so the rules can be exercised without a
CDK environment.
"""

import re
from typing import Tuple, List

# ICANN reserved .internal for private internal use (2024), and unlike .local
# no resolver assigns it a special meaning. Sibling of the VPC's own
# <region>.compute.internal rather than a parent or child of it.
DEFAULT_DOMAIN_SUFFIX = "internal"

# RFC 6762 reserves .local for mDNS. systemd-resolved answers a .local query
# with a definitive error rather than UNAVAIL, so nsswitch never falls through
# to dns and the AD join fails after discovery has already succeeded.
MDNS_RESERVED_SUFFIX = "local"

# Providers where EDH creates the directory itself, so the domain name is a free
# choice at install time rather than a fact about the customer's estate.
_EDH_CREATES_DIRECTORY = frozenset({"aws_ds_managed_activedirectory", "openldap"})

# Providers that perform a realm join, and therefore depend on the domain
# resolving through nsswitch rather than only through libresolv.
_REALM_JOIN_PROVIDERS = frozenset(
    {"aws_ds_managed_activedirectory", "existing_active_directory"}
)

# CreateMicrosoftAD accepts Name matching ^([a-zA-Z0-9]+[\.-])+([a-zA-Z0-9])+$ --
# alphanumeric runs separated by a dot or a hyphen, so a label may contain an
# interior hyphen but cannot start or end with one, and underscores are refused.
_AD_LABEL = re.compile(r"^[a-zA-Z0-9]+(-[a-zA-Z0-9]+)*$")

# The NetBIOS name AD derives from the first label, and what short_name is
# truncated to when it is not set explicitly.
NETBIOS_MAX_LENGTH = 15

# The accepted NetBIOS computer-name set, kept identical to the
# svm_netbios_name pattern in socaconfig_key_validator.yml so the installer
# cannot accept a value edhctl would later refuse.
_NETBIOS_NAME = re.compile(r"[A-Za-z0-9-]{1,%d}" % NETBIOS_MAX_LENGTH)

_DNS_NAME_MAX_LENGTH = 253
_DNS_LABEL_MAX_LENGTH = 63


def default_domain_name(cluster_id: str) -> str:
    """The domain name used when directoryservice.domain_name is not set."""
    return f"{cluster_id}.{DEFAULT_DOMAIN_SUFFIX}"


def default_short_name(domain_name: str) -> str:
    """The NetBIOS name derived from a domain when short_name is not set."""
    return domain_name.split(".")[0].upper()[:NETBIOS_MAX_LENGTH]


def default_domain_base(domain_name: str) -> str:
    """The LDAP base DN derived from a domain when domain_base is not set."""
    return f"dc={',dc='.join(domain_name.split('.'))}".lower()


def svm_needs_netbios_name(provider: str) -> bool:
    """True when an ONTAP storage virtual machine will be joined to a directory
    EDH does not own, so the NetBIOS name it claims has to coexist with objects
    EDH cannot see or query.

    Both halves are needed, and saying so is the point. A provider that performs
    no realm join has no NetBIOS name to claim, and a directory EDH creates
    cannot already contain a conflicting object. Stated as a positive condition
    rather than as "not one EDH creates", which also admits existing_openldap --
    where there is no Active Directory for an SVM to join at all.
    """
    return provider in _REALM_JOIN_PROVIDERS and provider not in _EDH_CREATES_DIRECTORY


def default_svm_netbios_name(cluster_id: str, fs_key: str) -> str:
    """The NetBIOS name for a storage virtual machine's computer object when
    storage.<fs_key>.fsx_ontap.netbios_name is not set.

    Derived from the cluster id so a fresh install needs no value and two
    clusters cannot take the same name in one directory. cluster_name is
    enforced as "edh-" plus 1 to 11 alphanumeric characters, so the suffix plus
    a 4-character role tag reaches NETBIOS_MAX_LENGTH at worst. Truncated
    regardless, so a relaxed cluster-name rule cannot produce an illegal name.
    """
    _role_tag = "".join(c for c in fs_key if c.isalnum())[:4]
    _suffix = cluster_id.removeprefix("edh-")
    return f"{_suffix}{_role_tag}".upper()[:NETBIOS_MAX_LENGTH]


def validate_svm_netbios_name(value: str) -> str | None:
    """None when the value is an acceptable NetBIOS computer name, otherwise the
    reason it is not.

    The accepted set is the same one socaconfig_key_validator.yml enforces for
    svm_netbios_name, so the installer cannot accept a value edhctl would later
    refuse. The named cases exist because the charset alone rejects a fully
    qualified name without telling the operator which part to keep.
    """
    _value = (value or "").strip()

    if not _value:
        return "A NetBIOS name is required"

    if "." in _value:
        return (
            "That looks like a fully qualified domain name. Enter only the "
            "NetBIOS (short) name, with no domain: "
            f"{_value.split('.')[0].upper()} rather than {_value}"
        )

    if "\\" in _value or "/" in _value:
        return (
            "Enter only the NetBIOS (short) name, without a domain prefix: "
            f"{_value.replace(chr(92), '/').split('/')[-1].upper()} rather than {_value}"
        )

    if _value.endswith("$"):
        return (
            "Drop the trailing '$'. That is the sAMAccountName form the "
            f"directory stores; enter {_value.rstrip('$').upper()}"
        )

    if len(_value) > NETBIOS_MAX_LENGTH:
        return (
            f"NetBIOS names are at most {NETBIOS_MAX_LENGTH} characters; "
            f"{_value!r} is {len(_value)}"
        )

    if not _NETBIOS_NAME.fullmatch(_value):
        return (
            "Use letters, digits and hyphen only. NetBIOS computer names "
            "cannot contain spaces or any of . , \\ / : * ? \" < > |"
        )

    return None


def validate_domain_name(
    domain_name: str,
    provider: str,
    short_name_is_explicit: bool = False,
) -> Tuple[List[str], List[str]]:
    """
    Check a resolved directory domain name.

    Returns (errors, warnings). Errors mean the install cannot succeed; warnings
    mean it can but something derived from the name will not be what the
    operator expects. The caller decides how to surface each.
    """
    errors: List[str] = []
    warnings: List[str] = []

    if not domain_name:
        return (["Config.directoryservice.domain_name resolved to an empty value"], [])

    if domain_name != domain_name.strip():
        errors.append(
            f"Config.directoryservice.domain_name {domain_name!r} has leading or trailing whitespace"
        )
        domain_name = domain_name.strip()

    if domain_name.endswith("."):
        errors.append(
            f"Config.directoryservice.domain_name {domain_name!r} must not end with a dot"
        )
        domain_name = domain_name.rstrip(".")

    if len(domain_name) > _DNS_NAME_MAX_LENGTH:
        errors.append(
            f"Config.directoryservice.domain_name is {len(domain_name)} characters, "
            f"which exceeds the {_DNS_NAME_MAX_LENGTH}-character DNS limit"
        )

    _labels = domain_name.split(".")

    if len(_labels) < 2:
        errors.append(
            f"Config.directoryservice.domain_name {domain_name!r} is a single-label name. "
            "A fully qualified name with at least two labels is required "
            f"(e.g. edh-cluster.{DEFAULT_DOMAIN_SUFFIX})"
        )

    for _label in _labels:
        if not _label:
            errors.append(
                f"Config.directoryservice.domain_name {domain_name!r} contains an empty label"
            )
        elif len(_label) > _DNS_LABEL_MAX_LENGTH:
            errors.append(
                f"Config.directoryservice.domain_name label {_label!r} is "
                f"{len(_label)} characters, which exceeds the {_DNS_LABEL_MAX_LENGTH}-character DNS limit"
            )
        elif provider == "aws_ds_managed_activedirectory" and not _AD_LABEL.match(
            _label
        ):
            errors.append(
                f"Config.directoryservice.domain_name label {_label!r} is not accepted by "
                "AWS Directory Service. Labels must be alphanumeric, may contain interior "
                "hyphens, and must not contain underscores or other characters"
            )

    if _labels[-1].lower() == MDNS_RESERVED_SUFFIX:
        _reason = (
            f"RFC 6762 reserves .{MDNS_RESERVED_SUFFIX} for mDNS, so systemd-resolved refuses it by "
            "policy. 'realm discover' still succeeds because it resolves SRV records through "
            "libresolv, but the join, adcli, sssd and Kerberos all use getaddrinfo() and fail"
        )
        if provider in _EDH_CREATES_DIRECTORY and provider in _REALM_JOIN_PROVIDERS:
            errors.append(
                f"Config.directoryservice.domain_name {domain_name!r} uses the reserved "
                f".{MDNS_RESERVED_SUFFIX} suffix. {_reason}. Use .{DEFAULT_DOMAIN_SUFFIX} "
                "or a subdomain of a domain you own"
            )
        elif provider in _REALM_JOIN_PROVIDERS:
            warnings.append(
                f"Config.directoryservice.domain_name {domain_name!r} uses the reserved "
                f".{MDNS_RESERVED_SUFFIX} suffix. {_reason}. EDH applies a per-link routing "
                "domain during the join to work around this, which cannot be relied on for "
                "every base OS. AWS Managed Microsoft AD cannot be renamed after creation"
            )

    if not short_name_is_explicit and len(_labels[0]) > NETBIOS_MAX_LENGTH:
        warnings.append(
            f"The first label of {domain_name!r} is {len(_labels[0])} characters, so the derived "
            f"NetBIOS name is silently truncated to {default_short_name(domain_name)!r}. "
            "Set Config.directoryservice.short_name to choose it explicitly"
        )

    return (errors, warnings)
