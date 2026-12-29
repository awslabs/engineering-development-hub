#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Resolve the IPv4 endpoint address range of an FSx/ONTAP Multi-AZ filesystem.

The endpoint range sits outside every subnet in the VPC and is reached through
/32 routes FSx injects into the associated route tables. A virtual private
gateway advertises only VPC CIDRs, so a range outside the VPC is not reachable
from a peered or on-premises network, and FSx does not accept a change to the
IPv4 range after the filesystem is created.
"""

from __future__ import annotations

import ipaddress
import logging

from helpers import fsx_pricing

logger = logging.getLogger("soca_logger")

# Hands the choice back to FSx, which selects a floating range from 198.19.0.0/16.
AWS_DEFAULT: str = "aws_default"

# 64 addresses, matching the in-VPC range the FSx console reserves.
ENDPOINT_PREFIX_LENGTH: int = 26

# The deployment type an fsx_ontap filesystem gets when the config omits it.
# Read by both the subnet carve and the filesystem build: a split default there
# makes the carve reserve no endpoint block for a filesystem that then builds
# as Multi-AZ, which aborts the install.
DEFAULT_DEPLOYMENT_TYPE: str = "AUTO"

# FSx/ONTAP rejects an endpoint range overlapping any of these.
INCOMPATIBLE_RANGES: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "198.19.0.0/20",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
)


class EndpointRangeUnavailable(Exception):
    """No range was configured and no usable block exists in the VPC."""


def _as_networks(cidrs) -> list:
    _networks: list = []
    for _cidr in cidrs or []:
        try:
            _networks.append(ipaddress.ip_network(_cidr, strict=False))
        except ValueError:
            logger.warning(f"FSx/ONTAP endpoint range: ignoring unparsable {_cidr=}")
    return _networks


def incompatible_overlap(candidate: str) -> str:
    """Return the incompatible range candidate overlaps, or an empty string."""
    _candidate = ipaddress.ip_network(candidate, strict=False)
    for _range in INCOMPATIBLE_RANGES:
        if _candidate.overlaps(ipaddress.ip_network(_range)):
            return _range
    return ""


def unusable_reason(candidate: str, subnet_cidrs) -> str:
    """Return why candidate cannot be an endpoint range, or an empty string."""
    try:
        _candidate = ipaddress.ip_network(candidate, strict=False)
    except ValueError as _err:
        return f"{candidate} is not a valid CIDR: {_err}"

    if _candidate.version != 4:
        return f"{candidate} is not IPv4"

    _incompatible: str = incompatible_overlap(candidate)
    if _incompatible:
        return f"{candidate} overlaps {_incompatible}, which FSx/ONTAP does not support"

    for _subnet in _as_networks(subnet_cidrs):
        if _candidate.overlaps(_subnet):
            return f"{candidate} overlaps subnet {_subnet}"

    return ""


def reserved_block(
    vpc_cidr: str, prefix_length: int = ENDPOINT_PREFIX_LENGTH
) -> str:
    """First aligned block of vpc_cidr, which is the block a leading reserved
    SubnetConfiguration holds."""
    _vpc = ipaddress.ip_network(vpc_cidr, strict=False)
    if _vpc.prefixlen > prefix_length:
        raise ValueError(f"{vpc_cidr} is smaller than a /{prefix_length}")
    return str(next(_vpc.subnets(new_prefix=prefix_length)))


def reserved_blocks(
    vpc_cidr: str, count: int, prefix_length: int = ENDPOINT_PREFIX_LENGTH
) -> list:
    _vpc = ipaddress.ip_network(vpc_cidr, strict=False)
    if _vpc.prefixlen > prefix_length:
        raise ValueError(f"{vpc_cidr} is smaller than a /{prefix_length}")
    _blocks = []
    for _index, _block in enumerate(_vpc.subnets(new_prefix=prefix_length)):
        if _index >= count:
            break
        _blocks.append(str(_block))
    if len(_blocks) < count:
        raise ValueError(f"{vpc_cidr} does not hold {count} /{prefix_length} blocks")
    return _blocks


def reservation_fits(
    *,
    vpc_cidr: str,
    max_azs: int,
    public_subnet_mask: int,
    private_subnet_mask: int,
    prefix_length: int = ENDPOINT_PREFIX_LENGTH,
    additional_blocks: int = 0,
) -> bool:
    """Whether vpc_cidr holds the reserved endpoint block alongside one public
    and one private subnet per AZ."""
    _vpc = ipaddress.ip_network(vpc_cidr, strict=False)
    _needed: int = max_azs * sum(
        2 ** (32 - _mask)
        for _mask in (prefix_length, public_subnet_mask, private_subnet_mask)
    )
    _needed += additional_blocks * 2 ** (32 - prefix_length)
    return _needed <= _vpc.num_addresses


def free_blocks(
    cidr: str, subnet_cidrs, prefix_length: int = ENDPOINT_PREFIX_LENGTH
) -> list:
    """Aligned blocks inside cidr that no subnet and no incompatible range touches."""
    _cidr = ipaddress.ip_network(cidr, strict=False)
    if _cidr.version != 4 or _cidr.prefixlen > prefix_length:
        return []

    _subnets = _as_networks(subnet_cidrs)
    _blocks: list = []
    for _candidate in _cidr.subnets(new_prefix=prefix_length):
        if any(_candidate.overlaps(_subnet) for _subnet in _subnets):
            continue
        if incompatible_overlap(str(_candidate)):
            continue
        _blocks.append(str(_candidate))

    return _blocks


def resolve_endpoint_range(
    *,
    requested: str = "",
    vpc_cidrs,
    subnet_cidrs,
    prefix_length: int = ENDPOINT_PREFIX_LENGTH,
) -> tuple:
    """Return (range, provenance) for a Multi-AZ endpoint range.

    vpc_cidrs is ordered with the VPC primary CIDR first. A None range means
    FSx chooses, which it does from 198.19.0.0/16.

    Raises ValueError when requested cannot be used, and
    EndpointRangeUnavailable when nothing was requested and no block is free.
    """
    _requested: str = str(requested or "").strip()

    if _requested.lower() == AWS_DEFAULT:
        return (
            None,
            f"{AWS_DEFAULT} requested: FSx selects a floating range from 198.19.0.0/16",
        )

    if _requested:
        _reason: str = unusable_reason(_requested, subnet_cidrs)
        if _reason:
            raise ValueError(_reason)
        return _requested, "explicit configuration"

    _vpc_networks = _as_networks(vpc_cidrs)

    for _index, _vpc in enumerate(_vpc_networks):
        _blocks: list = free_blocks(str(_vpc), subnet_cidrs, prefix_length)
        if not _blocks:
            continue

        _label: str = "primary" if _index == 0 else "secondary"
        if _index > 0:
            logger.warning(
                f"FSx/ONTAP endpoint range taken from {_label} VPC CIDR {_vpc}. "
                "Confirm this CIDR is advertised to peered and on-premises networks."
            )

        _tail: str = str(list(_vpc.subnets(new_prefix=prefix_length))[-1])
        if _tail in _blocks:
            return (
                _tail,
                f"last {2 ** (32 - prefix_length)} addresses of {_label} VPC CIDR {_vpc}",
            )
        return (
            _blocks[-1],
            f"highest free /{prefix_length} in {_label} VPC CIDR {_vpc}",
        )

    raise EndpointRangeUnavailable(
        f"no unallocated IPv4 /{prefix_length} in VPC CIDRs "
        f"{[str(_n) for _n in _vpc_networks]} from "
        f"{len(_as_networks(subnet_cidrs))} subnets. Free an IPv4 /{prefix_length} in an "
        "existing CIDR, associate an additional IPv4 CIDR with the VPC, "
        "set an explicit range, or set "
        f"{AWS_DEFAULT} to accept a floating range from 198.19.0.0/16 "
        "(may not be reachable outside this VPC)."
    )


def creates_multi_az_ontap(filesystems) -> bool:
    """Whether any entry creates a Multi-AZ ONTAP filesystem.

    filesystems holds (provider, existing_filesystem_id, deployment_type)
    tuples. An entry naming an existing filesystem creates nothing.
    """
    for _provider, _filesystem_id, _deployment_type in filesystems or []:
        if _filesystem_id:
            continue
        if str(_provider or "").lower() != "fsx_ontap":
            continue
        _deployment_type = str(_deployment_type or "").upper()
        if (
            _deployment_type
            in {
                fsx_pricing.AUTO_DEPLOYMENT_TYPE,
                fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
            }
            or _deployment_type.startswith("MULTI_AZ")
        ):
            return True

    return False


def multi_az_fsx_providers(filesystems) -> set:
    _providers = set()
    for _provider, _filesystem_id, _deployment_type in filesystems or []:
        if _filesystem_id:
            continue
        _provider = str(_provider or "").lower()
        _deployment_type = str(_deployment_type or "").upper()
        if _provider == "fsx_ontap" and (
            _deployment_type
            in {
                fsx_pricing.AUTO_DEPLOYMENT_TYPE,
                fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
            }
            or _deployment_type.startswith("MULTI_AZ")
        ):
            _providers.add(_provider)
        elif _provider == "fsx_openzfs" and _deployment_type in {
            fsx_pricing.AUTO_DEPLOYMENT_TYPE,
            fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
            "MULTI_AZ_1",
        }:
            _providers.add(_provider)
    return _providers


def creates_multi_az_fsx(filesystems) -> bool:
    return bool(multi_az_fsx_providers(filesystems))


# AWS::FSx::FileSystem NetworkType. DUAL carries IPv6 and IPv4; IPv4-only
# filesystems leave the property unset so their template is unchanged.
NETWORK_TYPE_DUAL_STACK: str = "DUAL"


def network_type(*, ipv6_enabled: bool):
    """NetworkType for a filesystem, or None to leave the property unset.

    Dual-stack needs an Amazon-provided IPv6 CIDR on the VPC and on the
    subnets the filesystem is created in.
    """
    return NETWORK_TYPE_DUAL_STACK if ipv6_enabled else None
