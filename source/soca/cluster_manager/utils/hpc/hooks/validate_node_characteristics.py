# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


"""
This hook rejects a job whose requested node characteristic no node can carry.

Matching on cpu_arch, cpu_vendor, gpu_model, gpu_vendor, ngpus and node_label is
case-sensitive and exact, so a typo does not fail the submission -- it queues
the job against zero nodes and leaves it there. The reject is the only signal
the submitter gets.
"""

from __future__ import annotations

import logging
import re

from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.cache.client import SocaCacheClient
from utils.hpc.node_characteristics import (
    NODE_CHARACTERISTIC_RESOURCES,
    STRING_ARRAY_RESOURCES,
    is_valid_characteristic_value,
    normalize_cpu_arch,
)
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# The architectures EDH can actually boot, used when CustomAMIMap cannot be
# read. EC2 additionally reports i386, x86_64_mac and arm64_mac, and a job
# asking for one of those queues against zero nodes forever, which is the
# failure this hook exists to prevent.
FALLBACK_CPU_ARCH = frozenset({"x86_64", "arm64"})


def resolvable_cpu_arch() -> frozenset:
    """
    Architectures CustomAMIMap can resolve an AMI for.

    Read rather than hardcoded so a new architecture becomes requestable with
    the AMI map entry that makes it bootable. An unreadable map falls back to
    the two EDH ships today rather than refusing every job.
    """
    _map = (
        SocaConfig(key="/configuration/CustomAMIMap")
        .get_value(return_as=dict, default={})
        .get("message")
    )
    if not Validators.is_dict_not_empty(value=_map):
        logger.warning("CustomAMIMap unreadable, validating cpu_arch against the default set")
        return FALLBACK_CPU_ARCH
    return frozenset(_map.keys())


REGISTERED_CPU_ARCH_KEY = "hpc/node_characteristics/registered_cpu_arch"
UNKNOWN_CPU_ARCH_KEY = "hpc/node_characteristics/unknown_cpu_arch/"
REGISTERED_CPU_ARCH_TTL = 300
UNKNOWN_CPU_ARCH_TTL = 60


def _cache_client():
    try:
        _client = SocaCacheClient(is_admin=True)
    except Exception as err:
        logger.warning(f"Node architecture cache unavailable: {err}")
        return None
    if _client.is_enabled().get("success") is not True:
        return None
    return _client


def _cached_text(cache, key: str) -> str:
    _read = cache.get(key=key)
    if not _read or _read.get("success") is not True:
        return ""
    _text = SocaCastEngine(data=_read.get("message")).cast_as(expected_type=str)
    if _text.get("success") is not True:
        return ""
    return _text.get("message")


def _cached_registered_cpu_arch(cache):
    """The cached registered set, or None when nothing is cached."""
    if cache is None:
        return None
    _cached = _cached_text(cache=cache, key=REGISTERED_CPU_ARCH_KEY)
    if not _cached:
        return None
    return frozenset(_cached.split(","))


def _pbs_node_cpu_arch() -> list:
    """cpu_arch of every vnode, read in-process from the PBS hook API."""
    import pbs

    _values = []
    try:
        _vnodes = list(pbs.server().vnodes())
    except StopIteration:
        # Raised instead of an empty iteration when the server has no nodes.
        return _values
    for _vnode in _vnodes:
        _arch = _vnode.resources_available["cpu_arch"]
        if _arch is None:
            continue
        _text = SocaCastEngine(data=_arch).cast_as(expected_type=str)
        if _text.get("success") is True:
            _values.append(_text.get("message"))
    return _values


def _read_registered_cpu_arch(node_arch_reader, cache):
    """Architectures registered nodes advertise, read fresh and cached.

    None when the nodes could not be read.
    """
    if node_arch_reader is None:
        return None
    try:
        _raw = node_arch_reader()
    except Exception as err:
        logger.warning(
            f"Unable to read node architectures: {type(err).__name__} {err}"
        )
        return None
    _values = set()
    for _value in _raw or ():
        _normalized = normalize_cpu_arch(value=_value).get("message")
        if Validators.is_string_not_empty(value=_normalized):
            _values.update(_normalized.split(","))
    if cache is not None:
        cache.set(
            key=REGISTERED_CPU_ARCH_KEY,
            value=",".join(sorted(_values)) or ",",
            ex=REGISTERED_CPU_ARCH_TTL,
        )
    return frozenset(_values)


def _unknown_cpu_arch(elements: list, node_arch_reader) -> list:
    """Requested architectures no AMI and no registered node can serve."""
    _unknown = set(elements).difference(resolvable_cpu_arch())
    if not _unknown:
        return []

    _cache = _cache_client()
    _cached = _cached_registered_cpu_arch(cache=_cache)
    if _cached is not None:
        _unknown = _unknown.difference(_cached)
        if not _unknown:
            return []
        if _cache is not None and all(
            _cached_text(cache=_cache, key=UNKNOWN_CPU_ARCH_KEY + _arch)
            for _arch in _unknown
        ):
            return sorted(_unknown)

    _registered = _read_registered_cpu_arch(
        node_arch_reader=node_arch_reader, cache=_cache
    )
    if _registered is None:
        return sorted(_unknown)
    _unknown = _unknown.difference(_registered)
    if _cache is not None:
        for _arch in _unknown:
            _cache.set(
                key=UNKNOWN_CPU_ARCH_KEY + _arch, value="1", ex=UNKNOWN_CPU_ARCH_TTL
            )
    return sorted(_unknown)


# A chunk is colon separated, so a value runs to the next colon, the next chunk
# or the end of the string. Whitespace is captured rather than treated as a
# terminator, so a quoted value carrying a space is rejected instead of being
# read as its first word.
_CHARACTERISTIC_IN_SELECT = re.compile(
    r"(?<![A-Za-z0-9_])("
    + "|".join(sorted(NODE_CHARACTERISTIC_RESOURCES))
    + r")=([^:+]*)"
)


def _validate_value(
    name: str, value: str, node_arch_reader=None
) -> SocaResponse | SocaError:
    if name == "ngpus":
        _count = SocaCastEngine(data=value).cast_as(expected_type=int)
        if _count.get("success") is not True or not Validators.is_non_negative_int(
            value=_count.get("message")
        ):
            return SocaError.GENERIC_ERROR(
                helper=f"ngpus={value} is not a whole number of GPUs"
            )
        return SocaResponse(success=True, message="Validated ngpus")

    _elements = value.split(",") if name in STRING_ARRAY_RESOURCES else [value]

    if name not in STRING_ARRAY_RESOURCES and "," in value:
        return SocaError.GENERIC_ERROR(
            helper=f"{name} takes a single value, not a list ({name}={value})"
        )

    for _element in _elements:
        if is_valid_characteristic_value(value=_element).get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"{name}={value} is not a value a node can carry: use letters, "
                    f"digits, underscore, dot and hyphen only"
                )
            )

    if name == "cpu_arch":
        _unknown = _unknown_cpu_arch(
            elements=_elements, node_arch_reader=node_arch_reader
        )
        if _unknown:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"cpu_arch={value} names {_unknown}, which no AMI and no "
                    f"registered node in this cluster provides. Valid values: "
                    f"{sorted(resolvable_cpu_arch())} or the cpu_arch of a "
                    f"registered node"
                )
            )

    return SocaResponse(success=True, message=f"Validated {name}")


def main(
    obj: "SocaHpcHooksValidator", job_select: str, node_arch_reader=None
) -> SocaResponse | SocaError:
    """
    job_select: the job's `select` resource as submitted, or an empty value when
    the job specified none.

    node_arch_reader: returns the cpu_arch values registered nodes advertise.
    Defaults to reading the server's vnodes from inside the PBS hook.

    On success, message is {"select": <select with cpu_arch in EC2 spelling>}.
    """
    logger.debug("Validating node characteristics job_select=%r", job_select)

    if node_arch_reader is None:
        node_arch_reader = _pbs_node_cpu_arch

    if not job_select:
        return SocaResponse(success=True, message={"select": job_select})

    if not Validators.is_string(value=job_select):
        return SocaError.GENERIC_ERROR(
            helper=f"Node characteristics cannot be validated: the job's select "
            f"is not a string ({job_select!r})"
        )

    _normalized_select = []
    _cursor = 0
    for _match in _CHARACTERISTIC_IN_SELECT.finditer(job_select):
        _name = _match.group(1)
        _value = _match.group(2).strip()
        if not _value:
            return SocaError.GENERIC_ERROR(helper=f"{_name} was requested with no value")

        if _name == "cpu_arch":
            _value = normalize_cpu_arch(value=_value).get("message")
            _normalized_select.append(job_select[_cursor : _match.start(2)])
            _normalized_select.append(_value)
            _cursor = _match.end(2)

        _validated = _validate_value(
            name=_name, value=_value, node_arch_reader=node_arch_reader
        )
        if _validated.get("success") is False:
            return _validated

    _normalized_select.append(job_select[_cursor:])
    return SocaResponse(success=True, message={"select": "".join(_normalized_select)})
