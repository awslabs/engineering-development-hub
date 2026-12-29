# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Hardware characteristics written onto a scheduler node so jobs can match on them.

The bootstrap resourcedef heredoc must declare every name in
NODE_CHARACTERISTIC_RESOURCES before pbs_server starts; adding one to a running
server restarts its embedded Python interpreter.
"""

import logging
import re

from utils.aws.ec2_helper import describe_instance_types
from utils.aws.instance_type_specs import parse_instance_specs
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# name -> PBS resourcedef type and flags.
# flag=h makes a name requestable inside a select chunk; flag=n additionally
# accumulates it in resources_assigned on every node the job takes, which is
# wanted for a GPU count and rejected by PBS on a string or string_array.
NODE_CHARACTERISTIC_RESOURCES = {
    "cpu_arch": "type=string_array flag=h",
    "cpu_vendor": "type=string flag=h",
    "gpu_model": "type=string flag=h",
    "gpu_vendor": "type=string flag=h",
    "ngpus": "type=long flag=nh",
    "node_label": "type=string_array flag=h",
}

# Node resources EDH reads but a job never requests, so they carry no flag=h.
EXTERNAL_NODE_RESOURCE = "edh_external_node"
NODE_MANAGEMENT_RESOURCES = {
    EXTERNAL_NODE_RESOURCE: "type=boolean",
}


def is_external_node(resources_available: dict) -> SocaResponse:
    """Whether a scheduler node is marked as managed outside EDH."""
    if not Validators.is_dict(value=resources_available):
        return SocaResponse(success=True, message=False)
    _value = resources_available.get(EXTERNAL_NODE_RESOURCE)
    if Validators.is_bool(value=_value):
        return SocaResponse(success=True, message=_value)
    _text = SocaCastEngine(data=_value).cast_as(expected_type=str)
    return SocaResponse(
        success=True,
        message=_text.get("success") is True
        and _text.get("message").strip().lower() == "true",
    )


# A string_array carries its elements comma-joined, and the set-node call joins
# its own assignments with a comma, so these values reach qmgr double-quoted.
STRING_ARRAY_RESOURCES = frozenset({"cpu_arch", "node_label"})

# Written by an operator, never derived.
OPERATOR_RESOURCES = frozenset({"node_label"})

# Matching is case-sensitive exact, and the value travels through a
# comma-separated qmgr assignment list.
VALUE_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")

_WHITESPACE = re.compile(r"\s+")

# Spellings other tools use for an architecture, mapped to the EC2 name.
CPU_ARCH_ALIASES = {
    "aarch64": "arm64",
    "amd64": "x86_64",
    "x86-64": "x86_64",
}


def normalize_cpu_arch(value: str) -> SocaResponse:
    """A cpu_arch value, or a comma-joined list of them, in EC2 spelling."""
    if not Validators.is_string_not_empty(value=value):
        return SocaResponse(success=True, message=value)
    _elements = [_element.strip().lower() for _element in value.split(",")]
    return SocaResponse(
        success=True,
        message=",".join(
            CPU_ARCH_ALIASES.get(_element, _element) for _element in _elements
        ),
    )


def _is_valid_value(value: str) -> bool:
    """One element of a characteristic value, before it is comma-joined."""
    if not Validators.is_string_not_empty(value=value):
        return False
    return VALUE_PATTERN.match(value) is not None


def is_valid_characteristic_value(value: str) -> SocaResponse:
    """One element of a characteristic value, before it is comma-joined."""
    if _is_valid_value(value=value):
        return SocaResponse(success=True, message=value)
    return SocaError.GENERIC_ERROR(
        helper=f"{value!r} is not a valid PBS resource value: use letters, "
        f"digits, underscore, dot and hyphen only"
    )


def normalize_catalog_value(value: str) -> str:
    """
    Make a catalog value spellable in a select chunk.

    A GPU name carries spaces ("RTX PRO 4500"), and a space cannot appear in a
    select chunk value, so the raw string would be unrequestable. Runs of
    whitespace become a single underscore and the value is matched as
    gpu_model=RTX_PRO_4500. Applies to catalog-derived values only; an operator
    label is refused rather than rewritten, so the CLI reports the typo.
    """
    if not Validators.is_string_not_empty(value=value):
        return value
    return _WHITESPACE.sub("_", value.strip())


def catalog_characteristics(instance_type: str) -> SocaResponse:
    """
    Characteristics EDH can read from the EC2 instance-type catalog.

    message is a dict of resource name to value, carrying only the names the
    catalog answered for. An instance type with no GPU reports no gpu_* name and
    no ngpus rather than a zero, so a job asking for a GPU never matches it.
    """
    if not Validators.is_string_not_empty(value=instance_type):
        return SocaError.GENERIC_ERROR(
            helper="Unable to read node characteristics without an instance type"
        )

    _describe = describe_instance_types(instance_types=[instance_type])
    if _describe.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to describe {instance_type} due to {_describe.get('message')}"
        )

    _entries = (_describe.get("message") or {}).get("InstanceTypes") or []
    if not Validators.is_list_not_empty(value=_entries):
        return SocaError.GENERIC_ERROR(
            helper=f"describe_instance_types returned no entry for {instance_type}"
        )

    _specs = parse_instance_specs(info=_entries[0])
    if _specs.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to parse specs for {instance_type} due to {_specs.get('message')}"
        )
    _spec = _specs.get("message")

    _characteristics = {}

    _arch = _spec.get("arch")
    if Validators.is_string_not_empty(value=_arch):
        _characteristics["cpu_arch"] = normalize_cpu_arch(
            value=normalize_catalog_value(value=_arch)
        ).get("message")

    _cpu_vendor = _spec.get("cpu_mfr")
    if Validators.is_string_not_empty(value=_cpu_vendor):
        _characteristics["cpu_vendor"] = normalize_catalog_value(value=_cpu_vendor)

    _gpu_count = SocaCastEngine(data=_spec.get("gpu")).cast_as(expected_type=int)
    if _gpu_count.get("success") is True and Validators.is_positive_int(
        value=_gpu_count.get("message")
    ):
        _characteristics["ngpus"] = _gpu_count.get("message")

        _gpu_model = _spec.get("gpu_model")
        if Validators.is_string_not_empty(value=_gpu_model):
            _characteristics["gpu_model"] = normalize_catalog_value(value=_gpu_model)

        _gpu_vendor = _spec.get("gpu_manufacturer")
        if Validators.is_string_not_empty(value=_gpu_vendor):
            _characteristics["gpu_vendor"] = normalize_catalog_value(value=_gpu_vendor)

    return SocaResponse(success=True, message=_sanitize(characteristics=_characteristics))


def _sanitize(characteristics: dict) -> dict:
    """
    Drop any value PBS could not carry through a qmgr assignment list.

    A catalog value with a space or a comma in it would split the assignment and
    set an unrelated resource, so it is dropped with a warning rather than
    written.
    """
    _clean = {}
    for _name, _value in characteristics.items():
        if _name not in NODE_CHARACTERISTIC_RESOURCES:
            logger.warning(f"Ignoring unknown node characteristic {_name}")
            continue

        if Validators.is_int(value=_value):
            _clean[_name] = _value
            continue

        _as_text = SocaCastEngine(data=_value).cast_as(expected_type=str)
        if _as_text.get("success") is not True:
            logger.warning(f"Ignoring node characteristic {_name}, value is unreadable")
            continue

        _elements = _as_text.get("message").split(",")
        if not all(_is_valid_value(value=_element) for _element in _elements):
            logger.warning(
                f"Ignoring node characteristic {_name}={_as_text.get('message')}, "
                f"value is not a valid PBS resource value"
            )
            continue

        if _name not in STRING_ARRAY_RESOURCES and Validators.is_list_length_greater_than(
            value=_elements, number=1
        ):
            logger.warning(
                f"Ignoring node characteristic {_name}, several values on a scalar resource"
            )
            continue

        _clean[_name] = _as_text.get("message")

    return _clean


def node_characteristic_assignments(
    instance_type: str, node_labels: list = None, architecture: str = None
) -> SocaResponse:
    """
    The resources_available assignments register_node appends to its qmgr call.

    architecture is the node's running architecture, which overrides the
    catalog's list: a t2 type reports i386,x86_64 while the booted node runs one
    of them, and advertising both lets an i386 job match a node that cannot
    serve it whenever the submit hook is disabled.

    Always succeeds: a catalog lookup that fails yields an empty list, because
    capacity EDH is paying for must register even when its characteristics
    cannot be read.
    """
    _characteristics = {}

    _catalog = catalog_characteristics(instance_type=instance_type)
    if _catalog.get("success") is True:
        _characteristics.update(_catalog.get("message"))
    else:
        logger.warning(
            f"Registering node without catalog characteristics due to "
            f"{_catalog.get('message')}"
        )

    if _is_valid_value(value=architecture):
        _characteristics["cpu_arch"] = normalize_cpu_arch(value=architecture).get(
            "message"
        )

    if Validators.is_list_not_empty(value=node_labels):
        _labels = [
            _label for _label in node_labels if _is_valid_value(value=_label)
        ]
        if Validators.is_list_not_empty(value=_labels):
            _characteristics["node_label"] = ",".join(_labels)

    _assignments = []
    for _name, _value in sorted(_sanitize(characteristics=_characteristics).items()):
        if _name in STRING_ARRAY_RESOURCES:
            _assignments.append(f'resources_available.{_name}="{_value}"')
        else:
            _assignments.append(f"resources_available.{_name}={_value}")

    return SocaResponse(success=True, message=_assignments)
