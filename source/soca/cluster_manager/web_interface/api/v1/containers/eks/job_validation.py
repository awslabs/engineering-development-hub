# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import re
from typing import Any

from utils.aws.boto3_wrapper import get_boto
from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

DEFAULT_NAMESPACE = "default"
NAMESPACE_TAG_PREFIX = "edh:namespace"

_ENV_ALLOWED_KEYS = {"name", "value"}
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NAMESPACE_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_LABEL_VALUE_RE = re.compile(r"^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$")


def resolve_namespace(cluster_name: str) -> SocaResponse:
    """Namespace EDH jobs run in on `cluster_name`, from its edh:namespace:<ClusterId> tag."""
    _soca_cluster_id = (
        SocaConfig(key="/configuration/ClusterId").get_value().get("message")
    )
    _boto = get_boto(service_name="eks")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="eks", helper=f"{_boto.get('message')}"
        )

    _eks_client = _boto.get("message")
    try:
        _cluster_arn = _eks_client.describe_cluster(name=cluster_name)["cluster"]["arn"]
        _tags = _eks_client.list_tags_for_resource(resourceArn=_cluster_arn).get(
            "tags", {}
        )
    except Exception as err:
        return SocaError.AWS_API_ERROR(
            service_name="eks",
            helper=f"Unable to read tags for EKS cluster {cluster_name}: {err}",
        )

    _tag_key = f"{NAMESPACE_TAG_PREFIX}:{_soca_cluster_id}"
    _namespace = (_tags.get(_tag_key) or DEFAULT_NAMESPACE).strip()
    if not _NAMESPACE_RE.match(_namespace) or Validators.is_string_length_greater_than(
        value=_namespace, number=63
    ):
        return SocaError.GENERIC_ERROR(
            helper=f"Invalid namespace {_namespace} set via tag {_tag_key} on EKS cluster {cluster_name}"
        )

    logger.debug("Resolved namespace %s for EKS cluster %s", _namespace, cluster_name)
    return SocaResponse(success=True, message=_namespace)


def sanitize_env_vars(env_vars: Any) -> SocaResponse:
    """Rebuild envVars as literal name/value pairs. Rejects valueFrom and any other key."""
    if not Validators.exist(value=env_vars):
        return SocaResponse(success=True, message=[])

    if not Validators.is_list(value=env_vars):
        return SocaError.GENERIC_ERROR(
            helper="envVars must be a list of {name, value} entries"
        )

    _sanitized = []
    for _entry in env_vars:
        if not Validators.is_dict(value=_entry):
            return SocaError.GENERIC_ERROR(
                helper="Each envVars entry must be a {name, value} object"
            )

        _unsupported = sorted(set(_entry.keys()) - _ENV_ALLOWED_KEYS)
        if _unsupported:
            return SocaError.GENERIC_ERROR(
                helper=f"Unsupported envVars key(s): {', '.join(_unsupported)}. Only name and value are accepted"
            )

        _name = _entry.get("name")
        _value = _entry.get("value")
        if not Validators.is_string(value=_name) or not _ENV_NAME_RE.match(_name):
            return SocaError.GENERIC_ERROR(
                helper=f"Invalid environment variable name: {_name}"
            )

        if not Validators.is_string(value=_value):
            return SocaError.GENERIC_ERROR(
                helper=f"Environment variable {_name} must have a string value"
            )

        _sanitized.append({"name": _name, "value": _value})

    return SocaResponse(success=True, message=_sanitized)


def sanitize_string_list(values: Any, parameter: str) -> SocaResponse:
    """A list of plain strings, as the pod spec expects for command and args."""
    if not Validators.exist(value=values):
        return SocaResponse(success=True, message=[])

    if not Validators.is_list(value=values):
        return SocaError.GENERIC_ERROR(helper=f"{parameter} must be a list of strings")

    for _value in values:
        if not Validators.is_string(value=_value):
            return SocaError.GENERIC_ERROR(
                helper=f"{parameter} must only contain strings, detected {_value}"
            )

    return SocaResponse(success=True, message=list(values))


def sanitize_node_selector_value(value: Any, parameter: str) -> SocaResponse:
    """A value safe to use as a Kubernetes node selector label value."""
    if not Validators.is_string(value=value) or not _LABEL_VALUE_RE.match(value):
        return SocaError.GENERIC_ERROR(helper=f"Invalid {parameter}: {value}")

    if Validators.is_string_length_greater_than(value=value, number=63):
        return SocaError.GENERIC_ERROR(
            helper=f"Invalid {parameter}: {value} exceeds 63 characters"
        )

    return SocaResponse(success=True, message=value)
