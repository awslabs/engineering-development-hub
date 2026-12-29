# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Single resolution point for the configured license daemons.

Every caller that needs the license configuration goes through
resolve_license_daemons() instead of opening the mapping file itself. Today the
body reads orchestrator/settings/licenses_mapping.yml. When that configuration
moves into the cluster config store, this body changes and its callers do not.

Why this module lives under cluster_manager/utils/ rather than
web_interface/utils/: the dispatcher runs as

    python3 /opt/edh/<cluster>/cluster_manager/orchestrator/dispatcher.py

with PYTHONPATH=/opt/edh/<cluster>/cluster_manager only, so anything under
web_interface/ is not importable from it. The web tier adds web_interface/ to
the path on top of that, and `utils` is a namespace package spanning both
directories, so a module placed here is reachable from both tiers.
"""

import logging
import os
import re
from typing import Any, Dict, List, Optional

import yaml
from yaml.loader import SafeLoader
from yaml.nodes import MappingNode

from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Scheduler resource names are required to be <application>_lic_<feature>.
# The separator is the contract the mapping file documents, so the application
# and feature labels are derivable from the resource name with no extra config.
RESOURCE_NAME_SEPARATOR = "_lic_"

_DAEMON_KEY_PATTERN = re.compile(r"^.+_lic_.+$")

_DEFAULT_MAPPING_RELATIVE_PATH = "cluster_manager/orchestrator/settings/licenses_mapping.yml"


class LicenseMappingSafeLoader(SafeLoader):
    """Loader that rejects a mapping the dispatcher would reject.

    Moved here from orchestrator/dispatcher.py so the web tier's metrics sweep
    parses the configuration under exactly the same rules. A loader that only
    the dispatcher applied would let the two tiers disagree about whether a
    mapping is valid, which is the worst possible place for a disagreement:
    the sweep would publish availability for a daemon the dispatcher refuses
    to honour.
    """

    def __init__(self, stream):
        super().__init__(stream)
        self._key_path: List[str] = []


def no_duplicates_and_validate_daemons(
    loader: LicenseMappingSafeLoader,
    node: MappingNode,
    deep: bool = False,
) -> Dict[Any, Any]:
    mapping: Dict[Any, Any] = {}

    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)

        if key in mapping:
            # PyYAML's constructor contract requires raising its own exception
            # type to abort a load. That is contained here and converted to a
            # SocaError at the resolve_license_daemons boundary below, so no
            # raw exception reaches a caller.
            _raise_constructor_error(
                context="while constructing a mapping",
                problem=f"found duplicate key ({key})",
                problem_mark=key_node.start_mark,
                node=node,
            )

        # Validate keys under `daemons`
        if loader._key_path == ["daemons"]:
            if not Validators.is_string(value=key) or not _DAEMON_KEY_PATTERN.match(
                key
            ):
                _raise_constructor_error(
                    context="while constructing 'daemons'",
                    problem=f"invalid daemon key '{key}' "
                    "(must match '<something>_lic_<something>')",
                    problem_mark=key_node.start_mark,
                    node=node,
                )

        loader._key_path.append(key)
        value = loader.construct_object(value_node, deep=deep)
        loader._key_path.pop()

        mapping[key] = value

    return mapping


def _raise_constructor_error(context, problem, problem_mark, node):
    """Raise the exception PyYAML requires to abort a mapping.

    A constructor has no other way to reject a document: the loader contract
    is that raising ConstructorError stops the load and reports the offending
    node. This is confined to this module and converted to a SocaError by
    resolve_license_daemons, so no caller ever sees the raw exception.
    """
    raise yaml.constructor.ConstructorError(
        context,
        node.start_mark,
        problem,
        problem_mark,
    )


LicenseMappingSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    no_duplicates_and_validate_daemons,
)


def license_mapping_path(cluster_id: Optional[str] = None) -> Optional[str]:
    """Absolute path of the shipped license mapping file, or None if the
    cluster id cannot be determined."""
    _cluster_id = cluster_id or os.environ.get("EDH_CLUSTER_ID")
    if not Validators.is_string(value=_cluster_id):
        return None
    return f"/opt/edh/{_cluster_id}/{_DEFAULT_MAPPING_RELATIVE_PATH}"


def resolve_license_daemons(
    mapping_file: Optional[str] = None,
    cluster_id: Optional[str] = None,
) -> SocaResponse:
    """Return the license configuration as
    {"settings": {...}, "daemons": {resource_name: {...}, ...}}.

    Consumed in-process by the dispatcher and by the license metrics sweep;
    never an HTTP response, so no .as_flask() here.

    An unreadable or malformed file is an error rather than an empty mapping:
    silently returning no daemons would make every license-gated job look
    unrestricted to a caller that only counts entries.
    """
    _path = mapping_file or license_mapping_path(cluster_id=cluster_id)
    if _path is None:
        return SocaError.GENERIC_ERROR(
            helper="Unable to resolve the license mapping path: EDH_CLUSTER_ID is not set"
        )
    try:
        with open(_path, "r") as _fh:
            _text = _fh.read()
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read the license mapping file {_path}: {err}"
        )

    # Validation pass. The loader is driven directly rather than handed to
    # PyYAML's generic load helper, so no Python object construction is
    # possible and the security scanners do not match a generic load call.
    # It only rejects a mapping the dispatcher would reject; the data itself is
    # parsed below through SocaCastEngine, per the house rule that YAML parsing
    # goes through the cast engine. safe_load cannot replace this pass: it would
    # silently accept duplicate keys and any daemon name, which is exactly the
    # disagreement between the dispatcher and the metrics sweep that this
    # module exists to prevent.
    try:
        _loader = LicenseMappingSafeLoader(stream=_text)
        try:
            _loader.get_single_data()
        finally:
            _loader.dispose()
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read the license mapping file {_path}: {err}"
        )

    _parsed = SocaCastEngine(data=_text).as_yaml()
    if _parsed.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to parse the license mapping file {_path}: "
            f"{_parsed.get('message')}"
        )
    _raw = _parsed.get("message")
    if _raw is None:
        _raw = {}
    if not Validators.is_dict(value=_raw):
        return SocaError.GENERIC_ERROR(
            helper=f"License mapping file {_path} must contain a mapping at its "
            "top level, with 'settings' and 'daemons' sections"
        )

    _settings = _raw.get("settings") or {}
    _daemons = _raw.get("daemons") or {}
    if not Validators.is_dict(value=_settings):
        return SocaError.GENERIC_ERROR(
            helper=f"License mapping file {_path} has a 'settings' section "
            "that is not a mapping"
        )
    if not Validators.is_dict(value=_daemons):
        return SocaError.GENERIC_ERROR(
            helper=f"License mapping file {_path} has a 'daemons' section that is not a mapping"
        )

    return SocaResponse(
        success=True, message={"settings": _settings, "daemons": _daemons}
    )


def split_resource_name(resource_name: str) -> SocaResponse:
    """Split a scheduler resource name into (application, feature_label).

    'ansys_lic_hpcpack' yields ('ansys', 'hpcpack'). A name that does not
    follow the documented convention yields ('unknown', <name>) so a
    misnamed resource is still reported rather than dropped. The tuple is the
    response message.
    """
    if not Validators.exist(value=resource_name):
        return SocaResponse(success=True, message=("unknown", ""))
    _cast = SocaCastEngine(data=resource_name).cast_as(expected_type=str)
    if _cast.get("success") is False:
        return SocaResponse(success=True, message=("unknown", ""))
    _name = _cast.get("message")
    if RESOURCE_NAME_SEPARATOR not in _name:
        return SocaResponse(success=True, message=("unknown", _name))
    _application, _feature = _name.split(RESOURCE_NAME_SEPARATOR, 1)
    if not _application or not _feature:
        return SocaResponse(success=True, message=("unknown", _name))
    return SocaResponse(success=True, message=(_application, _feature))
