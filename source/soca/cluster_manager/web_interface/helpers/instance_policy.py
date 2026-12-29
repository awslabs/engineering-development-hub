# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Cluster-level eVDI instance policy: which instance types a user may be offered
and may launch, given what the admin configured.

Three mechanisms answer three separate questions and must not overlap:

  - DCVAllowedInstances     which families exist at all (resolved into a
                            profile's stored list; not read here)
  - DCVAllowBareMetal       metal, decided on the catalog's `bare_metal` field
  - DCVDeniedInstances      the admin's own glob exclusion list

This is enforced where a type is SHOWN or ACCEPTED, never where a pattern is
resolved into a profile row. A profile stores the full expansion (admin
intent); the policy narrows it on every read, so an admin change reaches the
next page load and the next launch with no profile re-save, no restart and no
stack update -- which matters because EDH never updates a deployed stack.

A gate reads admin configuration and immutable resource properties, never a
vendor lifecycle label. `BareMetal` is a physical property, fixed for the life
of an instance type. `CurrentGeneration` is a label AWS revises on types
already in service, so it is not read here and has no config key: a cluster's
dropdown must not change because a vendor edited a field.
"""

import fnmatch
import logging

from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")


def effective_instance_types(instance_types: list) -> SocaResponse:
    """The subset of `instance_types` current cluster policy permits.

    message=list of permitted type names, in the order given.

    An ABSENT key resolves to its installed default (metal denied, no
    exclusions), so a cluster that predates a key still behaves. A failed READ
    returns SocaError and the caller refuses: permissive-on-error is how metal
    stayed offered for three releases while DCVAllowBareMetal said False.

    A type absent from the catalog is excluded. Its `bare_metal` fact cannot be
    read, and EC2 would refuse to launch it in this region anyway. So is a type
    the catalog knows but whose `bare_metal` is not an explicit False while
    metal is denied: a gate refuses what it cannot clear. A catalog that could
    not load at all is a different answer and returns SocaError, so a transient
    failure reads as "cannot decide" rather than silently emptying the list and
    refusing every desktop as a policy violation.
    """
    _names = []
    for _t in instance_types or []:
        _cast = SocaCastEngine(data=_t).cast_as(expected_type=str)
        if _cast.get("success") is False:
            continue
        _stripped = _cast.get("message").strip()
        if _stripped:
            _names.append(_stripped)
    if not _names:
        return SocaResponse(success=True, message=[])

    _allow_metal = SocaConfig(key="/configuration/DCVAllowBareMetal").get_value(
        return_as=bool, default=False
    )
    if _allow_metal.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read DCVAllowBareMetal because of {_allow_metal.get('message')}"
        )

    _denied = SocaConfig(key="/configuration/DCVDeniedInstances").get_value(
        return_as=list, default=[]
    )
    if _denied.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read DCVDeniedInstances because of {_denied.get('message')}"
        )

    _metal_ok = _allow_metal.get("message") is True

    _globs = []
    for _g in _denied.get("message") or []:
        _cast = SocaCastEngine(data=_g).cast_as(expected_type=str)
        if _cast.get("success") is False:
            logger.warning("instance policy: ignoring an unreadable deny entry")
            continue
        _stripped = _cast.get("message").strip()
        if _stripped:
            _globs.append(_stripped)

    # Function-local: api/v1/dcv/instance_type_search.py owns the 24h-cached
    # catalog, and importing it at module scope would pull the Flask api layer
    # into every consumer of this helper.
    from api.v1.dcv.instance_type_search import catalog_available, catalog_spec

    _catalog = catalog_available()
    if _catalog.get("success") is False or _catalog.get("message") is not True:
        return SocaError.GENERIC_ERROR(
            helper="Instance-type catalog unavailable, cannot apply the instance policy"
        )

    _out = []
    for _name in _names:
        _spec = catalog_spec(instance_type=_name)
        if not _spec:
            logger.debug("instance policy: %s is not in the catalog, excluded", _name)
            continue
        if not _metal_ok and _spec.get("bare_metal") is not False:
            continue
        if any(fnmatch.fnmatch(_name, _g) for _g in _globs):
            continue
        _out.append(_name)
    return SocaResponse(success=True, message=_out)
