# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Where a node's AD computer object goes.

Placement is a policy decision, so it is made here -- on the controller, which
owns the cluster's own records -- and never read from anything the joining node
sends. A node with local admin can rewrite its own bootstrap and its own
request body, and an OU decides GPO, delegation and access, so a node-supplied
value is not an input this cluster accepts.

Two facts combine into the answer:

  node_class   attested, from the role id SQS stamps into SenderId. It separates
               compute from VDI from login from PCS, because each node class
               assumes its own instance role.
  the refinement
               read here from the controller's own data, because the two config
               splits below sit BELOW the role boundary:
                 vdi/windows vs vdi/linux     -- one role serves both
                 hpc/alwayson vs hpc/ephemeral -- one role serves both

VDI refines from the desktop session row, which carries the instance id and the
OS family. HPC refines through AWS's own service metadata -- the instance's Auto
Scaling group and that group's CloudFormation stack -- because the orchestrator
names every capacity stack "<cluster>-job-<job_id>-<scheduler>" and always-on
capacity carries a synthetic job id of the form "alwayson-<uuid4>" that is never
submitted to the scheduler (utils/hpc/job_controller.py). None of those is a
tag, so none of them is writable by the node.

A refinement that cannot be resolved falls back to the class default and then to
computer_ou/default, which is the admin's own placement for the whole cluster.
"""

import logging
import re
from typing import Optional

from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Node classes the authority can attest from the role id. Anything else is a
# caller error, not a placement to guess at.
NODE_CLASS_COMPUTE = "compute_node"
NODE_CLASS_VDI = "vdi_node"
NODE_CLASS_LOGIN = "login_node"
NODE_CLASS_PCS = "pcs_node"
NODE_CLASSES = (
    NODE_CLASS_COMPUTE,
    NODE_CLASS_VDI,
    NODE_CLASS_LOGIN,
    NODE_CLASS_PCS,
)

_OU_PREFIX = "/configuration/UserDirectory/computer_ou"

# dispatcher.py names every capacity stack "<cluster>-job-<job_id>-<scheduler>",
# and an ASG's physical name is that stack name plus a logical-id suffix.
_JOB_STACK_RE = re.compile(r"-job-([A-Za-z0-9._\[\]-]+?)-[^-]+$")

# job_controller.ALWAYSON_JOB_ID_PREFIX. Always-on capacity is provisioned
# through the job datamodel but never submitted to the scheduler, so this
# synthetic id is what distinguishes it, and the orchestrator is the only writer
# of the stack name that carries it.
_ALWAYSON_JOB_ID_PREFIX = "alwayson-"


def _config(key: str) -> Optional[str]:
    """One computer_ou key, or None when it is unset or not a string."""
    _response = SocaConfig(key=f"{_OU_PREFIX}/{key}").get_value(default=None)
    # An absent key answers success=False with the SSM error text in message.
    if not _response.get("success"):
        return None
    _value = _response.get("message")
    if not _value or not Validators.is_string(value=_value):
        return None
    _value = _value.strip()
    # An unset key is pruned before it reaches the store, but a hand-written one
    # can still hold the literal "None".
    if not _value or _value.lower() == "none":
        return None
    return _value


def _first_configured(*keys: str) -> Optional[str]:
    """The first key the admin actually set, in precedence order."""
    for _key in keys:
        _value = _config(key=_key)
        if _value:
            return _value
    return None


def _vdi_os_family(instance_id: str) -> Optional[str]:
    """"windows" or "linux" for a desktop, from its own session row.

    The row is the controller's record of what it launched, written when the
    session was created, so it answers for an instance that has not yet joined
    anything. Imported here rather than at module scope so this module stays
    importable by a test that has no Flask app context.
    """
    try:
        from models import VirtualDesktopSessions
    except Exception as _exc:  # noqa: BLE001 -- no app context is not an error here
        logger.warning("could not load the desktop session model: %s", _exc)
        return None
    _row = (
        VirtualDesktopSessions.query.filter_by(instance_id=instance_id, is_active=True)
        .order_by(VirtualDesktopSessions.id.desc())
        .first()
    )
    if _row is None:
        # A desktop whose row was deactivated between launch and join, or a VDI
        # instance this controller did not launch.
        logger.warning("no active desktop session holds instance %s", instance_id)
        return None
    _family = getattr(_row, "os_family", None)
    # os_family is an enum column; its value is the string the config keys use.
    _family = getattr(_family, "value", _family)
    if not _family:
        return None
    _cast = SocaCastEngine(data=_family).cast_as(expected_type=str)
    if not _cast.get("success"):
        logger.warning("os_family on instance %s is not a string", instance_id)
        return None
    return _cast.get("message").strip().lower()


def _job_id_from_stack_name(stack_name: str) -> Optional[str]:
    """The scheduler job id inside a capacity stack's name."""
    if not stack_name:
        return None
    _match = _JOB_STACK_RE.search(stack_name)
    return _match.group(1) if _match else None


def _hpc_class(instance_id: str, aws_lookup) -> Optional[str]:
    """"alwayson" or "ephemeral" for a compute node.

    Both classes carry the same role and the same NodeType, so the only
    node-independent path to the distinction is the launch that produced the
    instance: its Auto Scaling group, the stack that declares the group, and the
    job id the orchestrator wrote into that stack's name.
    """
    _stack = aws_lookup(instance_id)
    if not _stack:
        logger.warning("could not map instance %s to a capacity stack", instance_id)
        return None
    _job_id = _job_id_from_stack_name(stack_name=_stack)
    if not _job_id:
        logger.warning("stack %s does not name a job id", _stack)
        return None
    if _job_id.lower().startswith(_ALWAYSON_JOB_ID_PREFIX):
        return "alwayson"
    return "ephemeral"


def resolve_computer_ou(
    instance_id: str,
    node_class: str,
    aws_lookup=None,
) -> SocaResponse:
    """The OU this node's computer object belongs in.

    Args:
        instance_id: the instance the authority attested from SenderId.
        node_class: one of NODE_CLASSES, likewise attested from the role id.
        aws_lookup: instance id -> capacity stack name. Injected so the
            resolution is testable without AWS; defaults to the real lookup.

    SocaResponse(message={"ou": <dn>}) on success. An empty "ou" means no OU is
    configured for this node, which the caller turns into the directory's own
    default container. It never means "use what the node asked for": nothing
    here reads a node-supplied value. An unknown class is an error rather than a
    default, because the class is what decides placement.
    """
    if node_class not in NODE_CLASSES:
        return SocaError.GENERIC_ERROR(
            helper=(
                f"refusing to place instance {instance_id}: unknown node class "
                f"{node_class!r}"
            )
        )

    if node_class == NODE_CLASS_LOGIN:
        _ou = _first_configured("login_node", "default")
    elif node_class == NODE_CLASS_PCS:
        _ou = _first_configured("hpc/pcs", "hpc/default", "default")
    elif node_class == NODE_CLASS_VDI:
        _family = _vdi_os_family(instance_id=instance_id)
        if _family in ("windows", "linux"):
            _ou = _first_configured(f"vdi/{_family}", "vdi/default", "default")
        else:
            _ou = _first_configured("vdi/default", "default")
    else:
        if aws_lookup is None:
            from helpers.ad_computer_placement_lookups import (
                capacity_stack_for_instance,
            )

            def aws_lookup(instance_id):
                _stack = capacity_stack_for_instance(instance_id=instance_id)
                if not _stack.get("success"):
                    return None
                return (_stack.get("message") or {}).get("stack_name")

        _hpc = _hpc_class(instance_id=instance_id, aws_lookup=aws_lookup)
        if _hpc:
            _ou = _first_configured(f"hpc/{_hpc}", "hpc/default", "default")
        else:
            _ou = _first_configured("hpc/default", "default")

    return SocaResponse(success=True, message={"ou": _ou or ""})
