# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


"""
This hook rejects a job that names the capacity it wants to run on.

Which node a job lands on is the orchestrator's decision, expressed through the
`compute_node` resource: capacity provisioned for one job carries that job's
key, and shared capacity for a multiple_jobs queue carries a key every job of
the same shape requests. Neither is the submitter's to choose -- a hand-set
value runs on capacity the submitter was not granted, which before this guard
was simply unchecked.

It arrives inside `select` rather than as a job-level resource, so this reads
the select string instead of the resource list. `compute_node=tbd` is allowed
because that is the orchestrator's own placeholder, applied by the server as a
queue default_chunk.
"""

from __future__ import annotations

import re

from utils.response import SocaResponse
from utils.error import SocaError
from utils.validators import Validators

import logging

logger = logging.getLogger("soca_logger")

# Values of compute_node a submitter may legitimately carry. "tbd" is the
# orchestrator's placeholder for "capacity not provisioned yet"; "-1" is the
# same thing on LSF, which cannot hold a string.
_UNASSIGNED_COMPUTE_NODE = frozenset({"tbd", "-1", ""})

# A chunk is colon separated, so a value runs to the next colon, the next
# chunk, or the end. The lookbehind stops a differently named resource ending
# in "compute_node" from matching, and spans digits and upper case because a
# PBS custom resource name may use either.
_COMPUTE_NODE_IN_SELECT = re.compile(r"(?<![A-Za-z0-9_])compute_node=([^:+\s]*)")


def main(obj: "SocaHpcHooksValidator", job_select: str) -> SocaResponse | SocaError:
    """
    job_select: the job's `select` resource as submitted, or an empty value
    when the job specified none.
    """
    logger.debug("Validating capacity placement job_select=%r", job_select)

    if not job_select:
        return SocaResponse(success=True, message="No select to validate")

    if not Validators.is_string(value=job_select):
        return SocaError.GENERIC_ERROR(
            helper=f"compute_node cannot be validated: the job's select is "
            f"not a string ({job_select!r})"
        )

    for _match in _COMPUTE_NODE_IN_SELECT.finditer(job_select):
        _value = _match.group(1).strip()
        if _value.lower() not in _UNASSIGNED_COMPUTE_NODE:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"compute_node cannot be requested at job submission "
                    f"(found compute_node={_value}). It identifies the capacity "
                    f"a job runs on and is set by the orchestrator."
                )
            )

    return SocaResponse(success=True, message="Validated capacity placement")
