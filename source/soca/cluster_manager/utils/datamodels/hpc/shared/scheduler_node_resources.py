# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pydantic import BaseModel, field_validator, model_validator
from enum import Enum
import logging
import re
from typing import Optional, Union, Literal
from utils.cast import coerce_scalar_fields_to_str
from utils.response import SocaResponse
from utils.validators import Validators
from utils.datamodels.hpc.scheduler import SocaHpcScheduler

logger = logging.getLogger("soca_logger")


class SocaSchedulerNodeState(str, Enum):
    ACTIVE = "active"  # Node is up and actively running jobs
    IDLE = "idle"  # Node is up but not running any jobs. Node must be in this state to be subject to terminate if --terminate_when_idle is set
    DOWN = "down"  # Node is not available
    OTHER = "other"  # Reserved or unknown states


class SocaSchedulerNodeResourceModel(BaseModel):
    # Job ID associated to the node
    job_id: str

    # Scheduler info associated to the node
    scheduler_info: SocaHpcScheduler

    # Compute Node associated to the node (tbd = no capacity associated yet, otherwise use job id)
    compute_node: Union[Literal["tbd"], str, int]

    # Last time node changed state
    last_state_change_timestamp: int

    # CloudFormation Stack ID associated to the node
    stack_id: str

    # Node state
    node_state: SocaSchedulerNodeState

    # Whether the host is AlwaysOn
    keep_forever: bool

    # Time (in minutes) after a idle node is removed. 0 to disable
    terminate_when_idle: int

    # Instance ID associated to this node
    instance_id: Optional[str] = None

    # Cloudformation Stack associated to the node
    stack_id: Optional[str] = None
    # Scheduler Specific attributes will be added in the relevant class (e.g: SocaHpcNodePBS, SocaHpcNodeLSF ...)

    def free_cpu_slots(self) -> Optional[int]:
        """
        CPU slots this node could still accept, or None when unknown.

        None rather than 0 because the two lead to opposite decisions: a
        caller sizing capacity treats unknown as unavailable and provisions,
        which costs an instance, where treating it as free would leave a job
        queued behind capacity that may not exist. Overridden per scheduler;
        the base model cannot answer it.
        """
        return None

    def idle_since(self) -> Optional[int]:
        """
        The epoch from which to measure how long this node has been idle.

        Defaults to the node's last state change, which is the only signal the
        base model has. Overridden where the scheduler reports something
        better.
        """
        return getattr(self, "last_state_change_timestamp", None)

    def assigned_cpu_slots(self) -> Optional[int]:
        """
        CPU slots currently carrying work, or None when unknown.

        Not derivable from free_cpu_slots(): a node can have free slots and
        still be running jobs, which is the whole point of packing. The idle
        reaper needs this rather than the scheduler's own state, because PBS
        reports a shared node with spare capacity as "free" whether or not it
        is running anything. Overridden per scheduler.
        """
        return None

    def has_carried_work(self) -> SocaResponse:
        """
        Whether the scheduler has already placed work on this node.

        False in the base model, so a caller gating on it treats unknown as
        unproven. Overridden per scheduler.
        """
        return SocaResponse(success=True, message=False)

    @model_validator(mode="before")
    @classmethod
    def coerce_scalar_str_fields(cls, data):
        """Node models are built by constructor from scheduler JSON, so unlike
        SocaHpcJob there is no _normalize() to coerce inferred scalars in."""
        if Validators.is_dict(data):
            return coerce_scalar_fields_to_str(cls, dict(data))
        return data

    @field_validator("compute_node")
    @classmethod
    def validate_compute_node(cls, v):
        if isinstance(v, str):
            # allow literal "tbd", job just being queued and no compute node specified
            if v == "tbd":
                return v

            # Allow compute node starting with "job", "alwayson" or "shared".
            # `job<job_id>` is the legacy convention and will be superseded by
            # just int<job_id>. alwayson-<uuid> are identifier for alwayson
            # instance. shared-<digest> is capacity several jobs of one shape
            # share on a multiple_jobs queue.
            if re.match(r"^(job|alwayson|shared)", v):
                return v

            # LSF always returns a string, we just validate if it's a number
            if v.isdigit():
                return int(v)

            # A job array SUBJOB's capacity key, "<parent>-<index>" (see
            # utils.hpc.job_identity.capacity_key). An array PARENT collapses to
            # its bare job number and is already covered by isdigit() above, so
            # this branch only matters once capacity is provisioned per subjob.
            #
            # Kept as a string rather than coerced to an int: unlike the LSF case
            # above there is no single number to return, and the two components
            # are the identity.
            if re.match(r"^\d+-\d+$", v):
                return v

        # Allow numeric values. The SOCA NextGen Scheduler now uses the actual job ID as the compute-node reference rather than the job<job_id> format.
        if isinstance(v, int):
            return v

        raise ValueError(
            "compute_node must be 'tbd', start with 'job', 'alwayson' or "
            "'shared', be numeric, or be a job array subjob key "
            "(<parent>-<index>)"
        )
