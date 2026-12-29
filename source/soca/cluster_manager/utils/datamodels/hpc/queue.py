# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from typing import Literal, Optional
from pydantic import Field
from utils.response import SocaResponse
from utils.error import SocaError
from utils.cast import SocaCastEngine
from utils.validators import Validators
from utils.datamodels.hpc.shared.job_resources import SocaHpcJobResourceModel
from utils.datamodels.hpc.fair_share import SocaHpcFairShare
import hashlib
import logging

logger = logging.getLogger("soca_logger")

# Length of the hex digest used in a shared capacity key. 8 hex is 32 bits,
# which is ample for the handful of distinct job shapes one queue sees, and
# short enough to read in pbsnodes output.
_SHAPE_DIGEST_LEN = 8


def shared_capacity_key(
    job_queue: str,
    instance_ami,
    instance_types,
    ht_support,
    spot_price,
) -> SocaResponse:
    """
    The compute_node value jobs of one shape share on a multiple_jobs queue.

    The four inputs besides the queue are the parameters documented as
    deciding whether two jobs may run on the same instance. Jobs that agree on
    all of them get the same key and pack; jobs that differ get their own
    capacity, because a node built for one shape cannot serve the other.

    PBS cannot check these itself -- none of the four is a host-level resource
    -- so folding them into the one resource it does check, compute_node, is
    what makes the rule hold.

    The key is in `message`. A caller that reads it without checking success
    would pin capacity to the string "None", so the queue name is required
    rather than defaulted: without it every queue would digest alike and jobs
    from different queues would pack onto one node.
    """
    if not job_queue:
        return SocaError.GENERIC_ERROR(
            helper="Unable to build a shared capacity key without a queue name"
        )
    # instance_types is digested IN ORDER, deliberately. Its order decides
    # what capacity actually launches: cloudformation_builder takes
    # instance_types[0] as the launch template's InstanceType, and weights the
    # EC2 Fleet overrides by (count - index), so preference falls with list
    # position. Two jobs naming the same types in a different order get
    # different fleets and must not share a node, so sorting here would pack
    # jobs onto capacity neither of them asked for.
    _digest = hashlib.sha256()
    for _part in (
        job_queue,
        instance_ami,
        instance_types,
        ht_support,
        spot_price if spot_price is not None else "false",
    ):
        # The five parts are deliberately mixed types -- a string, a list, a
        # bool, an optional price -- and what the digest needs is each one's
        # text form, through the cast engine so an unexpected one is reported
        # rather than digested as its repr().
        _part_as_text = SocaCastEngine(data=_part).cast_as(expected_type=str)
        if _part_as_text.get("success") is not True:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build a shared capacity key: {_part!r} has "
                f"no text form to digest"
            )
        _digest.update(_part_as_text.get("message").encode("utf-8"))
        # A delimiter, because without one the field boundaries dissolve:
        # queue "ab" with AMI "c" and queue "a" with AMI "bc" both feed the
        # digest b"abc" and get the same key, so two shapes that must not
        # share a node would pack onto one. NUL cannot occur in any of these
        # values, so it cannot be forged by a value that contains it.
        _digest.update(b"\x00")
    return SocaResponse(
        success=True,
        message=f"shared-{_digest.hexdigest()[:_SHAPE_DIGEST_LEN]}",
    )


def capacity_stack_name(
    cluster_id: str,
    scheduler_identifier: str,
    job_id,
    shared_capacity_key: Optional[str] = None,
) -> SocaResponse:
    """
    The CloudFormation stack name for capacity provisioned for a job.

    The name is in `message`.

    Shared capacity carries its shape key rather than reading as the private
    property of whichever job triggered the launch. A stack named
    <cluster>-job-1034-<sched> invites an operator to delete it believing it
    belongs to job 1034, when 1035 through 1037 are running on it too.
    AlwaysOn capacity already drops the job id for the same reason: edhctl
    nodes create-alwayson names its stack <cluster>-<uuid>-<sched>.

    The job id STAYS in a shared name, for two reasons. It is what makes the
    name unique, because one shape needs more than one instance, and it still
    traces the launch back to the job that caused it. The edh:JobId tag
    carries the same value for cost attribution.

    The cluster prefix is not decoration. nodes_manager's failed-stack sweep
    scopes on name.startswith(f"{cluster_id}-"), and edhctl's AlwaysOn delete
    checks the same prefix, so a name without it would be skipped by both.

    Non-alphanumeric characters are NOT stripped here. provision_capacity
    applies re.sub(r"[^A-Za-z0-9-]", "") and the 128-character ceiling to
    whatever it is handed, so an array parent id of "6[]" reaches
    CloudFormation as "6". Sanitizing in both places would mean two rules to
    keep in agreement.
    """
    if not cluster_id or not scheduler_identifier or job_id in (None, ""):
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to name a capacity stack from {cluster_id=}, "
            f"{scheduler_identifier=}, {job_id=}"
        )
    if shared_capacity_key:
        return SocaResponse(
            success=True,
            message=f"{cluster_id}-{shared_capacity_key}-{job_id}-{scheduler_identifier}",
        )
    return SocaResponse(
        success=True,
        message=f"{cluster_id}-job-{job_id}-{scheduler_identifier}",
    )


class SocaHpcQueue(SocaHpcJobResourceModel):
    queues: list =  Field(default_factory=list)
    max_running_jobs: int = None
    max_provisioned_instances: int = None

    # Queue ACLs:  https://awslabs.github.io/engineering-development-hub-documentation/documentation/tutorials/manage-queue-acls/
    allowed_users: list =  Field(default_factory=list)  # empty list = all users can submit job
    excluded_users: list = (
        []
    )  # empty list = no restriction, ["*"] = only allowed_users can submit job

    # Queue mode (can be either fifo or fairshare)
    queue_mode: Literal["fifo", "fairshare"] = "fifo"

    # Optional fair share tuning, only used when queue_mode is "fairshare". None = defaults.
    # See utils/datamodels/hpc/fair_share.py for every key and utils/hpc/fair_share.py for the formula.
    fair_share: Optional[SocaHpcFairShare] = None

    # Instance types restrictions: https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/manage-queue-instance-types/
    allowed_instance_types: list = (
        []  # Empty list, all EC2 instances allowed. You can restrict by instance type (Eg: ["c5.4xlarge"]) or instance family (eg: ["c5"])
    )
    excluded_instance_types: list = (
        []  # Empty list, no EC2 instance types prohibited.  You can restrict by instance type (Eg: ["c5.4xlarge"]) or instance family (eg: ["c5"])
    )

    # List of parameters user can not override: https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/manage-queue-restricted-parameters/
    restricted_parameters: list = Field(default_factory=list)

    # Scaling mode (can be either single_job, or multiple_jobs): single_job runs a single job per EC2 instance, multiple_jobs allows running multiple jobs on the same EC2 instance
    scaling_mode: Literal["single_job", "multiple_jobs"] = (
        "single_job"  # Allowed values: single_job, multiple_jobs
    )

    # Minutes a node this queue provisioned may sit idle before it is
    # reclaimed. Declared on the queue rather than on SocaHpcJobResourceModel
    # because it governs the node's lifetime, not the job's request, so it must
    # not be copied onto the job by apply_default_queue_values.
    terminate_when_idle: Optional[int] = None

    # List of additional security groups / IAM instance profile that can be used https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/use-custom-sgs-roles/
    allowed_security_group_ids: list = Field(default_factory=list)
    allowed_instance_profiles: list = Field(default_factory=list)

    # How many subjobs of ONE array may hold capacity at the same time. The array
    # may be longer than this; the rest queue and are dispatched as nodes free.
    # 0 means no limit.
    max_running_subjobs: Optional[int] = 100

    def packs_jobs(self) -> bool:
        """
        Whether jobs of this queue may share an instance.

        Requires both the mode and a positive idle timer, because shared
        capacity is released on that timer and nothing else would reclaim it.
        """
        return self.scaling_mode == "multiple_jobs" and Validators.is_positive_int(
            value=self.terminate_when_idle
        )

    def validate_queue(self) -> SocaResponse:
        errors = []

        # queues must be a non-empty list
        if not isinstance(self.queues, list):
            errors.append("queues must be a list")
        elif not self.queues:
            errors.append("queues cannot be empty")

        # max_running_jobs must be a non-negative integer if provided
        if self.max_running_jobs is not None:
            if not isinstance(self.max_running_jobs, int) or self.max_running_jobs < 0:
                errors.append("max_running_jobs must be a non-negative integer")

        # max_provisioned_instances must be a non-negative integer if provided
        if self.max_provisioned_instances is not None:
            if (
                not isinstance(self.max_provisioned_instances, int)
                or self.max_provisioned_instances < 0
            ):
                errors.append(
                    "max_provisioned_instances must be a non-negative integer"
                )

        # max_running_subjobs must be a non-negative integer if provided
        if self.max_running_subjobs is not None:
            if not Validators.is_non_negative_int(self.max_running_subjobs):
                errors.append("max_running_subjobs must be a non-negative integer")

        # allowed_users and excluded_users must be lists
        if not isinstance(self.allowed_users, list):
            errors.append("allowed_users must be a list")

        if not isinstance(self.excluded_users, list):
            errors.append("excluded_users must be a list")

        # queue_mode must be "fifo" or "fairshare"
        if self.queue_mode not in ["fifo", "fairshare"]:
            errors.append("queue_mode must be either 'fifo' or 'fairshare'")

        # fair_share is validated whenever it is set, so a bad block is caught before the
        # queue is switched to fairshare rather than at that moment. The queue is loaded with
        # model_construct() (no validation), so the YAML mapping is turned into the datamodel here.
        if self.fair_share is not None:
            _fair_share = SocaHpcFairShare.from_config(self.fair_share)
            if _fair_share.get("success") is False:
                errors.append(str(_fair_share.get("message")))
            else:
                self.fair_share = _fair_share.get("message")

        # allowed_instance_types and excluded_instance_types must be lists
        if not isinstance(self.allowed_instance_types, list):
            errors.append("allowed_instance_types must be a list")
        if not isinstance(self.excluded_instance_types, list):
            errors.append("excluded_instance_types must be a list")

        # restricted_parameters must be a list
        if not isinstance(self.restricted_parameters, list):
            errors.append("restricted_parameters must be a list")

        # scaling_mode must be "single_job" or "multiple_jobs"
        if self.scaling_mode not in ["single_job", "multiple_jobs"]:
            errors.append("scaling_mode must be either 'single_job' or 'multiple_jobs'")

        # Not an error: a queue configured to pack but given no idle timer
        # degrades to single_job rather than taking the dispatcher down, which
        # load_queue_configuration does by sys.exit on any validation error.
        # Shared capacity without a timer would never be reclaimed, so packing
        # is declined instead.
        if self.scaling_mode == "multiple_jobs" and not Validators.is_positive_int(
            value=self.terminate_when_idle
        ):
            logger.warning(
                "scaling_mode is 'multiple_jobs' but terminate_when_idle is "
                "not a positive number of minutes, so shared capacity would "
                "never be reclaimed. This queue will run one job per instance "
                "until a timer is set."
            )

        # allowed_security_group_ids and allowed_instance_profiles must be lists
        if not isinstance(self.allowed_security_group_ids, list):
            errors.append("allowed_security_group_ids must be a list")
        if not isinstance(self.allowed_instance_profiles, list):
            errors.append("allowed_instance_profiles must be a list")

        if errors:
            return SocaResponse(success=False, message=errors)
        else:
            return SocaResponse(success=True, message=None)
