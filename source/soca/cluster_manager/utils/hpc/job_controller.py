# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations
import re
import shlex
import time
import logging
import os
from utils.response import SocaResponse
from utils.subprocess_client import SocaSubprocessClient
from utils.error import SocaError
from utils.config import SocaConfig
from utils.datamodels.hpc.scheduler import SocaHpcSchedulerProvider
from utils.aws.cloudformation_client import SocaCfnClient
from utils.hpc.job_identity import capacity_key
from utils.logger import SocaLogger
from utils.cast import SocaCastEngine
from typing import Any, Optional, Literal
from utils.hpc.scheduler_command_builder import (
    SocaHpcPBSJobCommandBuilder,
    SocaHpcLSFJobCommandBuilder,
    SocaHpcSlurmJobCommandBuilder,
    SocaHpcPCSJobCommandBuilder,
)
from utils.datamodels.hpc.shared.job_resources import SocaHpcJobProvisioningState

import re

logger = logging.getLogger("soca_logger")


def _log_security_refusal(message: str, cluster_id: str) -> None:
    """
    Emit one security-refusal record to BOTH the active per-job logger and the
    central dispatcher log, using only the standard "soca_logger" name.

    The dispatcher re-points "soca_logger" to each job's own file via
    get_logger() (which clears its handlers), so a persistent handler on the
    central dispatcher log would not survive the next job, and a second,
    differently-named logger would break the logging standard. Instead, attach a
    handler for the central dispatcher log to "soca_logger" for just this one
    record, then detach it: the single warning reaches the per-job file (the
    existing handler) and the central log (the temporary handler) together.
    """
    _central_path = (
        f"/opt/edh/{cluster_id}/cluster_manager/orchestrator/logs/dispatcher.log"
    )
    _existing = {id(_handler) for _handler in logger.handlers}
    SocaLogger(name="soca_logger").timed_rotating_file_handler(file_path=_central_path)
    _added = [
        _handler for _handler in logger.handlers if id(_handler) not in _existing
    ]
    try:
        logger.warning(message)
    finally:
        for _handler in _added:
            logger.removeHandler(_handler)
            _handler.close()


class SocaHpcJobController:

    def __init__(
        self,
        job: "SocaHpcJobLSF" | "SocaHpcJobPBS" | "SocaHpcJobSlurm",
    ):

        self._job = job
        self._scheduler_info = self._job.job_scheduler_info

    # Always-on capacity is provisioned through the job datamodel for code reuse,
    # but it is never submitted to the scheduler: create_alwayson mints a synthetic
    # job_id of the form "alwayson-<uuid4>" and sets job_scheduler_state to
    # "alwayson". There is therefore no scheduler-side job to annotate, and asking
    # PBS to qalter that id fails with "illegally formed job identifier". The
    # failure was then raised as its own GENERIC_ERROR and reported BEFORE the real
    # cause, so every always-on provisioning failure produced a misleading first
    # traceback.
    ALWAYSON_JOB_ID_PREFIX = "alwayson-"

    def _is_scheduler_managed(self) -> bool:
        """False for capacity that exists only in EDH, with no job in the scheduler."""
        _state_cast = SocaCastEngine(
            data=getattr(self._job, "job_scheduler_state", "")
        ).cast_as(expected_type=str)
        _state = _state_cast.get("message") if _state_cast.get("success") else ""
        if _state.lower() == "alwayson":
            return False

        _id_cast = SocaCastEngine(data=getattr(self._job, "job_id", "")).cast_as(
            expected_type=str
        )
        _job_id = _id_cast.get("message") if _id_cast.get("success") else ""
        return not _job_id.startswith(self.ALWAYSON_JOB_ID_PREFIX)

    def set_error_message(self, errors: list) -> SocaResponse:
        # for openpbs, we assign all errors in the error_message resource
        # only alphanumeric chars are allowed, replace space with _
        logger.debug(
            f"Receive set_error_message for Job {self._job.job_id} with errors {errors}"
        )
        _sanitized_errors = []
        for error in errors:
            _sanitized_error = f"ERROR_{re.sub(r'[^a-zA-Z0-9_ ]', '', str(error)).replace(' ', '_')}_END_OF_ERROR"
            if _sanitized_error not in _sanitized_errors:
                _sanitized_errors.append(_sanitized_error)

        _errors_list = "_".join(_sanitized_errors)

        if not self._is_scheduler_managed():
            # Record the error and move the provisioning state on, but do not try to
            # annotate a job the scheduler has never heard of. The caller still
            # surfaces the real error to the operator.
            logger.info(
                f"{self._job.job_id} is not scheduler-managed, recording error "
                f"without a scheduler update: {_errors_list}"
            )
            self._job.job_provisioning_state = (
                SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_BLOCKED
            )
            return SocaResponse(
                success=True,
                message="error_message recorded without a scheduler update",
            )

        if self._scheduler_info.provider in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            _update_error_message = self.pbs_update_resource(
                resource_name="error_message",
                resource_value=_errors_list,
            )

        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
            _update_error_message = self.lsf_update_job_description(
                resource_name="error_message",
                resource_value=_errors_list,
            )

        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.SLURM:
            _update_error_message = self.slurm_update_comment(
                resource_name="error_message",
                resource_value=_errors_list,
            )

        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.AWS_PCS:
            # also slurm, additional logic handled via slum_update_comment
            _update_error_message = self.slurm_update_comment(
                resource_name="error_message",
                resource_value=_errors_list,
            )

        logging.info(
            "Error detected, setting job provisioning state to COMPUTE_PROVISIONING_BLOCKED"
        )
        self._job.job_provisioning_state = (
            SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_BLOCKED
        )

        if _update_error_message.get("success") is True:
            return SocaResponse(
                success=True, message="error_message updated successfully"
            )
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to update error_message due to {_update_error_message.get('message')}"
            )

    def lsf_update_job_description(
        self,
        resource_name: str,
        resource_value: Optional[str] = "",
    ) -> SocaResponse:
        logger.info(
            f"Received LSF Update Job Description {resource_name=} / {resource_value=}"
        )
        # For LSF, SOCA parameters (instance_ami, instance_type, root_size etc ..) are specified via the job description (JOB_DESCRIPTION) and are soft request, not used by LSF but SOCA to provision relevant capacity based on job requirements
        # Use lsf_update_resource() to update compute_node
        if self._scheduler_info.provider != SocaHpcSchedulerProvider.LSF:
            return SocaError.GENERIC_ERROR(
                f"lsf_update_job_description is only available if the scheduler is LSF, found {self._scheduler_info}"
            )

        # Updates to -Jd are not reflecting instantly, giving some time to make sure LSF is updated correctly
        time.sleep(5)

        # get current job description (do not use lsf_job_description as it may be not have been refreshed by the dispatcher)
        _run_command = SocaHpcLSFJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).bjobs(args=f'-o "JOB_DESCRIPTION" -json {self._job.job_id}')
        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper="Unable to build bjobs command to retrieve current job description"
            )
        _get_current_job_description = SocaSubprocessClient(
            run_command=_run_command
        ).run()
        logger.debug(
            f"Retrieved current job description: {_get_current_job_description}"
        )
        if _get_current_job_description.get("success"):
            _get_output_as_json = SocaCastEngine(
                data=_get_current_job_description.get("message").get("stdout")
            ).as_json()
            if _get_output_as_json.get("success"):
                _current_job_description = (
                    _get_output_as_json.get("message")
                    .get("RECORDS")[0]
                    .get("JOB_DESCRIPTION")
                )
            else:
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to parse {self._job.job_id=} description due to {_get_output_as_json.get('message')} - output received {_get_output_as_json.get('message')}"
                )

        logger.debug(f"{_current_job_description=}")
        if not _current_job_description:
            if resource_value:
                _new_job_description = f"{resource_name}={resource_value}"
            else:
                _new_job_description = ""
        else:
            # Regex to handle key=value, key = value, key==value
            # Match: key [=]+ [optional spaces] value
            _pattern = rf"(?<!\S){re.escape(resource_name)}\s*=+\s*[^ ]*"
            if resource_value == "":
                # remove resource_name if resource_value is set to ''
                _new_job_description = re.sub(
                    _pattern, "", _current_job_description
                ).strip()
            else:
                if re.search(_pattern, _current_job_description):
                    # replace if resource_name is already set
                    _new_job_description = re.sub(
                        _pattern,
                        f"{resource_name}={resource_value}",
                        _current_job_description,
                    )
                else:
                    # add new resource_name if not already there. Append any other values from the job description
                    _new_job_description = (
                        (
                            _current_job_description.strip()
                            + f" {resource_name}={resource_value}"
                        )
                        if _current_job_description.strip()
                        else f"{resource_name}={resource_value}"
                    )

        # Remove potential double space
        _new_job_description = re.sub(r"\s{2,}", " ", _new_job_description).strip()

        logger.debug(f"{_new_job_description=}")
        if _new_job_description == "":
            logger.info(f"{_new_job_description} is empty, ignoring ...")
            return SocaResponse(
                success=True, message="job_description is empty, no need to update it"
            )

        _run_command = SocaHpcLSFJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).bmod(args=f"-Jd {shlex.quote(_new_job_description)} {self._job.job_id}")
        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build bmod command for {resource_name} to {resource_value} for job {self._job.job_id}"
            )

        _job_data = SocaSubprocessClient(run_command=_run_command).run()
        if _job_data.get("success") is True:
            logger.info(
                f"LSF Update Job Description for {resource_name=} / {resource_value=} updated successfully. New Description {_new_job_description=}"
            )
            return SocaResponse(
                success=True, message=_job_data.get("message").get("stdout")
            )
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"LSF Unable to Update Job Description {resource_name} to {resource_value} for job {self._job.job_id} due to {_job_data.get('message')}"
            )

    def slurm_update_comment(
        self,
        resource_name: str,
        resource_value: Optional[str] = "",
    ) -> SocaResponse:
        logger.info(
            f"Received Slurm Update Comment {resource_name=} / {resource_value=}"
        )
        # For Slurm, SOCA parameters (instance_ami, instance_type, root_size etc ..) are specified via the --comment field and are soft request, not used by Slurm but SOCA to provision relevant capacity based on job requirements
        if self._scheduler_info.provider != SocaHpcSchedulerProvider.SLURM:
            return SocaError.GENERIC_ERROR(
                f"slurm_update_comment is only available if the scheduler is Slurm, found {self._scheduler_info}"
            )

        # Updates to -comment are not reflecting instantly, giving some time to make sure LSF is updated correctly
        time.sleep(5)

        # get current job comment (do not use  _job.comment as it may be not have been refreshed by the dispatcher)
        if self._scheduler_info.provider == SocaHpcSchedulerProvider.SLURM:
            _run_command = SocaHpcSlurmJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scontrol(args=f'-o "comment" -json {self._job.job_id}')
        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.AWS_PCS:
            _run_command = SocaHpcPCSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scontrol(args=f'-o "comment" -json {self._job.job_id}')
        else:
            return SocaError.GENERIC_ERROR(
                f"slurm_update_comment is only available if the scheduler is Slurm or AWS_PCS, found {self._scheduler_info}"
            )
        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build scontrol command for {resource_name} to {resource_value} for job {self._job.job_id}"
            )
        _get_current_job_comment = SocaSubprocessClient(run_command=_run_command).run()
        logger.debug(f"Retrieved current job comment: {_get_current_job_comment}")
        if _get_current_job_comment.get("success"):
            _get_output_as_json = SocaCastEngine(
                data=_get_current_job_comment.get("message").get("stdout")
            ).as_json()
            if _get_output_as_json.get("success"):
                _current_job_comment = (
                    _get_output_as_json.get("message")
                    .get("RECORDS")[0]
                    .get("JOB_DESCRIPTION")
                )
            else:
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to parse {self._job.job_id=} comment due to {_get_output_as_json.get('message')} - output received {_get_output_as_json.get('message')}"
                )

        logger.debug(f"{_current_job_comment=}")
        if not _current_job_comment:
            if resource_value:
                _new_job_comment = f"{resource_name}={resource_value}"
            else:
                _new_job_comment = ""
        else:
            # Regex to handle key=value, key = value, key==value
            # Match: key [=]+ [optional spaces] value
            _pattern = rf"(?<!\S){re.escape(resource_name)}\s*=+\s*[^ ]*"
            if resource_value == "":
                # remove resource_name if resource_value is set to ''
                _new_job_comment = re.sub(_pattern, "", _current_job_comment).strip()
            else:
                if re.search(_pattern, _current_job_comment):
                    # replace if resource_name is already set
                    _new_job_comment = re.sub(
                        _pattern,
                        f"{resource_name}={resource_value}",
                        _current_job_comment,
                    )
                else:
                    # add new resource_name if not already there. Append any other values from the job description
                    _new_job_comment = (
                        (
                            _current_job_comment.strip()
                            + f" {resource_name}={resource_value}"
                        )
                        if _current_job_comment.strip()
                        else f"{resource_name}={resource_value}"
                    )

        # Remove potential double space
        _new_job_comment = re.sub(r"\s{2,}", " ", _new_job_comment).strip()

        logger.debug(f"{_new_job_comment=}")
        if _new_job_comment == "":
            logger.info(f"{_new_job_comment} is empty, ignoring ...")
            return SocaResponse(
                success=True, message="job_description is empty, no need to update it"
            )

        _update_args = (
            f"update job={self._job.job_id} "
            f"comment={shlex.quote(_new_job_comment)}"
        )
        if self._scheduler_info.provider == SocaHpcSchedulerProvider.SLURM:
            _run_command = SocaHpcSlurmJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scontrol(args=_update_args)
        else:
            _run_command = SocaHpcPCSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scontrol(args=_update_args)

        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build scontrol update command for {resource_name} to {resource_value} for job {self._job.job_id}"
            )

        _job_data = SocaSubprocessClient(run_command=_run_command).run()
        if _job_data.get("success") is True:
            logger.info(
                f"Slurm Update Job Comment for {resource_name=} / {resource_value=} updated successfully. New Comment {_new_job_comment=}"
            )
            return SocaResponse(
                success=True, message=_job_data.get("message").get("stdout")
            )
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Slurm Unable to Update Job Comment {resource_name} to {resource_value} for job {self._job.job_id} due to {_job_data.get('message')}"
            )

    def lsf_update_resource(
        self,
        resource_name: str,
        resource_value: Any,
        resource_type: Literal["String", "Numeric", "Boolean"] = "String",
    ) -> SocaResponse:
        logger.info(
            f"Received LSF Update Resource for {resource_name=} / {resource_value=}"
        )
        # For LSF, resource configured via -R or RES_REQ is limited to only `compute_node`.
        # Note: only NUMERIC/Boolean resources can be added to RES_REQ. String will be attach to the nodes but can't be used as RES_REQ
        #  These are hard request, meaning LSF will provision capacity only on hosts that have the same associated compute_node
        # For SOCA parameters (instance_ami, instance_type, root_size etc ..) use lsf_update_job_description
        if self._scheduler_info.provider != SocaHpcSchedulerProvider.LSF:
            return SocaError.GENERIC_ERROR(
                f"lsf_update_resource is only available if the scheduler is LSF, found {self._scheduler_info}"
            )

        if resource_type == "String":
            _select = f"select[{resource_name}=='{resource_value}']"
        elif resource_type == "Numeric":
            _select = f"select[{resource_name}=={resource_value}]"
        elif resource_type == "Boolean":
            _select = f"select[{resource_name}]"
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"resource_type must be String, Numeric or Boolean, received {resource_type=}"
            )

        _run_command = SocaHpcLSFJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).bmod(args=f"-R {shlex.quote(_select)} {self._job.job_id}")
        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build bmod command for {resource_name} to {resource_value} for job {self._job.job_id}"
            )
        _job_data = SocaSubprocessClient(run_command=_run_command).run()
        if _job_data.get("success") is True:
            logger.info(
                f"LSF Update Resource for {resource_name=} / {resource_value=} updated successfully"
            )
            return SocaResponse(
                success=True, message=_job_data.get("message").get("stdout")
            )
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to update LSF resource {resource_name} to {resource_value} for job {self._job.job_id} due to {_job_data.get('message')}"
            )

    def pbs_update_resource(
        self, resource_name: str, resource_value: Any
    ) -> SocaResponse:
        logger.info(
            f"Received PBS Update Resource for {resource_name=} / {resource_value=}"
        )
        if not self._scheduler_info.provider in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            return SocaError.GENERIC_ERROR(
                f"pbs_update_resource is only available if the scheduler is PBS, found {self._scheduler_info}"
            )

        if resource_value is None or resource_value == "":
            logger.info(
                f"Found empty value for {resource_name=}, removing it from job resource requirement"
            )
            _resource_name = SocaCastEngine(data=resource_name).cast_as(
                expected_type=str
            )
            if not _resource_name.success:
                return SocaError.GENERIC_ERROR(
                    helper=f"Invalid resource name {resource_name!r} for job {self._job.job_id}"
                )
            _run_command = SocaHpcPBSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).qalter(
                args=f"-l {shlex.quote(_resource_name.message)} {self._job.job_id}"
            )
        else:
            _run_command = SocaHpcPBSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).qalter(
                args=f"-l {shlex.quote(f'{resource_name}={resource_value}')} {self._job.job_id}"
            )

        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build qalter command for {resource_name} to {resource_value} for job {self._job.job_id}"
            )

        # Extend the PATH to include potential binary_folder_paths
        _current_env = os.environ.copy()
        if self._scheduler_info.binary_folder_paths:
            _current_path = _current_env.get("PATH", "")
            _current_env["PATH"] = (
                f"{self._scheduler_info.binary_folder_paths}:{_current_path}"
            )

        _job_data = SocaSubprocessClient(run_command=_run_command).run(env=_current_env)
        if _job_data.get("success") is True:
            logger.info(
                f"PBS Update Resource for {resource_name=} / {resource_value=} updated successfully"
            )
            return SocaResponse(
                success=True, message=_job_data.get("message").get("stdout")
            )
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to update resource {resource_name} to {resource_value} for job {self._job.job_id} due to {_job_data.get('message')}"
            )

    def set_provisioning_state(
        self, state: SocaHpcJobProvisioningState
    ) -> SocaResponse:
        """
        Record the provisioning state in the job's provisioning_state resource.

        Absent from resourcedef on a cluster installed before the resource was
        added, and a resourcedef change cannot be made on a running cluster, so
        the write is best-effort and logged at debug.
        """
        if self._scheduler_info.provider not in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            return SocaResponse(
                success=True,
                message=f"set_provisioning_state is PBS only, {self._scheduler_info.provider} skipped",
            )

        if not self._is_scheduler_managed():
            return SocaResponse(
                success=True, message="not scheduler-managed, nothing to record"
            )

        _run_command = SocaHpcPBSJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).qalter(args=f"-l provisioning_state={state.value} {self._job.job_id}")

        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build the provisioning_state command for job {self._job.job_id}"
            )

        _current_env = os.environ.copy()
        if self._scheduler_info.binary_folder_paths:
            _current_path = _current_env.get("PATH", "")
            _current_env["PATH"] = (
                f"{self._scheduler_info.binary_folder_paths}:{_current_path}"
            )

        _update = SocaSubprocessClient(run_command=_run_command).run(env=_current_env)
        if _update.get("success") is False:
            logger.debug(
                "Unable to set provisioning_state on job %s: %s",
                self._job.job_id,
                _update.get("message"),
            )
            return SocaResponse(success=False, message=_update.get("message"))

        return SocaResponse(success=True, message=state.value)

    def set_provisioning_comment(self, stack_id: str) -> SocaResponse:
        """
        Put the in-flight capacity state in the job's PBS comment.

        The scheduler writes "Can Never Run: ..." into the comment of a job it
        cannot place, which is how a queued job looks while EDH is still
        building its node. Re-asserted on every dispatcher cycle the stack is
        still creating, because the scheduler rewrites the comment on its own
        cycle.
        """
        if self._scheduler_info.provider not in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            return SocaResponse(
                success=True,
                message=f"set_provisioning_comment is PBS only, {self._scheduler_info.provider} skipped",
            )

        if not self._is_scheduler_managed():
            return SocaResponse(
                success=True, message="not scheduler-managed, nothing to comment"
            )

        _comment = f"EDH: provisioning compute capacity (stack {stack_id})"
        _run_command = SocaHpcPBSJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).qalter(args=f"-W comment={shlex.quote(_comment)} {self._job.job_id}")

        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build the comment command for job {self._job.job_id}"
            )

        _current_env = os.environ.copy()
        if self._scheduler_info.binary_folder_paths:
            _current_path = _current_env.get("PATH", "")
            _current_env["PATH"] = (
                f"{self._scheduler_info.binary_folder_paths}:{_current_path}"
            )

        _set_comment = SocaSubprocessClient(run_command=_run_command).run(
            env=_current_env
        )
        if _set_comment.get("success") is False:
            logger.error(
                f"Unable to set the provisioning comment on job {self._job.job_id} due to {_set_comment.get('message')}"
            )
            return _set_comment

        return SocaResponse(success=True, message=_comment)

    def increment_provisioning_retry(self) -> SocaResponse:
        """
        Add one to the job's retry_attempt resource.

        Called when provisioning fails BEFORE a CloudFormation stack id is
        recorded on the job. reset_cloudformation_stack_creation() is the only
        other writer of this resource and it requires an existing stack_id, so
        a failure earlier than that was never counted and the job retried
        without bound.

        Every failure counts, including a throttle: SocaCfnClient collapses all
        ClientErrors into AWS_API_ERROR, so permanent and transient are not
        distinguishable from the caller. Spending one of
        stack_max_retry_attempts on a throttle costs a cycle; not counting it
        costs an unbounded loop.
        """
        _next_attempt = self._job.job_failed_provisioning_retry_count + 1
        if self._scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
            _update = self.lsf_update_resource(
                resource_name="retry_attempt",
                resource_value=_next_attempt,
                resource_type="Numeric",
            )
        else:
            _update = self.pbs_update_resource(
                resource_name="retry_attempt",
                resource_value=_next_attempt,
            )

        if _update.get("success") is False:
            logger.error(
                f"Unable to increment retry_attempt to {_next_attempt} for job {self._job.job_id} due to {_update.get('message')}. This job may retry provisioning without reaching its retry limit"
            )
            return _update

        logger.info(
            f"Provisioning retry count for job {self._job.job_id} is now {_next_attempt}"
        )
        return SocaResponse(success=True, message=_next_attempt)

    def park_job_after_max_retry(self, reason: str) -> SocaResponse:
        """
        Operator-hold a job whose provisioning retries are exhausted.

        Without this the job stays QUEUED and is skipped every cycle, which is
        indistinguishable from waiting for capacity. An operator hold moves it
        to state H and the comment carries the reason, both visible in qstat.

        The hold is "o" rather than "u" so the owner cannot release it: a
        release that does not also clear retry_attempt returns the job straight
        to the skip branch, and clearing it is an administrator action.

        Reached for a configuration that can never validate as well as for
        provisioning that kept failing: both count attempts against
        stack_max_retry_attempts, so both arrive here.
        """
        if self._scheduler_info.provider not in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            return SocaResponse(
                success=True,
                message=f"park_job_after_max_retry is PBS only, {self._scheduler_info.provider} left queued",
            )

        if not self._is_scheduler_managed():
            # Always-on capacity has a synthetic job id the scheduler never saw,
            # so qhold on it fails with "illegally formed job identifier".
            return SocaResponse(
                success=True, message="not scheduler-managed, nothing to park"
            )

        _hold_types = self._job.pbs_hold_types or ""
        if "o" in _hold_types:
            return SocaResponse(success=True, message="already parked")

        _comment = SocaHpcPBSJobCommandBuilder(
            scheduler_info=self._scheduler_info
        ).qalter(args=f"-W comment={shlex.quote(reason)} {self._job.job_id}")
        _hold = SocaHpcPBSJobCommandBuilder(scheduler_info=self._scheduler_info).qhold(
            args=f"-h o {self._job.job_id}"
        )

        if not _comment or not _hold:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build the park commands for job {self._job.job_id}"
            )

        # Extend the PATH to include potential binary_folder_paths
        _current_env = os.environ.copy()
        if self._scheduler_info.binary_folder_paths:
            _current_path = _current_env.get("PATH", "")
            _current_env["PATH"] = (
                f"{self._scheduler_info.binary_folder_paths}:{_current_path}"
            )

        # The hold goes first, then the comment. PBS writes its own comment when
        # a hold is applied -- "Job held by root on <date>" -- which replaces
        # whatever was there, so commenting first loses the reason every time.
        # Measured on a parked job: the reason was set, the hold applied in the
        # same second, and qstat showed only PBS's text.
        _apply_hold = SocaSubprocessClient(run_command=_hold).run(env=_current_env)
        if _apply_hold.get("success") is False:
            logger.error(
                f"Unable to operator-hold job {self._job.job_id} due to {_apply_hold.get('message')}"
            )
            return _apply_hold

        _set_comment = SocaSubprocessClient(run_command=_comment).run(env=_current_env)
        if _set_comment.get("success") is False:
            logger.error(
                f"Unable to set the park comment on job {self._job.job_id} due to {_set_comment.get('message')}"
            )
            return _set_comment

        logger.warning(f"Job {self._job.job_id} parked with an operator hold: {reason}")
        return SocaResponse(success=True, message="parked")

    def _verify_stack_ownership(self) -> SocaResponse:
        """
        Confirm self._job.stack_id names a CloudFormation stack THIS job owns,
        before any destructive action on it.

        A stack is owned by this job when its tags carry both edh:ClusterId ==
        this cluster and edh:JobId == capacity_key(job id). provision_capacity()
        stamps both on every capacity stack it creates, so a stack the
        dispatcher legitimately built for this job matches, while a stack merely
        NAMED by the user-settable stack_id resource (one the dispatcher did not
        create for this job) does not and is refused.

        Fail closed: if the tags cannot be read the stack is NOT confirmed as
        owned, so refuse. This does not strand the job. A transient read error
        is retried on the dispatcher's next cycle. A stack that is genuinely
        gone is not recovered here at all: get_job_provisioning_state maps a
        "does not exist" describe to PENDING and the dispatcher re-provisions
        the job from there, so refusing here only avoids a blind delete.
        """
        _stack_id = self._job.stack_id
        if not _stack_id:
            return SocaError.GENERIC_ERROR(
                helper=f"Refusing stack action for job {self._job.job_id}: stack_id is empty"
            )

        _cluster = SocaConfig(key="/configuration/ClusterId").get_value()
        if _cluster.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to resolve ClusterId to verify ownership of stack {_stack_id} for job {self._job.job_id}"
            )
        _expected_cluster_id = _cluster.get("message")
        _expected_job_id = capacity_key(job_id=self._job.job_id).get("message")

        _tags_response = SocaCfnClient(stack_name=_stack_id).get_tags()
        if _tags_response.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=(
                    f"Refusing to act on stack {_stack_id} for job {self._job.job_id}: "
                    f"its tags could not be read to confirm ownership "
                    f"({_tags_response.get('message')})"
                )
            )
        _tags = _tags_response.get("message")

        if (
            _tags.get("edh:ClusterId") == _expected_cluster_id
            and _tags.get("edh:JobId") == _expected_job_id
        ):
            return SocaResponse(
                success=True,
                message=f"Stack {_stack_id} ownership verified for job {self._job.job_id}",
            )

        # A readable stack whose tags do not match this job is the real abuse
        # signal: an unprivileged job named a stack it does not own. Make it
        # visible to an operator. logger goes to the per-job file (soca_logger is
        # repointed to it); the central logger adds it to the dispatcher log so
        # it is not buried per-job. Logging must never break the guard.
        _refusal = (
            f"SECURITY: refusing to delete CloudFormation stack {_stack_id} for "
            f"job {self._job.job_id} (owner {self._job.job_owner}): it is not a "
            f"capacity stack this job owns (expected edh:ClusterId="
            f"{_expected_cluster_id}, edh:JobId={_expected_job_id}; found "
            f"edh:ClusterId={_tags.get('edh:ClusterId')}, "
            f"edh:JobId={_tags.get('edh:JobId')})."
        )
        # Surface the refusal to the per-job log and the central dispatcher log.
        # Logging must never break the guard, so a logging failure falls back to
        # the per-job line and is otherwise swallowed.
        try:
            _log_security_refusal(message=_refusal, cluster_id=_expected_cluster_id)
        except Exception as _log_err:
            logger.warning(_refusal)
            logger.warning(
                f"Could not write the security refusal to the central dispatcher log: {_log_err}"
            )

        return SocaError.GENERIC_ERROR(
            helper=(
                f"Refusing to delete CloudFormation stack {_stack_id} for job "
                f"{self._job.job_id}: it is not a capacity stack this job owns "
                f"(expected edh:ClusterId={_expected_cluster_id}, "
                f"edh:JobId={_expected_job_id}; found "
                f"edh:ClusterId={_tags.get('edh:ClusterId')}, "
                f"edh:JobId={_tags.get('edh:JobId')}). The stack_id job resource "
                f"must not name a stack this job did not create."
            )
        )

    def reset_cloudformation_stack_creation(
        self,
    ) -> SocaResponse:
        """
        This function reset job.compute_node and delete the current associated cloudformation stack id for SOCA to create a new one for the job in the next cycle
        """
        # Security guard: never act on a stack this job does not own. stack_id
        # originates from a user-settable PBS resource, so without this an
        # unprivileged job could name an arbitrary CloudFormation stack and have
        # the root dispatcher delete it. Both delete paths (the dispatcher's
        # COMPUTE_PROVISIONING_COMPLETE branch and get_job_provisioning_state's
        # settled-error branch) funnel through here, so this one check covers
        # every delete. Enforced in code and unconditionally.
        _ownership = self._verify_stack_ownership()
        if _ownership.get("success") is False:
            return _ownership  # SocaError; stack left untouched

        if (
            _check_grace_period := SocaConfig(
                key="/system/orchestration/stack_grace_period_in_minutes"
            ).get_value(return_as=int)
        ).get("success"):
            stack_grace_period_in_minutes = _check_grace_period.get("message")
        else:
            logger.error(f"{_check_grace_period} is not a valid integer, default to 45")
            stack_grace_period_in_minutes = 45

        _current_retry_count = self._job.job_failed_provisioning_retry_count
        logger.info(
            f"Current retry Count for {self._job.job_id=} is {_current_retry_count}"
        )
        # Note: Grace priod does not apply if the stack state is in error. (e.g: no point in waiting 30 minutes if the stack is already CREATE_FAILED)
        # Grace period only apply if the capacity is being/has been provisioned correctly
        if (
            self._job.job_provisioning_state
            and self._job.job_provisioning_state
            not in (
                SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_BLOCKED,
                SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_ERROR,
            )
        ):

            _stack_older_than = SocaCfnClient(
                stack_name=self._job.stack_id
            ).is_stack_older_than(minutes=stack_grace_period_in_minutes)
            if _stack_older_than.get("success") is False:
                # Return HTTP 201. The stack cannot be rebuilt, but this is considered a non-blocking rewrite
                # see dispatcher.py
                return SocaResponse(
                    success=True,
                    status_code=201,
                    message=f"Stack for job {self._job.job_id} won't be rebuilt because it was created less than {stack_grace_period_in_minutes} minutes ago.{_stack_older_than.get('message')}",
                )

        logger.info(
            f"Stack is outside of the grace period, received Job CloudFormation Stack Rebuild for {self._job.job_id}, ({_current_retry_count=})"
        )

        _delete_stack = SocaCfnClient(stack_name=self._job.stack_id).delete_stack(
            ignore_missing_stack=True
        )
        if _delete_stack.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to delete stack {self._job.stack_id} for job {self._job.job_id} due to {_delete_stack.get('message')}"
            )
        else:
            logger.info(
                f"Successfully deleted stack {self._job.stack_id} for job {self._job.job_id}"
            )

        if self._job.job_scheduler_info.provider in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            logger.info("Detected OpenPBS/PBSPro job, updating select resource")
            _resource_selector_name = "select"
            # remove compute_node if there. "+" is excluded because it
            # separates select chunks: without it the value match runs past
            # the boundary and takes the next chunk's count with it.
            _select_clean = re.sub(
                r":?compute_node=[^:+\s]*",
                "",
                self._job.pbs_resource_list.get("select"),
            )
            _resource_selector_value = f"{_select_clean}:compute_node=tbd"

        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
            logger.info("Detected LSF job, updating RES_REQ resource")
            _resource_selector_name = "compute_node"
            _resource_selector_value = "tbd"

        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.Slurm:
            logger.info("Detected Slurm job, updating Constraint resource")
            _resource_selector_name = "compute_node"
            _resource_selector_value = "tbd"

        logger.info(
            f"Updating {_resource_selector_name=} to {_resource_selector_value=}"
        )
        _resources_to_update = {
            _resource_selector_name: _resource_selector_value,
            "stack_id": "",
            "retry_attempt": _current_retry_count + 1,
        }

        for resource_name, resource_value in _resources_to_update.items():
            if self._scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
                _update_resource = SocaHpcJobController(
                    job=self._job
                ).lsf_update_resource(
                    resource_name=resource_name,
                    resource_value=resource_value,
                    resource_type=(
                        "Numeric"
                        if resource_name == _resource_selector_name
                        else "String"
                    ),
                )
            else:
                _update_resource = SocaHpcJobController(
                    job=self._job
                ).pbs_update_resource(
                    resource_name=resource_name, resource_value=resource_value
                )

            if _update_resource.get("success") is False:
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to update resource {resource_name} to {resource_value} for job {self._job.job_id} due to {_update_resource.get('message')}"
                )
            else:
                logger.info(
                    f"Successfully updated resource {resource_name} to {resource_value} for job {self._job.job_id}"
                )
        return SocaResponse(success=True, message="Stack Refreshed")

    def delete_job(self) -> SocaResponse:
        if self._scheduler_info.provider in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            _run_command = SocaHpcPBSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).qdel(args=f"{self._job.job_id} -W force")
        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
            _run_command = SocaHpcLSFJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).bkill(args=f"{self._job.job_id}")
        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.SLURM:
            _run_command = SocaHpcSlurmJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scancel(args=f"{self._job.job_id}")
        elif self._scheduler_info.provider == SocaHpcSchedulerProvider.AWS_PCS:
            _run_command = SocaHpcPCSJobCommandBuilder(
                scheduler_info=self._scheduler_info
            ).scancel(args=f"{self._job.job_id}")

        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to delete job {self._job.job_id} due to unsupported scheduler {self._scheduler_info.provider}"
            )

        if not _run_command:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to build run command for {self._scheduler_info.provider=}, see logs for additional details"
            )
        # Extend the PATH to include potential binary_folder_paths
        _current_env = os.environ.copy()
        if self._scheduler_info.binary_folder_paths:
            _current_path = _current_env.get("PATH", "")
            _current_env["PATH"] = (
                f"{self._scheduler_info.binary_folder_paths}:{_current_path}"
            )
        _delete_job = SocaSubprocessClient(run_command=_run_command).run(
            env=_current_env
        )
        if _delete_job.get("success") is True:
            return SocaResponse(success=True, message=_delete_job.get("message"))
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to delete job {self._job.job_id} due to {_delete_job.get('message')}"
            )
