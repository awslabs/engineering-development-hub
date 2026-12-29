# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import os
import sys
import re
from flask import g, session
from flask_restful import Resource, reqparse
import logging
from decorators import private_api, feature_flag
from utils.error import SocaError
from utils.subprocess_client import SocaSubprocessClient
from utils.response import SocaResponse
from utils.cast import SocaCastEngine
from utils.validators import Validators
from utils.hpc.job_fetcher import SocaHpcJobFetcher
from utils.hpc.job_dependencies import describe_wait_reason, parse_pbs_depend
from utils.hpc.job_scope import resolve_job_scope
from utils.datamodels.hpc.job_scope_result import SocaJobScopeResult
from utils.datamodels.hpc.scheduler import get_schedulers
from utils.group_resolver import is_sudoer
from utils.config import SocaConfig
import json

logger = logging.getLogger("soca_logger")

# Server-side allowlist for identifier-style query args (matches the documented OpenAPI pattern)
_ARG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")

# Internal caller injected by the API decorators; it is not a directory user.
INTERNAL_CALLER = "_root"


def _project_peers(caller: str) -> set:
    """User-member peers across the caller's shared projects (+ self)."""
    _peers = {caller}
    try:
        from models import Projects
        from extensions import db

        _groups = session.get("groups", []) or []
        _project_ids = Projects.get_allowed_projects_for_user(
            db_session=db.session, user_name=caller, groups=_groups
        )
        if _project_ids:
            for _project in (
                db.session.query(Projects).filter(Projects.id.in_(_project_ids)).all()
            ):
                _peers.update(_project.allowed_users)
    except Exception as err:
        logger.error(
            f"Unable to resolve project peers for {caller}, defaulting to self only: {err}"
        )
    return _peers


def resolve_caller_job_scope(requested_user: str = None) -> SocaResponse:
    """Resolve the authenticated caller's job visibility ceiling.

    Shared by the jobs listing and the single-job lookup so both honor
    /configuration/HPC/JobListing/VisibilityScope. The SocaJobScopeResult is carried
    in the response message; a caller that cannot be resolved gets the narrowest
    ceiling rather than an error, so this never reports failure.
    """
    _caller = getattr(g, "authenticated_user", None) or ""

    if _caller == INTERNAL_CALLER:
        return SocaResponse(
            success=True,
            message=SocaJobScopeResult(
                effective_user=requested_user or None, allowed_owners=None
            ),
        )

    _posture_resp = SocaConfig(
        key="/configuration/HPC/JobListing/VisibilityScope"
    ).get_value(default="all")
    _posture_raw = (
        _posture_resp.get("message") if _posture_resp.get("success") is True else "all"
    )
    _posture_cast = SocaCastEngine(data=_posture_raw).cast_as(expected_type=str)
    _posture = (
        _posture_cast.get("message").strip().lower()
        if _posture_cast.get("success") is True
        else "all"
    )

    if not Validators.is_string_not_empty(value=_caller):
        logger.error("No authenticated caller resolved, restricting job visibility")
        return SocaResponse(
            success=True,
            message=SocaJobScopeResult(effective_user=_caller, allowed_owners=set()),
        )

    _is_admin = is_sudoer(login=_caller)

    _peers = None
    if not _is_admin and _posture == "project":
        _peers = _project_peers(caller=_caller)

    _scope_resp = resolve_job_scope(
        caller=_caller,
        is_admin=_is_admin,
        posture=_posture,
        requested_user=requested_user,
        project_peers=_peers,
    )
    if _scope_resp.get("success") is True:
        return SocaResponse(success=True, message=_scope_resp.get("message"))
    return SocaResponse(
        success=True,
        message=SocaJobScopeResult(effective_user=_caller, allowed_owners={_caller}),
    )


def _job_state_upper(job: dict) -> str:
    """Uppercased job_state via SocaCastEngine (empty string on cast failure)."""
    _cast = SocaCastEngine(data=job.get("job_state", "")).cast_as(str)
    return _cast.get("message").upper() if _cast.get("success") is True else ""


def _with_dependency_info(job: dict) -> dict:
    """
    Add a `dependency` block to a serialized job.

    Three things a caller cannot work out from `job_state` alone:
      - a job waiting on another job reports the same state as a suspended
        one, and only the scheduler's hold types tell them apart;
      - a job the scheduler removed for an unsatisfiable dependency reports
        the finished state with no exit status, so it otherwise reads as
        having completed normally;
      - a satisfied edge is cleared from the live attribute, so a finished
        chain has to be read back out of the submit arguments.
    """
    _summary = describe_wait_reason(
        job_state=job.get("pbs_job_state") or job.get("job_state"),
        hold_types=job.get("pbs_hold_types"),
        depend=job.get("pbs_depend"),
        submit_arguments=job.get("pbs_submit_arguments"),
        exit_status=job.get("pbs_exit_status"),
        substate=job.get("pbs_substate"),
    ).get("message")

    _edges = parse_pbs_depend(job.get("pbs_depend")).get("message")
    _summary["blocking"] = sorted(
        {
            _short
            for _edge in _edges
            if _edge.get("type", "").startswith("before")
            for _short in _edge.get("short_job_ids", [])
        }
    )

    job["dependency"] = _summary
    return job


class Jobs(Resource):
    @private_api
    @feature_flag(flag_name="HPC", mode="api")
    def get(self):
        """
        List LSF/Slurm/PBS jobs for a given queue/users/scheduler. Returns all jobs if no arguments are specified
        ---
        openapi: 3.1.0
        operationId: getJobs
        tags:
          - Scheduler
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
              minLength: 1
            required: true
            description: EDH username for authentication
            example: admin
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
              minLength: 1
            required: true
            description: EDH authentication token
            example: abc123token
          - name: user
            in: query
            schema:
              type: string
              pattern: '^[a-zA-Z0-9._-]+$'
              minLength: 1
            required: false
            description: Filter jobs by specific user (returns all jobs if not specified)
            example: john.doe
          - name: queue
            in: query
            schema:
              type: string
              pattern: '^[a-zA-Z0-9._-]+$'
              minLength: 1
            required: false
            description: Filter jobs by specific queue (returns all jobs if not specified)
            example: normal
          - name: scheduler_id
            in: query
            schema:
              type: string
              pattern: '^[a-zA-Z0-9._-]+$'
              minLength: 1
            required: false
            description: Filter jobs by specific scheduler_id (returns all jobs if not specified)
            example: openpbs-soca-default
        responses:
          '200':
            description: Jobs retrieved successfully
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: object
                      description: Jobs list and list of schedulers that returned an error
                      properties:
                        jobs:
                          type: array
                          items:
                            type: object
                            properties:
                              Job_Name:
                                type: string
                                example: my_job
                              Job_Owner:
                                type: string
                                example: john.doe@cluster
                              job_state:
                                type: string
                                enum: [Q, R, H, S, E, F]
                                example: R
                              queue:
                                type: string
                                example: normal
                        scheduler_errors:
                          type: array
                          items:
                            type: string
                          description: List of scheduler identifiers that failed to return jobs
                          example: []
          '401':
            description: Authentication required
          '500':
            description: EDH scheduler error or JSON parsing failure
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="args")
        parser.add_argument("queue", type=str, location="args")
        parser.add_argument("scheduler_id", type=str, location="args", default="all")
        parser.add_argument("include_finished", type=str, location="args")
        parser.add_argument("since", type=int, location="args")
        parser.add_argument("until", type=int, location="args")
        parser.add_argument("max_rows", type=int, location="args")
        args = parser.parse_args()
        _user = args.get("user", "")
        _queue = args.get("queue", "")
        _scheduler_id = args.get("scheduler_id", "all")

        # Allowlist-validate identifier args at the entry point (defense-in-depth on top of shlex-quoted sink)
        for _label, _val in (("user", _user), ("queue", _queue), ("scheduler_id", _scheduler_id)):
            if _val and not _ARG_RE.match(_val):
                return SocaError.GENERIC_ERROR(
                    helper=f"Invalid {_label}: must match ^[a-zA-Z0-9._-]+$"
                ).as_flask()
        _scope = resolve_caller_job_scope(requested_user=_user).get("message")
        _user = _scope.effective_user or ""
        _allowed_owners = _scope.allowed_owners

        _inc_cast = SocaCastEngine(data=args.get("include_finished")).cast_as(bool)
        _include_finished = (
            _inc_cast.get("message") is True if _inc_cast.get("success") is True else False
        )
        _since = args.get("since")
        _until = args.get("until")
        # Config MaxRows is the server ceiling; a client value may only lower it, never exceed it
        _cfg_resp = SocaConfig(key="/configuration/HPC/JobListing/MaxRows").get_value(
            return_as=int, default=1000
        )
        _cfg_max = _cfg_resp.get("message") if _cfg_resp.get("success") is True else 1000
        _cfg_max = _cfg_max if Validators.is_int(_cfg_max) and _cfg_max > 0 else 1000
        _max_rows_arg = args.get("max_rows")
        if not _max_rows_arg or _max_rows_arg <= 0:
            _max_rows = _cfg_max
        else:
            _max_rows = min(_max_rows_arg, _cfg_max)

        logger.debug(f"Listing all jobs for {_user=} / {_queue=} / {_scheduler_id}")

        _all_jobs = []
        _unsuccessful_schedulers = []

        _schedulers_to_query = []
        try:
            if _scheduler_id == "all":
                logger.debug(
                    "No scheduler_id specified, will query all available schedulers"
                )
                _schedulers_to_query = get_schedulers()
            else:
                logger.debug(
                    f"{_scheduler_id=} specified, checking if it's a valid one"
                )
                _schedulers_to_query = get_schedulers(
                    scheduler_identifiers=[_scheduler_id]
                )
                if not _schedulers_to_query:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Scheduler {_scheduler_id=} is not a valid scheduler"
                    ).as_flask()
            
            logger.info(f"Detected Schedulers: {_schedulers_to_query}")
            for _scheduler in _schedulers_to_query:
                logger.debug(f"Querying {_scheduler.identifier} for jobs")
                _get_jobs_response = SocaHpcJobFetcher(
                    scheduler_info=_scheduler
                ).get_all_jobs(
                    queue=None if not _queue else _queue,
                    user=None if not _user else _user,
                    include_finished=_include_finished,
                    finished_since=_since,
                    finished_until=_until,
                    finished_limit=_max_rows,
                )
                if _get_jobs_response.get("success") is True:
                    _get_jobs = _get_jobs_response.get("message")
                    if not _get_jobs:
                        logger.info(
                            f"No jobs found for {_queue=} / {_user=} on {_scheduler.identifier}"
                        )
                        continue
                    else:
                        logger.info(
                            f"Retrieved {len(_get_jobs)} job(s) {_queue=} / {_user=} on {_scheduler.identifier}"
                        )
                        logger.debug("Retrieved jobs: %s", _get_jobs)
                        for _job in _get_jobs:
                            _serialize = SocaCastEngine(data=_job).serialize_json()
                            if _serialize.get("success") is True:
                                _all_jobs.append(
                                    _with_dependency_info(json.loads(_serialize.message))
                                )
                            else:
                                return SocaError.GENERIC_ERROR(
                                    helper=f"Unable to serialize job {_job=} due to {_serialize.get('message')}"
                                )
                else:
                    logger.error(
                        f"Unable to retrieve jobs for {_queue=} / {_user=} on {_scheduler.identifier} due to {_get_jobs_response.get('message')}"
                    )
                    _unsuccessful_schedulers.append(_scheduler.identifier)

            if _allowed_owners is not None:
                _all_jobs = [
                    _job
                    for _job in _all_jobs
                    if _job.get("job_owner") in _allowed_owners
                ]

            # Server coarse-bound (D5): active jobs always returned in full;
            # finished jobs are windowed by since/until then capped to max_rows (newest first)
            _active_jobs = [j for j in _all_jobs if _job_state_upper(j) != "FINISHED"]
            _finished_jobs = [j for j in _all_jobs if _job_state_upper(j) == "FINISHED"]

            if _since is not None or _until is not None:
                def _in_window(job):
                    _t = job.get("job_end_time") or job.get("job_queue_time")
                    if _t is None:
                        return True
                    if _since is not None and _t < _since:
                        return False
                    if _until is not None and _t > _until:
                        return False
                    return True

                _finished_jobs = [j for j in _finished_jobs if _in_window(j)]

            _finished_jobs.sort(
                key=lambda j: (j.get("job_end_time") or j.get("job_queue_time") or 0),
                reverse=True,
            )

            _capped = Validators.is_list_length_greater_than(_finished_jobs, _max_rows)
            if _capped:
                _finished_jobs = _finished_jobs[:_max_rows]

            _all_jobs = _active_jobs + _finished_jobs

            return SocaResponse(
                success=True,
                message={
                    "jobs": _all_jobs,
                    "scheduler_errors": _unsuccessful_schedulers,
                    "capped": _capped,
                    "max_rows": _max_rows,
                },
            ).as_flask()

        except Exception as e:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to retrieve jobs for {_queue=} / {_user=} / {_scheduler_id=} due to {e} {exc_type} {fname} {exc_tb.tb_lineno}"
            ).as_flask()
