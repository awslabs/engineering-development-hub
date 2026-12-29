######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################
import botocore.exceptions
import config
from flask_restful import Resource, reqparse
import logging
from datetime import datetime, timezone
import gzip
import json
from utils.config import SocaConfig
from decorators import private_api, feature_flag
from utils.session_authz import is_session_admin
from flask import request, session, after_this_request
from flask_babel import gettext as _
import re
import uuid
import sys
import os
from pathlib import Path
import shutil
from botocore.exceptions import ClientError
from models import db, VirtualDesktopSessions, VirtualDesktopProfiles
import dcv_cloudformation_builder

import utils.aws.boto3_wrapper as utils_boto3
from utils.datamodels.constants import (
    SocaLinuxBaseOS,
    SocaWindowsBaseOS,
    WAYLAND_BASE_OS,
)
from helpers.launch_tenancy import resolve_launch_tenancy, tenancy_can_launch
from utils.validators import Validators
from utils.aws.ssm_helper import get_ami_id_from_alias
from utils.aws.ec2_helper import (
    classify_quota_gate,
    create_capacity_dry_run,
    describe_images,
    describe_instance_types,
    describe_subnets,
    refuse_on_exhausted_ladder,
    validate_ec2_quota_for_instance,
)
from utils.aws.ami_firmware import (
    NO_FIRMWARE_CONSTRAINT,
    ami_firmware_requirements,
    instance_type_firmware_block,
)
from utils.aws.instance_type_specs import parse_instance_specs
from utils.aws.odcr_helper import (
    create_capacity_reservation,
    validate_existing_capacity_reservation,
    get_reservation_info_soca_capacity_reservation,
    tenancy_supports_capacity_reservation,
)
from utils.aws.cloudformation_client import SocaCfnClient
from utils.error import SocaError
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.stack_naming import generate_stack_name
from utils.session_naming import sanitize_display_name
from utils.jinjanizer import SocaJinja2Generator
from utils.user_data import clean_user_data
from helpers.software_stacks import SoftwareStacksHelper, normalize_project
from utils.launch_slot_reservations import (
    release_launch_slot,
    reserve_launch_slot,
)
from helpers.vdi_root_volume import (
    ami_root_snapshot_size,
    effective_min_size,
    resolve_vdi_root_volume,
)
from helpers.vdi_hibernation import (
    auto_enable_is_on,
    drop_automatic_for_stack_cap,
    instance_hibernation_facts,
    parse_hibernate_choice,
    resolve_hibernation,
)
from helpers.base_image_registry import resolve_launch_ami
import pathlib
import base64
import remote_desktop_common
import random
import secrets
import string

logger = logging.getLogger("soca_logger")
client_ec2 = utils_boto3.get_boto(service_name="ec2").message


def _as_int(value, default: int = 0) -> int:
    """Cast via SocaCastEngine, falling back to the default.

    The default is substituted BEFORE the cast: passing None through
    cast_as(int) logs a CAST_ERROR with a stack trace, and an unknown CPU
    topology here is advisory rather than an error.
    """
    _cast = SocaCastEngine(data=value if value else default).cast_as(
        expected_type=int
    )
    return _cast.message if _cast.success else default


def refuse_if_quota_exhausted(
    *,
    instance_type: str,
    lifecycle: str,
    capacity_reservation_id,
    session_uuid,
    session_owner: str,
):
    """Refuse a VDI launch that the account's vCPU quota cannot accommodate.

    Returns None when the request may proceed, or a ready-to-return flask
    response when it must be refused.

    CALL THIS ONLY ON A PATH THAT ACTUALLY LAUNCHES AN INSTANCE OR STARTS A
    STOPPED ONE. That is not a style preference, it is the correctness
    condition, and the two tiers fall on opposite sides of it.

    A HOT claim reuses an already-RUNNING member. Its vCPUs are already
    charged against the quota, so gating the claim refuses a request that
    needs no additional quota at all. This is why the two call sites sit below
    the pool-claim attempt rather than above the branch containing it.

    A WARM claim is the opposite and MUST be gated. EC2 states it directly:
    "Instances that are in the pending, stopping, stopped, and hibernated
    states do not count towards your On-Demand Instance quotas."
    (AWSEC2/latest/UserGuide/ec2-on-demand-instances.html, On-Demand Instance
    quotas.) A Warmed:Stopped member is therefore costing ZERO vCPU quota, and
    promoting it consumes quota that was never charged -- it is a
    capacity-creating event in the only sense this gate cares about.

    One exception, from the same paragraph: "Capacity Reservations count
    toward your On-Demand Instance quotas, even if they are unused." So for an
    ODCR-backed entry the quota was already charged at reservation time and
    promoting into it IS quota-neutral -- a real branch in the denial logic,
    which is why capacity_reservation_id is a parameter here.

    An earlier version of this docstring asserted the reverse -- that "warm
    pool members consume the same vCPU quota themselves" -- and argued from
    that to keep the gate below the claim. The conclusion happened to be right
    for hot claims, so no behaviour was wrong, but anyone extending the gate
    to warm serving by following that reasoning would have placed it exactly
    backwards.

    VDI provisions EC2 against the same account and region vCPU quotas as HPC
    and until this change did so with no check at all: an exhausted quota
    surfaced as a raw VcpuLimitExceeded once CloudFormation was already
    creating the stack, rather than as a message naming the quota to raise.

    This cannot be left to create_capacity_dry_run(). RunInstances with
    DryRun=true does NOT evaluate vCPU quotas -- it returns DryRunOperation
    whether or not the account has headroom -- so the dry run passes and the
    launch then fails.

    Ordering caveat: the optional ODCR capacity probe earlier in the request
    creates a reservation, and reserved capacity is charged against the quota
    at reservation time, so an exhausted quota can surface there first as
    InstanceLimitExceeded. That path runs before the spot flag is resolved, so
    this check cannot be hoisted above it without reordering the handler.
    """
    _quota_check = validate_ec2_quota_for_instance(
        instance_type=instance_type,
        desired_capacity=1,
        lifecycle=lifecycle,
        capacity_reservation_id=capacity_reservation_id,
    )
    _verdict = classify_quota_gate(_quota_check)

    if _verdict["unavailable"]:
        logger.warning(
            f"Quota check could not be completed ({_verdict['refusal']}); "
            f"admitting {instance_type} and letting AWS enforce the limit"
        )
    elif _verdict["admit"] is False:
        logger.error(
            f"Quota check refused VDI launch for {instance_type}: "
            f"{_verdict['refusal']}"
        )
        return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
            session_number=session_uuid,
            session_owner=session_owner,
            helper=str(_verdict["refusal"]),
        ).as_flask()

    if _verdict["skip_reason"]:
        logger.info(
            f"Quota check skipped for {instance_type}: {_verdict['skip_reason']}"
        )
    return None


def _cg_svc_policy(software_stack_id):
    """The stack's launch-form policy: "both" | "group" | "type".

    Defaults to "both" on any failure. A policy lookup problem must not block a
    launch, and "both" is the permissive value that matches a stack with no
    policy row at all.
    """
    try:
        import utils.capacity_group_service as _cg_svc

        _r = _cg_svc.get_launch_policy(software_stack_id=software_stack_id)
        return _r.get("message") if _r.get("success") else "both"
    except Exception as _err:  # noqa: BLE001 - never block a launch on this
        logger.warning(f"launch policy lookup failed: {_err}; defaulting to both")
        return "both"


def _single_candidate_facts(instance_type, base_os, hibernate):
    """Per-candidate CFN parameter values for a plain (non-group) launch.

    The async template takes InstanceType / CpuCoreCount / CpuThreadsPerCore /
    Hibernate / Lifecycle as parameters, so even a one-type launch has to
    supply them -- the caller wraps this in a one-entry candidate list and
    CapacityExecutor reads it by rank, and InstanceType has no template
    default.

    cores=0 means omit CpuOptions entirely, which is what resolve_cpu_options
    returning None means (Windows, bare metal, any single-thread type such as
    Graviton). dcv_cloudformation_builder makes the same call for the literal
    path, so the two paths agree on the topology.
    """
    _cores, _threads = 0, 0
    try:
        from helpers.vdi_cpu_options import resolve_cpu_options

        _cpu = resolve_cpu_options(instance_type=instance_type, base_os=base_os)
        if _cpu is not None:
            _cores, _threads = _cpu.core_count, _cpu.threads_per_core
    except Exception as _err:  # noqa: BLE001 - advisory, never fails a launch
        logger.warning(
            f"cpu options unavailable for {instance_type} ({_err}); "
            f"CpuOptions will be omitted"
        )
    return {
        "cores": _as_int(value=_cores),
        "threads": _as_int(value=_threads),
        "hibernate": bool(hibernate),
    }


def _capacity_reservation_refusal(
    *,
    capacity_reservation,
    requested_instance_type: str,
) -> str:
    """User-facing reason a reservation cannot serve this launch.

    Mirrors the refusal order of validate_existing_capacity_reservation, which
    cannot phrase this itself: odcr_helper is shared with the scheduler side
    and has no flask_babel.
    """
    _cr_id = capacity_reservation.reservation_id

    if capacity_reservation.lookup_failed:
        return _(
            "Capacity reservation %(cr)s could not be read right now. Retry, "
            "or leave the field blank."
        ) % {"cr": _cr_id}

    if capacity_reservation.reservation_exist is False:
        return _(
            "Capacity reservation %(cr)s was not found in this account and "
            "region."
        ) % {"cr": _cr_id}

    if capacity_reservation.state and capacity_reservation.state != "active":
        return _(
            "Capacity reservation %(cr)s is %(state)s, so it cannot be used."
        ) % {"cr": _cr_id, "state": capacity_reservation.state}

    _cr_instance_type = capacity_reservation.instance_type
    if _cr_instance_type and _cr_instance_type != requested_instance_type:
        return _(
            "Capacity reservation %(cr)s holds %(cr_type)s, not %(requested)s. "
            "Choose %(cr_type)s or another reservation."
        ) % {
            "cr": _cr_id,
            "cr_type": _cr_instance_type,
            "requested": requested_instance_type,
        }

    _available = capacity_reservation.available_instance_count
    if _available is not None and _available < 1:
        _total = capacity_reservation.total_instance_count
        if _total is None:
            return _(
                "Capacity reservation %(cr)s is fully in use. Wait for a "
                "desktop using it to stop, choose another reservation, or "
                "leave the field blank."
            ) % {"cr": _cr_id}
        return _(
            "Capacity reservation %(cr)s is fully in use (0 of %(total)s "
            "available). Wait for a desktop using it to stop, choose another "
            "reservation, or leave the field blank."
        ) % {"cr": _cr_id, "total": _total}

    return _(
        "Capacity reservation %(cr)s does not match this request. Check its "
        "platform and Availability Zone."
    ) % {"cr": _cr_id}


class CreateVirtualDesktop(Resource):
    @private_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Create a new DCV virtual desktop session
        ---
        openapi: 3.1.0
        operationId: createVirtualDesktop
        tags:
          - Virtual Desktops
        summary: Create new virtual desktop session
        description: Provisions a new EC2 instance with DCV for remote desktop access
        parameters:
          - name: X-EDH-USER
            in: header
            required: true
            schema:
              type: string
              minLength: 1
              maxLength: 64
              pattern: '^[a-zA-Z0-9._-]+$'
            description: EDH username for authentication
            example: "john.doe"
          - name: X-EDH-TOKEN
            in: header
            required: true
            schema:
              type: string
              minLength: 1
              maxLength: 256
            description: EDH authentication token
            example: "abc123token456"
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - instance_type
                  - session_name
                  - software_stack_id
                properties:
                  instance_type:
                    type: string
                    pattern: '^[a-z0-9]+\.[a-z0-9]+$'
                    description: EC2 instance type for the virtual desktop
                    example: "m5.large"
                  capacity_reservation_id:
                    type: string
                    description: Existing Capacity Reservation ID to assign
                    example: "cr-abd123"
                  disk_size:
                    type: string
                    pattern: '^[0-9]+$'
                    description: EBS root volume size in GB. Defaults to /configuration/dcv/root_volume/default_size_linux or default_size_windows for the stack's OS
                    example: "100"
                  session_name:
                    type: string
                    minLength: 1
                    maxLength: 32
                    pattern: '^[a-zA-Z0-9]+$'
                    description: Name for the DCV session (alphanumeric only, max 32 chars)
                    example: "MyDesktop01"
                  software_stack_id:
                    type: string
                    pattern: '^[0-9]+$'
                    description: ID of the software stack to use
                    example: "1"
                  subnet_id:
                    type: string
                    pattern: '^subnet-[a-f0-9]{8,17}$'
                    description: Subnet ID where to launch the EC2 instance
                    example: "subnet-12345678"
                  project:
                    type: string
                    minLength: 1
                    maxLength: 100
                    pattern: '^[a-zA-Z0-9._-]+$'
                    description: Project to map the VDI desktop to
                    example: "myproject"
                  hibernate:
                    type: string
                    enum: ["true", "false"]
                    description: Enable hibernation support
                    example: "false"
                  tenancy:
                    type: string
                    enum: ["default", "dedicated"]
                    description: EC2 tenancy type
                    example: "default"
                  session_type:
                    type: string
                    enum: ["default", "console", "virtual"]
                    description: Type of DCV session
                    example: "default"
                  nested_virtualization:
                    type: string
                    enum: ["true", "false"]
                    description: Enable nested virtualization support (requires feature flag)
                    example: "false"
                  bootstrap_cache_bypass:
                    type: string
                    enum: ["true", "false"]
                    description: Bypass the bootstrap template cache for this session (debugging)
                    example: "false"
                  on_behalf_of:
                    type: string
                    description: Admin-only - create session on behalf of another user
                    example: "another.user"
        responses:
          '200':
            description: Virtual desktop session creation initiated successfully
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - success
                    - message
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: string
                      example: "Session MyDesktop01 started successfully."
          '400':
            description: Invalid request parameters
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - success
                    - error_code
                    - message
                  properties:
                    success:
                      type: boolean
                      example: false
                    error_code:
                      type: integer
                      example: 400
                    message:
                      type: string
                      example: "Missing required parameter: instance_type"
          '401':
            description: Authentication failed
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - success
                    - error_code
                    - message
                  properties:
                    success:
                      type: boolean
                      example: false
                    error_code:
                      type: integer
                      example: 401
                    message:
                      type: string
                      example: "Invalid authentication credentials"
          '403':
            description: Feature not enabled or insufficient permissions
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - success
                    - error_code
                    - message
                  properties:
                    success:
                      type: boolean
                      example: false
                    error_code:
                      type: integer
                      example: 403
                    message:
                      type: string
                      example: "Virtual desktops feature is not enabled"
          '500':
            description: Internal server error during session creation
            content:
              application/json:
                schema:
                  type: object
                  required:
                    - success
                    - error_code
                    - message
                  properties:
                    success:
                      type: boolean
                      example: false
                    error_code:
                      type: integer
                      example: 500
                    message:
                      type: string
                      example: "Failed to create virtual desktop session"
        """

        parser = reqparse.RequestParser()
        # instance_type and software_stack_id have no sensible default - they
        # MUST come from the caller. The rest get safe defaults so missing
        # form fields don't propagate as None into downstream boto3 APIs
        # that reject None (Tenancy, etc) or into casts that fail (disk_size).
        # Not required=True any more: a launch names EITHER an instance type
        # or a capacity_group. The handler enforces exactly one of the two.
        parser.add_argument("instance_type", type=str, location="form")
        # capacity_group: id of an admin-defined ordered instance-type list
        # offered on this software stack. Mutually exclusive with
        # instance_type. capacity_group_floor optionally truncates the list
        # from the bottom when the group allows it.
        parser.add_argument("capacity_group", type=str, location="form")
        parser.add_argument("capacity_group_floor", type=str, location="form")
        parser.add_argument(
            "software_stack_id", type=str, location="form", required=True
        )
        # disk_size has no parser default: when omitted it resolves to the
        # per-OS /configuration/dcv/root_volume default once the stack's OS is
        # known (see resolve_vdi_root_volume below).
        parser.add_argument("disk_size", type=str, location="form", default=None)
        parser.add_argument(
            "session_name", type=str, location="form"
        )  # auto-uuid'd if None
        parser.add_argument("project", type=str, location="form", default="default")
        parser.add_argument("subnet_id", type=str, location="form", default="auto")
        # hibernate is tri-state: "true" requires hibernation, "false" refuses
        # it for this desktop, and an absent value (or "auto") defers to the
        # AutoEnableHibernation policy. The default is None rather than "false"
        # so an unticked checkbox reaches the policy; with the flag off the
        # policy resolves to off, so an existing client that omits the field
        # behaves exactly as before.
        parser.add_argument("hibernate", type=str, location="form", default=None)
        # No default: an absent or empty tenancy means "inherit from the software
        # stack", resolved by helpers.launch_tenancy.resolve_launch_tenancy once
        # the stack is loaded. A hardcoded "default" here made every launch
        # shared-tenancy and masked the stack's launch_tenancy entirely.
        parser.add_argument("tenancy", type=str, location="form", default=None)
        parser.add_argument(
            "nested_virtualization", type=str, location="form", default="false"
        )
        parser.add_argument(
            "session_type", type=str, location="form", default="default"
        )
        parser.add_argument(
            "capacity_reservation_id", type=str, location="form"
        )  # None = no ODCR
        parser.add_argument("spot", type=str, location="form", default="false")
        # bootstrap_cache_bypass: when "true"/"yes"/"1", forces THIS create
        # to render bootstrap templates fresh per-session and write to the
        # per-session S3 prefix, bypassing the BootstrapTemplateCache
        # entirely. Useful for A/B perf comparison and for debugging
        # suspect cached entries on a single session without affecting
        # the cluster-wide cache state. The cache flag default behavior
        # otherwise applies. Logged audibly when set.
        parser.add_argument(
            "bootstrap_cache_bypass", type=str, location="form", default="false"
        )
        parser.add_argument(
            "on_behalf_of", type=str, location="form"
        )  # admin-only: create for another user
        args = parser.parse_args()
        _session_uuid = str(uuid.uuid4())

        logger.info(
            f"Received parameter for new DCV session request: {args}, setting up session uuid {_session_uuid}"
        )
        try:
            _user = request.headers.get("X-EDH-USER") or session.get("user")
            if _user is None:
                return SocaError.CLIENT_MISSING_HEADER(header="X-EDH-USER").as_flask()

            # Admin override: a sudoers admin (or the server API root key) may
            # create a session on behalf of another user. on_behalf_of is never
            # trusted from a non-admin -- they can only create for themselves.
            _on_behalf_of = (args.get("on_behalf_of") or "").strip().lower()
            _is_admin = (
                request.headers.get("X-EDH-TOKEN", "") == config.Config.API_ROOT_KEY
                or (bool(_on_behalf_of) and is_session_admin(user=_user))
            )
            if _on_behalf_of and _is_admin and _on_behalf_of != _user.lower():
                logger.info(
                    f"Admin {_user!r} creating session on behalf of {_on_behalf_of!r}"
                )
                _user = _on_behalf_of

            # Two values, neither derived from the other: the title the owner
            # typed (Unicode, stored, shown) and the short session id that
            # every tag value and /dcv/SessionName gets. uuid[:8] is the
            # existing convention for a short handle -- the VDI tile, the
            # timeline, the DCV event titles and DcvPlacement all use it.
            if args["session_name"] is None:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper="session_name cannot be null",
                ).as_flask()

            _session_display_name = sanitize_display_name(raw=args["session_name"])
            if not _session_display_name:
                # Everything the user typed was invisible or a control
                # character, so there is no title to store.
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper="session_name must contain at least one visible character",
                ).as_flask()

            _session_short_id = _session_uuid[:8]

            if args["project"] is None:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper="project cannot be null",
                ).as_flask()

            # A blank form value is the default project, so the session row and
            # the stack tags carry a project the budget can be charged against.
            args["project"] = normalize_project(project=args["project"]).get("message")

            logger.debug("Session name %r", _session_display_name)

            # Retrieve SOCA specific variable from AWS Parameter Store
            _get_soca_parameters = (
                SocaConfig(
                    key="/",
                )
                .get_value(return_as=dict)
                .get("message")
            )

            if not _get_soca_parameters:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper="Unable to query SSM for this EDH environment",
                ).as_flask()
            else:
                soca_parameters = _get_soca_parameters
            # Stack name is a pure infra identifier (cluster + owner + uuid). The
            # user-supplied session_name never enters it -- see utils.stack_naming.
            _stack_name = generate_stack_name(
                cluster_id=_get_soca_parameters.get("/configuration/ClusterId"),
                owner=_user,
                session_uuid=_session_uuid,
            )
            logger.debug(f"VDI will be provisioned by {_stack_name=}")

            # Validate input
            #
            # A launch names EITHER an instance type or a capacity group. The
            # group RESOLVES later, once the software stack row and its base OS
            # are available (resolve_for_launch needs both); only the argument
            # checks that need nothing else happen here.
            _capacity_group_resolved = None
            _capacity_group_id = None
            _group_arg = (args.get("capacity_group") or "").strip()
            if _group_arg and args.get("instance_type"):
                return SocaError.GENERIC_ERROR(
                    helper=(
                        "Specify either instance_type or capacity_group, not "
                        "both."
                    ),
                    status_code=400,
                ).as_flask()
            if _group_arg:
                if args.get("nested_virtualization") in ("true", "True", "1", "yes"):
                    return SocaError.GENERIC_ERROR(
                        helper=(
                            "A capacity group cannot be combined with nested "
                            "virtualization: that path launches outside the "
                            "launch template with a fixed instance type."
                        ),
                        status_code=400,
                    ).as_flask()
                _gid = SocaCastEngine(data=_group_arg).cast_as(expected_type=int)
                if not _gid.get("success"):
                    return SocaError.GENERIC_ERROR(
                        helper="capacity_group must be an integer",
                        status_code=400,
                    ).as_flask()
                _capacity_group_id = _gid.get("message")

            if args["instance_type"] is None and _capacity_group_id is None:
                return SocaError.CLIENT_MISSING_PARAMETER(
                    parameter="instance_type"
                ).as_flask()
            else:
                instance_type = args["instance_type"]

            if args["session_type"] not in ["default", "console", "virtual"]:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"session_type must be default, console or virtual. Detected {args['session_type']}",
                    status_code=400,
                ).as_flask()

            if args["session_type"] not in config.Config.DCV_ALLOWED_SESSION_TYPES:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"session_type must be one of {config.Config.DCV_ALLOWED_SESSION_TYPES}. Detected {args['session_type']}",
                    status_code=400,
                ).as_flask()

            if args["software_stack_id"] is None:
                return SocaError.CLIENT_MISSING_PARAMETER(
                    parameter="software_stack_id"
                ).as_flask()
            else:
                _software_stack_id = SocaCastEngine(
                    data=args["software_stack_id"]
                ).cast_as(expected_type=int)
                if _software_stack_id.get("success"):
                    _get_software_stack = SoftwareStacksHelper(
                        software_stack_id=_software_stack_id.get("message"),
                        is_active=True,
                    )

                else:
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_uuid,
                        session_owner=_user,
                        helper=f"software_stack_id does not seems to be a valid integer: {_software_stack_id.message}",
                    ).as_flask()

            # Validate Software Stack Information
            _get_software_stack_info = _get_software_stack.get_stack_info()
            if _get_software_stack_info.get("success") is True:
                _software_stack_info = _get_software_stack_info.get("message")
            else:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"{_get_software_stack_info.get('message')}",
                ).as_flask()

            # Resolve tenancy ONCE, here, now that the software stack is known.
            # Every downstream consumer reads args["tenancy"], so this is the
            # single place the decision is made. Previously tenancy came only
            # from the launch form and the stack's launch_tenancy column was
            # never read by any launch path, so an operator's dedicated-tenancy
            # pin silently had no effect.
            args["tenancy"] = resolve_launch_tenancy(
                requested_tenancy=args.get("tenancy"),
                software_stack_tenancy=_software_stack_info.get("launch_tenancy"),
                base_os=_software_stack_info.get("ami_base_os"),
            )

            # Refuse here, by name. The template builder needs a HostId that no
            # launch path supplies, so going further produced a KeyError the
            # user saw as "Unable to generate CloudFormation for DCV because of
            # 'host_id'" -- and the launch form no longer offers a tenancy they
            # could change to get past it.
            if not tenancy_can_launch(tenancy=args["tenancy"]):
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=(
                        f"Software stack {_software_stack_info.get('stack_name')!r} is "
                        f"pinned to {args['tenancy']} tenancy, which EDH cannot launch "
                        f"onto. Ask your administrator to set the stack to default or "
                        f"dedicated tenancy."
                    ),
                ).as_flask()

            # Check if specified AMI ID is an alias
            if _software_stack_info.get("ami_id").startswith("/aws/service/"):
                _fetch_ami = get_ami_id_from_alias(
                    alias_name=_software_stack_info.get("ami_id")
                )
                if _fetch_ami.get("success") is True:
                    _ami_id = _fetch_ami.get("message")
                else:
                    return SocaError.GENERIC_ERROR(
                        helper=_fetch_ami.get("message")
                    ).as_flask()
            else:
                _ami_id = _software_stack_info.get("ami_id")
            # Owned-base indirection: swap to the local owned copy when active (passthrough if FF off)
            _ami_id = resolve_launch_ami(_ami_id).get("message")

            # Resolve InstancePlatform from the AMI metadata
            _instance_platform = ""
            _ami_min_root_size = None
            _img_resp = describe_images(image_ids=[_ami_id])
            if _img_resp.get("success"):
                _images = _img_resp.get("message", {}).get("Images", [])
                if _images:
                    _instance_platform = _images[0].get("PlatformDetails", "")
                    _ami_min_root_size = ami_root_snapshot_size(_images[0]).get("message")

            if not _instance_platform:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"Unable to determine InstancePlatform for AMI {_ami_id}",
                ).as_flask()

            # Enforce the stack's launch policy SERVER SIDE. Hiding a control in
            # the picker is presentation, not enforcement: a direct API caller
            # can still post whichever field it likes.
            _launch_policy = _cg_svc_policy(software_stack_id=_software_stack_id.message)
            if _launch_policy == "group" and _capacity_group_id is None:
                return SocaError.GENERIC_ERROR(
                    helper=(
                        f"Software stack '{_software_stack_info.get('stack_name')}' "
                        f"requires a capacity group: an administrator has "
                        f"restricted it so users cannot pick an individual "
                        f"instance type."
                    ),
                    status_code=400,
                ).as_flask()
            if _launch_policy == "type" and _capacity_group_id is not None:
                return SocaError.GENERIC_ERROR(
                    helper=(
                        f"Software stack '{_software_stack_info.get('stack_name')}' "
                        f"does not offer capacity groups: an administrator has "
                        f"restricted it to individual instance types."
                    ),
                    status_code=400,
                ).as_flask()

            # Resolve the capacity group now that the software stack row and
            # its base OS are both available. Rank 1 becomes the requested
            # instance type, so hibernation, root-volume sizing, profile
            # validation and the template render below all behave exactly as a
            # per-type launch; the remaining candidates only affect PLACEMENT.
            if _capacity_group_id is not None:
                import utils.capacity_group_service as _cg_svc

                _resolved = _cg_svc.resolve_for_launch(
                    group_id=_capacity_group_id,
                    software_stack_id=_software_stack_id.message,
                    base_os=_software_stack_info.get("ami_base_os"),
                    hibernate=parse_hibernate_choice(value=args.get("hibernate")) is not False,
                    user_floor=args.get("capacity_group_floor"),
                )
                if not _resolved.get("success"):
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_uuid,
                        session_owner=_user,
                        helper=_resolved.get("message"),
                    ).as_flask()
                _capacity_group_resolved = _resolved.get("message")
                args["instance_type"] = _capacity_group_resolved["instance_types"][0]
                instance_type = args["instance_type"]
                logger.info(
                    f"Launch uses capacity group "
                    f"'{_capacity_group_resolved['group_name']}': "
                    f"{list(zip(_capacity_group_resolved['instance_types'], _capacity_group_resolved.get('lifecycles') or []))}"
                    + (
                        f" (dropped {_capacity_group_resolved['dropped']})"
                        if _capacity_group_resolved["dropped"]
                        else ""
                    )
                )

                # Hibernation REQUIRED plus a priority list: every candidate
                # has to be able to deliver it, or the walk can hand the user a
                # desktop that will not hibernate after they ticked the box.
                # The incapable candidates are dropped rather than failing the
                # launch -- a group exists to offer alternatives, and no GPU
                # instance type supports hibernation at all, so a mixed group
                # is the normal case rather than an edge one.
                #
                # If NOTHING survives, the list is left as it was so the
                # explicit-request check below fails on priority 1 and reports
                # that type's own reason, which is the message the user needs.
                if parse_hibernate_choice(value=args.get("hibernate")) is True:
                    _hib_keep = [
                        _c
                        for _c in _capacity_group_resolved["candidates"]
                        if _c.get("hibernate")
                    ]
                    _hib_drop = [
                        _c
                        for _c in _capacity_group_resolved["candidates"]
                        if not _c.get("hibernate")
                    ]
                    if _hib_keep and _hib_drop:
                        for _c in _hib_drop:
                            _capacity_group_resolved["dropped"].append(
                                (
                                    _c["instance_type"],
                                    f"cannot hibernate"
                                    + (
                                        " on spot"
                                        if _c.get("lifecycle") == "spot"
                                        else ""
                                    )
                                    + ", and this launch requires hibernation",
                                )
                            )
                        _capacity_group_resolved["candidates"] = _hib_keep
                        _capacity_group_resolved["instance_types"] = [
                            _c["instance_type"] for _c in _hib_keep
                        ]
                        _capacity_group_resolved["lifecycles"] = [
                            _c["lifecycle"] for _c in _hib_keep
                        ]
                        # Read by index, so they stay in step with the list.
                        _capacity_group_resolved["reservations"] = [
                            _c.get("capacity_reservation_id") or ""
                            for _c in _hib_keep
                        ]
                        _capacity_group_resolved["odcr_fallbacks"] = [
                            bool(_c.get("odcr_fallback_to_od_when_full"))
                            for _c in _hib_keep
                        ]
                        # Priority 1 may have just changed, and it is what the
                        # rest of this handler treats as the requested type.
                        args["instance_type"] = _hib_keep[0]["instance_type"]
                        instance_type = args["instance_type"]
                        logger.info(
                            f"Hibernation required: capacity group narrowed to "
                            f"{[_c['instance_type'] for _c in _hib_keep]}; "
                            f"dropped "
                            f"{[_c['instance_type'] for _c in _hib_drop]}"
                        )

            # Firmware compatibility. EC2 refuses RunInstances outright when
            # the instance type cannot satisfy the AMI's UEFI or TPM
            # requirement, and the raw error names neither the AMI nor the
            # stack:
            #
            #   UnsupportedOperation: The t2.micro instance type does not
            #   support an AMI with TPM version v2.0.
            #
            # Refusing here turns that into something the user can act on, and
            # it closes the gap the greyed-out picker leaves open: the picker
            # is JavaScript and this endpoint takes a token, so the UI state is
            # guidance and this is the enforcement.
            #
            # describe_instance_types is @soca_cache'd on a long TTL, so this
            # normally costs a cache read rather than an API call. The check
            # fails OPEN on any missing field: see utils/aws/ami_firmware.py.
            if _images:
                _ami_firmware = ami_firmware_requirements(image=_images[0]).get(
                    "message", default_if_false=NO_FIRMWARE_CONSTRAINT
                )
                if _ami_firmware["boot_mode"] or _ami_firmware["tpm_support"]:
                    _it_resp = describe_instance_types(instance_types=[instance_type])
                    if _it_resp.get("success") is True:
                        _it_info = (_it_resp.get("message") or {}).get(
                            "InstanceTypes", []
                        )
                        if _it_info:
                            _it_spec = (
                                parse_instance_specs(info=_it_info[0]).get("message")
                                or {}
                            )
                            _fw_resp = instance_type_firmware_block(
                                ami_boot_mode=_ami_firmware["boot_mode"],
                                ami_tpm_support=_ami_firmware["tpm_support"],
                                instance_boot_modes=_it_spec.get("boot_modes"),
                                instance_nitro_tpm=_it_spec.get("nitro_tpm"),
                                instance_nitro_tpm_support=_it_spec.get(
                                    "nitro_tpm_support"
                                ),
                            )
                            # Fails open: an unsuccessful response means no
                            # known constraint, never a block.
                            _fw_block = _fw_resp.message if _fw_resp.success else None
                            if _fw_block is not None:
                                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                                    session_number=_session_uuid,
                                    session_owner=_user,
                                    helper=(
                                        f"Instance type {instance_type} cannot run "
                                        f"AMI {_ami_id}: the image requires "
                                        f"BootMode={_ami_firmware['boot_mode']} and "
                                        f"TpmSupport={_ami_firmware['tpm_support']}, "
                                        f"and {instance_type} supports boot modes "
                                        f"{_it_spec.get('boot_modes')} with NitroTPM "
                                        f"{_it_spec.get('nitro_tpm_support')}. Choose "
                                        "an instance type that supports both."
                                    ),
                                ).as_flask()
                    else:
                        # Fail open and let EC2 be the judge rather than
                        # blocking a launch on our own lookup failing.
                        logger.warning(
                            f"Unable to verify firmware compatibility for "
                            f"{instance_type} against AMI {_ami_id}: "
                            f"{_it_resp.get('message')}"
                        )

            # Hibernation is resolved BEFORE the root volume is sized, because
            # EC2 reserves root volume space for the RAM image at launch and
            # that reservation raises the minimum volume size. Hibernation can
            # only be enabled at launch, so this is the one chance to decide it.
            #
            # The form value is tri-state: require it, refuse it, or defer to
            # the AutoEnableHibernation policy. An unticked checkbox on a
            # cluster with the flag off still resolves to off.
            _hib_requested = parse_hibernate_choice(args["hibernate"])

            _hib_base_os = _software_stack_info.get("ami_base_os")
            # Skipped entirely when hibernation cannot be in play.
            # instance_hibernation_facts falls back to a live
            # describe_instance_types whenever the cached spec cannot answer
            # -- no HibernationSupported, no RAM size, or a Nitro-only base OS
            # whose spec carries no hypervisor -- so calling it
            # unconditionally puts an EC2 round trip on the hot launch path of
            # every desktop, including clusters that never hibernate anything.
            #
            # Safe because resolve_hibernation reads none of these three values
            # on either of these paths: `requested is False` returns at the top
            # of the function, and the automatic path returns at
            # `if not auto_enable_is_on()` before the first use. The decision
            # it produces is identical either way.
            #
            # auto_enable_is_on is therefore read here as well as inside
            # resolve_hibernation. It is a hot config key rather than an API
            # call, and the only cost of the two reads disagreeing is one
            # launch declining automatic hibernation during the instant an
            # admin flips the flag.
            if _hib_requested is False or (
                _hib_requested is None and not auto_enable_is_on()
            ):
                _hib_supported, _hib_mem_mib, _hib_hypervisor = None, None, None
            else:
                _hib_supported, _hib_mem_mib, _hib_hypervisor = (
                    instance_hibernation_facts(instance_type, _hib_base_os)
                )
            _hibernation = resolve_hibernation(
                requested=_hib_requested,
                instance_type=instance_type,
                base_os=_hib_base_os,
                hibernation_supported=_hib_supported,
                mem_mib=_hib_mem_mib,
                hypervisor=_hib_hypervisor,
            )
            if _hib_requested is True and _hibernation.enabled is False:
                # The user asked for hibernation and it cannot be delivered.
                # DCV_FORCE_INSTANCE_HIBERNATE_SUPPORT turns the same condition
                # into an admin-policy message, which is the more useful one on
                # a cluster where every instance type has to support it.
                # _session_uuid, not args["session_name"]: every other error
                # branch in this handler uses it, and it keeps the raw form
                # value out of the error and log path.
                #
                # Reaching here with a capacity group means NO candidate could
                # hibernate (a mixed group was already narrowed to the capable
                # ones above), so the fix is a different group or a different
                # group membership -- not "pick another instance type", which
                # the user cannot do on a group-only stack.
                _hib_group_note = (
                    f" No instance type in capacity group "
                    f"'{_capacity_group_resolved['group_name']}' supports "
                    f"hibernation on this software stack."
                    if _capacity_group_resolved
                    else ""
                )
                if config.Config.DCV_FORCE_INSTANCE_HIBERNATE_SUPPORT is True:
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_uuid,
                        session_owner=_user,
                        helper=f"Your administrator limited virtual desktops to "
                        f"instances that support hibernation. "
                        f"{_hibernation.reason}{_hib_group_note}",
                    ).as_flask()
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"{_hibernation.reason}{_hib_group_note}",
                ).as_flask()
            args["hibernate"] = _hibernation.enabled
            if _hibernation.reason:
                logger.info(
                    f"Hibernation for {_session_uuid}: enabled="
                    f"{_hibernation.enabled} source={_hibernation.source} "
                    f"({_hibernation.reason})"
                )

            # Stack minimum (cluster minimum when the stack is 0) and the AMI
            # root snapshot are both floors. A hibernating desktop adds its full
            # RAM size on top, for the image EC2 writes to this volume.
            #
            # With a capacity group the volume has to hold the RAM image of the
            # LARGEST-RAM candidate that could hibernate, not priority 1's: it
            # is baked before the walk chooses, EC2 reserves the space at
            # launch, and a group ordered small-to-large would otherwise
            # under-size every candidate below the first. Over-sizing costs
            # EBS; under-sizing loses the session the feature exists to save.
            _sizing_ram_gib = _hibernation.ram_gib
            if (
                _capacity_group_resolved
                and _hibernation.requires_root_volume_headroom
            ):
                _group_ram_gib = _as_int(
                    value=_capacity_group_resolved.get("hibernation_ram_gib")
                )
                if _group_ram_gib > _sizing_ram_gib:
                    logger.info(
                        f"Root volume sized for "
                        f"{_capacity_group_resolved.get('hibernation_ram_type')} "
                        f"({_group_ram_gib} GiB RAM), the largest-RAM "
                        f"hibernating candidate in capacity group "
                        f"'{_capacity_group_resolved['group_name']}', rather "
                        f"than priority 1 {instance_type} "
                        f"({_hibernation.ram_gib} GiB)"
                    )
                    _sizing_ram_gib = _group_ram_gib
            _min_root_size = effective_min_size(
                base_os=_software_stack_info.get("ami_base_os"),
                stack_min=_software_stack_info.get("ami_root_disk_size"),
                ami_min=_ami_min_root_size,
                params=_get_soca_parameters,
                hibernation_ram_gib=_sizing_ram_gib,
            )
            if _min_root_size.get("success") is not True:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"disk_size error: {_min_root_size.message} ",
                ).as_flask()

            # The raise below is not the last word on the size: this stack's
            # own max_root_size is enforced further down by
            # SoftwareStacksHelper.validate(), which refuses any root size
            # above it. So raising the size to hold a RAM image turned an
            # automatic hibernation the user never asked for into a REFUSED
            # desktop, reported as "Root size N is not allowed for this stack"
            # -- a limit they did not set, for a feature they did not request.
            # That contradicts the invariant the raise exists to keep.
            #
            # The cap wins and the hibernation is dropped: an admin's
            # max_root_size is a hard limit, an automatic hibernation is a
            # convenience. An EXPLICIT request is deliberately left alone. It
            # still raises and still fails, which is right -- a user who ticked
            # the box needs to be told this stack cannot hold the image, not
            # handed a desktop that silently will not hibernate.
            _capped = drop_automatic_for_stack_cap(
                decision=_hibernation,
                min_root_size_gib=_min_root_size.get("message"),
                stack_max_root_gib=_get_software_stack.max_root_size(),
            )
            if _capped is not None:
                logger.warning(
                    f"Hibernation for {_session_uuid}: {_capped.reason}. The "
                    f"desktop launches without hibernation rather than being "
                    f"refused for a feature the user did not request."
                )
                _hibernation = _capped
                args["hibernate"] = False
                # The per-candidate flags have to follow, or CapacityExecutor
                # would still pass Hibernate=true for a candidate whose volume
                # was just recomputed WITHOUT the RAM headroom -- a launch that
                # either fails outright or quietly shuts down instead of
                # hibernating.
                if _capacity_group_resolved:
                    for _c in _capacity_group_resolved["candidates"]:
                        _c["hibernate"] = False
                        _c["ram_gib"] = 0
                    _capacity_group_resolved["hibernation_ram_gib"] = 0
                    _capacity_group_resolved["hibernation_ram_type"] = None
                _sizing_ram_gib = 0
                # Recomputed without the reservation, so the launch proceeds
                # with the size it would have used had hibernation never been
                # considered -- rather than a size raised for an image this
                # desktop is no longer going to write.
                _min_root_size = effective_min_size(
                    base_os=_software_stack_info.get("ami_base_os"),
                    stack_min=_software_stack_info.get("ami_root_disk_size"),
                    ami_min=_ami_min_root_size,
                    params=_get_soca_parameters,
                    hibernation_ram_gib=0,
                )
                if _min_root_size.get("success") is not True:
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_uuid,
                        session_owner=_user,
                        helper=f"disk_size error: {_min_root_size.message} ",
                    ).as_flask()

            _resolve_root_volume = resolve_vdi_root_volume(
                base_os=_software_stack_info.get("ami_base_os"),
                requested_size=args["disk_size"],
                params=_get_soca_parameters,
                min_size=_min_root_size.get("message"),
                min_size_reason=(
                    f"because hibernation reserves {_sizing_ram_gib} GiB for "
                    f"the RAM image. Turn hibernation off for a smaller volume."
                    if _hibernation.requires_root_volume_headroom
                    else None
                ),
                # An AUTOMATIC hibernation must not fail a launch: the user did
                # not ask for it, and the form always submits its pre-filled
                # size, so rejecting a size below the raised minimum would fail
                # every WebUI launch. The size is raised instead. An EXPLICIT
                # request keeps the rejection -- a user who ticked the box and
                # chose the size needs to be told the two disagree.
                raise_requested_to_min=(
                    _hibernation.source == "automatic"
                    and _hibernation.requires_root_volume_headroom
                ),
            )
            if _resolve_root_volume.get("success") is True:
                _root_volume = _resolve_root_volume.get("message")
                args["disk_size"] = _root_volume.size
            else:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=f"disk_size error: {_resolve_root_volume.message} ",
                ).as_flask()

            if not args["nested_virtualization"]:
                args["nested_virtualization"] = False
            else:
                _check_nested_virt = SocaCastEngine(
                    args["nested_virtualization"]
                ).cast_as(expected_type=bool)
                if _check_nested_virt.get("success"):
                    args["nested_virtualization"] = _check_nested_virt.get("message")
                else:
                    args["nested_virtualization"] = False

            if args["nested_virtualization"] is True:
                _nv_flag = SocaConfig(
                    key="/configuration/FeatureFlags/VirtualDesktops/EnableNestedVirtualization"
                ).get_value(return_as=bool)
                if not (
                    _nv_flag.get("success") is True and _nv_flag.get("message") is True
                ):
                    logger.warning(
                        "nested_virtualization requested but EnableNestedVirtualization feature flag is disabled, ignoring"
                    )
                    args["nested_virtualization"] = False

            if not args["subnet_id"]:
                logger.info("No subnet_id specified, default to 'auto'")
                args["subnet_id"] = "auto"

            # Note: if subnet_id is set to `auto`, SOCA will cycle trough the list until capacity is available
            _selected_subnet = None
            # Set when the reservation was refused for a reason no other subnet
            # can satisfy either, so the walk stops and reports that instead.
            _odcr_terminal = None
            _soca_private_subnets = (
                SocaCastEngine(
                    _get_soca_parameters.get("/configuration/PrivateSubnets")
                )
                .cast_as(expected_type=list)
                .get("message")
            )

            _stack_profile = VirtualDesktopProfiles.query.filter(
                VirtualDesktopProfiles.id
                == _software_stack_info.get("virtual_desktop_profile_id"),
                VirtualDesktopProfiles.is_active == True,
            ).first()
            if not _stack_profile:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper="Unable to retrieve the profile for this software stack",
                ).as_flask()

            _profile_subnets = [
                _subnet.strip()
                for _subnet in (_stack_profile.allowed_subnet_ids or "").split(",")
                if _subnet.strip()
            ]

            # The probe walk and the placement list may only use subnets the
            # stack profile allows.
            if args["subnet_id"] == "auto":
                _soca_private_subnets = [
                    _subnet
                    for _subnet in _soca_private_subnets
                    if _subnet in _profile_subnets
                ]
                if not _soca_private_subnets:
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_display_name,
                        session_owner=_user,
                        helper="No subnet allowed for this software stack is available on this cluster",
                    ).as_flask()
                _authorized_subnet = _soca_private_subnets[0]
            else:
                _authorized_subnet = args["subnet_id"]

            # VDI pool: a configured + enabled pool GRANTS its instance type for
            # this stack even when that type is outside the profile's traditional
            # allowed_instance_types -- the admin who provisioned the pool IS the
            # authorization (an admin went to the trouble of creating it, so its
            # ready/warm members are claimable). Collect the stack's enabled pool
            # types and pass them as an allow-list extension to validate().
            _pool_granted_instance_types = []
            try:
                from helpers import vdi_pool_store

                _pool_cfg_resp = vdi_pool_store.get_pool_config(
                    stack_id=_software_stack_id.message
                )
                _pool_cfg = _pool_cfg_resp.get("message") or {}
                if _pool_cfg_resp.get("success") and _pool_cfg.get("enabled"):
                    _pool_granted_instance_types = [
                        (e.get("instance_type") or "").strip()
                        for e in _pool_cfg.get("entries", [])
                        if e.get("enabled", True)
                        and (e.get("instance_type") or "").strip()
                    ]
            except Exception as _pool_lookup_err:
                logger.warning(
                    f"VDI pool allow-list lookup failed (continuing with stack "
                    f"allow-list only): {_pool_lookup_err}"
                )

            # A bound capacity group grants its own rungs the same way.
            try:
                import utils.capacity_group_service as _cg_grants

                _granted = _cg_grants.granted_instance_types(
                    software_stack_id=_software_stack_id.message
                )
                if _granted.get("success"):
                    _pool_granted_instance_types = list(
                        set(_pool_granted_instance_types)
                        | set(_granted.get("message") or set())
                    )
            except Exception as _cg_lookup_err:
                logger.warning(
                    f"Capacity group allow-list lookup failed (continuing with "
                    f"stack allow-list only): {_cg_lookup_err}"
                )

            # Authorization runs before any capacity probe or dry-run, so a
            # refused request never reserves EC2 capacity.
            _get_software_stack_permissions = _get_software_stack.validate(
                instance_type=instance_type,
                root_size=args["disk_size"],
                subnet_id=_authorized_subnet,
                session_owner=_user,
                project=args.get("project"),
                extra_allowed_instance_types=_pool_granted_instance_types,
            )
            if _get_software_stack_permissions.get("success") is False:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=_get_software_stack_permissions.get("message"),
                ).as_flask()

            _async_raw = (
                SocaConfig(key="/configuration/FeatureFlags/AsyncPlacement")
                .get_value(default="false", allow_unknown_key=True)
                .get("message", "false")
            )
            _async_cast = SocaCastEngine(_async_raw).cast_as(expected_type=bool)
            _async_on = (
                _async_cast.get("message")
                if _async_cast.get("success") is True
                else False
            )

            if _async_on or (
                SocaConfig(key="/configuration/FeatureFlags/EnableCapacityReservation")
                .get_value(return_as=bool)
                .get("message")
                is False
            ):
                if _async_on:
                    logger.info(
                        "AsyncPlacement enabled - skipping synchronous ODCR probe; "
                        "DcvPlacement Lambda probes subnets and reserves capacity"
                    )
                else:
                    logger.info(
                        "/configuration/FeatureFlags/EnableCapacityReservation flag is set to False, SOCA will NOT verify capacity availability"
                    )

                if args["subnet_id"] == "auto":
                    if args["capacity_reservation_id"]:
                        # A capacity reservation is AZ-locked. Rather than force
                        # the user to also pick the matching subnet, derive it
                        # from the reservation's AZ automatically.
                        _cr_info = get_reservation_info_soca_capacity_reservation(
                            capacity_reservation_id=args["capacity_reservation_id"]
                        )
                        _cr_az = (
                            _cr_info.availability_zone
                            if getattr(_cr_info, "reservation_exist", False)
                            else None
                        )
                        if not _cr_az:
                            return SocaError.GENERIC_ERROR(
                                helper=f"Unable to resolve the Availability Zone for capacity reservation {args['capacity_reservation_id']}. Verify it exists and is active."
                            ).as_flask()
                        _ds_resolve = describe_subnets(subnet_ids=_soca_private_subnets)
                        if _ds_resolve.get("success") is not True:
                            return SocaError.AWS_API_ERROR(
                                service_name="ec2",
                                helper=(
                                    f"Unable to describe subnets to resolve AZ "
                                    f"for capacity reservation: "
                                    f"{_ds_resolve.get('message')}"
                                ),
                            ).as_flask()
                        _subnets_in_az = [
                            _s.get("SubnetId")
                            for _s in _ds_resolve.get("message", {}).get("Subnets", [])
                            if _s.get("AvailabilityZone") == _cr_az
                        ]
                        if not _subnets_in_az:
                            return SocaError.GENERIC_ERROR(
                                helper=f"No private subnet is available in the capacity reservation's Availability Zone ({_cr_az}). Add a private subnet in {_cr_az} or choose a different reservation."
                            ).as_flask()
                        _selected_subnet = random.choice(_subnets_in_az)
                        logger.info(
                            f"subnet_id 'auto' with capacity_reservation_id {args['capacity_reservation_id']}: auto-resolved subnet {_selected_subnet} from reservation AZ {_cr_az}"
                        )
                    else:
                        logger.info(
                            f"subnet_id is 'auto' and capacity reservation check is not enabled, EDH will pick a random subnet from {_soca_private_subnets}"
                        )
                        _selected_subnet = random.choice(_soca_private_subnets)
                else:
                    _selected_subnet = args["subnet_id"]

                logger.info(f"Selected Subnet: {_selected_subnet}")

            else:
                if args["capacity_reservation_id"]:
                    logger.info(
                        f"capacity_reservation_id flag is set with value {args['capacity_reservation_id']=}, skipping ODCR request check"
                    )
                    if args["subnet_id"] == "auto":
                        return SocaError.GENERIC_ERROR(
                            helper="You must specify a subnet_id and not use 'auto' when selecting a capacity reservation id."
                        ).as_flask()
                    else:
                        _selected_subnet = args["subnet_id"]
                elif not tenancy_supports_capacity_reservation(
                    tenancy=args.get("tenancy")
                ):
                    # A software stack pinned to Dedicated Host tenancy cannot
                    # be probed: CreateCapacityReservation accepts only
                    # "default" and "dedicated", so odcr_helper refuses every
                    # subnet, _selected_subnet stays None, and the launch is
                    # rejected with a capacity-shortage message. A Dedicated
                    # Host is reserved capacity already, which is the whole
                    # point of reserving one, so there is nothing to probe for.
                    # Pick the subnet the way the probe-disabled path does.
                    logger.info(
                        "Tenancy is %r, skipping the capacity probe: "
                        "CreateCapacityReservation does not accept it and a "
                        "Dedicated Host is reserved capacity already",
                        args.get("tenancy"),
                    )
                    if args["subnet_id"] == "auto":
                        _selected_subnet = random.choice(_soca_private_subnets)
                    else:
                        _selected_subnet = args["subnet_id"]
                else:
                    logger.info(
                        "/configuration/FeatureFlags/EnableCapacityReservation flag is set to True, SOCA will verify capacity availability"
                    )
                    if args["subnet_id"] != "auto":
                        logger.info(
                            f"Specific subnet_id has been specified {args.get('subnet_id')}, checking if capacity is available"
                        )
                        _selected_subnet = args.get("subnet_id")
                        logger.info(
                            f"Probing capacity availability for {args.get('instance_type')}, instance_count=1, subnet_ids={_selected_subnet}, {_ami_id}"
                        )
                        _request_on_demand_capacity_reservation = (
                            create_capacity_reservation(
                                probe_capacity_only=True,
                                desired_capacity=1,
                                capacity_reservation_name=_stack_name,
                                instance_type=args.get("instance_type"),
                                subnet_id=_selected_subnet,
                                instance_ami=_ami_id,
                                instance_platform=_instance_platform,
                                tenancy=args.get("tenancy"),
                            )
                        )
                        if (
                            _request_on_demand_capacity_reservation.get("success")
                            is True
                        ):
                            logger.info(
                                f"ODCR succeeded, capacity is available in subnet_id {_selected_subnet}: {_request_on_demand_capacity_reservation.get('message')}"
                            )

                        else:
                            logger.error(
                                f"Unable to create capacity reservation due to {_request_on_demand_capacity_reservation.message}"
                            )
                            # Same split as the auto-subnet walk below: a 400
                            # is our request being wrong, so telling the user
                            # to try again later or pick another subnet sends
                            # them after capacity that was never the problem.
                            if (
                                _request_on_demand_capacity_reservation.status_code
                                == 400
                            ):
                                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                                    session_number=_session_uuid,
                                    session_owner=_user,
                                    helper=str(
                                        _request_on_demand_capacity_reservation.message
                                    ),
                                ).as_flask()
                            return SocaError.GENERIC_ERROR(
                                helper=f"Unable to provision the Virtual Desktop because the available AWS capacity in the selected subnet is insufficient. Try again later or choose a different subnet / instance type."
                            ).as_flask()

                    else:
                        logger.info(
                            "subnet_id is 'auto'. EDH will try pick a random subnet and cycle through others subnet id until capacity is available"
                        )
                        random.shuffle(_soca_private_subnets)
                        for _subnet_id in _soca_private_subnets:
                            logger.info(
                                f"Requesting ODCR for {args.get('instance_type')}, instance_count=1, capacity_reservation_name={_stack_name}, subnet_id={[_subnet_id]}, {_ami_id}"
                            )
                            _request_on_demand_capacity_reservation = (
                                create_capacity_reservation(
                                    probe_capacity_only=True,
                                    desired_capacity=1,
                                    instance_type=args.get("instance_type"),
                                    capacity_reservation_name=_stack_name,
                                    subnet_id=_subnet_id,
                                    instance_ami=_ami_id,
                                    instance_platform=_instance_platform,
                                    tenancy=args.get("tenancy"),
                                )
                            )
                            if (
                                _request_on_demand_capacity_reservation.get("success")
                                is True
                            ):
                                _selected_subnet = _subnet_id
                                logger.info(
                                    f"ODCR succeeded, capacity is available in subnet_id {_selected_subnet}: {_request_on_demand_capacity_reservation.get("message")}"
                                )
                                break
                            elif (
                                _request_on_demand_capacity_reservation.status_code
                                == 400
                            ):
                                # Our request is wrong, so every remaining
                                # subnet refuses it for the same reason. Stop
                                # and report the cause rather than reaching the
                                # no-capacity message below.
                                _odcr_terminal = (
                                    _request_on_demand_capacity_reservation
                                )
                                logger.error(
                                    f"Capacity reservation refused for a reason "
                                    f"retrying cannot fix, abandoning the subnet "
                                    f"walk: {_odcr_terminal.message}"
                                )
                                break
                            else:
                                logger.warning(
                                    f"Unable to create capacity reservation due to {_request_on_demand_capacity_reservation.message}, trying the next subnet in list"
                                )

            if _selected_subnet is None and _odcr_terminal is not None:
                # Not a shortage: report what EC2 actually refused.
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_uuid,
                    session_owner=_user,
                    helper=str(_odcr_terminal.message),
                ).as_flask()

            if _selected_subnet is None:
                # Name the instance type and the tenancy. The old message said
                # only "Unable to find available capacity in all subnets
                # provided [<subnet ids>]", which told the user neither what was
                # refused nor why, and handed them subnet ids they can do
                # nothing with. The subnets stay in the log for an admin.
                #
                # Tenancy is the part worth calling out: dedicated capacity is
                # a far smaller pool than shared, so the same instance type can
                # be freely available on default tenancy and refused on
                # dedicated. Without that, a user reads this as "EC2 is full".
                _tried = args.get("instance_type")
                _tenancy_used = (args.get("tenancy") or "default").lower()
                _az_count = len(_soca_private_subnets)
                logger.error(
                    f"No capacity for {_tried} (tenancy={_tenancy_used}) in any "
                    f"of the subnets tried: {_soca_private_subnets}"
                )
                if _tenancy_used in ("dedicated", "host"):
                    _helper = _(
                        "No %(tenancy)s-tenancy capacity for %(instance_type)s in "
                        "any of the %(count)s availability zones tried. Dedicated "
                        "capacity is a much smaller pool than shared tenancy, so "
                        "this instance type may be available on other software "
                        "stacks while being refused here. Try a different instance "
                        "type or size, retry later, or ask an administrator whether "
                        "this software stack needs dedicated tenancy."
                    ) % {
                        "tenancy": _tenancy_used,
                        "instance_type": _tried,
                        "count": _az_count,
                    }
                else:
                    _helper = _(
                        "No capacity for %(instance_type)s in any of the "
                        "%(count)s availability zones tried. Try a different "
                        "instance type or size, or retry later."
                    ) % {"instance_type": _tried, "count": _az_count}
                return SocaError.GENERIC_ERROR(helper=_helper).as_flask()

            # Do this check at the end once we know the subnet to pick
            if args["capacity_reservation_id"]:
                logger.info(
                    f"Received capacity_reservation_id {args['capacity_reservation_id']} for this request, validating it .. "
                )

                _capacity_reservation = get_reservation_info_soca_capacity_reservation(
                    capacity_reservation_id=args["capacity_reservation_id"]
                )
                logger.info(f"{_capacity_reservation=}")

                _validate_odcr = validate_existing_capacity_reservation(
                    capacity_reservation=_capacity_reservation,
                    instance_type=instance_type,
                    subnet_id=_selected_subnet,
                    desired_capacity=1,
                    instance_ami=_ami_id,
                )
                if _validate_odcr.get("success") is False:
                    logger.error(
                        f"Capacity reservation {args['capacity_reservation_id']} "
                        f"refused this launch: {_validate_odcr.message}"
                    )
                    return SocaError.GENERIC_ERROR(
                        helper=_capacity_reservation_refusal(
                            capacity_reservation=_capacity_reservation,
                            requested_instance_type=instance_type,
                        )
                    ).as_flask()
                logger.info("Capacity reservation is valid, proceeding")

            # Re-checked on the subnet the walk actually selected.
            _get_software_stack_permissions = _get_software_stack.validate(
                instance_type=instance_type,
                root_size=args["disk_size"],
                subnet_id=_selected_subnet,
                session_owner=_user,
                project=args.get("project"),
                extra_allowed_instance_types=_pool_granted_instance_types,
            )

            if _get_software_stack_permissions.get("success") is False:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=_get_software_stack_permissions.get("message"),
                ).as_flask()

            # Validate if user does not have hit maximum number of desktop
            _os_family = _software_stack_info.get("os_family")
            if (
                remote_desktop_common.max_concurrent_desktop_limit_reached(
                    os_family=_os_family, session_owner=_user
                )
                is True
            ):
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=f"Max number of Linux or Windows session already reached for this user (Linux: Max {config.Config.DCV_LINUX_SESSION_COUNT}, Windows: max {config.Config.DCV_WINDOWS_SESSION_COUNT})",
                ).as_flask()

            # The count above cannot see the launches already past it, so hold a
            # slot for this one before any EC2 call and free it when the request
            # ends, whichever way it ends.
            _slot = reserve_launch_slot(
                owner=_user,
                resource=f"vdi:{_os_family}",
                limit=(
                    config.Config.DCV_LINUX_SESSION_COUNT
                    if _os_family == "linux"
                    else config.Config.DCV_WINDOWS_SESSION_COUNT
                ),
                session_uuid=_session_uuid,
                count_active=lambda: VirtualDesktopSessions.query.filter(
                    VirtualDesktopSessions.is_active == True,
                    VirtualDesktopSessions.os_family == _os_family,
                    VirtualDesktopSessions.session_owner == _user,
                ).count(),
            )
            if _slot.get("success") is False:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=_slot.get("message"),
                ).as_flask()

            @after_this_request
            def _release_launch_slot(response):
                release_launch_slot(session_uuid=_session_uuid)
                return response

            # Configure Session Type
            if args["session_type"] == "default":
                logger.info("Detected default session type, setting up automatically)")
                if _software_stack_info.get("os_family") == "windows":
                    _session_type = "console"
                elif (
                    _software_stack_info.get("ami_base_os")
                    in WAYLAND_BASE_OS
                ):
                    # Wayland serves virtual sessions only, GPU included
                    _session_type = "virtual"
                else:
                    # Ubuntu does not work well with virtual session, default to console
                    # GPU instance also use console session by default
                    # Also edit cluster_node_bootstrap/templates/linux/dcv/dcv_server.sh.j2 if you modify this list
                    if _software_stack_info.get("ami_base_os") in [
                        "ubuntu2204",
                        "ubuntu2404",
                    ]:
                        _session_type = "console"
                    elif args["instance_type"].startswith("p") or args[
                        "instance_type"
                    ].startswith("g"):
                        # GPU use console by default
                        _session_type = "console"
                    else:
                        _session_type = "virtual"
            else:
                _session_type = args["session_type"]

            logger.info(f"Detected session type: {_session_type}")
            if (
                _session_type == "virtual"
                and _software_stack_info.get("os_family") == "windows"
            ):
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=f"Windows only support console or default session type, detected {args['session_type']}",
                    status_code=400,
                ).as_flask()

            if (
                _session_type == "console"
                and _software_stack_info.get("ami_base_os") in WAYLAND_BASE_OS
            ):
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=f"{_software_stack_info.get('ami_base_os')} runs Wayland, where Amazon DCV supports virtual sessions only. Use virtual or default, detected {args['session_type']}",
                    status_code=400,
                ).as_flask()

            # Add SOCA job specific variables
            # job/xxx -> Job Specific (JobId, InstanceType, JobProject ...)
            # configuration/xxx -> SOCA environment specific (ClusterName, Base OS, Region ...)
            # system/xxx -> system related information (e.g: packages to install, DCV version, EFA version ...)

            # Create bootstrap UUID for this job
            _bootstrap_uuid = str(uuid.uuid4())

            # Add custom bootstrap path specific to current job id
            soca_parameters["/job/BootstrapPath"] = (
                f"/apps/edh/{soca_parameters.get('/configuration/ClusterId')}/shared/logs/bootstrap/dcv_node/{_user}/{_session_uuid}/{_bootstrap_uuid}"
            )

            _bootstrap_s3_location_folder = f"{soca_parameters.get('/configuration/ClusterId')}/config/do_not_delete/bootstrap/dcv_node/{_bootstrap_uuid}/{_session_uuid}"

            soca_parameters["/job/BootstrapScriptsS3Location"] = (
                f"s3://{soca_parameters.get('/configuration/S3Bucket')}/{_bootstrap_s3_location_folder}/"
            )

            # add custom dcv parameter
            soca_parameters["/job/NodeType"] = "dcv_node"
            # This launch's own hibernation decision, for the bootstrap. Read
            # by install_required_packages.sh.j2 to decide whether to size the
            # hibinit-agent swapfile to RAM. It must track args["hibernate"]
            # exactly, because that same value drives the RAM-equal root volume
            # reservation: sizing the swap without the reservation overruns the
            # root filesystem, and reserving without sizing wastes it.
            soca_parameters["/job/HibernationEnabled"] = bool(args.get("hibernate"))
            soca_parameters["/dcv/SessionOwner"] = _user
            soca_parameters["/dcv/JobProject"] = args.get("project")
            soca_parameters["/dcv/SessionType"] = _session_type
            # Both Windows and Linux now use a unique UUID per session. On
            # Windows, the auto-created console session is renamed to this
            # UUID at boot via the `name` registry key under
            # session-management/automatic-console-session -- see
            # templates/windows/dcv/dcv_session_setup.ps.j2. Without this
            # rename, multiple Windows VDIs in the same cluster would all
            # register a session named "console" and collide at the broker
            # (and in the S3 screenshot prefix).
            soca_parameters["/dcv/SessionId"] = _session_uuid

            soca_parameters["/dcv/SessionName"] = _session_short_id
            # DCV Auth Token Verifier -- broker validates tokens in high-scale mode.
            # Port 8445 is the broker's agent connector (broker.properties:
            # agent-to-broker-connector-https-port). The DCV server posts to
            # /agent/validate-authentication-token there. See
            # https://docs.aws.amazon.com/dcv/latest/sm-admin/configure-dcv-server.html
            _dcv_high_scale_check = (
                SocaConfig(key="/dcv/high_scale_enabled")
                .get_value()
                .get("message", "false")
            )
            if str(_dcv_high_scale_check).lower() == "true":
                _backend_nlb = (
                    SocaConfig(key="/dcv/backend_nlb_dns")
                    .get_value()
                    .get("message", "")
                )
                soca_parameters["/dcv/AuthTokenVerifier"] = (
                    f"https://{_backend_nlb}:8445/agent/validate-authentication-token"
                )
            else:
                soca_parameters["/dcv/AuthTokenVerifier"] = (
                    f"https://{SocaConfig(key='/configuration/ControllerPrivateDnsName').get_value().get('message')}:{config.Config.FLASK_PORT}/api/dcv/authenticator"
                )
            if _software_stack_info.get("os_family") == "windows":
                # Build a 9-char password with at least 3 digits, 3 uppercase,
                # 3 lowercase, then shuffle. Uses secrets + SystemRandom for
                # cryptographic randomness (not the default random module which
                # is seeded from time()).
                _pw_chars = (
                    [secrets.choice(string.digits) for _i in range(3)]
                    + [secrets.choice(string.ascii_uppercase) for _i in range(3)]
                    + [secrets.choice(string.ascii_lowercase) for _i in range(3)]
                )
                random.SystemRandom().shuffle(_pw_chars)
                _session_local_admin_password = "".join(_pw_chars)

                soca_parameters["/dcv/LocalAdminPassword"] = (
                    _session_local_admin_password
                )
                soca_parameters["/dcv/WindowsAutoLogon"] = (
                    "true" if config.Config.DCV_WINDOWS_AUTOLOGON is True else "false"
                )
            else:
                _session_local_admin_password = None

            soca_parameters["/job/BaseOS"] = _software_stack_info.get("ami_base_os")
            soca_parameters["/configuration/BaseOS"] = _software_stack_info.get(
                "ami_base_os"
            )  # legacy

            # DCV High-Scale: pass broker endpoint to VDI hosts for SM Agent
            _dcv_high_scale = (
                SocaConfig(key="/dcv/high_scale_enabled")
                .get_value()
                .get("message", "false")
            )
            if str(_dcv_high_scale).lower() == "true":
                soca_parameters["/configuration/DcvHighScale"] = "true"
                soca_parameters["/dcv/BrokerHost"] = (
                    SocaConfig(key="/dcv/backend_nlb_dns")
                    .get_value()
                    .get("message", "")
                )
                soca_parameters["/dcv/BrokerAgentPort"] = (
                    SocaConfig(key="/dcv/broker/agent_port")
                    .get_value()
                    .get("message", "47100")
                )

            # ----- DCV event-relay (SNS+Lambda push) per-session secret ---
            # Read by the bootstrap-rendered 00_session_env files and exported
            # into /etc/environment so the publish helper finds them. Both
            # are nullable in the bootstrap path -- if either is missing the
            # helper silently no-ops, leaving cold-session probe as the
            # safety net.
            #
            # Provenance is established at the AWS layer via the SQS
            # SenderId attribute (= role-id:i-XXXXXXXX) which the relay
            # Lambda extracts from the message and forwards to the
            # controller for cross-checking. No per-session HMAC, no IID
            # document, no Fernet ciphertext to manage. See
            # docs/DCVEventRelay.md for the full chain of trust.
            try:
                _events_queue_url_resp = SocaConfig(
                    key="/configuration/DcvSessionEventsQueueUrl"
                ).get_value(default="", allow_unknown_key=True)
                _events_queue_url = (
                    _events_queue_url_resp.message
                    if _events_queue_url_resp.success
                    else ""
                )
                if _events_queue_url:
                    soca_parameters["/dcv/SessionEventsQueueUrl"] = _events_queue_url
            except Exception as _err:
                logger.debug(
                    f"DCV event-relay: SocaConfig read failed (legacy "
                    f"cluster, expected): {_err}"
                )

            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(
                    "soca_parameters for DCV User Data: %s",
                    {
                        _k: ("***" if _k == "/dcv/LocalAdminPassword" else _v)
                        for _k, _v in soca_parameters.items()
                    },
                )

            # User Data is generated below, AFTER the BootstrapTemplateCache
            # render has populated /job/BootstrapScriptsS3Location and
            # /job/SessionEnvS3Location with their final (possibly cached)
            # values. Rendering it here would bake in the early per-session
            # defaults and the worker would s3 sync from a dir that only
            # contains 00_session_env.* (cache puts the big bootstrap
            # bodies elsewhere).

            # Create bootstrap setup invoked by user data
            # Create directory structure
            _mode = 0o755
            _bootstrap_path = pathlib.Path(soca_parameters.get("/job/BootstrapPath"))
            _bootstrap_path.mkdir(parents=True, exist_ok=True, mode=_mode)

            # If the structure does not exist, Path.mkdir will create all folder with 777 permissions.
            # This code will update all permissions back to 755
            for parent in reversed(_bootstrap_path.parents):
                if parent.exists():
                    os.chmod(parent, _mode)

            # Bootstrap Sequence: Generate templates and upload them to S3.
            #
            # Routed through the BootstrapTemplateCache when enabled
            # (default true) so the big bootstrap bodies are rendered
            # once per (stack-config, .j2 tree) and reused across
            # sessions of the same software stack. Per-session values
            # are surfaced via a separate small env file
            # (00_session_env.sh / .ps1) that the worker UserData stub
            # sources before running the cached big bootstrap.
            #
            # See docs/BootstrapTemplateCache.md.
            from utils.bootstrap_render import render_bootstrap_bundle

            if _software_stack_info.get("os_family") == "windows":
                _big_templates = [
                    "windows_virtual_desktop/02_setup.ps1",
                    "windows_virtual_desktop/03_setup_post_reboot.ps1",
                ]
                _session_env_template = "windows_virtual_desktop/00_session_env.ps1"
                _session_env_filename = "00_session_env.ps1"
            else:
                _big_templates = [
                    "templates/linux/system_packages/install_required_packages.sh",
                    "templates/linux/filesystems_automount.sh",
                    "compute_node/02_setup.sh",
                    "compute_node/03_setup_post_reboot.sh",
                    "compute_node/04_setup_user_customization.sh",
                ]
                _session_env_template = "templates/linux/00_session_env.sh"
                _session_env_filename = "00_session_env.sh"

            try:
                # Parse the per-request bypass flag. Anything resembling
                # "true"/"yes"/"1" triggers a per-session render that
                # skips the cache for this single create.
                _cache_bypass_raw = (
                    (args.get("bootstrap_cache_bypass") or "false").strip().lower()
                )
                _cache_bypass = _cache_bypass_raw in ("true", "yes", "1", "on")
                if _cache_bypass:
                    logger.warning(
                        "BootstrapTemplateCache BYPASSED for session=%s by request "
                        "(actor=%s) -- this create will render fresh and write to "
                        "per-session S3 prefix instead of the shared cache.",
                        _session_display_name,
                        _user,
                    )

                _render_result = render_bootstrap_bundle(
                    soca_parameters=soca_parameters,
                    bootstrap_root=(
                        f"/opt/edh/{os.environ.get('EDH_CLUSTER_ID')}/"
                        "cluster_node_bootstrap/"
                    ),
                    s3_client=utils_boto3.get_boto(service_name="s3").message,
                    bucket=soca_parameters.get("/configuration/S3Bucket"),
                    cluster_id=soca_parameters.get("/configuration/ClusterId"),
                    per_session_prefix=_bootstrap_s3_location_folder,
                    cache_prefix=(
                        f"{soca_parameters.get('/configuration/ClusterId')}/"
                        "bootstrap/cache"
                    ),
                    big_templates=_big_templates,
                    session_env_template=_session_env_template,
                    session_env_filename=_session_env_filename,
                    cache_bypass=_cache_bypass,
                )
            except Exception as exc:
                logger.exception(
                    "Bootstrap render failed for session=%s: %s",
                    _session_display_name,
                    exc,
                )
                return SocaResponse(
                    success=False,
                    message=_(
                        f"Unable to generate bootstrap templates because of {exc}"
                    ),
                ).as_flask()

            # Update soca_parameters so the user_data stub render below
            # picks up the new S3 locations. The user_data stub itself
            # stays per-session-rendered (it IS the per-session
            # UserData) but it now references both the per-session env
            # file and the (possibly cached) big bootstrap prefix.
            soca_parameters["/job/BootstrapScriptsS3Location"] = (
                _render_result.bootstrap_scripts_s3
            )
            soca_parameters["/job/SessionEnvS3Location"] = _render_result.session_env_s3
            logger.info(
                "Bootstrap render: cache_key=%s cache_hit=%s",
                _render_result.cache_key,
                _render_result.cache_hit,
            )

            # Now that soca_parameters has the final (possibly cached) S3
            # locations, render the per-session UserData stub. The stub
            # references both /job/BootstrapScriptsS3Location (the cached
            # big bootstrap bodies) and /job/SessionEnvS3Location (the
            # per-session env file) at template-render time -- which is
            # NOW, after the cache has run. Rendering this earlier would
            # bake in the early per-session defaults and miss the cache
            # bodies entirely.
            if _software_stack_info.get("os_family") == "windows":
                _user_data_template = "windows_virtual_desktop/01_user_data.ps1.j2"
            else:
                _user_data_template = "compute_node/01_user_data.sh.j2"

            _generate_user_data = SocaJinja2Generator(
                get_template=_user_data_template,
                template_dirs=[
                    f"/opt/edh/{os.environ.get('EDH_CLUSTER_ID')}/cluster_node_bootstrap/"
                ],
                variables=soca_parameters,
            ).to_stdout(autocast_values=True)

            if _generate_user_data.get("success") is False:
                return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                    session_number=_session_display_name,
                    session_owner=_user,
                    helper=f"Unable to generate UserData Jinja2 template because of {_generate_user_data.get('message')}",
                ).as_flask()
            else:
                user_data = clean_user_data(
                    data=_generate_user_data.get("message")
                ).message

            if _software_stack_info.get("ami_base_os") in [
                os.value for os in SocaWindowsBaseOS
            ]:
                # Windows OS, do not use gzip
                _encoded_user_data = base64.b64encode(user_data.encode("utf-8")).decode(
                    "utf-8"
                )
            else:
                # Linux distro, use gzip to save UserData size
                _encoded_user_data = base64.b64encode(
                    gzip.compress(user_data.encode("utf-8"))
                ).decode("utf-8")

            _spot_requested = False
            if (
                SocaCastEngine(args.get("spot"))
                .cast_as(expected_type=bool)
                .get("message")
                is True
            ):
                _spot_allowed = SocaConfig(
                    key="/configuration/FeatureFlags/VirtualDesktops/AllowSpot"
                ).get_value(return_as=bool)
                if (
                    _spot_allowed.get("success") is True
                    and _spot_allowed.get("message") is True
                ):
                    _spot_requested = True
                else:
                    logger.warning(
                        "Spot requested but FeatureFlags/VirtualDesktops/AllowSpot is not enabled; ignoring"
                    )

            # Which lifecycle the quota gate should test. A capacity group
            # carries a lifecycle per candidate, and spot entries always sit
            # below every on-demand entry (capacity_group_service enforces it),
            # so the FIRST thing attempted is on-demand whenever the group has
            # any on-demand entry. Spot draws on a separate vCPU quota, so
            # gating the wrong one either refuses a launch that would have
            # worked or admits one that cannot.
            _gate_lifecycle = "spot" if _spot_requested else "on-demand"
            if _capacity_group_resolved:
                _group_lifecycles = (
                    _capacity_group_resolved.get("lifecycles") or []
                )
                if _group_lifecycles:
                    _gate_lifecycle = (
                        "on-demand"
                        if "on-demand" in _group_lifecycles
                        else "spot"
                    )

            _ipv6_cast = SocaCastEngine(
                _get_soca_parameters.get(
                    "/configuration/FeatureFlags/Networking/EnableIPv6", False
                )
            ).cast_as(expected_type=bool)
            _enable_ipv6 = (
                _ipv6_cast.get("message")
                if _ipv6_cast.get("success") is True
                else False
            )

            launch_parameters = {
                "security_group_id": _get_soca_parameters.get(
                    "/configuration/VdiNodeSecurityGroup"
                ),
                "instance_profile": _get_soca_parameters.get(
                    "/configuration/VdiNodeInstanceProfileArn"
                ),
                "instance_type": instance_type,
                "subnet_id": _selected_subnet,
                "tenancy": args.get("tenancy"),
                "project": args.get("project"),
                "image_id": _ami_id,
                "session_name": _session_short_id,
                "session_uuid": _session_uuid,
                "base_os": _software_stack_info.get("ami_base_os"),
                **_root_volume.as_launch_parameters(),
                "volume_acceleration": _software_stack_info.get("volume_acceleration"),
                "cluster_id": _get_soca_parameters.get("/configuration/ClusterId"),
                "metadata_http_tokens": _get_soca_parameters.get(
                    "/configuration/MetadataHttpTokens"
                ),
                "hibernate": args["hibernate"],
                "user": _user,
                "Version": _get_soca_parameters.get("/configuration/Version"),
                "Region": _get_soca_parameters.get("/configuration/Region"),
                "DefaultMetricCollection": SocaCastEngine(
                    _get_soca_parameters.get("/configuration/DefaultMetricCollection")
                )
                .cast_as(expected_type=bool)
                .get("message"),
                "SolutionMetricsLambda": _get_soca_parameters.get(
                    "/configuration/SolutionMetricsLambda"
                ),
                "NestedVirtLauncherLambda": _get_soca_parameters.get(
                    "/configuration/NestedVirtLauncherLambda"
                ),
                "VdiNodeInstanceProfileArn": _get_soca_parameters.get(
                    "/configuration/VdiNodeInstanceProfileArn"
                ),
                "user_data": _encoded_user_data,
                "custom_tags": {},
                "capacity_reservation_id": args["capacity_reservation_id"],
                "nested_virtualization": args["nested_virtualization"],
                "enable_ipv6": _enable_ipv6,
                "spot": _spot_requested,
            }

            # What this launch was asked for, recorded so it can be launched
            # again. The session row carries most of it already, but not
            # disk_size, not subnet_id and not nested_virtualization, and
            # those three are unrecoverable once the instance is gone -- which
            # is exactly when somebody wants to repeat a desktop they liked.
            #
            # subnet_id is the user's own choice, "auto" included, rather than
            # the subnet the placement logic settled on: repeating the request
            # is the intent, not pinning the outcome.
            #
            # Deliberately absent: capacity_reservation_id, because a
            # reservation is consumed and scoped and must be chosen again, and
            # bootstrap_cache_bypass, which is a debugging flag. tenancy is
            # absent because the software stack is its only authority
            # (helpers.launch_tenancy), so it re-derives itself correctly.
            # indent=None keeps this compact: the value is a database column
            # read back by the launch-similar endpoint, not something a person
            # reads, and serialize_json indents by default.
            _launch_parameters_cast = SocaCastEngine(
                data={
                    "version": 1,
                    "instance_type": launch_parameters.get("instance_type"),
                    "software_stack_id": _software_stack_id.message,
                    "base_os": launch_parameters.get("base_os"),
                    "project": launch_parameters.get("project"),
                    "session_type": _session_type,
                    "disk_size": launch_parameters.get("disk_size"),
                    "subnet_id": args.get("subnet_id"),
                    # The REQUEST, not the outcome: args["hibernate"] has been
                    # reassigned to the resolved boolean by now, and recording
                    # that would turn an "auto" launch into a hard "true" that
                    # fails on relaunch when the stack can no longer hibernate.
                    "hibernate": _hib_requested,
                    "spot": _spot_requested,
                    "nested_virtualization": args.get("nested_virtualization"),
                }
            ).serialize_json(indent=None)

            # A failure here costs the launch-similar prefill and nothing else,
            # so it is recorded and the launch proceeds. The reader already
            # treats an absent value as "nothing was recorded".
            if _launch_parameters_cast.success:
                _session_launch_parameters = _launch_parameters_cast.message
            else:
                _session_launch_parameters = None
                logger.warning(
                    "Unable to record launch parameters for the launch-similar "
                    "prefill: %s",
                    _launch_parameters_cast.message,
                )

            # Get custom tags if specified
            logger.info("Checking if custom tags exist")
            _tags_allowed = SocaConfig(
                key="/configuration/FeatureFlags/VirtualDesktops/AllowCustomTags"
            ).get_value(return_as=bool)
            if _tags_allowed.get("success") is True:
                if _tags_allowed.get("message") is True:
                    _get_tags = SocaConfig(key="/configuration/CustomTags/").get_value(
                        allow_unknown_key=True
                    )
                    if _get_tags.get("success") is True:
                        _tag_dict = SocaCastEngine(
                            data=_get_tags.get("message")
                        ).autocast(preserve_key_name=True)
                        if _tag_dict.get("success") is True:
                            logger.info(f"Adding new tags: {_tag_dict.get('message')}")
                            launch_parameters["custom_tags"] = _tag_dict.get("message")
                        else:
                            logger.error(
                                f"Unable to autocast custom tags {_tag_dict=} "
                            )
                    else:
                        logger.warning(
                            "/configuration/CustomTags/ does not exist in this environment, ignoring ..."
                        )
                else:
                    logger.warning(
                        f"Unable to determine if tags are allowed because of: {_tags_allowed=} "
                    )

            else:
                logger.warning(
                    "Custom tags are not allowed. AllowCustomTagsVDI is set to false"
                )

            logger.debug(f"Launch parameters for DCV: {launch_parameters}")

            # NOTE: the vCPU quota gate is NOT here. It used to sit at this point,
            # above the async-placement branch, which made an exhausted quota refuse
            # the request before the VDI pool claim below was ever attempted -- even
            # though a pool claim reuses a running member and launches nothing. See
            # refuse_if_quota_exhausted() for why placement is load-bearing. The gate
            # now runs on each of the two paths that actually create capacity:
            # cold async placement, and the synchronous dry-run/CreateStack path.

            # --- Async placement (skips dry-run + ODCR + CreateStack) ---
            _async_flag = SocaConfig(
                key="/configuration/FeatureFlags/AsyncPlacement"
            ).get_value(default="false", allow_unknown_key=True)
            if _async_flag.success and _async_flag.message.lower() == "true":
                launch_parameters["async_placement"] = True
                launch_template = dcv_cloudformation_builder.main(**launch_parameters)
                if launch_template.get("success") is not True:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Template build failed: {launch_template.get('message')}"
                    ).as_flask()
                _cfn_stack_name = re.sub(r"[^a-zA-Z0-9\-]", "", _stack_name)
                _cfn_stack_tags = [
                    {
                        "Key": "edh:JobName",
                        "Value": str(launch_parameters["session_name"]),
                    },
                    {"Key": "edh:JobOwner", "Value": _user},
                    {
                        "Key": "edh:ClusterId",
                        "Value": str(launch_parameters["cluster_id"]),
                    },
                    {"Key": "edh:JobProject", "Value": args.get("project")},
                    {"Key": "edh:NodeType", "Value": "dcv_node"},
                    {
                        "Key": "edh:BaseOS",
                        "Value": _software_stack_info.get("ami_base_os"),
                    },
                    {"Key": "edh:SessionUuid", "Value": str(_session_uuid)},
                ]
                # VDI pool: try an idle HOT member before cold placement, and
                # with a capacity group try one for EVERY priority rather than
                # only the first. On a hit, write a placing row with the
                # claimed instance_id; the session_state_watcher registers the
                # broker session and promotes placing->running (no cold
                # launch). Miss -> continue.
                from helpers import vdi_pool_allocator

                # Pool members are provisioned console (vdi_pool_render sets
                # SessionType=console). Default resolution can pick "virtual"
                # (non-GPU AL2023), which a console member can't serve -- force
                # the claim to the member's actual type.
                _pool_session_type = "console"

                # Which shapes the pool may be asked for, in priority order.
                # SPOT priorities are excluded: try_claim_hot / try_claim_warm
                # take no lifecycle and the ledger holds on-demand members, so
                # a spot priority can never be served from the pool. Deduped,
                # because one shape can appear twice bought two ways and the
                # pool cannot tell those apart either.
                _pool_candidates = [args["instance_type"]]
                # The spot rungs the loop below drops. They are never gated,
                # because the gate tests one lifecycle and a group with any
                # on-demand rung gates on-demand, so an on-demand quota
                # verdict says nothing about them. Kept so the exhaustion
                # short-circuit can tell "nothing can run" from "nothing the
                # gate was asked about can run".
                _spot_only_candidates = []
                _cand_can_hibernate = {}
                _start_preference = "strict_order"
                if _capacity_group_resolved:
                    _start_preference = _capacity_group_resolved.get(
                        "start_preference"
                    ) or "strict_order"
                    _seen_pool = set()
                    _pool_candidates = []
                    for _c in _capacity_group_resolved["candidates"]:
                        _cand_can_hibernate[_c["instance_type"]] = bool(
                            _c.get("hibernate")
                        )
                        if _c.get("lifecycle") == "spot":
                            _spot_only_candidates.append(_c["instance_type"])
                            continue
                        if _c["instance_type"] in _seen_pool:
                            continue
                        _seen_pool.add(_c["instance_type"])
                        _pool_candidates.append(_c["instance_type"])
                    # No fallback to priority 1 here. An all-spot group leaves
                    # this list empty, and re-adding priority 1 would put a
                    # spot shape back in: the sweep would then claim an
                    # on-demand member for it and record the session as
                    # on-demand. An empty list skips the sweep, which is the
                    # right answer because the ledger holds on-demand members.
                    if not _pool_candidates:
                        logger.info(
                            f"Pool sweep skipped for {_session_uuid}: every "
                            f"candidate in the group is spot"
                        )

                # Wayland serves virtual sessions only, and every pool member
                # is a console member, so none can serve this stack.
                if _software_stack_info.get("ami_base_os") in WAYLAND_BASE_OS:
                    logger.info(
                        f"Pool sweep skipped for {_session_uuid}: "
                        f"{_software_stack_info.get('ami_base_os')} is Wayland "
                        f"and pool members are console"
                    )
                    _pool_candidates = []

                # The order the two pool tiers are attempted in.
                #
                #   ready_first   every hot claim, then every warm claim. A hot
                #                 member is instant and free, and the user said
                #                 these shapes are interchangeable.
                #   strict_order  hot then warm per priority, in order. Costs
                #                 about a minute (a warm promotion measured at
                #                 67s) to get the preferred shape.
                if _start_preference == "strict_order":
                    _pool_plan = [
                        (_tier, _t)
                        for _t in _pool_candidates
                        for _tier in ("hot", "warm")
                    ]
                else:
                    _pool_plan = [("hot", _t) for _t in _pool_candidates] + [
                        ("warm", _t) for _t in _pool_candidates
                    ]
                if Validators.is_list_length_greater_than(
                    value=_pool_candidates, number=1
                ):
                    logger.info(
                        f"Pool sweep for {_session_uuid} "
                        f"({_start_preference}): "
                        f"{[f'{_tier}:{_t}' for _tier, _t in _pool_plan]}"
                    )

                # The quota gate runs LAZILY, per candidate shape, and at most
                # once per shape. A hot claim reuses an already-running member
                # and needs no quota, so the gate must not run before the hot
                # attempts; a warm promotion starts a stopped instance and
                # charges vCPUs that were never charged, so it must not run
                # before the gate. In strict order those two interleave, which
                # is why the verdicts are memoized here instead of sitting
                # between two blocks. Per shape because the whole point of a
                # ladder is that a smaller candidate fits headroom a larger one
                # exceeded. See refuse_if_quota_exhausted().
                _quota_refusal_by_type = {}
                _pool_claim = None
                _warm_claim = None
                _claimed_type = args["instance_type"]

                for _tier, _cand in _pool_plan:
                    if _tier == "hot":
                        _pool_claim = vdi_pool_allocator.try_claim_hot(
                            stack_id=_software_stack_id.message,
                            instance_type=_cand,
                            owner=_user,
                            base_os=_software_stack_info.get("ami_base_os"),
                            session_uuid=_session_uuid,
                            session_type=_pool_session_type,
                            session_name=_session_short_id,
                        )
                        if _pool_claim:
                            _claimed_type = _cand
                            break
                        continue
                    if _cand not in _quota_refusal_by_type:
                        _quota_refusal_by_type[_cand] = (
                            refuse_if_quota_exhausted(
                                instance_type=_cand,
                                lifecycle=_gate_lifecycle,
                                capacity_reservation_id=args.get(
                                    "capacity_reservation_id"
                                ),
                                session_uuid=_session_uuid,
                                session_owner=_user,
                            )
                        )
                    if _quota_refusal_by_type[_cand] is not None:
                        # This shape has no headroom. A smaller candidate below
                        # may still fit, and a hot claim further down reuses a
                        # running member and needs no quota at all.
                        continue
                    _warm_claim = vdi_pool_allocator.try_claim_warm(
                        stack_id=_software_stack_id.message,
                        instance_type=_cand,
                        owner=_user,
                        session_uuid=_session_uuid,
                        session_name=_session_short_id,
                    )
                    if _warm_claim:
                        _claimed_type = _cand
                        break

                # Nothing claimed and every shape the gate was asked about had
                # no headroom: warm and cold both create capacity, so nothing
                # below this point can run. One shape still having headroom
                # falls through instead, and the cold path gates itself -- as
                # does an un-gated spot rung, which has no verdict here at all.
                # The decision itself lives in refuse_on_exhausted_ladder so a
                # test can execute it rather than read this block's shape.
                _quota_refusals = list(_quota_refusal_by_type.values())
                _ladder_exhausted = refuse_on_exhausted_ladder(
                    gate_verdicts=_quota_refusals,
                    ungated_candidates=_spot_only_candidates,
                    already_served=bool(_pool_claim or _warm_claim),
                )
                if _ladder_exhausted.message:
                    return _quota_refusals[0]

                # A pool member was launched with whatever hibernation setting
                # the pool configured, and the claimed shape may not be the one
                # args["hibernate"] was resolved against. Never record support
                # the claimed shape does not have.
                _claimed_hibernate = bool(args["hibernate"]) and bool(
                    _cand_can_hibernate.get(_claimed_type, True)
                )
                if _claimed_type != args["instance_type"]:
                    logger.info(
                        f"Pool served {_claimed_type} for {_session_uuid} "
                        f"instead of priority 1 {args['instance_type']} "
                        f"({_start_preference})"
                    )

                # Placement-outcome history. A pool claim RETURNS below without
                # ever enqueueing placement, so the walk never runs and never
                # reports -- record it here or a group whose priority 1 is
                # pooled reads as though it never launches.
                if _capacity_group_resolved and (_pool_claim or _warm_claim):
                    try:
                        from helpers import placement_history as _ph

                        _ph.record_outcome(
                            domain=_ph.DOMAIN_VDI_CAPACITY_GROUP,
                            subject_id=_capacity_group_id,
                            session_uuid=str(_session_uuid),
                            outcome=(
                                _ph.OUTCOME_POOL_HOT
                                if _pool_claim
                                else _ph.OUTCOME_POOL_WARM
                            ),
                            placed_type=_claimed_type,
                            placed_lifecycle="on-demand",
                            rank=next(
                                (
                                    _i
                                    for _i, _c in enumerate(
                                        _capacity_group_resolved["candidates"],
                                        start=1,
                                    )
                                    if _c["instance_type"] == _claimed_type
                                ),
                                None,
                            ),
                            plan=_capacity_group_resolved["candidates"],
                            # No attempts: a pool claim asks the ledger, not
                            # EC2, so there is no per-AZ capacity probe to
                            # record. Conflating the two would read as
                            # capacity evidence that was never gathered.
                            attempts=[],
                            subject_ref=_software_stack_id.message,
                        )
                    except Exception as _stats_err:  # noqa: BLE001
                        logger.warning(
                            f"capacity group stats write failed for "
                            f"{_session_uuid}: {_stats_err}"
                        )

                if _pool_claim:
                    _pool_session = VirtualDesktopSessions(
                        is_active=True,
                        created_on=datetime.now(timezone.utc),
                        deactivated_on=None,
                        session_owner=_user,
                        session_uuid=_session_uuid,
                        session_project=args.get("project"),
                        session_id=soca_parameters["/dcv/SessionId"],
                        session_name=_session_display_name,
                        launch_parameters=_session_launch_parameters,
                        stack_name=_cfn_stack_name,
                        session_local_admin_password=_session_local_admin_password,
                        authentication_token=_pool_claim.get("broker_session_id"),
                        session_token=str(uuid.uuid4()),
                        session_thumbnail=_software_stack_info.get("thumbnail"),
                        schedule=json.dumps(config.Config.DCV_DEFAULT_SCHEDULE),
                        session_state=(
                            "running" if _pool_claim.get("ready") else "placing"
                        ),
                        session_state_latest_change_time=datetime.now(timezone.utc),
                        instance_private_dns=None,
                        instance_private_ip=None,
                        instance_id=_pool_claim.get("instance_id"),
                        instance_type=_claimed_type,
                        instance_base_os=_software_stack_info.get("ami_base_os"),
                        os_family=_software_stack_info.get("os_family"),
                        support_hibernation=_claimed_hibernate,
                        software_stack_id=_software_stack_id.message,
                        session_type=_pool_session_type,
                    )
                    try:
                        db.session.add(_pool_session)
                        db.session.commit()
                    except Exception as _pool_err:
                        db.session.rollback()
                        return SocaError.GENERIC_ERROR(
                            helper=f"Pool desktop claimed but DB write failed: {_pool_err}"
                        ).as_flask()
                    return (
                        {
                            "success": True,
                            "message": f"Pool desktop assigned for {_session_uuid}",
                        },
                        200,
                    )

                # Reaching here means no hot member was claimable.
                #
                # VDI pool, WARM tier: the pool may hold a parked
                # Warmed:Stopped member that can be promoted in ~1 min instead
                # of a ~10 min cold bootstrap. try_claim_warm reserved one
                # above and asked the reconciler to raise desired capacity; the
                # session_state_watcher binds the member once it announces
                # readiness, then the existing broker-READY backstop promotes
                # placing->running.
                #
                # The session row is written `placing` with instance_id=None,
                # which is exactly the shape the cold async path writes, so the
                # watcher's existing placing handling needs no special case.
                if _warm_claim:
                    _warm_session = VirtualDesktopSessions(
                        is_active=True,
                        created_on=datetime.now(timezone.utc),
                        deactivated_on=None,
                        session_owner=_user,
                        session_uuid=_session_uuid,
                        session_project=args.get("project"),
                        session_id=soca_parameters["/dcv/SessionId"],
                        session_name=_session_display_name,
                        launch_parameters=_session_launch_parameters,
                        stack_name=_cfn_stack_name,
                        session_local_admin_password=_session_local_admin_password,
                        # Filled in by the binder once a member is claimed and
                        # its broker session exists.
                        authentication_token=None,
                        session_token=str(uuid.uuid4()),
                        session_thumbnail=_software_stack_info.get("thumbnail"),
                        schedule=json.dumps(config.Config.DCV_DEFAULT_SCHEDULE),
                        session_state="placing",
                        session_state_latest_change_time=datetime.now(timezone.utc),
                        instance_private_dns=None,
                        instance_private_ip=None,
                        instance_id=None,
                        instance_type=_claimed_type,
                        instance_base_os=_software_stack_info.get("ami_base_os"),
                        os_family=_software_stack_info.get("os_family"),
                        support_hibernation=_claimed_hibernate,
                        software_stack_id=_software_stack_id.message,
                        session_type=_pool_session_type,
                    )
                    try:
                        db.session.add(_warm_session)
                        db.session.commit()
                    except Exception as _warm_err:
                        db.session.rollback()
                        # Release the reservation or the reconcile holds desired
                        # capacity up for a session that does not exist. The
                        # claimed shape, not priority 1: the sweep may have
                        # reserved a lower priority's member.
                        vdi_pool_allocator.release_reservation(
                            stack_id=_software_stack_id.message,
                            instance_type=_claimed_type,
                            session_uuid=_session_uuid,
                        )
                        return SocaError.GENERIC_ERROR(
                            helper=f"Warm pool member reserved but DB write failed: {_warm_err}"
                        ).as_flask()
                    return (
                        {
                            "success": True,
                            "message": f"Pool desktop provisioning for {_session_uuid}",
                        },
                        200,
                    )

                # Resolve CFN notification ARNs (same as sync path)
                _async_cfn_notification_arns = []
                _cfn_topic_resp = SocaConfig(
                    key="/configuration/CfnEventsTopicArn"
                ).get_value(default="", allow_unknown_key=True)
                if _cfn_topic_resp.success and _cfn_topic_resp.message:
                    _async_cfn_notification_arns = [_cfn_topic_resp.message]

                from utils.async_placement import enqueue_placement

                # The placement walk may only use subnets the stack profile allows.
                if args["subnet_id"] == "auto":
                    _placement_subnets = [
                        _subnet
                        for _subnet in _soca_private_subnets
                        if _subnet in _profile_subnets
                    ]
                else:
                    _placement_subnets = [_selected_subnet]
                if not _placement_subnets:
                    return SocaError.VIRTUAL_DESKTOP_LAUNCH_ERROR(
                        session_number=_session_display_name,
                        session_owner=_user,
                        helper="No subnet allowed for this software stack is available on this cluster",
                    ).as_flask()

                _enqueue_result = enqueue_placement(
                    session_uuid=_session_uuid,
                    stack_name=_cfn_stack_name,
                    template_body=launch_template.get("message"),
                    cfn_tags=_cfn_stack_tags,
                    cfn_notification_arns=_async_cfn_notification_arns,
                    instance_type=args.get("instance_type"),
                    # Ordered candidate list + per-candidate CFN parameter
                    # values. Both default to the single requested type when
                    # the launch did not name a capacity group, so a plain
                    # per-type launch is a one-candidate walk.
                    instance_types=(
                        _capacity_group_resolved["instance_types"]
                        if _capacity_group_resolved
                        else [args.get("instance_type")]
                    ),
                    # Parallel to instance_types. A capacity group entry is a
                    # shape plus a lifecycle, so the group supplies one per
                    # candidate; a per-type launch inherits the launch-wide
                    # spot flag.
                    lifecycles=(
                        _capacity_group_resolved.get("lifecycles")
                        if _capacity_group_resolved
                        else ["spot" if _spot_requested else "on-demand"]
                    ),
                    # Parallel to instance_types.
                    reservations=(
                        _capacity_group_resolved.get("reservations")
                        if _capacity_group_resolved
                        else None
                    ),
                    odcr_fallbacks=(
                        _capacity_group_resolved.get("odcr_fallbacks")
                        if _capacity_group_resolved
                        else None
                    ),
                    capacity_group_id=_capacity_group_id,
                    candidates=(
                        _capacity_group_resolved["candidates"]
                        if _capacity_group_resolved
                        else [
                            {
                                "instance_type": args.get("instance_type"),
                                "lifecycle": (
                                    "spot" if _spot_requested else "on-demand"
                                ),
                                **_single_candidate_facts(
                                    instance_type=args.get("instance_type"),
                                    base_os=launch_parameters.get("base_os"),
                                    hibernate=bool(args.get("hibernate")),
                                ),
                            }
                        ]
                    ),
                    ami_id=_ami_id,
                    capacity_reservation_id=args["capacity_reservation_id"],
                    spot=_spot_requested,
                    subnet_ids=(
                        [_selected_subnet]
                        if args["capacity_reservation_id"]
                        else _placement_subnets
                    ),
                    tenancy=args.get("tenancy"),
                    instance_platform=_instance_platform,
                    session_row=VirtualDesktopSessions(
                        is_active=True,
                        created_on=datetime.now(timezone.utc),
                        deactivated_on=None,
                        session_owner=_user,
                        session_uuid=_session_uuid,
                        session_project=args.get("project"),
                        session_id=soca_parameters["/dcv/SessionId"],
                        session_name=_session_display_name,
                        launch_parameters=_session_launch_parameters,
                        stack_name=_cfn_stack_name,
                        session_local_admin_password=_session_local_admin_password,
                        authentication_token=None,
                        session_token=str(uuid.uuid4()),
                        session_thumbnail=_software_stack_info.get("thumbnail"),
                        schedule=json.dumps(config.Config.DCV_DEFAULT_SCHEDULE),
                        session_state="placing",
                        session_state_latest_change_time=datetime.now(timezone.utc),
                        instance_private_dns=None,
                        instance_private_ip=None,
                        instance_id=None,
                        instance_type=args["instance_type"],
                        instance_base_os=_software_stack_info.get("ami_base_os"),
                        os_family=_software_stack_info.get("os_family"),
                        support_hibernation=args["hibernate"],
                        is_spot=_spot_requested,
                        software_stack_id=_software_stack_id.message,
                        session_type=_session_type,
                    ),
                )
                if _enqueue_result.get("success"):
                    return (
                        {
                            "success": True,
                            "message": f"Placement queued for {_session_uuid}",
                        },
                        200,
                    )
                else:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Async placement failed: {_enqueue_result.get('message')}"
                    ).as_flask()
            # --- End async placement ---

            # Synchronous path: this creates new capacity, so gate it. The pool
            # claim is reachable only in the async branch above, so nothing that
            # merely reuses a running member passes through here.
            _quota_refusal = refuse_if_quota_exhausted(
                instance_type=launch_parameters.get("instance_type"),
                lifecycle=_gate_lifecycle,
                capacity_reservation_id=args.get("capacity_reservation_id"),
                session_uuid=_session_uuid,
                session_owner=_user,
            )
            if _quota_refusal is not None:
                return _quota_refusal

            dry_run_launch = create_capacity_dry_run(
                disk_size=launch_parameters.get("disk_size"),
                instance_type=launch_parameters.get("instance_type"),
                image_id=launch_parameters.get("image_id"),
                security_group_id=[launch_parameters.get("security_group_id")],
                subnet_id=launch_parameters.get("subnet_id"),
                user_data=launch_parameters.get("user_data"),
                instance_profile=launch_parameters.get("instance_profile"),
                custom_tags=launch_parameters.get("custom_tags"),
                volume_type=launch_parameters.get("volume_type"),
                volume_iops=launch_parameters.get("volume_iops"),
                volume_throughput=launch_parameters.get("volume_throughput"),
                hibernate=launch_parameters.get("hibernate"),
                metadata_http_tokens=launch_parameters.get("metadata_http_tokens"),
                key_name=_get_soca_parameters.get("/configuration/SSHKeyPair"),
                desired_capacity=1,
                node_type="dcv_node",
            )
            logger.info(f"Dry Run Result: {dry_run_launch}")

            if dry_run_launch.get("success"):
                launch_template = dcv_cloudformation_builder.main(**launch_parameters)
                if launch_template.get("success") is True:
                    _cfn_stack_name = re.sub(
                        r"[^a-zA-Z0-9\-]",
                        "",
                        _stack_name,
                    )

                    _cfn_stack_tags = [
                        {
                            "Key": "edh:JobName",
                            "Value": str(launch_parameters["session_name"]),
                        },
                        {"Key": "edh:JobOwner", "Value": _user},
                        {"Key": "edh:JobProject", "Value": "desktop"},
                        {
                            "Key": "edh:ClusterId",
                            "Value": str(launch_parameters["cluster_id"]),
                        },
                        {"Key": "edh:JobProject", "Value": args.get("project")},
                        {"Key": "edh:NodeType", "Value": "dcv_node"},
                        {
                            "Key": "edh:BaseOS",
                            "Value": _software_stack_info.get("ami_base_os"),
                        },
                        {
                            "Key": "edh:SessionUuid",
                            "Value": str(_session_uuid),
                        },
                    ]

                    # Optional: subscribe the per-cluster CFN events SNS
                    # topic so stack lifecycle events flow into the relay
                    # Lambda for grid-timeline first-dot rendering.
                    # Resolved at create time (not boot) so a topic added
                    # via hot-patch is picked up immediately.
                    _cfn_notification_arns = []
                    _cfn_topic_resp = SocaConfig(
                        key="/configuration/CfnEventsTopicArn"
                    ).get_value(default="", allow_unknown_key=True)
                    if _cfn_topic_resp.success and _cfn_topic_resp.message:
                        _cfn_notification_arns = [_cfn_topic_resp.message]

                    _create_stack = SocaCfnClient(
                        stack_name=_cfn_stack_name
                    ).create_stack(
                        template_body=launch_template.get("message"),
                        tags=_cfn_stack_tags,
                        notification_arns=_cfn_notification_arns,
                    )
                    if _create_stack.get("success") is True:
                        logger.info(
                            f"CloudFormation stack {_cfn_stack_name} successfully created"
                        )

                    else:
                        logger.info(
                            f"Stack could not be created, deleting {soca_parameters['/job/BootstrapPath']}"
                        )
                        try:
                            folder = Path(soca_parameters["/job/BootstrapPath"])
                            if folder.exists():
                                shutil.rmtree(folder)
                        except Exception as err:
                            logger.warning(
                                f"Unable to delete {soca_parameters['/job/BootstrapPath']} due to {err}"
                            )

                        return SocaError.GENERIC_ERROR(
                            helper=f"{_create_stack.get('message')}"
                        ).as_flask()
            else:
                return SocaError.AWS_API_ERROR(
                    service_name="ec2",
                    helper=f"{dry_run_launch.get('message')}",
                ).as_flask()

            logger.info(
                "New Virtual Desktop CloudFormation request successful, adding session on the database"
            )

            # Adding Software Stack thumbnail, maybe one day we will add a live screenshot from DCV
            _session_thumbnail = _software_stack_info.get("thumbnail")

            new_session = VirtualDesktopSessions(
                is_active=True,
                created_on=datetime.now(timezone.utc),
                deactivated_on=None,
                session_owner=_user,
                session_uuid=_session_uuid,
                session_project=args.get("project"),
                session_id=soca_parameters["/dcv/SessionId"],
                session_name=_session_display_name,
                launch_parameters=_session_launch_parameters,
                stack_name=_cfn_stack_name,
                session_local_admin_password=_session_local_admin_password,
                authentication_token=None,
                session_token=str(uuid.uuid4()),
                session_thumbnail=_session_thumbnail,
                schedule=json.dumps(config.Config.DCV_DEFAULT_SCHEDULE),
                session_state="pending",
                session_state_latest_change_time=datetime.now(timezone.utc),
                instance_private_dns=None,
                instance_private_ip=None,
                instance_id=None,
                instance_type=args["instance_type"],
                instance_base_os=_software_stack_info.get("ami_base_os"),
                os_family=_software_stack_info.get("os_family"),
                support_hibernation=args["hibernate"],
                is_spot=_spot_requested,
                software_stack_id=_software_stack_id.message,
                session_type=_session_type,
            )

            try:
                db.session.add(new_session)
                db.session.commit()
            except Exception as err:
                logger.error(
                    "Cloudformation stack created but DB error, deleting cloudformation stack"
                )
                _delete_stack = SocaCfnClient(stack_name=_cfn_stack_name).delete_stack()
                if _delete_stack.get("success") is False:
                    return SocaError.AWS_API_ERROR(
                        service_name="cloudformation",
                        helper=f"Unable to delete CloudFormation stack {_cfn_stack_name} due to {_delete_stack.get("success")}",
                    ).as_flask()
                db.session.rollback()
                return SocaError.DB_ERROR(
                    query=new_session,
                    helper=f"Unable to add desktop db entry due to {err}",
                ).as_flask()

            logger.info(
                f"Session {_session_display_name!r} with UUID {_session_uuid} started successfully."
            )

            return SocaResponse(
                success=True,
                message=_(f"Session {_session_display_name} started successfully."),
            ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()
