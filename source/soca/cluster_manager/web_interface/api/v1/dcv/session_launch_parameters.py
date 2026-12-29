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

"""
What an existing desktop was launched with, so the launch modal can be opened
pre-filled with the same request ("Launch similar to this").

Two sources, in order:

    1. ``virtual_desktop_sessions.launch_parameters``, the JSON written at
       create. Authoritative, complete, and survives termination of the
       instance.

    2. For a row created before that column existed: the session row itself,
       plus one live EC2 read for the root volume size. Three fields are not
       recoverable this way and come back null -- disk_size when the instance
       is gone, subnet_id, and nested_virtualization. The response says which
       source it used and lists what is missing, so the modal can show the
       user rather than silently substituting a default.

This endpoint returns a REQUEST, not a state snapshot. It never returns the
capacity reservation id (a reservation is consumed and scoped, so it has to be
chosen again) and never returns the tenancy (the software stack is its only
authority -- see helpers.launch_tenancy -- so it re-derives itself correctly
and a copied value could only ever contradict it).

The instance type is returned as it was requested. Whether it is still
LAUNCHABLE for that software stack is a separate question the client already
answers: the modal greys out types whose firmware does not match the stack's
AMI, using the annotation from instance_type_specs. A type that has since
become incompatible must not be pre-selected, and the client checks that
before selecting it.
"""

import logging
import re

from flask import g, request
from flask_restful import Resource, reqparse

import utils.aws.boto3_wrapper as utils_boto3
from decorators import feature_flag, private_api
from models import VirtualDesktopSessions
from utils.aws.ec2_helper import describe_instances
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.validators import Validators
from utils.group_resolver import is_sudoer
from utils.response import SocaResponse
from utils.session_naming import DISPLAY_NAME_MAX_CHARS, sanitize_display_name

logger = logging.getLogger("soca_logger")

# The counter on a copy is parenthesised: "Thermal run (2)", then (3), (4).
# Only a title that ALREADY ends in exactly that form is incremented.
#
# Deliberately not a bare trailing digit. "Win11Ent3" ends in a digit that is
# part of the name, so bumping it would propose "Win11Ent4" -- the name of a
# different desktop, and on a cluster that numbers its desktops that way, an
# existing one. A bare " 2" also reads as a typo rather than a counter.
_TRAILING_COUNTER = re.compile(r"^(?P<base>.*?)\s*\((?P<counter>\d+)\)$")


def _suggested_name(source_name: str) -> str:
    """Propose a title for the copy, keeping it inside the display limit.

    The suffix is applied to a base that has already been shortened to leave
    room for it, because truncating afterwards would cut the counter off and
    hand back the source title unchanged -- two desktops with one name.
    """
    _source = sanitize_display_name(raw=source_name)
    if not _source:
        return ""

    _base, _counter = _source, 2
    _match = _TRAILING_COUNTER.match(_source)
    if _match and _match.group("base").strip():
        # The group is digits by construction, so an unsuccessful cast leaves
        # the title treated as if it carried no counter.
        _cast = SocaCastEngine(data=_match.group("counter")).cast_as(expected_type=int)
        if _cast.success:
            _base = _match.group("base").strip()
            _counter = _cast.message + 1

    _suffix = f" ({_counter})"
    _room = max(1, DISPLAY_NAME_MAX_CHARS - len(_suffix))
    return sanitize_display_name(
        raw=sanitize_display_name(raw=_base, max_chars=_room) + _suffix
    )


def _root_volume_size_gb(session_row) -> int:
    """Read the root volume size off the live instance, or 0 if unavailable.

    0 rather than a guess: the client falls back to the software stack's own
    default, which is what a fresh launch of that stack would offer anyway.
    """
    if not session_row.instance_id:
        return 0

    # An empty filter list on purpose: the helper's default restricts to
    # pending and running, and a desktop being copied is very often stopped.
    _described = describe_instances(
        instance_ids=[session_row.instance_id], filters=[]
    )
    if _described.get("success") is not True:
        return 0

    try:
        _instance = _described.get("message")["Reservations"][0]["Instances"][0]
    except (KeyError, IndexError, TypeError) as err:
        logger.debug("launch_parameters: no instance in describe result: %s", err)
        return 0

    _root_device = _instance.get("RootDeviceName")
    _volume_id = None
    for _mapping in _instance.get("BlockDeviceMappings", []):
        if _mapping.get("DeviceName") == _root_device:
            _volume_id = (_mapping.get("Ebs") or {}).get("VolumeId")
            break
    if not _volume_id:
        return 0

    # Resolved here rather than at import, and checked before use: the wrapper
    # reports failure in its response instead of raising, so reading .message
    # straight off it would bind None and defer the failure to the call below.
    # This is also the one place in the module that needs a client, so there is
    # no reason to build one when it is imported.
    _ec2 = getattr(utils_boto3.get_boto(service_name="ec2"), "message", None)
    if _ec2 is None:
        logger.warning(
            "launch_parameters: no ec2 client, root volume size unknown for %s",
            session_row.instance_id,
        )
        return 0

    try:
        _volumes = _ec2.describe_volumes(VolumeIds=[_volume_id])
        _size = SocaCastEngine(data=_volumes["Volumes"][0]["Size"]).cast_as(
            expected_type=int
        )
        # 0 already means "read the size from the software stack default", so
        # an uncastable size takes the same path as a missing one.
        return _size.message if _size.success else 0
    except Exception as err:
        logger.warning(
            f"launch_parameters: root volume size unavailable for "
            f"{session_row.instance_id} due to {err}"
        )
        return 0


def _from_stored_json(session_row) -> dict:
    """Parse the create-time JSON, or return {} when it is absent or broken."""
    if not session_row.launch_parameters:
        return {}
    # as_json() reports a parse failure in its response rather than raising,
    # so there is no except clause to pair with it.
    _cast = SocaCastEngine(data=session_row.launch_parameters).as_json()
    if not _cast.success:
        logger.warning(
            "launch_parameters: unparseable JSON on session %s: %s",
            session_row.session_uuid,
            _cast.message,
        )
        return {}

    _parsed = _cast.message
    if not Validators.is_dict(value=_parsed):
        logger.warning(
            "launch_parameters: JSON on session %s is not an object",
            session_row.session_uuid,
        )
        return {}
    return _parsed


class SessionLaunchParameters(Resource):
    @private_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self):
        """
        Launch parameters of an existing DCV desktop session
        ---
        openapi: 3.1.0
        operationId: getSessionLaunchParameters
        tags:
          - Virtual Desktops
        summary: Read the launch request behind an existing virtual desktop
        description: >
          Return what an existing desktop was launched with, so a new launch
          can be requested with the same parameters. Available to the session
          owner and to cluster administrators, for active and inactive
          sessions alike. Excludes the capacity reservation id and the
          tenancy by design.
        parameters:
          - in: query
            name: session_uuid
            required: true
            schema:
              type: string
              format: uuid
            description: UUID of the session to copy
          - in: header
            name: X-EDH-USER
            required: true
            schema:
              type: string
          - in: header
            name: X-EDH-TOKEN
            required: true
            schema:
              type: string
        responses:
          '200':
            description: Launch parameters
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
                      properties:
                        source:
                          type: string
                          enum: [recorded, reconstructed]
                          description: >
                            recorded when the create-time JSON was available,
                            reconstructed when it was rebuilt from the session
                            row and a live EC2 read.
                        unavailable:
                          type: array
                          items:
                            type: string
                          description: Fields that could not be recovered.
                        source_session_name:
                          type: string
                        session_name:
                          type: string
                          description: Suggested title for the copy.
                        software_stack_id:
                          type: integer
                        base_os:
                          type: string
                        instance_type:
                          type: string
                        project:
                          type: string
                        session_type:
                          type: string
                        disk_size:
                          type: integer
                          nullable: true
                        subnet_id:
                          type: string
                          nullable: true
                        hibernate:
                          type: boolean
                          nullable: true
                        spot:
                          type: boolean
                        nested_virtualization:
                          type: boolean
                          nullable: true
          '400':
            description: Missing session_uuid
          '401':
            description: Not authorized, or session not found
        """
        parser = reqparse.RequestParser()
        parser.add_argument("session_uuid", type=str, location="args")
        args = parser.parse_args()

        _actor = g.get("authenticated_user") or request.headers.get("X-EDH-USER")
        if not _actor:
            return SocaError.CLIENT_MISSING_HEADER(header="X-EDH-USER").as_flask()

        _session_uuid = args["session_uuid"]
        if not _session_uuid:
            return SocaError.CLIENT_MISSING_PARAMETER(
                parameter="session_uuid"
            ).as_flask()

        # No is_active filter: copying the setup of a desktop that was already
        # deleted is the most useful case for this, and the one the stored
        # JSON exists to serve.
        _session = (
            VirtualDesktopSessions.query.filter_by(session_uuid=_session_uuid)
            .order_by(VirtualDesktopSessions.id.desc())
            .first()
        )
        if not _session:
            return SocaError.VIRTUAL_DESKTOP_MODIFY_ERROR(
                session_number=_session_uuid,
                session_owner=_actor,
                helper="Unable to find this session.",
                status_code=401,
            ).as_flask()

        if _session.session_owner != _actor and not is_sudoer(login=_actor):
            logger.warning(
                f"launch_parameters refused: {_actor} is neither the owner "
                f"({_session.session_owner}) nor an administrator"
            )
            return SocaError.VIRTUAL_DESKTOP_MODIFY_ERROR(
                session_number=_session_uuid,
                session_owner=_session.session_owner,
                helper="You can only copy your own virtual desktops.",
                status_code=401,
            ).as_flask()

        _stored = _from_stored_json(session_row=_session)
        _unavailable = []

        if _stored:
            _source = "recorded"
            _disk_size = _stored.get("disk_size") or None
            _subnet_id = _stored.get("subnet_id") or None
            _nested = _stored.get("nested_virtualization")
            _hibernate = _stored.get("hibernate")
            _instance_type = _stored.get("instance_type") or _session.instance_type
            _software_stack_id = (
                _stored.get("software_stack_id") or _session.software_stack_id
            )
            _base_os = _stored.get("base_os") or _session.instance_base_os
            _project = _stored.get("project") or _session.session_project
            _session_type = _stored.get("session_type") or _session.session_type
            _spot = _stored.get("spot")
        else:
            # Pre-column row. Everything the row carries, plus one live read
            # for the root volume; the rest is honestly reported as missing.
            _source = "reconstructed"
            _instance_type = _session.instance_type
            _software_stack_id = _session.software_stack_id
            _base_os = _session.instance_base_os
            _project = _session.session_project
            _session_type = _session.session_type
            # support_hibernation stores the resolved OUTCOME, not the
            # tri-state request, so the original choice is unrecoverable on a
            # pre-column row. Reported missing rather than replayed as a hard
            # requirement that can refuse a launch the original survived.
            _hibernate = None
            _unavailable.append("hibernate")
            # is_spot is written from the request, so it needs no such caveat.
            _spot = _session.is_spot
            _disk_size = _root_volume_size_gb(session_row=_session) or None
            if _disk_size is None:
                _unavailable.append("disk_size")
            _subnet_id = None
            _unavailable.append("subnet_id")
            _nested = None
            _unavailable.append("nested_virtualization")

        return SocaResponse(
            success=True,
            message={
                "source": _source,
                "unavailable": _unavailable,
                "source_session_uuid": _session.session_uuid,
                "source_session_name": _session.session_name,
                "session_name": _suggested_name(source_name=_session.session_name),
                "software_stack_id": _software_stack_id,
                "base_os": _base_os,
                "instance_type": _instance_type,
                "project": _project,
                "session_type": _session_type,
                "disk_size": _disk_size,
                "subnet_id": _subnet_id,
                "hibernate": _hibernate,
                "spot": bool(_spot),
                "nested_virtualization": _nested,
            },
        ).as_flask()
