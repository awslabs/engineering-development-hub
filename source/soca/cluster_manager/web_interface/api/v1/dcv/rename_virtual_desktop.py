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
Rename a virtual desktop.

A rename is ONE database write. Nothing else in the system is named after the
title, so there is nothing else to update and the desktop keeps running:

    the CloudFormation stack name is cluster + owner + UUID
    (utils.stack_naming);

    every EC2 and CloudFormation tag value -- Name, edh:JobName -- carries the
    first 8 characters of the session UUID, which never changes;

    /job/BootstrapPath is the session UUID, and /dcv/SessionName (which the
    guest reads as $EDH_DCV_SESSION_NAME and which reaches both the
    bootstrap-log S3 prefix and the in-guest EBS volume Name tag) is the same
    short id.

Do not add a tag write here. Tag values hold no title, so there is nothing a
rename could invalidate -- and the instance tag is reachable from the web tier
while the volume tag is written in the guest at boot, so tagging one of them
would be an asymmetry rather than a fix.
"""

import logging

from flask import g, request
from flask_babel import gettext as _
from flask_restful import Resource, reqparse

from decorators import feature_flag, private_api
from models import VirtualDesktopSessions, db
from utils.error import SocaError
from utils.group_resolver import is_sudoer
from utils.response import SocaResponse
from utils.session_naming import sanitize_display_name

logger = logging.getLogger("soca_logger")


class RenameVirtualDesktop(Resource):
    @private_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def put(self):
        """
        Rename a DCV desktop session
        ---
        openapi: 3.1.0
        operationId: renameVirtualDesktop
        tags:
          - Virtual Desktops
        summary: Rename a virtual desktop
        description: >
          Change the display title of a virtual desktop session. The title is
          a description only, so this is allowed in any session state and
          changes nothing about the running instance. Allowed for the session
          owner and for cluster administrators. Titles accept Unicode,
          including emoji and right-to-left scripts; invisible and control
          characters are removed.
        parameters:
          - in: header
            name: X-EDH-USER
            required: true
            schema:
              type: string
              example: "john.doe"
            description: EDH username for authentication
          - in: header
            name: X-EDH-TOKEN
            required: true
            schema:
              type: string
              example: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
            description: EDH authentication token
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - session_uuid
                  - session_name
                properties:
                  session_uuid:
                    type: string
                    format: uuid
                    description: UUID of the virtual desktop session
                    example: "12345678-1234-1234-1234-123456789012"
                  session_name:
                    type: string
                    description: >
                      New display title. Must contain at least one visible
                      character. A title longer than 64 characters after
                      normalization is truncated, not rejected.
                    example: "Thermal run - March"
        responses:
          '200':
            description: Desktop renamed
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
                      properties:
                        session_uuid:
                          type: string
                        session_name:
                          type: string
          '400':
            description: Missing or unusable parameters
          '401':
            description: Not authorized, or session not found
          '500':
            description: Database error during rename
        """
        parser = reqparse.RequestParser()
        parser.add_argument("session_uuid", type=str, location="form")
        parser.add_argument("session_name", type=str, location="form")
        args = parser.parse_args()

        _actor = g.get("authenticated_user") or request.headers.get("X-EDH-USER")
        if not _actor:
            return SocaError.CLIENT_MISSING_HEADER(header="X-EDH-USER").as_flask()

        _session_uuid = args["session_uuid"]
        if not _session_uuid:
            return SocaError.CLIENT_MISSING_PARAMETER(
                parameter="session_uuid"
            ).as_flask()

        if args["session_name"] is None:
            return SocaError.CLIENT_MISSING_PARAMETER(
                parameter="session_name"
            ).as_flask()

        _display_name = sanitize_display_name(raw=args["session_name"])
        if not _display_name:
            # Either empty, or everything supplied was invisible: a bidi
            # override, a zero-width space, a control character.
            # Length is NOT a rejection: sanitize_display_name truncates to
            # DISPLAY_NAME_MAX_CHARS and succeeds, so this branch only ever
            # fires on a title with nothing visible in it.
            return SocaError.CLIENT_INVALID_PARAMETER(
                parameter="session_name",
                reason="must contain at least one visible character",
            ).as_flask()

        # Look the session up by UUID alone, then authorize. Filtering by
        # owner here would report an administrator's rename of somebody
        # else's desktop as "session not found".
        _session = VirtualDesktopSessions.query.filter_by(
            session_uuid=_session_uuid, is_active=True
        ).first()
        if not _session:
            return SocaError.VIRTUAL_DESKTOP_MODIFY_ERROR(
                session_number=_session_uuid,
                session_owner=_actor,
                helper="Unable to find this session. Please refresh your browser and try again.",
                status_code=401,
            ).as_flask()

        _is_owner = _session.session_owner == _actor
        if not _is_owner and not is_sudoer(login=_actor):
            logger.warning(
                f"rename refused: {_actor} is neither the owner "
                f"({_session.session_owner}) nor an administrator"
            )
            return SocaError.VIRTUAL_DESKTOP_MODIFY_ERROR(
                session_number=_session_uuid,
                session_owner=_session.session_owner,
                helper="You can only rename your own virtual desktops.",
                status_code=401,
            ).as_flask()

        _previous_name = _session.session_name
        if _previous_name == _display_name:
            # Nothing to write.
            return SocaResponse(
                success=True,
                message={
                    "session_uuid": _session_uuid,
                    "session_name": _display_name,
                },
            ).as_flask()

        try:
            _session.session_name = _display_name
            db.session.commit()
        except Exception as err:
            db.session.rollback()
            return SocaError.DB_ERROR(
                query=_session,
                helper=f"Unable to rename session {_session_uuid} due to {err}",
            ).as_flask()

        logger.info(
            f"Session {_session_uuid} renamed from {_previous_name!r} to "
            f"{_display_name!r} by {_actor}"
            + ("" if _is_owner else " (administrator)")
        )

        return SocaResponse(
            success=True,
            message={
                "session_uuid": _session_uuid,
                "session_name": _display_name,
            },
        ).as_flask()
