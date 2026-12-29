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

from flask import request
from flask_babel import gettext as _
from flask_restful import Resource, reqparse
import logging
from decorators import admin_api, restricted_api, private_api, feature_flag
import os
import sys
import base64
import binascii
from utils.error import SocaError
from utils.response import SocaResponse
from utils.user_filesystems_acls import Permissions
from utils.validators import Validators
from pathlib import Path
import config

logger = logging.getLogger("soca_logger")


class Files(Resource):
    @private_api
    @feature_flag(flag_name="FILE_BROWSER", mode="api")
    def get(self):
        r"""
        Retrieve content of a file
        ---
        openapi: 3.1.0
        operationId: getFileContent
        tags:
          - System Files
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
          - name: file
            in: query
            schema:
              type: string
              pattern: '^/[a-zA-Z0-9_./\-]+$'
              minLength: 1
            required: true
            description: Full path to the file to read
            example: /home/user/config.txt
        responses:
          '200':
            description: File content retrieved successfully
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: string
                      example: "File content here..."
          '400':
            description: Missing file parameter or file not found
          '401':
            description: Authentication required
          '403':
            description: Permission denied or restricted path
        """
        parser = reqparse.RequestParser()
        parser.add_argument("file", type=str, location="args")
        args = parser.parse_args()
        _generic_error_message = (
            "Unable to retrieve file content. Check logs for additional details."
        )

        if not args.get("file", ""):
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="file").as_flask()
        try:
            file_to_read = Path(args["file"])
            if not file_to_read.is_file():
                logger.error(f"{file_to_read} is not a file")
                return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()

            # Open and reauthorize the real inode (see _open_authorized_file): the pre-open
            # path checks can be raced by a symlink swapped into an intermediate path component,
            # which O_NOFOLLOW does not catch. The helper authorizes the real /proc/self/fd path
            # for READ against PATH_TO_RESTRICT. Imported locally to avoid an api -> views cycle.
            from views.file_explorer import _open_authorized_file

            _opened = _open_authorized_file(
                file_path=file_to_read,
                user=request.headers.get("X-EDH-USER"),
                permissions=Permissions.READ,
            )
            if _opened.get("success") is not True:
                logger.error("User does not have the permission to read this file.")
                return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()
            _fd = _opened["fd"]
            _max_size = config.Config.MAX_SIZE_ONLINE_PREVIEW
            _too_large_message = _(
                "File is larger than the {max_size} byte read limit"
            ).format(max_size=_max_size)
            try:
                # Size comes from the fstat of the authorized descriptor, and the read is
                # bounded, so a file that grows between the two is refused, not read whole.
                if Validators.is_int_greater_than(
                    value=_opened["stat"].st_size, other=_max_size
                ):
                    os.close(_fd)
                    logger.error(f"{file_to_read} is above the read limit {_max_size}")
                    return SocaError.GENERIC_ERROR(
                        helper=_too_large_message
                    ).as_flask()
                with os.fdopen(_fd, "r", closefd=True) as file:
                    _content = file.read(_max_size + 1)
                    if Validators.is_string_length_greater_than(
                        value=_content, number=_max_size
                    ):
                        logger.error(f"{file_to_read} grew above the read limit {_max_size}")
                        return SocaError.GENERIC_ERROR(
                            helper=_too_large_message
                        ).as_flask()
                    return SocaResponse(success=True, message=_content).as_flask()
            except Exception as err:
                logger.error(f"Unable to read {file_to_read} due to {err}")
                return SocaError.GENERIC_ERROR(
                    helper=_generic_error_message
                ).as_flask()

        except UnicodeDecodeError:
            return SocaError.GENERIC_ERROR(
                helper=f"{args['file']} is not readable (this is probably not a valid text format)"
            ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            logger.error(f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}")
            return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()

    @private_api
    @feature_flag(flag_name="FILE_BROWSER", mode="api")
    def post(self):
        """
        Create or update a file
        ---
        openapi: 3.1.0
        operationId: createOrUpdateFile
        tags:
          - System Files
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
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - file_name
                  - file_content
                properties:
                  file_name:
                    type: string
                    format: base64
                    minLength: 1
                    description: Base64 encoded file path
                    example: L2hvbWUvdXNlci9jb25maWcudHh0
                  file_content:
                    type: string
                    format: base64
                    minLength: 1
                    description: Base64 encoded file content
                    example: SGVsbG8gV29ybGQ=
        responses:
          '200':
            description: File created/updated successfully
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: string
                      example: File Updated.
          '400':
            description: Missing parameters or invalid base64 encoding
          '401':
            description: Authentication required
          '403':
            description: Permission denied to write file
        """
        parser = reqparse.RequestParser()
        parser.add_argument("file_name", type=str, location="form")
        parser.add_argument("file_content", type=str, location="form")
        args = parser.parse_args()
        _generic_error_message = _("Unable to create file. Check logs for additional info")
        if not args.get("file_name", ""):
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="file_name").as_flask()
        if not args.get("file_content", ""):
            return SocaError.CLIENT_MISSING_PARAMETER(
                parameter="file_content"
            ).as_flask()

        try:
            file_name = Path(base64.b64decode(args["file_name"]).decode("utf-8"))
            file_content = base64.b64decode(args["file_content"]).decode("utf-8")
        except binascii.Error:
            logger.error(
                f"Unable to decode payload. Make sure you have encoded the data with b64"
            )
            return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()
        except Exception as err:
            logger.error(f"Unable to decode payload due to {err}")
            return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()

        logger.info(f"Receive file Update request for _{file_name}_")

        try:
            # No stat before authorization: this process runs as root, so a pre-check here
            # answers for paths the caller cannot reach. Every denial below returns the same
            # message, so a missing file and an unauthorized one are indistinguishable.
            # Authorize the file that is actually opened, not its parent directory. A user with
            # write access to a directory must not thereby overwrite a file inside it that they may
            # not write (for example a root-owned file), and the parent-only check also skipped
            # PATH_TO_RESTRICT entirely. _open_authorized_file opens the existing file O_WRONLY with
            # O_NOFOLLOW|O_NONBLOCK, then authorizes the real /proc/self/fd inode for WRITE against
            # PATH_TO_RESTRICT, which also defeats a symlink swapped into any path component between
            # a path check and the open. Imported locally to avoid an api -> views import cycle.
            from views.file_explorer import _open_authorized_file

            _opened = _open_authorized_file(
                file_path=file_name,
                user=request.headers.get("X-EDH-USER"),
                permissions=Permissions.WRITE,
            )
            if _opened.get("success") is not True:
                logger.error(f"Not authorized to update {file_name}")
                return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()
            _fd = _opened["fd"]
            try:
                # Wrap the fd first so the with-block owns it for the truncate too: if truncate
                # raised before fdopen, the fd would leak in this long-lived root process.
                with os.fdopen(_fd, "w", closefd=True) as file:
                    file.truncate(0)
                    file.write(file_content)
                return SocaResponse(
                    success=True, message=_("File Updated.")
                ).as_flask()
            except Exception as err:
                logger.error(f"Unable to update {file_name} due to {err}")
                return SocaError.GENERIC_ERROR(
                    helper="Unable to update file"
                ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            logger.error(f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}")
            return SocaError.GENERIC_ERROR(helper=_generic_error_message).as_flask()
