# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging

from flask import g
from flask_restful import Resource

from decorators import private_api, feature_flag
from utils.error import SocaError
from utils.response import SocaResponse
from utils.token_service import interactive_shell_allowed_for_token_type

logger = logging.getLogger("soca_logger")


class WebshellValidate(Resource):
    @private_api
    @feature_flag(flag_name="LOGIN_NODES", mode="api")
    @feature_flag(flag_name="WEBSHELL", mode="api")
    def get(self):
        """
        Validate a webshell credential
        ---
        openapi: 3.1.0
        operationId: validateWebshellCredential
        tags:
          - User
        summary: Confirm the presented credential may open a webshell session
        description: Called by the webshell service on a login node during the WebSocket upgrade. Refuses a user-minted scoped API token and returns the canonical user for the credential that authenticated.
        parameters:
          - name: X-EDH-USER
            in: header
            required: true
            schema:
              type: string
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            required: true
            schema:
              type: string
            description: EDH authentication token
        responses:
          '200':
            description: Credential accepted for an interactive session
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
                        user:
                          type: string
                          description: Canonical user the credential authenticated as
          '400':
            description: Webshell or login nodes disabled on this cluster
          '401':
            description: Authentication required
          '403':
            description: The credential may not open an interactive session
        """
        _interactive_allowed = interactive_shell_allowed_for_token_type(
            token_type=g.get("token_type")
        )
        if _interactive_allowed.success is not True:
            return _interactive_allowed.as_flask()

        _user = g.get("authenticated_user")
        if not _user or _user == "_root":
            logger.warning("Webshell validate refused: no user-bound credential")
            return SocaError.API_KEY_ERROR(
                helper="A webshell session requires a user-bound credential",
                status_code=403,
            ).as_flask()

        return SocaResponse(success=True, message={"user": _user}).as_flask()
