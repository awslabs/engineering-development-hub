# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
from datetime import datetime, timezone

from flask import request
from flask_restful import Resource, reqparse
from flask_babel import gettext as _

from decorators import feature_flag, validate_password
from feature_flags import is_user_allowed
from models import ApiTokens
from utils.token_service import (
    create_token,
    count_active_user_tokens,
    load_token_policy,
    validate_permissions_structure,
)
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators
from utils import auth_response_deadline

logger = logging.getLogger("soca_logger")


def _shed_token_authentication():
    """
    Refuse a token authentication without touching the directory.

    Answered when the hold budget is full. It reads no username.
    """
    return (
        {"success": False, "message": auth_response_deadline.SHED_MESSAGE},
        auth_response_deadline.SHED_STATUS_CODE,
        auth_response_deadline.shed_retry_after_header().message,
    )


class UserTokenAuthenticate(Resource):
    @auth_response_deadline.constant_time_auth_response(
        endpoint="/api/user/tokens/authenticate",
        shed_response=_shed_token_authentication,
    )
    @feature_flag(flag_name="MY_API_TOKENS", mode="api", pre_auth=True)
    def post(self):
        """
        Authenticate with username/password and create a scoped API token
        ---
        openapi: 3.1.0
        operationId: authenticateAndCreateToken
        tags:
          - Token
        summary: Create a token via password authentication
        description: |
          Entry point for programmatic callers (CI/CD, scripts) that do not have an
          existing token. Authenticates using LDAP username/password and returns a new
          scoped API token. The plaintext token is only shown once in the response.
          Subject to the admin-configured token policy.
        parameters:
          - name: X-EDH-USER
            in: header
            required: true
            schema:
              type: string
            description: EDH username (LDAP)
          - name: X-EDH-PASSWORD
            in: header
            required: true
            schema:
              type: string
            description: User's LDAP password
        requestBody:
          required: true
          content:
            application/json:
              schema:
                type: object
                required:
                  - name
                  - permissions
                properties:
                  name:
                    type: string
                    minLength: 1
                    maxLength: 100
                    description: Human-readable label for the token
                  permissions:
                    type: object
                    description: "Scoped permission map, e.g. {\"allow\": {\"/api/user/*\": [\"GET\"]}}"
                    properties:
                      allow:
                        type: object
                        additionalProperties:
                          type: array
                          items:
                            type: string
                            enum: ["GET", "POST", "PUT", "DELETE", "*"]
                  lifetime_hours:
                    type: integer
                    minimum: 1
                    description: Token lifetime in hours. Capped by admin policy.
                  renewable:
                    type: boolean
                    default: true
                    description: Whether this token can be renewed
        responses:
          '200':
            description: Token created successfully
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
                        id:
                          type: integer
                        token:
                          type: string
                          description: The plaintext token (only shown once)
                        name:
                          type: string
                        hint:
                          type: string
                        permissions:
                          type: object
                        expires_at:
                          type: string
                          format: date-time
                        renewable:
                          type: boolean
          '400':
            description: Invalid parameters (bad name, invalid permissions, or expiration required)
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
          '401':
            description: Invalid credentials or missing headers
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
          '403':
            description: Path blocked by admin policy
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
          '409':
            description: Token limit reached for this user
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                    existing_tokens:
                      type: array
                      items:
                        type: object
                        properties:
                          name:
                            type: string
                          hint:
                            type: string
        """
        from utils.oidc_provider import password_login_allowed

        if password_login_allowed().get("message") is not True:
            auth_response_deadline.release_without_hold()
            return SocaError.SSO_REQUIRED(
                helper="Mint a token from the web portal."
            ).as_flask()

        user = request.headers.get("X-EDH-USER")
        password = request.headers.get("X-EDH-PASSWORD")

        if not user or not password:
            return {"success": False, "message": "X-EDH-USER and X-EDH-PASSWORD headers are required."}, 401

        if not (_bind := validate_password(user=user, password=password)).success:
            return {"success": False, "message": "Invalid credentials."}, 401

        # Every record below keys on the directory's name, not the posted one.
        user = _bind.message

        # The password is proven from here on, so every reply below is
        # released immediately. None of them can be reached without valid
        # credentials for this account, so none carries an existence signal,
        # and holding them would make a real user wait the full deadline for a
        # message about their own request.
        auth_response_deadline.release_without_hold()

        # The decorator above checked only the global switch, so the per-user
        # and per-group rules are decided here, on the resolved name.
        _flag = is_user_allowed(flag_name="MY_API_TOKENS", user=user)
        if _flag.get("message") is not True:
            logger.warning("%s is not allowed to create an API token", user)
            return {
                "success": False,
                "message": _(
                    "Feature not available for you on this EDH cluster. Please contact your Administrator to enable it."
                ),
            }, 400

        parser = reqparse.RequestParser()
        parser.add_argument("name", type=str, required=True, location="json")
        parser.add_argument("permissions", type=dict, required=True, location="json")
        parser.add_argument("lifetime_hours", type=int, required=False, location="json")
        parser.add_argument("renewable", type=bool, required=False, default=True, location="json")
        args = parser.parse_args()

        token_name = args["name"]
        permissions = args["permissions"]
        renewable = args["renewable"]

        if not token_name or Validators.is_string_length_greater_than(token_name, 100):
            return {"success": False, "message": "Token name must be 1-100 characters"}, 400

        valid, err = validate_permissions_structure(permissions)
        if not valid:
            return {"success": False, "message": err}, 400

        policy = load_token_policy()

        active_count = count_active_user_tokens(user)
        max_tokens = policy.get("max_tokens_per_user", 5)
        if Validators.is_int_greater_or_equal(active_count, max_tokens):
            existing = (
                ApiTokens.query.filter_by(user=user, token_type="user")
                .filter(ApiTokens.revoked_at.is_(None))
                .filter(ApiTokens.expires_at > datetime.now(timezone.utc))
                .all()
            )
            hints = [{"name": t.name, "hint": t.token_hint} for t in existing]
            return {
                "success": False,
                "message": f"Token limit reached ({max_tokens}). Revoke an existing token first.",
                "existing_tokens": hints,
            }, 409

        max_lifetime = policy.get("max_lifetime_hours", 720)
        require_expiration = policy.get("require_expiration", True)
        requested_lifetime = args.get("lifetime_hours")

        if not requested_lifetime or Validators.is_int_lower_or_equal(requested_lifetime, 0):
            if require_expiration:
                return {"success": False, "message": "Unlimited lifetime is not allowed by policy. Specify lifetime_hours."}, 400
            lifetime_hours = max_lifetime
        else:
            lifetime_hours = min(requested_lifetime, max_lifetime)
            if Validators.is_int_lower_than(lifetime_hours, 1):
                lifetime_hours = 1

        global_deny = policy.get("global_deny", {})
        allow_paths = permissions.get("allow", {})
        for allow_path in allow_paths:
            for deny_pattern in global_deny:
                if deny_pattern.endswith("*"):
                    if allow_path.startswith(deny_pattern[:-1]):
                        return {
                            "success": False,
                            "message": f"Path '{allow_path}' is blocked by admin policy (global_deny: '{deny_pattern}')",
                        }, 403
                else:
                    if allow_path == deny_pattern:
                        return {
                            "success": False,
                            "message": f"Path '{allow_path}' is blocked by admin policy",
                        }, 403

        plaintext, record = create_token(
            user=user,
            name=token_name,
            permissions=permissions,
            lifetime_hours=lifetime_hours,
            created_by=user,
            renewable=renewable,
            max_renewals=policy.get("max_renewals", 10),
            token_type="user",
        )

        return SocaResponse(
            success=True,
            message={
                "id": record.id,
                "token": plaintext,
                "name": record.name,
                "hint": record.token_hint,
                "permissions": permissions,
                "expires_at": record.expires_at.isoformat() + "Z",
                "renewable": record.renewable,
            },
        ).as_flask()
