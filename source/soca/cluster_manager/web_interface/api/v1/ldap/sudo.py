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

from flask_restful import Resource, reqparse
from flask_babel import gettext as _
import config
import ldap
from ldap.dn import escape_dn_chars
from decorators import restricted_api, private_api, admin_api, feature_flag, directory_writable
import errors
import logging
import os
import sys
import time
from utils.config import SocaConfig
from utils.identity_provider_client import (
    SocaIdentityProviderClient,
    resolve_user_dn,
)
from utils.response import SocaResponse
from utils.error import SocaError
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# LDAP_MATCHING_RULE_IN_CHAIN: matches membership through nested groups too.
_IN_CHAIN = "1.2.840.113556.1.4.1941"

_sudo_cache = {}
_SUDO_CACHE_TTL = 60

_openldap_admins_cache = {}


def openldap_admin_users(identity_client: SocaIdentityProviderClient) -> SocaResponse:
    """message is the set of usernames holding a sudoRole under DIRECTORY_ADMIN_SEARCH_BASE."""
    _cached = _openldap_admins_cache.get("admins")
    if _cached and (time.time() - _cached[1]) < _SUDO_CACHE_TTL:
        return SocaResponse(success=True, message=_cached[0])

    _roles = identity_client.search(
        base=config.Config.DIRECTORY_ADMIN_SEARCH_BASE,
        filter="(objectClass=sudoRole)",
        attr_list=["sudoUser"],
    )
    if not _roles.success:
        return _roles
    _admins = frozenset(
        _u for _entry in _roles.message for _u in (_entry[1] or {}).get("sudoUser", [])
    )
    _openldap_admins_cache["admins"] = (_admins, time.time())
    return SocaResponse(success=True, message=_admins)


def _forget_admin_state(user: str) -> None:
    _sudo_cache.pop(user, None)
    _openldap_admins_cache.clear()


def admin_group_dns(identity_client: SocaIdentityProviderClient) -> SocaResponse:
    """message is the DNs of the group(s) whose membership confers admin.

    DIRECTORY_ADMIN_SEARCH_BASE is overloaded per provider in
    installer/default_config.yml: aws_ds_managed_activedirectory documents it as
    a GROUP ("Any users created in this group", cn=edhsudoadminsgroup) and
    existing_active_directory documents it as an OU ("Any users created in this
    OU"). Both readings are in the field.

    The distinction is not cosmetic. memberOf links only to groups, so an OU DN
    on the right-hand side of the nested-membership rule can never match any
    entry. Measured against a live directory: the same filter and the same
    member returned 1 hit with the group DN and 0 with the OU containing it. AD
    raises no error for it, so the miss surfaces as a plain 403 and is cached.

    Read the base once and answer with group DNs under either reading.
    """
    _base = config.Config.DIRECTORY_ADMIN_SEARCH_BASE
    if not _base:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="/configuration/UserDirectory/admins_search_base is not set"
        )

    # Is the base itself a group? Base scope, so this neither walks nor matches
    # anything below it.
    _as_group = identity_client.search(
        base=_base,
        scope=ldap.SCOPE_BASE,
        filter="(objectClass=group)",
        attr_list=["cn"],
    )
    if _as_group.success and Validators.is_list_length_equal_of(
        value=_as_group.message, number=1
    ):
        return SocaResponse(success=True, message=[_base])

    # Otherwise treat it as a container and collect the groups inside it.
    _groups = identity_client.search(
        base=_base,
        scope=ldap.SCOPE_SUBTREE,
        filter="(objectClass=group)",
        attr_list=["cn"],
    )
    if not _groups.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to read admins_search_base {_base}: {_groups.message}"
        )
    if not _groups.message:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"admins_search_base {_base} is neither a group nor a container "
                f"holding one, so no user can be resolved as an administrator"
            )
        )
    return SocaResponse(success=True, message=[_dn for _dn, _attrs in _groups.message])


def _single_admin_group_dn(identity_client: SocaIdentityProviderClient) -> SocaResponse:
    """message is the one group to write membership into, for grant and revoke.

    A container holding exactly one group is unambiguous. More than one is not,
    and picking for the operator would grant admin through a group they did not
    name, so it is refused with the candidates listed.
    """
    _dns = admin_group_dns(identity_client=identity_client)
    if not _dns.success:
        return _dns
    if not Validators.is_list_length_equal_of(value=_dns.message, number=1):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"admins_search_base {config.Config.DIRECTORY_ADMIN_SEARCH_BASE} "
                f"holds {len(_dns.message)} groups, so the one to modify is "
                f"ambiguous: {_dns.message}. Point admins_search_base at a "
                f"single group."
            )
        )
    return SocaResponse(success=True, message=_dns.message[0])


def _nested_membership_filter(group_dns: list) -> str:
    """OR of nested-membership clauses over every group DN."""
    _escape = SocaIdentityProviderClient.escape_filter_value
    return "".join(
        f"(memberOf:{_IN_CHAIN}:={_escape(value=_dn)})" for _dn in group_dns
    )


def _admin_membership(identity_client: SocaIdentityProviderClient, user: str) -> SocaResponse:
    """message is True when the directory lists user as an admin, False when it does not."""
    # Escape user input before building the LDAP filter: without it, user="*" (or a value
    # containing "(", ")" or "\") would change the filter and could match other entries.
    _escape = SocaIdentityProviderClient.escape_filter_value
    if config.Config.DIRECTORY_AUTH_PROVIDER in ["openldap", "existing_openldap"]:
        _user_filter = f"(&(objectClass=sudoRole)(sudoUser={_escape(value=user)}))"
        _attr_list = ["cn"]
        _search_base = config.Config.DIRECTORY_ADMIN_SEARCH_BASE
    else:
        # Look the user up by sAMAccountName and let AD evaluate the (nested) membership of the
        # admin group, as check_ad_authentication_groups() does. Building the user's DN as
        # cn=<user>,<people search base> only matches directories where the CN equals the login
        # and all users sit directly under the people search base; in an existing AD the CN is
        # usually the display name and users are spread over many OUs.
        #
        # The admin base may be the group itself or a container holding it, so it
        # is resolved to group DNs first: memberOf links only to groups and an OU
        # on the right-hand side of the rule matches nothing. See
        # admin_group_dns().
        _admin_groups = admin_group_dns(identity_client=identity_client)
        if not _admin_groups.success:
            return _admin_groups
        _user_filter = (
            f"(&(objectCategory=person)(objectClass=user)"
            f"(sAMAccountName={_escape(value=user)})"
            f"(|{_nested_membership_filter(group_dns=_admin_groups.message)}))"
        )
        _attr_list = ["sAMAccountName"]
        _search_base = config.Config.DIRECTORY_PEOPLE_SEARCH_BASE

    _is_sudo = identity_client.search(
        base=_search_base,
        filter=_user_filter,
        attr_list=_attr_list,
    )
    if not _is_sudo.success:
        return _is_sudo
    return SocaResponse(
        success=True, message=Validators.is_list_length_equal_of(value=_is_sudo.message, number=1)
    )


class Sudo(Resource):
    @private_api
    def get(self):
        """
        Check user sudo permissions
        ---
        openapi: 3.1.0
        operationId: checkUserSudoPermissions
        tags:
          - User Management
        summary: Check user sudo permissions
        description: Verify if a specific user has sudo/administrator privileges in the LDAP directory
        security:
          - socaAuth: []
        parameters:
          - name: user
            in: query
            required: true
            schema:
              type: string
              minLength: 1
              maxLength: 64
              pattern: '^[a-zA-Z0-9._-]+$'
              example: "john.doe"
            description: Username to check sudo permissions for
        responses:
          '200':
            description: Successfully checked sudo permissions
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
                      example: "john.doe has SUDO permissions"
          '203':
            description: User does not have sudo permissions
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
                      example: "john.doe does not have SUDO permissions"
          '400':
            description: Missing required parameter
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
                      example: "Missing required parameter: user"
          '500':
            description: Internal server error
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
                      example: "Unable to check SUDO permissions"
        components:
          securitySchemes:
            socaAuth:
              type: apiKey
              in: header
              name: X-EDH-USER
              description: EDH username for authentication
            socaToken:
              type: apiKey
              in: header
              name: X-EDH-TOKEN
              description: EDH authentication token
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="args")
        args = parser.parse_args()
        user = args["user"]
        if user is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        cached = _sudo_cache.get(user)
        if cached and (time.time() - cached[1]) < _SUDO_CACHE_TTL:
            if cached[0]:
                return SocaResponse(success=True, message=_(f"{user} has SUDO permissions")).as_flask()
            else:
                return SocaResponse(success=False, message=_(f"{user} does not have SUDO permissions"), status_code=403).as_flask()

        try:
            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()
            _is_sudo = _admin_membership(identity_client=_soca_identity_client, user=user)
            if _is_sudo.success:
                if _is_sudo.message:
                    _sudo_cache[user] = (True, time.time())
                    return SocaResponse(
                        success=True, message=_(f"{user} has SUDO permissions")
                    ).as_flask()
                else:
                    _sudo_cache[user] = (False, time.time())
                    return SocaResponse(
                        success=False, message=_(f"{user} does not have SUDO permissions"), status_code=403
                    ).as_flask()
            else:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to check SUDO permissions because of {_is_sudo.message}"
                ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()

    @admin_api
    @feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="api")
    @directory_writable(mode="api")
    def post(self):
        """
        Grant sudo permissions
        ---
        openapi: 3.1.0
        operationId: grantUserSudoPermissions
        tags:
          - User Management
        summary: Grant sudo permissions
        description: Grant sudo/administrator privileges to a user and update their API key scope
        security:
          - socaAuth: []
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - user
                properties:
                  user:
                    type: string
                    description: Username to grant sudo permissions to
                    minLength: 1
                    maxLength: 64
                    pattern: '^[a-zA-Z0-9._-]+$'
                    example: "john.doe"
        responses:
          '200':
            description: Successfully granted sudo permissions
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
                      example: "john.doe has now SUDO permissions"
          '400':
            description: Missing required parameter or invalid request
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
                      example: "Missing required parameter: user"
          '500':
            description: Failed to grant sudo permissions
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
                      example: "Unable to grant SUDO permission to john.doe"
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="form")
        args = parser.parse_args()
        user = args["user"]
        if user is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        try:
            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()
            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                # escape_dn_chars: a "," or "=" in user must not change the DN structure
                _dn_user = f"cn={escape_dn_chars(user)},{config.Config.DIRECTORY_ADMIN_SEARCH_BASE}"
                _attrs = [
                    (
                        "objectClass",
                        ["top".encode("utf-8"), "sudoRole".encode("utf-8")],
                    ),
                    ("sudoHost", ["ALL".encode("utf-8")]),
                    ("sudoUser", [str(user).encode("utf-8")]),
                    ("sudoCommand", ["ALL".encode("utf-8")]),
                ]
                _add_sudo = _soca_identity_client.add(dn=_dn_user, mod_list=_attrs)
            else:
                # with AD, there is no concept of Sudoers OU, instead we rely on group membership
                _admin_group = _single_admin_group_dn(
                    identity_client=_soca_identity_client
                )
                if not _admin_group.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to grant SUDO permission to {user} because {_admin_group.message}"
                    ).as_flask()
                _dn_sudoers_group = _admin_group.message
                # The object's REAL DN, not cn=<user>,<people base>: in a
                # customer directory the cn is usually the display name and the
                # account may sit in any OU, so a composed DN names no object
                # and the modify silently confers nothing.
                _resolved_dn = resolve_user_dn(user=user)
                if not _resolved_dn.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to grant SUDO permission to {user} because its directory entry could not be resolved: {_resolved_dn.message}"
                    ).as_flask()
                _dn_user = _resolved_dn.message
                _add_sudo = _soca_identity_client.modify(
                    dn=_dn_sudoers_group,
                    mod_list=[(ldap.MOD_ADD, "member", [_dn_user.encode("utf-8")])],
                )

            if _add_sudo.success:
                _forget_admin_state(user=user)
                return SocaResponse(
                    success=True, message=_(f"{user} has now SUDO permissions")
                ).as_flask()

            _forget_admin_state(user=user)
            _is_sudo = _admin_membership(identity_client=_soca_identity_client, user=user)
            if _is_sudo.success and _is_sudo.message is True:
                logger.info(f"{user} is already an admin, grant request is a no-op: {_add_sudo.get('message')}")
                return SocaResponse(
                    success=True, message=_(f"{user} already has Admin permission")
                ).as_flask()

            logger.error(f"Unable to grant SUDO permission to {user}: {_add_sudo.get('message')}")
            return SocaResponse(
                success=False,
                message=_(f"Unable to grant SUDO permission to {user} because of {_add_sudo.get('message')}"),
            ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()

    @admin_api
    @feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="api")
    @directory_writable(mode="api")
    def delete(self):
        """
        Revoke sudo permissions
        ---
        openapi: 3.1.0
        operationId: revokeUserSudoPermissions
        tags:
          - User Management
        summary: Revoke sudo permissions
        description: Remove sudo/administrator privileges from a user and downgrade their API key scope
        security:
          - socaAuth: []
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - user
                properties:
                  user:
                    type: string
                    description: Username to revoke sudo permissions from
                    minLength: 1
                    maxLength: 64
                    pattern: '^[a-zA-Z0-9._-]+$'
                    example: "john.doe"
        responses:
          '200':
            description: Successfully revoked sudo permissions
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
                      example: "john.doe does not have admin permission anymore"
          '400':
            description: Missing required parameter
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
                      example: "Missing required parameter: user"
          '500':
            description: Failed to revoke sudo permissions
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
                      example: "Unable to remove admin permission for john.doe"
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="form")
        args = parser.parse_args()
        user = args["user"]
        if user is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        try:
            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()
            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                dn_user = f"cn={escape_dn_chars(user)},{config.Config.DIRECTORY_ADMIN_SEARCH_BASE}"
                _delete_sudo = _soca_identity_client.delete(dn=dn_user)
            else:
                _admin_group = _single_admin_group_dn(
                    identity_client=_soca_identity_client
                )
                if not _admin_group.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to remove admin permission for {user} because {_admin_group.message}"
                    ).as_flask()
                _dn_sudoers_group = _admin_group.message
                # Same as the grant path: the member value must be the object's
                # real DN or the MOD_DELETE removes nothing.
                _resolved_dn = resolve_user_dn(user=user)
                if not _resolved_dn.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to remove admin permission for {user} because its directory entry could not be resolved: {_resolved_dn.message}"
                    ).as_flask()
                _dn_user = _resolved_dn.message
                _delete_sudo = _soca_identity_client.modify(
                    dn=_dn_sudoers_group,
                    mod_list=[(ldap.MOD_DELETE, "member", [_dn_user.encode("utf-8")])],
                )

            if _delete_sudo.get("success"):
                _forget_admin_state(user=user)
                return SocaResponse(
                    success=True,
                    message=_(f"{user} does not have admin permission anymore"),
                ).as_flask()

            _forget_admin_state(user=user)
            _is_sudo = _admin_membership(identity_client=_soca_identity_client, user=user)
            if _is_sudo.success and _is_sudo.message is False:
                logger.info(f"{user} is not an admin, revoke request is a no-op: {_delete_sudo.get('message')}")
                return SocaResponse(
                    success=True,
                    message=_(f"{user} does not have Admin permission"),
                ).as_flask()

            logger.error(f"Unable to remove admin permission for {user}: {_delete_sudo.get('message')}")
            return SocaResponse(
                success=False,
                message=_(f"Unable to remove admin permission for {user} because of {_delete_sudo.get('message')}"),
            ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()