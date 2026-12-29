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
import sys
import os
from decorators import restricted_api
import logging
from utils.error import SocaError
from utils.identity_provider_client import (
    SocaIdentityProviderClient,
    BIND_FAILED_MESSAGE,
    BIND_FAILED_STATUS_CODE,
    BIND_UNAVAILABLE_MESSAGE,
    BIND_UNAVAILABLE_STATUS_CODE,
    POST_BIND_FAILURE_STATUS_CODE,
    resolve_login_name,
)
from utils.response import SocaResponse
from utils.validators import Validators
from utils.cache.decorator import soca_cache
from utils import auth_response_deadline
import pathlib
import config
import re
from api.v1.ldap.user import create_home, adopt_home, check_ad_authentication_groups
import pwd

logger = logging.getLogger("soca_logger")

_OPENLDAP_PROVIDERS = ("openldap", "existing_openldap")


_NETBIOS_PATTERN = r"[A-Za-z0-9._-]{1,15}"


@soca_cache(prefix="directory_netbios", ttl=3600, serializer="json")
def _directory_netbios(domain_name: str) -> SocaResponse:
    """nETBIOSName the directory itself publishes for domain_name."""
    _client = SocaIdentityProviderClient()
    _init = _client.initialize(
        bind_timeout_seconds=auth_response_deadline.bind_timeout_seconds().message
    )
    if not _init.success:
        return _init
    try:
        _bind = _client.bind_as_service_account()
        if not _bind.success:
            return _bind
        _base_dn = _client.ldap_base_dn
        if not Validators.is_string_not_empty(value=_base_dn):
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper="the directory reported no base DN"
            )
        _partitions = _client.search(
            base=f"CN=Partitions,CN=Configuration,{_base_dn}",
            filter=(
                f"(&(objectClass=crossRef)(dnsRoot="
                f"{SocaIdentityProviderClient.escape_filter_value(value=domain_name)}))"
            ),
            attr_list=["nETBIOSName"],
        )
    finally:
        _client.release_tgt()
    if not _partitions.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"unable to read nETBIOSName for {domain_name}: {_partitions.message}"
        )
    for _dn, _attrs in _partitions.message:
        for _name in _attrs.get("nETBIOSName") or []:
            if Validators.is_string_not_empty(value=_name) and re.fullmatch(
                _NETBIOS_PATTERN, _name
            ):
                return SocaResponse(success=True, message=_name)
    return SocaError.IDENTITY_PROVIDER_ERROR(
        helper=f"the directory published no nETBIOSName for {domain_name}"
    )


def _expected_netbios(domain_name: str) -> str:
    """The short name this domain answers Who-Am-I with.

    An AD NetBIOS name need not be the first DNS label, and a wrong value here
    refuses every login, so the directory's own nETBIOSName is read when
    short_name is unset. The first DNS label stays as the last resort.
    """
    _short_name = config.Config.DIRECTORY_NETBIOS
    if Validators.is_string_not_empty(value=_short_name) and re.fullmatch(
        _NETBIOS_PATTERN, _short_name
    ):
        return _short_name
    _published = _directory_netbios(domain_name=domain_name)
    if _published.success:
        return _published.message
    logger.warning(
        "Falling back to the first DNS label of %s as the NetBIOS name because "
        "/configuration/UserDirectory/short_name is unset and the directory "
        "could not be read: %s. Set short_name when they differ",
        domain_name,
        _published.message,
    )
    return domain_name.split(".", 1)[0]


def _bind_designated_object(
    identity_client: SocaIdentityProviderClient,
    typed: str,
    resolved_dn: str,
    resolved_login: str,
) -> SocaResponse:
    """Whether the account the bind authenticated is the account that was resolved.

    The bind and the resolve read different attributes, so each can land on a
    different object: on Active Directory the bind name matches an explicit
    userPrincipalName anywhere in the forest before it falls back to
    sAMAccountName + "@" + domain, while the resolve searches login_attributes
    under people_search_base. The bound account is therefore read back from the
    directory itself, through the Who-Am-I extended operation, rather than
    inferred from a search this cluster scopes. Fails closed: anything that
    cannot be confirmed to be the same object is refused.
    """
    if config.Config.DIRECTORY_AUTH_PROVIDER in _OPENLDAP_PROVIDERS:
        # bind_as_user binds uid=<typed> under the people search base.
        _bound_uid = SocaIdentityProviderClient.first_rdn_value(dn=resolved_dn)
        if _bound_uid.lower() == typed.lower():
            return SocaResponse(success=True, message="same object")
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the bind used uid={typed} and the login resolved to {resolved_dn}"
        )

    _domain_name = config.Config.DIRECTORY_DOMAIN_NAME
    if not Validators.is_string_not_empty(value=_domain_name):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="/configuration/UserDirectory/domain_name is not set, so the bound account cannot be identified"
        )

    _principal = identity_client.bound_principal
    if not Validators.is_string_not_empty(value=_principal):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="the directory did not report which account the bind authenticated"
        )

    _kind, _, _authzid = _principal.partition(":")
    _kind = _kind.lower()
    if _kind == "dn":
        if SocaIdentityProviderClient.same_dn(first=_authzid, second=resolved_dn):
            return SocaResponse(success=True, message="same object")
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the bind authenticated {_principal}, not {resolved_dn}"
        )

    if _kind != "u":
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the directory reported an unreadable bound account {_principal}"
        )

    # Active Directory answers Who-Am-I with u:<NetBIOS domain>\<sAMAccountName>.
    _bound_domain, _, _bound_account = _authzid.rpartition("\\")
    if not Validators.is_string_not_empty(value=_bound_account):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the bound account {_principal} names no account"
        )

    _netbios = _expected_netbios(domain_name=_domain_name)
    if _bound_domain.lower() != _netbios.lower():
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the bind authenticated {_principal}, which is not in {_netbios}"
        )
    if _bound_account.lower() != resolved_login.lower():
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"the bind authenticated {_principal}, not {resolved_login}"
        )
    return SocaResponse(success=True, message="same object")


class Authenticate(Resource):
    # Root key only: a caller must already hold the credentials it checks.
    @restricted_api
    def post(self):
        """
        Authenticate user credentials
        ---
        openapi: 3.1.0
        operationId: authenticateLdapUser
        tags:
          - LDAP management
        summary: Authenticate user credentials
        description: Validate LDAP user credentials and create home directory if needed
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
                  - password
                properties:
                  user:
                    type: string
                    description: Username or DN to authenticate
                    minLength: 1
                    maxLength: 256
                    example: "john.doe"
                  password:
                    type: string
                    description: Password for authentication
                    minLength: 1
                    format: password
                    example: "userPassword123!"
        responses:
          '200':
            description: Authentication successful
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
                      description: >
                        The directory's own view of the authenticated account.
                        "user" is the canonical account name the directory
                        holds, which is NOT necessarily the name that was
                        posted: a caller may log in with any attribute listed
                        in /configuration/UserDirectory/login_attributes, and
                        every downstream lookup keys on "user". Callers MUST
                        use it rather than the name they sent.
                      properties:
                        user:
                          type: string
                          example: "squaint"
                        dn:
                          type: string
                          example: "CN=Sean Quaint,OU=Users,DC=example,DC=com"
                        detail:
                          type: string
                          example: "User authenticated successfully"
          '210':
            description: Invalid credentials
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
                      example: "Invalid username or password"
          '400':
            description: Missing required parameters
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
          '401':
            description: Unauthorized access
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
                      example: "Unauthorized"
          '500':
            description: Backend error during authentication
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
                      example: "Unable to connect to LDAP server"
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
        from utils.oidc_provider import password_login_allowed

        # The same gate the password surfaces apply, restated on the one
        # endpoint that performs the bind, so a caller that reaches it without
        # passing through them cannot check a password on an SSO-only cluster.
        if password_login_allowed().get("message") is not True:
            return SocaError.SSO_REQUIRED().as_flask()

        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="form")
        parser.add_argument("password", type=str, location="form")
        args = parser.parse_args()

        if args.get("user", None) is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()
        
        # LOGIN_REGEX_PATTERN, not USER_REGEX_PATTERN: what may be TYPED here is
        # wider than what EDH may CREATE, by "@", so a full userPrincipalName is
        # accepted. The typed string is resolved to the directory's canonical
        # name below and never used as an identifier itself.
        if re.match(config.Config.LOGIN_REGEX_PATTERN, args["user"]):
            user = args["user"].lower()
        else:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"User {args['user']} is not valid, must match {config.Config.LOGIN_REGEX_PATTERN} (alpha-numerical characters plus _ . - for the account name, 31 chars max, optionally followed by @ and the realm)"
            ).as_flask()

        password = args.get("password", "")
        if not password:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="password").as_flask()

        try:
            _soca_identity_client = SocaIdentityProviderClient()
            # Bound the BIND, not the request. A bind slower than this is
            # reported as a failure and the caller's deadline still answers on
            # time; without the bound a slow bind is answered late and its
            # duration is observable. Post-bind work below is deliberately
            # outside it.
            _soca_identity_client.initialize(
                bind_timeout_seconds=auth_response_deadline.bind_timeout_seconds().message
            )

            # note: we can pass user as just username or entire base_dn. SocaIdentityProvider will automatically update it
            _user_bind = _soca_identity_client.bind_as_user(dn=user, password=password)
            if _user_bind.success:
                logger.info(
                    f"Successful Login for {user}, resolving it to the directory's canonical name"
                )
                # The bind proves the password, not which name was typed: AD
                # accepts both the userPrincipalName and
                # sAMAccountName + "@" + domain for the same account. Resolve
                # once, here, and use ONLY the canonical name from this point on
                # -- every check below, the home directory and the session all
                # key on it.
                _resolved = resolve_login_name(login=user)
                if not _resolved.success:
                    logger.error(
                        f"Valid credentials but {user} could not be resolved in the directory: {_resolved.message}"
                    )
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper="User could not be found in the directory OU. See logs for more details.",
                        status_code=POST_BIND_FAILURE_STATUS_CODE,
                    ).as_flask()

                _typed_login = user
                user = _resolved.message["username"]
                _user_dn = _resolved.message["dn"]

                _same_account = _bind_designated_object(
                    identity_client=_soca_identity_client,
                    typed=_typed_login,
                    resolved_dn=_user_dn,
                    resolved_login=user,
                )
                if not _same_account.success:
                    logger.error(
                        "Refusing the login: %s authenticated an account other than %s (%s): %s",
                        _typed_login,
                        user,
                        _user_dn,
                        _same_account.message,
                    )
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper="Your login does not identify a single directory account on this cluster. Contact your administrator.",
                        status_code=POST_BIND_FAILURE_STATUS_CODE,
                    ).as_flask()

                _check_groups = check_ad_authentication_groups(username=user)
                if not _check_groups.get("success"):
                    logger.error(
                        f"Valid credentials but {user} is not allowed to log in: {_check_groups.get('message')}. Verify group membership or update /configuration/UserDirectory/ad_authentication_groups if needed."
                    )
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper="Authentication successful, but your account does not belong to any of the groups allowed to access EDH. Contact your administrator to be added to an authorized group.",
                        status_code=POST_BIND_FAILURE_STATUS_CODE,
                    ).as_flask()

                logger.info(
                    f"{user=} exist in OU, doing a final test to see if the user available on the current system via sssd"
                )

                try:
                    pwd.getpwnam(user)
                    logger.info(f"{user=} exists on this system.")
                except KeyError:
                    logger.error(
                        f"{user=} does not exist on this system as pwd.getpwnam() failed. try to run id <user> and verify sssd.conf ."
                    )
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper="Account not available on this cluster. Contact your administrator.",
                        status_code=POST_BIND_FAILURE_STATUS_CODE,
                    ).as_flask()

                logger.info(
                    f"Successful Login for {user} and user exist in OU, checking if user has a valid EDH home ..."
                )
                _home_dir = pathlib.Path(f"{config.Config.USER_HOME}/{user}")
                _home_group = f"{user}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
                if os.path.lexists(_home_dir):
                    # Existence alone is not enough: a node-side mkdir can leave
                    # the home owned by root, which the user cannot write to.
                    _adopt_home = adopt_home(username=user, group=_home_group)
                    if _adopt_home.success is False:
                        return SocaError.IDENTITY_PROVIDER_ERROR(
                            helper=f"{_home_dir} is not usable as a home directory for {user}. See log for more details.",
                            status_code=POST_BIND_FAILURE_STATUS_CODE,
                        ).as_flask()
                    logger.info(f"{_home_dir} {_adopt_home.message}.")
                else:
                    # Handle case where user login from external AD/LDAP and user was not specifically created by SOCA or if $HOME has been deleted
                    logger.info(f"{_home_dir} does not already exist, creating it ...")
                    # Search for the pattern in the provided DN
                    create_home(
                        username=user,
                        group=_home_group,
                    )

            if not _user_bind.success:
                # Re-assert the constant. bind_as_user already normalizes
                # this; stating it again here means a future change upstream
                # cannot reopen the oracle through this endpoint.
                #
                # Deliberately NOT held. @restricted_api admits the root key
                # only, so every caller is a password surface that already
                # holds the whole attempt to the deadline. A second deadline
                # here would consume the outer one's budget and answer it late.
                if _user_bind.status_code == BIND_UNAVAILABLE_STATUS_CODE:
                    return SocaResponse(
                        success=False,
                        message=BIND_UNAVAILABLE_MESSAGE,
                        status_code=BIND_UNAVAILABLE_STATUS_CODE,
                    ).as_flask()
                return SocaResponse(
                    success=False,
                    message=BIND_FAILED_MESSAGE,
                    status_code=BIND_FAILED_STATUS_CODE,
                ).as_flask()

            # The caller MUST put "user" in the session, not the name it posted:
            # they differ whenever the user typed a UPN whose prefix is not the
            # account name. "detail" keeps the directory's own message on the
            # success path, where it is safe and where callers already read it.
            return SocaResponse(
                success=True,
                message={
                    "user": user,
                    "dn": _user_dn,
                    "detail": _user_bind.message,
                },
            ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()
