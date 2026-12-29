# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import os
import re
import logging
import shutil
import ssl
import tempfile
from utils.error import SocaError
from utils.config import SocaConfig, get_optional_config
from utils.aws.secretsmanager_client import SocaSecret
from utils.response import SocaResponse
from utils.cast import SocaCastEngine
from utils.reserved_usernames import check_username_not_reserved
from utils.subprocess_client import SocaSubprocessClient, subprocess_message_as_dict
from utils.validators import Validators
from utils.cast import SocaCastEngine
import ldap
import ldap.sasl
from ldap.dn import escape_dn_chars, str2dn
from ldap.filter import escape_filter_chars
from typing import Optional, Literal, List

logger = logging.getLogger("soca_logger")

# The only message a failed bind reports to a caller. Constant on purpose: any
# variation between "wrong password" and "no such account" tells an
# unauthenticated caller which usernames exist. The reason goes to the log.
BIND_FAILED_MESSAGE = "Invalid username or password."

# Carried by a failure that happened AFTER a successful bind -- not a member of
# an allowed group, not present on the controller, people-OU misconfigured.
# Reaching one of those requires already holding valid credentials for the
# account, so its message and its timing reveal nothing about which usernames
# exist, and an outer route may surface both. Distinguished by status code
# rather than by matching message text.
POST_BIND_FAILURE_STATUS_CODE = 403

BIND_FAILED_STATUS_CODE = 401
BIND_UNAVAILABLE_STATUS_CODE = 503
BIND_UNAVAILABLE_MESSAGE = "Authentication is temporarily unavailable. Try again shortly."

# Directory unreachable. Raised the same for every username.
BIND_UNAVAILABLE_ERRORS = (
    ldap.SERVER_DOWN,
    ldap.TIMEOUT,
    ldap.UNAVAILABLE,
    ldap.BUSY,
    ldap.CONNECT_ERROR,
)

EDH_PRODUCT_ROOT = "/opt/edh"
DIRECTORY_CA_FILENAME = "directory_ca.pem"

# Longest login value a diagnostic message carries before it is truncated.
LOG_VALUE_MAX_CHARS = 128


def for_message(value) -> str:
    """A caller-supplied login value, made safe to put in a log line.

    The value reaches the LDAP filter escaped, but a diagnostic message is
    plain text: a newline or a carriage return in it forges a log entry, and an
    unbounded value floods the log. Non-printable characters become "?" rather
    than vanishing, so a value that carried one is still visible as wrong.
    """
    if not Validators.is_string(value=value):
        return repr(value)
    _clean = "".join(_char if _char.isprintable() else "?" for _char in value)
    if Validators.is_string_length_greater_than(
        value=_clean, number=LOG_VALUE_MAX_CHARS
    ):
        return f"{_clean[:LOG_VALUE_MAX_CHARS]}...[truncated]"
    return _clean

# KRB5CCNAME is process-wide, so each cache records what it displaced.
_PREVIOUS_KRB5CCNAME = {}

GSSAPI = "gssapi"
LDAPS_VERIFIED = "ldaps_verified"
LDAPS_UNVERIFIED = "ldaps_unverified"
SIMPLE = "simple"

# Strongest first. Everything below GSSAPI either needs an operator-supplied CA
# or puts the service account password on the wire.
METHOD_ORDER = (GSSAPI, LDAPS_VERIFIED, LDAPS_UNVERIFIED, SIMPLE)


def directory_ca_file() -> SocaResponse:
    """Path on this node to the directory CA, or None when none is configured.

    ldap_tls_ca_file is returned unchanged. ldap_tls_ca_pem is written to
    /opt/edh/<cluster_id>/certs/directory_ca.pem and that path returned, so a
    change to the key reaches every consumer without a node recycle.
    """
    _ca_file_result = get_optional_config(
        key="/configuration/UserDirectory/ldap_tls_ca_file"
    )
    if not _ca_file_result.success:
        return _ca_file_result
    _ca_file = _ca_file_result.message
    if Validators.is_string_not_empty(value=_ca_file):
        if not os.path.isfile(_ca_file):
            return SocaResponse(
                success=False,
                message=f"ldap_tls_ca_file {_ca_file} does not exist on this node",
            )
        return SocaResponse(success=True, message=_ca_file)

    _ca_pem_result = get_optional_config(
        key="/configuration/UserDirectory/ldap_tls_ca_pem"
    )
    if not _ca_pem_result.success:
        return _ca_pem_result
    _ca_pem = _ca_pem_result.message
    if not Validators.is_string_not_empty(value=_ca_pem):
        return SocaResponse(success=True, message=None)

    _cluster_id = os.environ.get("EDH_CLUSTER_ID")
    if not Validators.is_string_not_empty(value=_cluster_id):
        return SocaResponse(
            success=False,
            message=(
                "EDH_CLUSTER_ID is not set, cannot resolve a path for "
                "ldap_tls_ca_pem"
            ),
        )

    _content = _ca_pem if _ca_pem.endswith("\n") else f"{_ca_pem}\n"
    _directory = f"{EDH_PRODUCT_ROOT}/{_cluster_id}/certs"
    _path = f"{_directory}/{DIRECTORY_CA_FILENAME}"

    try:
        if os.path.isfile(_path):
            with open(_path, "r", encoding="utf-8") as _current:
                if Validators.is_string_equal(value=_current.read(), other=_content):
                    return SocaResponse(success=True, message=_path)

        os.makedirs(_directory, mode=0o755, exist_ok=True)
        _handle, _staged = tempfile.mkstemp(dir=_directory, suffix=".pem")
        with os.fdopen(_handle, "w", encoding="utf-8") as _staged_file:
            _staged_file.write(_content)
        os.chmod(_staged, 0o644)
        os.replace(_staged, _path)
    except OSError as err:
        return SocaResponse(
            success=False,
            message=f"Unable to write ldap_tls_ca_pem to {_path} due to {err}",
        )

    logger.info("Wrote the configured directory CA to %s", _path)
    return SocaResponse(success=True, message=_path)


def kerberos_principal(principal: str) -> str:
    """Uppercase the realm; a lowercase UPN makes kinit report a KDC mismatch."""
    if "@" not in principal:
        return principal
    _user, _, _realm = principal.rpartition("@")
    return f"{_user}@{_realm.upper()}"


def kinit(principal: str, password: Optional[str]) -> SocaResponse:
    """Cache a TGT in a private directory. The password is spent locally.

    The cache holds a usable credential, so it goes in a directory this process
    creates at mode 0700 under an unpredictable name rather than at a path
    another local user could pre-create. Pass the returned directory to
    release_ccache once the bind that needs it is done.
    """
    _principal = kerberos_principal(principal=principal)
    try:
        _directory = tempfile.mkdtemp(prefix="edh_ccache_")
        os.chmod(_directory, 0o700)
    except OSError as err:
        return SocaError.SUBPROCESS_ERROR(
            helper=f"Unable to create a credential cache directory due to {err}"
        )
    _ccache = os.path.join(_directory, "krb5cc")

    if password is None:
        _command = f"kinit -k -c {_ccache} {_principal}"
        _input = None
    else:
        _command = f"kinit -c {_ccache} {_principal}"
        _input = password

    _result = SocaSubprocessClient(run_command=_command).run(
        timeout=30, input=_input
    )
    if not _result.success:
        release_ccache(directory=_directory, restore_environment=False)
        _detail = subprocess_message_as_dict(message=_result.message)
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"kinit failed for {_principal}: {str(_detail.get('stderr') or '').strip()}"
        )

    _PREVIOUS_KRB5CCNAME[_directory] = os.environ.get("KRB5CCNAME")
    os.environ["KRB5CCNAME"] = f"FILE:{_ccache}"
    return SocaResponse(
        success=True, message={"ccache": _ccache, "directory": _directory}
    )


def release_ccache(directory: str, restore_environment: bool = True) -> None:
    """Remove a credential cache directory and put KRB5CCNAME back."""
    if restore_environment and directory in _PREVIOUS_KRB5CCNAME:
        _previous = _PREVIOUS_KRB5CCNAME.pop(directory)
        if _previous is None:
            os.environ.pop("KRB5CCNAME", None)
        else:
            os.environ["KRB5CCNAME"] = _previous
    else:
        _PREVIOUS_KRB5CCNAME.pop(directory, None)
    shutil.rmtree(directory, ignore_errors=True)


def is_initialized(func):
    def wrapper(self, *args, **kwargs):
        if self._conn is None:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper="LDAP connection not initialized, call SocaIdentityProviderClient().initialize() first"
            )
        return func(self, *args, **kwargs)

    return wrapper


class SocaIdentityProviderClient:
    # Published so a caller does not import python-ldap only to name a
    # constant this client's own search and initialize already take.
    SCOPE_BASE = ldap.SCOPE_BASE
    SCOPE_ONELEVEL = ldap.SCOPE_ONELEVEL
    SCOPE_SUBTREE = ldap.SCOPE_SUBTREE
    OPT_REFERRALS = ldap.OPT_REFERRALS
    MOD_REPLACE = ldap.MOD_REPLACE
    MOD_DELETE = ldap.MOD_DELETE
    MOD_ADD = ldap.MOD_ADD

    def __init__(
        self,
        provider: Optional[str] = None,
        ldap_endpoint: Optional[str] = None,
        ldap_base_dn: Optional[str] = None,
    ):
        # Not a default argument: those evaluate once at import, which would
        # need AWS credentials to import this module and would pin the value
        # for the process lifetime.
        if provider is None:
            provider = (
                SocaConfig(key="/configuration/UserDirectory/provider")
                .get_value()
                .get("message")
            )
        self._provider = provider.lower()
        self._ldap_endpoint = None
        self._ldap_base_dn = None
        self._ldap_domain_name = (
            SocaConfig(key="/configuration/UserDirectory/domain_name")
            .get_value()
            .get("message")
        )
        self._ldap_people_search_base = (
            SocaConfig(key="/configuration/UserDirectory/people_search_base")
            .get_value()
            .get("message")
        )
        self._ldap_group_search_base = (
            SocaConfig(key="/configuration/UserDirectory/group_search_base")
            .get_value()
            .get("message")
        )
        self._ldap_admins_search_dn = (
            SocaConfig(key="/configuration/UserDirectory/admins_search_base")
            .get_value()
            .get("message")
        )
        self._domain_controller_ips = (
            SocaConfig(key="/configuration/UserDirectory/domain_controller_ips")
            .get_value(default=[], return_as=list)
            .get("message")
        )
        _secret_arn_result = get_optional_config(
            key="/configuration/UserDirectory/service_account_secret_arn"
        )
        if not _secret_arn_result.success:
            logger.error(
                "Unable to read service_account_secret_arn: %s",
                _secret_arn_result.message,
            )
        self._service_account_secret_arn = (
            _secret_arn_result.message if _secret_arn_result.success else None
        )
        self._ldap_auth_method = (
            SocaConfig(key="/configuration/UserDirectory/ldap_auth_method")
            .get_value(default="auto")
            .get("message")
        )
        self._ldap_tls_verify = (
            SocaConfig(key="/configuration/UserDirectory/ldap_tls_verify")
            .get_value(default="demand")
            .get("message")
        )
        self._conn = None
        self._secure_ldap = None
        self._bind_timeout_seconds = None
        self._bound_principal = None

        logger.debug("Initializing SocaIdentityProviderClient")
        if ldap_endpoint is None:
            logger.debug("No ldap endpoint specified, retrieving value on SSM")
            self._ldap_endpoint = (
                SocaConfig(key="/configuration/UserDirectory/endpoint")
                .get_value()
                .get("message")
            )
        else:
            self._ldap_endpoint = ldap_endpoint
            logger.info("Using provided ldap endpoint %s", self._ldap_endpoint)

        if not self._domain_controller_ips:
            logger.debug(
                "No domain controller pinned, resolving %s through DNS",
                self._ldap_endpoint,
            )
        elif ldap_endpoint is not None:
            # A caller that names an endpoint means that one server: edhctl
            # measures a single named DC, and a Global Catalog candidate
            # carries both its scheme and its port.
            logger.debug(
                "Keeping the caller's endpoint %s ahead of the pinned domain controllers",
                self._ldap_endpoint,
            )
        else:
            self._ldap_endpoint = self._pinned_endpoints(
                endpoint=self._ldap_endpoint,
                addresses=self._domain_controller_ips,
            )
            logger.debug("Pinned endpoints %s", self._ldap_endpoint)

        # Retrieve LDAP Base if not specified
        if ldap_base_dn is None:
            logger.debug("No ldap base dn specified, retrieving value on SSM")
            self._ldap_base_dn = (
                SocaConfig(key="/configuration/UserDirectory/domain_base")
                .get_value()
                .get("message")
            )

        self._secure_ldap = (
            True if self.first_uri().startswith("ldaps://") else False
        )

        logger.debug(
            "Initialized SocaIdentityProviderClient for %s with %s", self._provider, self.__dict__
        )

    @property
    def provider(self) -> Optional[str]:
        return self._provider

    @property
    def ldap_endpoint(self) -> Optional[str]:
        return self._ldap_endpoint

    @property
    def ldap_base_dn(self) -> Optional[str]:
        return self._ldap_base_dn

    @property
    def ldap_domain_name(self) -> Optional[str]:
        return self._ldap_domain_name

    @property
    def ldap_people_search_base(self) -> Optional[str]:
        return self._ldap_people_search_base

    @property
    def ldap_group_search_base(self) -> Optional[str]:
        return self._ldap_group_search_base

    @property
    def ldap_admins_search_dn(self) -> Optional[str]:
        return self._ldap_admins_search_dn

    @property
    def domain_controller_ips(self) -> List[str]:
        return self._domain_controller_ips

    @property
    def bound_principal(self) -> Optional[str]:
        """The authzid the directory reported for the last successful user bind."""
        return self._bound_principal

    @property
    def service_account_secret_arn(self) -> Optional[str]:
        return self._service_account_secret_arn

    @staticmethod
    def escape_filter_value(value: str) -> str:
        """value escaped for use inside an LDAP search filter."""
        return escape_filter_chars(value)

    @staticmethod
    def escape_dn_value(value: str) -> str:
        """value escaped for use inside a DN component."""
        return escape_dn_chars(value)

    @staticmethod
    def first_rdn_value(dn) -> str:
        """Leading RDN value of a DN, or the DN itself when it does not parse."""
        if Validators.is_bytes(value=dn):
            dn = dn.decode("utf-8")
        try:
            return str2dn(dn)[0][0][1]
        except (ldap.DECODING_ERROR, IndexError):
            return dn

    @staticmethod
    def normalized_dn(dn) -> tuple:
        """DN reduced to a comparable key, ignoring case and spacing between RDNs."""
        if Validators.is_bytes(value=dn):
            dn = dn.decode("utf-8")
        try:
            return tuple(
                tuple((_a.lower(), _v.lower()) for _a, _v, _f in _rdn) for _rdn in str2dn(dn)
            )
        except ldap.DECODING_ERROR:
            return (dn.lower(),)

    @staticmethod
    def same_dn(first, second) -> bool:
        """True when two DNs name the same entry, ignoring case and spacing between RDNs."""
        return SocaIdentityProviderClient.normalized_dn(dn=first) == SocaIdentityProviderClient.normalized_dn(dn=second)

    def initialize(
        self,
        trace_level: Optional[Literal[0, 1, 2, 9]] = 0,
        ca_cert_file: Optional[str] = None,
        options: Optional[list] = None,
        bind_timeout_seconds: Optional[float] = None,
    ) -> SocaResponse:
        """
        https://www.python-ldap.org/en/python-ldap-3.4.3/reference/ldap.html
        Possible values for trace_level are:
         - 0 for no logging
         - 1 for only logging the method calls with arguments
         - 2 for logging the method calls with arguments and the complete results
         - 9 for also logging the traceback of method calls.

        bind_timeout_seconds caps how long an operation on THIS connection may
        take. It is applied to the connection object, not through
        ldap.set_option, which sets a process-wide default that would then
        apply to every connection opened afterwards. Default None leaves the
        connection unbounded, as it was before.
        """
        logger.debug(f"Initializing Identity connection for provider {self._provider}")
        try:
            # Every URI is checked: the endpoint may hold a space separated
            # list, and startswith on the whole string would pass a list whose
            # later entries are malformed.
            _uris = (self._ldap_endpoint or "").split()
            if not _uris or any(
                not _uri.startswith("ldaps://") and not _uri.startswith("ldap://")
                for _uri in _uris
            ):
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Invalid ldap endpoint {self._ldap_endpoint}, every URI must start with ldap:// or ldaps://"
                )

            if any(not re.search(r":\d+$", _uri) for _uri in _uris):
                logger.debug("No port specified in LDAP endpoint, using default")

            if not options:
                _ldap_initialize_options = []
            else:
                # Copied, so the inserts below do not accumulate in a list the
                # caller reuses across calls.
                _ldap_initialize_options = list(options)

            _caller_set_referrals = any(
                _option[0] == ldap.OPT_REFERRALS
                for _option in _ldap_initialize_options
                if Validators.is_int_equal(value=len(_option), other=2)
            )

            # Only a TLS endpoint consumes a CA, so a GSSAPI bind over ldap://
            # is not held up by a CA setting that has nothing to do with it.
            if ca_cert_file is None and self._secure_ldap:
                _resolved_ca = directory_ca_file()
                if not _resolved_ca.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"{_resolved_ca.message}"
                    )
                ca_cert_file = _resolved_ca.message

            _caller_set_options = {
                _option[0]
                for _option in _ldap_initialize_options
                if Validators.is_list_length_equal_of(value=list(_option), number=2)
            }
            _tls_context_changed = False

            if self._secure_ldap:
                _demand = Validators.is_string_equal(
                    value=self._ldap_tls_verify, other="demand"
                )
                # Fails rather than falling back to an unverified connection:
                # a silent downgrade would answer a request to verify with a
                # connection that does not, and nothing would say so.
                if _demand and not ca_cert_file:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper="ldap_tls_verify is demand and no CA is configured, so the directory certificate cannot be verified. Set ldap_tls_ca_pem or ldap_tls_ca_file, or set ldap_tls_verify to never to accept an unverified certificate."
                    )
                _require_cert = (
                    ldap.OPT_X_TLS_DEMAND if _demand else ldap.OPT_X_TLS_NEVER
                )

                # Emitted once. The same option set twice takes the last write,
                # so a second entry would decide TLS_REQCERT on list order.
                if ldap.OPT_X_TLS_REQUIRE_CERT not in _caller_set_options:
                    logger.debug(
                        "Secure LDAP: TLS_REQCERT %s",
                        (
                            "demand"
                            if _require_cert == ldap.OPT_X_TLS_DEMAND
                            else "never"
                        ),
                    )
                    _ldap_initialize_options.insert(
                        0, (ldap.OPT_X_TLS_REQUIRE_CERT, _require_cert)
                    )
                    _tls_context_changed = True

                if ca_cert_file and (
                    ldap.OPT_X_TLS_CACERTFILE not in _caller_set_options
                ):
                    logger.debug("Using CA cert file %s", ca_cert_file)
                    _ldap_initialize_options.insert(
                        0, (ldap.OPT_X_TLS_CACERTFILE, ca_cert_file)
                    )
                    _tls_context_changed = True

            # Add all LDAP options
            for option in _ldap_initialize_options:
                # note: Some options are defined automatically by SOCA such as ldap.OPT_X_TLS_REQUIRE_CERT
                # We insert them at the beginning of the array, that way the options will be set BUT can be overridden if manually specified by the user
                if len(option) != 2:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Invalid option format, must be a list of tuple (option, value). Detected {option}. List of all options {_ldap_initialize_options}"
                    )
                ldap.set_option(option[0], option[1])

            try:
                self._conn = ldap.initialize(
                    self._ldap_endpoint, trace_level=trace_level
                )
                self._bind_timeout_seconds = bind_timeout_seconds
                if bind_timeout_seconds is not None:
                    # Per-connection, so no other connection inherits it.
                    self._conn.set_option(
                        ldap.OPT_NETWORK_TIMEOUT, bind_timeout_seconds
                    )
                    self._conn.set_option(ldap.OPT_TIMEOUT, bind_timeout_seconds)
                    logger.debug(
                        "Bounded this connection to %ss",
                        bind_timeout_seconds,
                    )
                if self._provider in _AD_PROVIDERS and not _caller_set_referrals:
                    # Chasing a referral opens a new connection and binds it
                    # anonymously, which AD refuses, so a search base at or
                    # above a naming-context boundary fails outright. Set
                    # per-connection: the loop above uses ldap.set_option,
                    # whose effect is process-wide, and an openldap deployment
                    # may follow referrals legitimately.
                    self._conn.set_option(ldap.OPT_REFERRALS, 0)
                    logger.debug("Referral chasing disabled on this connection")
                if _tls_context_changed:
                    # Rebuilds this connection's TLS context from the options
                    # set above. Without it they do not reach the handshake.
                    self._conn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
                logger.debug("Successfully initialized %s client", self._provider)
                return SocaResponse(success=True, message="User is valid")
            except Exception as err:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to initialize ldap due to {err}"
                )

        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Error while verifying ldap initialize setup {err}",
            )

    def _gssapi_target(self) -> SocaResponse:
        """Endpoint a Kerberos service ticket can be issued for.

        An IP-pinned endpoint has no ldap/ SPN, and reverse DNS in a VPC answers
        with the EC2 private name rather than the directory name, so the host is
        read from the rootDSE, which AD serves without a bind.
        """
        # The first URI decides whether the endpoint is address pinned and
        # supplies the scheme and port; the probe itself goes to the whole
        # endpoint so a dead first controller does not take the bind with it.
        # dnsHostName names whichever controller answered, which is the SPN.
        # An IPv6 literal is bracketed in an LDAP URI, so the host group cannot
        # swallow a trailing :port the way an unbracketed class would.
        _match = re.match(
            r"^(ldaps?://)(\[[0-9a-fA-F:]+\]|[0-9.]+)(:\d+)?$", self.first_uri()
        )
        if not _match:
            return SocaResponse(success=True, message=self.first_uri())

        _scheme, _host, _port = _match.group(1), _match.group(2), _match.group(3) or ""
        try:
            _probe = ldap.initialize(self._ldap_endpoint)
            _probe.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
            _probe.set_option(ldap.OPT_REFERRALS, 0)
            _probe.set_option(ldap.OPT_NETWORK_TIMEOUT, 10.0)
            _root = _probe.search_s(
                "", ldap.SCOPE_BASE, "(objectClass=*)", ["dnsHostName"]
            )
            _probe.unbind_s()
        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to read rootDSE on {self._ldap_endpoint} to resolve the directory hostname for Kerberos: {err}"
            )

        _host_values = _root[0][1].get("dnsHostName") if _root else None
        if not Validators.is_list_not_empty(value=_host_values):
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"rootDSE on {self._ldap_endpoint} did not publish dnsHostName, cannot target Kerberos at a pinned IP"
            )

        _dns_host = _host_values[0]
        if Validators.is_bytes(value=_dns_host):
            _dns_host = _dns_host.decode("utf-8")
        logger.debug("Kerberos target resolved to %s", _dns_host)
        return SocaResponse(success=True, message=f"{_scheme}{_dns_host}{_port}")

    kerberos_principal = staticmethod(kerberos_principal)

    @staticmethod
    def _pinned_endpoints(endpoint: str, addresses: List[str]) -> str:
        """Every pinned address as a URI, carrying the endpoint's scheme and port.

        Returned space separated, which is what ldap.initialize takes for a list
        of servers to try in order, so one unreachable controller does not take
        identity operations with it.
        """
        _scheme = "ldap://"
        _port = ""
        if Validators.is_string_not_empty(value=endpoint):
            _match = re.match(
                r"^(ldaps?://)(?:[^:/]+|\[[0-9a-fA-F:]+\])(:\d+)?$", endpoint
            )
            if _match:
                _scheme = _match.group(1)
                _port = _match.group(2) or ""
            elif endpoint.startswith("ldaps://"):
                _scheme = "ldaps://"

        return " ".join(f"{_scheme}{_address}{_port}" for _address in addresses)

    def first_uri(self) -> str:
        """The first URI of the endpoint, which may hold a space separated list."""
        if not Validators.is_string_not_empty(value=self._ldap_endpoint):
            return ""
        return self._ldap_endpoint.split()[0]

    def _obtain_tgt(self, principal: str, password: Optional[str]) -> SocaResponse:
        """Cache a TGT for this process. The password is spent locally, never sent."""
        _tgt = kinit(principal=principal, password=password)
        if _tgt.success:
            self._ccache_directory = _tgt.message.get("directory")
        return _tgt

    def release_tgt(self) -> None:
        """Remove this client's credential cache and restore KRB5CCNAME."""
        _directory = getattr(self, "_ccache_directory", None)
        if _directory:
            release_ccache(directory=_directory)
            self._ccache_directory = None

    def _bind_gssapi(self, principal: str, password: Optional[str]) -> SocaResponse:
        """SASL/GSSAPI bind. Kerberos supplies mutual auth plus a sealed channel."""
        if self._secure_ldap:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper="GSSAPI cannot negotiate a SASL security layer inside TLS, set the endpoint to ldap:// or use ldap_auth_method simple"
            )

        _target = self._gssapi_target()
        if not _target.success:
            return _target

        _tgt = self._obtain_tgt(principal=principal, password=password)
        if not _tgt.success:
            return _tgt

        try:
            if not Validators.is_string_equal(
                value=_target.message, other=self.first_uri()
            ):
                self._conn.unbind_s()
                self._conn = ldap.initialize(_target.message)
                self._conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
                self._conn.set_option(ldap.OPT_REFERRALS, 0)
                if self._bind_timeout_seconds is not None:
                    self._conn.set_option(
                        ldap.OPT_NETWORK_TIMEOUT, self._bind_timeout_seconds
                    )
                    self._conn.set_option(
                        ldap.OPT_TIMEOUT, self._bind_timeout_seconds
                    )
            self._conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
            logger.debug(
                "GSSAPI bind established, SASL SSF %s",
                self._conn.get_option(ldap.OPT_X_SASL_SSF),
            )
            return SocaResponse(
                success=True, message="Successfully bind as service account"
            )
        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to bind {principal} over GSSAPI due to {err}"
            )
        finally:
            # The GSS security context is established by now, so the cache has
            # done its job. A web tier binds per request and would otherwise
            # accumulate one cache directory per bind.
            self.release_tgt()

    def _capture_bound_principal(self) -> None:
        """Ask the directory which principal it authenticated on this connection.

        The LDAP Who-Am-I extended operation (RFC 4532) is the only answer that
        comes from the server rather than from the name the caller sent, so it is
        the one thing that can tie a bind to a directory object. Left as None when
        the server will not answer, which callers treat as unconfirmed.
        """
        self._bound_principal = None
        try:
            _authzid = self._conn.whoami_s()
        except Exception as err:
            logger.warning("Unable to read the bound principal: %s", err)
            return

        if Validators.is_bytes(value=_authzid):
            _authzid = _authzid.decode(errors="replace")
        if not Validators.is_string_not_empty(value=_authzid):
            logger.warning("The directory returned an empty bound principal")
            return

        self._bound_principal = _authzid.strip()

    @is_initialized
    def bind_as_service_account(self) -> SocaResponse:
        logger.debug(
            f"Received User Directory Service Account bind request for {self._provider}"
        )
        _secret_id = (
            self._service_account_secret_arn
            if self._service_account_secret_arn is not None
            else "UserDirectoryServiceAccount"
        )
        _secret_prefix = "" if self._service_account_secret_arn else None
        _admin_secret = SocaSecret(
            secret_id=_secret_id, secret_id_prefix=_secret_prefix
        ).get_secret()
        if not _admin_secret.success:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to retrieve Ldap Admin user/password. Verify IAM role has permission to read secrets: {_admin_secret.get('message')}"
            )

        _admin_user_directory_credentials = _admin_secret.message
        _root_user_dn = _admin_user_directory_credentials.get("username")
        _root_user_password = _admin_user_directory_credentials.get("password")
        # DEBUG: logged on every bind, and keeps the service account name out of normal logs
        logger.debug("Root User DN: %s", _root_user_dn)

        if self._provider in _AD_PROVIDERS and not Validators.is_string_equal(
            value=self._ldap_auth_method, other="simple"
        ):
            _gssapi = self._bind_gssapi(
                principal=_root_user_dn, password=_root_user_password
            )
            if _gssapi.success:
                return _gssapi
            if Validators.is_string_equal(
                value=self._ldap_auth_method, other="gssapi"
            ):
                return _gssapi
            logger.warning(
                "GSSAPI bind unavailable, falling back to a simple bind: %s",
                _gssapi.get("message"),
            )

        try:
            self._conn.bind_s(_root_user_dn, _root_user_password, ldap.AUTH_SIMPLE)
            logger.debug("UserDirectory: Successfully bind as service account")
            return SocaResponse(
                success=True, message="Successfully bind as service account"
            )

        except ldap.STRONG_AUTH_REQUIRED as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The directory requires a signed or encrypted bind. Set /configuration/UserDirectory/ldap_auth_method to gssapi, or point endpoint at ldaps://. Server said: {err}",
            )
        except ldap.INVALID_CREDENTIALS:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to bind {_root_user_dn}, verify username and password",
            )
        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to bind {_root_user_dn} due to {err}",
            )

    @is_initialized
    def bind_as_user(
        self,
        dn: str,
        password: str,
    ) -> SocaResponse:
        _dn_for_log = for_message(value=dn)
        logger.debug(
            "Received bind request for %s with base_dn %s",
            _dn_for_log,
            self._ldap_people_search_base,
        )
        self._bound_principal = None
        # handle case where you just pass a username and not the entire base db
        if self._provider in ["existing_openldap", "openldap"]:
            if self._ldap_people_search_base.lower() not in dn.lower():
                logger.warning(
                    f"SOCA BaseDN for OpenLDAP {self._ldap_people_search_base} not provided on user {_dn_for_log} ..adding it"
                )
                # Only a bare username reaches this branch: escape it as a DN value
                _user_bind = f"uid={escape_dn_chars(dn)},{self._ldap_people_search_base}"
            else:
                _user_bind = dn
        else:
            if self._ldap_domain_name.lower() not in dn.lower():
                logger.warning(
                    f"SOCA Domain name for Active Directory {self._ldap_domain_name} not provided on user {_dn_for_log} ..adding it"
                )
                _user_bind = f"{dn}@{self._ldap_domain_name}"
            else:
                _user_bind = dn

        logger.info(f"Trying to bind user {for_message(value=_user_bind)} with password.")

        try:
            self._conn.bind_s(_user_bind, password, ldap.AUTH_SIMPLE)
            logger.debug("UserDirectory: Successfully bind as user")
            self._capture_bound_principal()
            return SocaResponse(success=True, message="User authenticated successfully")

        except ldap.INVALID_CREDENTIALS:
            # One constant message for every bind failure, and the reason only
            # in the log. These two branches used to differ: a fixed string for
            # INVALID_CREDENTIALS, and the raw LDAP error for anything else,
            # which on OpenLDAP is NO_SUCH_OBJECT for a DN that is not there.
            # The difference told a caller which usernames exist.
            logger.warning(f"Bind failed for {_dn_for_log}: invalid credentials")
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=BIND_FAILED_MESSAGE, status_code=BIND_FAILED_STATUS_CODE
            )
        except BIND_UNAVAILABLE_ERRORS as err:
            logger.error(f"Bind failed for {_dn_for_log}: directory unavailable: {err}")
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=BIND_FAILED_MESSAGE, status_code=BIND_UNAVAILABLE_STATUS_CODE
            )
        except Exception as err:
            logger.warning(f"Bind failed for {_dn_for_log}: {err}")
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=BIND_FAILED_MESSAGE, status_code=BIND_FAILED_STATUS_CODE
            )

    @is_initialized
    def modify(self, dn: str, mod_list: list) -> SocaResponse:
        # mod_list examples:
        # - [(ldap.MOD_ADD, "memberUid", ["mcrozes".encode()])]
        # - [(ldap.MOD_DELETE, "memberUid", ["mcrozes".encode()]])]
        logger.debug(f"Received modify request {locals()}")
        try:
            self._conn.modify_s(dn, mod_list)
            logger.debug("Resource modified successfully")
            return SocaResponse(
                success=True, message=f"Resource {dn} has been modified successfully"
            )
        except ldap.NO_SUCH_OBJECT:
            return SocaResponse(success=False, message=f"Resource {dn} does not exist.")
        except ldap.UNWILLING_TO_PERFORM as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The LDAP server is unwilling to perform due to {err}"
            )

        except ldap.INSUFFICIENT_ACCESS:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The service account has insufficient access to perform the operation."
            )

        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to modify {dn} with {mod_list} due to {err}",
            )

    @is_initialized
    def add(self, dn: str, mod_list: list) -> SocaResponse:
        # mod_list example:
        # mod_list = [
        #    ("objectClass", ["top".encode("utf-8"), "sudoRole".encode("utf-8")]),
        #    ("sudoHost", ["ALL".encode("utf-8")]),
        #    ("sudoUser", ["mcrozes".encode("utf-8")]),
        #    ("sudoCommand", ["ALL".encode("utf-8")])]
        logger.debug(f"Received add request {locals()}")
        try:
            self._conn.add_s(dn, mod_list)
            logger.debug("Resource has been added successfully")
            return SocaResponse(
                success=True, message=f"Resource {dn} has been added successfully"
            )
        except ldap.INSUFFICIENT_ACCESS:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The service account has insufficient access to perform the operation"
            )

        except ldap.UNWILLING_TO_PERFORM as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The LDAP server is unwilling to perform due to {err}"
            )

        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to add {dn} with {mod_list} due to {err}",
            )

    @is_initialized
    def delete(self, dn: str) -> SocaResponse:
        logger.debug(f"Received delete request {locals()}")
        try:
            self._conn.delete_s(dn)
            logger.debug("Resource deleted successfully")
            return SocaResponse(
                success=True, message=f"Resource {dn} has been deleted successfully"
            )
        except ldap.NO_SUCH_OBJECT:
            return SocaResponse(success=True, message=f"Resource {dn} does not exist.")
        except ldap.INSUFFICIENT_ACCESS:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The service account has insufficient access to perform the operation"
            )

        except ldap.UNWILLING_TO_PERFORM as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The LDAP server is unwilling to perform due to {err}"
            )

        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to delete {dn} due to {err}",
            )

    # AD caps a multi-valued attribute at MaxValRange (1500 by default) and
    # renames the key to attr;range=<low>-<high>, so a caller reading attr gets
    # nothing at all once a group is larger than the cap.
    _RANGED_ATTRIBUTE = re.compile(r"^(?P<attr>[^;]+);range=(?P<low>\d+)-(?P<high>\d+|\*)$")

    def _resolve_ranged_attributes(self, dn: str, attrs: dict, decode) -> SocaResponse:
        """Collapse AD ranged attribute keys into the bare attribute name.

        Fetches each remaining window by base-scope search on the entry until
        the server answers with the terminal '*' upper bound, so the caller
        sees every value under the name it asked for. A window the server
        answers in a shape this cannot continue from fails rather than
        returning the values gathered so far: the primary ranged attribute is
        a group's member list, and a short list that looks complete decides
        authorization wrongly.
        """
        _ranged = {}
        for _key in attrs:
            _match = self._RANGED_ATTRIBUTE.match(_key)
            if _match:
                _ranged[_key] = _match

        if not Validators.is_dict_not_empty(value=_ranged):
            return SocaResponse(success=True, message=attrs)

        _resolved = {k: v for k, v in attrs.items() if k not in _ranged}

        for _key, _match in _ranged.items():
            _attr = _match.group("attr")
            _values = list(attrs.get(_key) or [])
            _high = _match.group("high")

            while not Validators.is_string_equal(value=_high, other="*"):
                _cast = SocaCastEngine(data=_high).cast_as(expected_type=int)
                if not _cast.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unparsable range upper bound {_high} on {_attr} of {dn}, so the values cannot be read in full"
                    )
                _requested_low = _cast.message + 1
                _next = f"{_attr};range={_requested_low}-*"
                _window = self._conn.search_ext_s(
                    dn, ldap.SCOPE_BASE, "(objectClass=*)", [_next]
                )
                _continued = False
                for _wdn, _wattrs in _window:
                    if _wdn is None or not Validators.is_dict(value=_wattrs):
                        continue
                    for _wkey, _wvalues in _wattrs.items():
                        _wmatch = self._RANGED_ATTRIBUTE.match(_wkey)
                        if _wmatch:
                            if not Validators.is_string_equal(
                                value=_wmatch.group("attr"), other=_attr
                            ):
                                continue
                            _high = _wmatch.group("high")
                        elif Validators.is_string_equal(value=_wkey, other=_attr):
                            # Final window returned under the bare name.
                            _high = "*"
                        else:
                            continue
                        _values.extend(
                            decode(key=_attr, value=_value) for _value in _wvalues
                        )
                        _continued = True

                if not _continued:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"{dn} answered {_next} without {_attr}, so the values cannot be read in full"
                    )

                # The window has to move forward. A server repeating a bound it
                # already served would otherwise be re-requested without end,
                # hanging whichever login this search belongs to.
                if not Validators.is_string_equal(value=_high, other="*"):
                    _next_cast = SocaCastEngine(data=_high).cast_as(expected_type=int)
                    if not _next_cast.success or not Validators.is_int_greater_or_equal(
                        value=_next_cast.message, other=_requested_low
                    ):
                        return SocaError.IDENTITY_PROVIDER_ERROR(
                            helper=f"{dn} answered {_next} with range upper bound {_high}, which does not advance, so {_attr} cannot be read in full"
                        )

            logger.debug(
                "Resolved ranged attribute %s on %s to %s values",
                _attr,
                dn,
                len(_values),
            )
            _resolved[_attr] = _values

        return SocaResponse(success=True, message=_resolved)

    @is_initialized
    def search(
        self,
        base: str,
        scope: ldap = ldap.SCOPE_SUBTREE,
        filter: str = "(objectClass=*)",
        attr_list: list = None,
        page_size: int = 1000,
        max_results: int = None,
    ) -> SocaResponse:
        logger.debug(f"Received search request {locals()}")
        # Page the search (RFC 2696) so result sets larger than the directory
        # server-side size cap do not raise SIZELIMIT_EXCEEDED. Transparent to
        # callers: the full result set is assembled across pages by looping on
        # the continuation cookie. page_size defaults to 1000 (AWS Managed AD's
        # fixed MaxPageSize); the server returns min(page_size, its own cap) per
        # page, so smaller directories negotiate down gracefully. page_size is a
        # round-trip/memory tuning knob only -- it never affects correctness.
        from ldap.controls import SimplePagedResultsControl

        _page_size = page_size
        try:
            # results are bytes, decoding them
            _decoded_result = []

            # objectSid is skipped outright; anything else that will not decode
            # is returned as bytes rather than raising.
            _do_not_decode = ["objectSid"]

            def _decode(key, value):
                if not Validators.is_bytes(value=value) or key in _do_not_decode:
                    return value
                try:
                    return value.decode("utf-8")
                except UnicodeDecodeError:
                    return value

            _pg = SimplePagedResultsControl(True, size=_page_size, cookie="")
            while True:
                _msgid = self._conn.search_ext(
                    base, scope, filter, attr_list, serverctrls=[_pg]
                )
                _rtype, _search_result, _rmsgid, _serverctrls = self._conn.result3(
                    _msgid
                )
                for dn, attrs in _search_result:
                    if dn is None or not Validators.is_dict(value=attrs):
                        # python-ldap yields (None, [uri]) for a referral
                        # continuation when referral chasing is off.
                        logger.debug("Skipping LDAP referral continuation: %s", attrs)
                        continue
                    decoded_attrs = {
                        key: [_decode(key=key, value=value) for value in values]
                        for key, values in attrs.items()
                    }
                    _ranged = self._resolve_ranged_attributes(
                        dn=dn, attrs=decoded_attrs, decode=_decode
                    )
                    if not _ranged.success:
                        return _ranged
                    _decoded_result.append((dn, _ranged.message))
                # Early-stop: when the caller only needs a bounded candidate
                # set (e.g. a typeahead that renders [:N]), stop after the page
                # that satisfies max_results instead of walking the full match
                # set. Combined with a small page_size this is a single round
                # trip. Result order is directory order, not ranked.
                if (
                    max_results is not None
                    and Validators.is_list_length_greater_equal_than(
                        _decoded_result, max_results
                    )
                ):
                    del _decoded_result[max_results:]
                    break
                _cookies = [
                    c.cookie
                    for c in _serverctrls
                    if c.controlType == SimplePagedResultsControl.controlType
                ]
                if _cookies and _cookies[0]:
                    _pg.cookie = _cookies[0]
                else:
                    break
            logger.debug(f"Search Result count: {len(_decoded_result)}")
            return SocaResponse(success=True, message=_decoded_result)

        except ldap.INSUFFICIENT_ACCESS:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The service account has insufficient access to perform the operation"
            )

        except ldap.UNWILLING_TO_PERFORM as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"The LDAP server is unwilling to perform due to {err}"
            )

        except Exception as err:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to search {base} with scope {scope}, filter {filter}, attr_list {attr_list}, due to {err}",
            )


# Providers whose canonical user name lives in sAMAccountName. Everything else
# (openldap, existing_openldap) keys on uid.
_AD_PROVIDERS = ("existing_active_directory", "aws_ds_managed_activedirectory")

# The attribute EDH must end up with, per provider family. This is NOT
# configurable: SSSD resolves AD users by sAMAccountName (ldap_schema = ad) and
# openldap users by uid, and EDH does not control that. Letting an operator
# pick a different canonical name would produce a session user that
# pwd.getpwnam() cannot resolve and a home directory nothing else agrees with.
_CANONICAL_NAME_ATTRIBUTE = {True: "sAMAccountName", False: "uid"}

# Attribute names a user may be allowed to log in with. An entry from
# login_attributes is interpolated into the LDAP filter as the ATTRIBUTE NAME,
# and an attribute name cannot be escaped the way a value can
# (escape_filter_chars covers values only), so the set is fixed here rather
# than trusted from configuration. Compared lower-case; LDAP attribute names
# are case-insensitive.
_ALLOWED_LOGIN_ATTRIBUTES = (
    "samaccountname",
    "userprincipalname",
    "uid",
    "cn",
    "mail",
)

# Of those, the ones whose VALUES legitimately contain "@". A typed name
# carrying "@" can only ever match one of these, so it is refused early when
# none of them is configured -- and must NOT be refused when one of them is.
_AT_BEARING_LOGIN_ATTRIBUTES = ("userprincipalname", "mail")


AUTHENTICATION_GROUP_MATCHING_RULE = "1.2.840.113556.1.4.1941"


def authentication_group_filter(
    groups: List[str], username: Optional[str] = None
) -> SocaResponse:
    """The filter the login path uses to test ad_authentication_groups membership.

    Nested membership resolves through LDAP_MATCHING_RULE_IN_CHAIN, so a user
    several groups below a permitted one still matches. With no username the
    filter matches every permitted user instead of testing one, which is the
    same membership question asked of the whole search base.
    """
    if not groups:
        return SocaResponse(success=False, message="no authentication groups")
    _clauses = "".join(
        f"(memberOf:{AUTHENTICATION_GROUP_MATCHING_RULE}:={escape_filter_chars(_group)})"
        for _group in groups
    )
    if username is None:
        return SocaResponse(
            success=True,
            message=f"(&(objectCategory=person)(objectClass=user)(|{_clauses}))",
        )
    return SocaResponse(
        success=True,
        message=(
            f"(&(objectCategory=person)(objectClass=user)"
            f"(sAMAccountName={escape_filter_chars(username)})"
            f"(|{_clauses}))"
        ),
    )


def resolve_login_name(
    login: str,
    attributes: Optional[List[str]] = None,
    allow_reserved: bool = False,
) -> SocaResponse:
    """Resolve whatever the user typed at the login prompt to the directory's
    own canonical user name and real DN.

    EDH uses one string as the bind name, the LDAP filter value, the RDN of the
    object DN, the POSIX user name and the database key. Active Directory lets a
    simple bind succeed on either the userPrincipalName or
    sAMAccountName + "@" + a DNS domain in the forest ([MS-ADTS] 5.1.1.1.3,
    "Simple Authentication"), so a successful bind does NOT tell us which name
    the user typed. Without this step a user whose UPN prefix differs from their
    sAMAccountName authenticates and is then invisible to every lookup.

    Which attributes a user may type comes from
    /configuration/UserDirectory/login_attributes (default sAMAccountName, i.e.
    today's behavior unchanged). What comes BACK is always the canonical
    attribute for the provider, never the typed string.

    Call this AFTER the credential has been proven, not before: an
    unauthenticated resolve of an arbitrary string is a username-enumeration
    oracle.

    A reserved name is refused, as typed and as resolved. allow_reserved=True
    is for a caller that must still reach such an object.

    Returns on success message={"username": <canonical>, "dn": <real DN>}.
    Returns success=False for no match and for an ambiguous match, with
    different messages, because the two need different operator action.
    """
    if not allow_reserved:
        _typed_check = check_username_not_reserved(username=login)
        if _typed_check.success is False:
            return _typed_check

    _provider = (
        SocaConfig(key="/configuration/UserDirectory/provider")
        .get_value()
        .get("message")
    )
    if not Validators.is_string(value=_provider):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="Unable to read /configuration/UserDirectory/provider"
        )
    _is_ad = _provider.lower() in _AD_PROVIDERS
    _canonical_attribute = _CANONICAL_NAME_ATTRIBUTE[_is_ad]

    _people_search_base = (
        SocaConfig(key="/configuration/UserDirectory/people_search_base")
        .get_value()
        .get("message")
    )
    _domain_name = (
        SocaConfig(key="/configuration/UserDirectory/domain_name")
        .get_value()
        .get("message")
    )
    # An unset key answers success=False with a sentinel message, so the flag
    # decides whether there is a value at all. Reading the message regardless
    # yields a string, which the reject-filter below then walks per character.
    _read_login_attributes = SocaConfig(
        key="/configuration/UserDirectory/login_attributes"
    ).get_value(default=None, return_as=list, allow_unknown_key=True)
    _configured_login_attributes = (
        _read_login_attributes.get("message")
        if _read_login_attributes.get("success") is True
        else None
    )
    if not Validators.is_list(value=_configured_login_attributes):
        _configured_login_attributes = None
    _login_attributes = (
        attributes or _configured_login_attributes or [_canonical_attribute]
    )

    # Drop anything that is not in the fixed set, BEFORE any element is
    # dereferenced as a string. An operator typo would otherwise be spliced
    # into the filter as an attribute name, and a non-string element (a
    # hand-edited config that bypassed the list_of_strings validator) would
    # raise rather than be dropped and logged.
    _rejected = [
        _a
        for _a in _login_attributes
        if not Validators.is_string(value=_a)
        or _a.lower() not in _ALLOWED_LOGIN_ATTRIBUTES
    ]
    if _rejected:
        logger.error(
            "Ignoring unsupported login_attributes %s; allowed: %s",
            _rejected,
            list(_ALLOWED_LOGIN_ATTRIBUTES),
        )
    _login_attributes = [
        _a
        for _a in _login_attributes
        if Validators.is_string(value=_a)
        and _a.lower() in _ALLOWED_LOGIN_ATTRIBUTES
    ] or [_canonical_attribute]

    # An openldap directory has no sAMAccountName, so the default carried over
    # from the AD case would match nothing. Fall back to the canonical one.
    # After the filter above, so every element here is already a string.
    if not _is_ad:
        _login_attributes = [
            _a for _a in _login_attributes if _a.lower() != "samaccountname"
        ] or [_canonical_attribute]

    _clauses = []
    _tried = []
    for _attribute in _login_attributes:
        _clauses.append(f"({_attribute}={escape_filter_chars(login)})")
        _tried.append(f"{_attribute}={for_message(value=login)}")
        # A bare name typed against a UPN-style attribute only matches once the
        # realm is appended. Add that form as well rather than making the user
        # type a realm they may not know.
        if (
            _attribute.lower() == "userprincipalname"
            and "@" not in login
            and _domain_name
        ):
            _qualified = f"{login}@{_domain_name}"
            _clauses.append(f"({_attribute}={escape_filter_chars(_qualified)})")
            _tried.append(f"{_attribute}={for_message(value=_qualified)}")

    if "@" in login and not any(
        _a.lower() in _AT_BEARING_LOGIN_ATTRIBUTES for _a in _login_attributes
    ):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"A name containing '@' was supplied, but none of the "
                f"configured /configuration/UserDirectory/login_attributes "
                f"({_login_attributes}) holds a value that contains one, so it "
                f"can never match. Log in with the account name, or add one of "
                f"{list(_AT_BEARING_LOGIN_ATTRIBUTES)} to that key."
            )
        )

    _object_class = "user" if _is_ad else "person"
    _filter = f"(&(objectClass={_object_class})(|{''.join(_clauses)}))"

    _client = SocaIdentityProviderClient()
    _initialized = _client.initialize()
    if not _initialized.success:
        return _initialized
    _bound = _client.bind_as_service_account()
    if not _bound.success:
        return _bound

    _search = _client.search(
        base=_people_search_base,
        filter=_filter,
        attr_list=[_canonical_attribute],
    )
    if not _search.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to resolve login name because of {_search.message}"
        )

    # A zero-result search is success=True with an empty list, so emptiness has
    # to be tested separately or "not found" reads as "found".
    if not _search.message:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"No object under {_people_search_base} matches any of "
                f"{_tried}. Verify the user exists in that OU and that "
                f"/configuration/UserDirectory/login_attributes names the "
                f"attribute your users log in with."
            )
        )

    if Validators.is_list_length_greater_than(value=_search.message, number=1):
        _dns = [_dn for _dn, _attrs in _search.message]
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"{len(_dns)} objects match {_tried}, so the login is "
                f"ambiguous and was refused: {_dns}"
            )
        )

    _dn, _attrs = _search.message[0]
    _canonical_values = _attrs.get(_canonical_attribute) or []
    if not _canonical_values:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"{_dn} matched the login but carries no {_canonical_attribute}, "
                f"which is the name EDH and SSSD both key on"
            )
        )

    _canonical_name = _canonical_values[0]
    if not allow_reserved:
        _canonical_check = check_username_not_reserved(username=_canonical_name)
        if _canonical_check.success is False:
            return _canonical_check

    if _canonical_name != login:
        logger.info(
            "Login %s resolved to %s %s (%s)",
            login,
            _canonical_attribute,
            _canonical_name,
            _dn,
        )
    return SocaResponse(
        success=True, message={"username": _canonical_name, "dn": _dn}
    )


def resolve_user_dn(user: str) -> SocaResponse:
    """The real distinguished name of an EXISTING account.

    Every directory WRITE that names a user by DN needs this. Composing
    cn=<user>,<people search base> instead only works in a directory EDH built
    itself: in a customer Active Directory the cn is usually the display name
    ("Sean Quaint", not "squaint") and accounts are spread across many OUs, so
    the composed DN names no object and the write fails or, worse, silently
    matches nothing.

    Resolves on the canonical attribute only, NOT on login_attributes: a caller
    here is passing an account name it already holds, not something a human just
    typed. A value that already carries the people search base is taken as a DN
    and returned unchanged, which is the convention the group endpoint already
    used.

    Returns message=<dn> on success.
    """
    _people_search_base = (
        SocaConfig(key="/configuration/UserDirectory/people_search_base")
        .get_value()
        .get("message")
    )
    if (
        Validators.is_string(value=_people_search_base)
        and Validators.is_string(value=user)
        and _people_search_base.lower() in user.lower()
    ):
        logger.debug("%s already looks like a DN, using it as supplied", user)
        return SocaResponse(success=True, message=user)

    _provider = (
        SocaConfig(key="/configuration/UserDirectory/provider")
        .get_value()
        .get("message")
    )
    if not Validators.is_string(value=_provider):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="Unable to read /configuration/UserDirectory/provider"
        )
    _canonical_attribute = _CANONICAL_NAME_ATTRIBUTE[_provider.lower() in _AD_PROVIDERS]

    # An existing object stays reachable for inspection and deletion.
    _resolved = resolve_login_name(
        login=user, attributes=[_canonical_attribute], allow_reserved=True
    )
    if not _resolved.success:
        return _resolved
    return SocaResponse(success=True, message=_resolved.message["dn"])


# --- bind-method preflight -------------------------------------------------
#
# Probes how a directory will accept a bind, strongest method first. These live
# beside the client rather than in their own module so raw python-ldap use stays
# in one place.


def _preflight_host_of(endpoint: str) -> str:
    _match = re.match(r"^ldaps?://([^:/]+|\[[0-9a-fA-F:]+\])(:\d+)?$", endpoint)
    return _match.group(1) if _match else ""


def _preflight_port_of(endpoint: str, default: int) -> int:
    _match = re.match(r"^ldaps?://(?:[^:/]+|\[[0-9a-fA-F:]+\])(?::(\d+))?$", endpoint)
    if not _match or not _match.group(1):
        return default
    _cast = SocaCastEngine(data=_match.group(1)).cast_as(expected_type=int)
    return _cast.message if _cast.success else default


def _preflight_is_address(host: str) -> bool:
    return bool(re.match(r"^\[?[0-9a-fA-F:.]+\]?$", host))


def _preflight_decode(value) -> str:
    return value.decode("utf-8") if Validators.is_bytes(value=value) else value


def _preflight_rootdse(endpoint: str, attributes: list) -> SocaResponse:
    """Anonymous rootDSE read. AD serves it without a bind."""
    try:
        _conn = ldap.initialize(endpoint)
        _conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        _conn.set_option(ldap.OPT_REFERRALS, 0)
        _conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10.0)
        _result = _conn.search_s("", ldap.SCOPE_BASE, "(objectClass=*)", attributes)
        _conn.unbind_s()
    except Exception as err:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to read rootDSE on {endpoint} due to {err}"
        )
    if not Validators.is_list_not_empty(value=_result):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"rootDSE on {endpoint} returned nothing"
        )
    return SocaResponse(success=True, message=_result[0][1])


def describe_server_certificate(endpoint: str) -> SocaResponse:
    """Leaf certificate the directory presents, read without any credential.

    A directory sends its leaf and not the issuing CA, so this identifies the
    server and names the issuer an operator must supply; it does not yield a
    trust anchor.
    """
    _host = _preflight_host_of(endpoint=endpoint)
    if not _host:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to parse host out of {endpoint}"
        )
    _port = _preflight_port_of(endpoint=endpoint, default=636)
    try:
        _pem = ssl.get_server_certificate((_host.strip("[]"), _port), timeout=10)
    except Exception as err:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"No TLS handshake on {_host}:{_port} due to {err}"
        )

    _summary = ""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        _certificate = x509.load_pem_x509_certificate(_pem.encode("utf-8"))
        _summary = (
            f"subject={_certificate.subject.rfc4514_string()} "
            f"issuer={_certificate.issuer.rfc4514_string()} "
            f"notAfter={_certificate.not_valid_after_utc.isoformat()} "
            f"sha256={_certificate.fingerprint(hashes.SHA256()).hex(':')}"
        )
    except Exception as err:
        logger.debug("Unable to summarize the server certificate: %s", err)

    return SocaResponse(success=True, message={"pem": _pem, "summary": _summary})


def discover_forest_ca(endpoint: str, principal: str, password: str) -> SocaResponse:
    """Read the forest CA over a GSSAPI-authenticated channel.

    Only safe because the bind is Kerberos: mutual authentication proves the
    server holds the ldap service key, so the certificate cannot be substituted.
    Never do this over an unauthenticated connection.
    """
    _rse = _preflight_rootdse(
        endpoint=endpoint, attributes=["configurationNamingContext"]
    )
    if not _rse.success:
        return _rse
    _config_nc = _rse.message.get("configurationNamingContext")
    if not Validators.is_list_not_empty(value=_config_nc):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"rootDSE on {endpoint} did not publish configurationNamingContext"
        )

    _container = (
        "CN=Certification Authorities,CN=Public Key Services,CN=Services,"
        f"{_preflight_decode(value=_config_nc[0])}"
    )
    _tgt = kinit(principal=principal, password=password)
    if not _tgt.success:
        return _tgt
    _ccache_directory = _tgt.message.get("directory")

    try:
        _conn = ldap.initialize(endpoint)
        _conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        _conn.set_option(ldap.OPT_REFERRALS, 0)
        _conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
        _found = _conn.search_s(
            _container,
            ldap.SCOPE_SUBTREE,
            "(objectClass=certificationAuthority)",
            ["cn", "cACertificate"],
        )
        _conn.unbind_s()
    except Exception as err:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Unable to read {_container} over GSSAPI due to {err}"
        )
    finally:
        release_ccache(directory=_ccache_directory)

    _pems = []
    for _dn, _attributes in _found:
        if _dn is None or not Validators.is_dict(value=_attributes):
            continue
        for _der in _attributes.get("cACertificate", []):
            _pems.append(ssl.DER_cert_to_PEM_cert(_der))

    if not Validators.is_list_not_empty(value=_pems):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"No certificationAuthority objects published under {_container}"
        )
    return SocaResponse(success=True, message="".join(_pems))


def _try_gssapi(endpoint: str, principal: str, password: str) -> SocaResponse:
    _host = _preflight_host_of(endpoint=endpoint)
    if _preflight_is_address(host=_host):
        _rse = _preflight_rootdse(endpoint=endpoint, attributes=["dnsHostName"])
        if not _rse.success:
            return _rse
        _dns_host = _rse.message.get("dnsHostName")
        if not Validators.is_list_not_empty(value=_dns_host):
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"{endpoint} is pinned to an address and published no dnsHostName"
            )
        endpoint = f"ldap://{_preflight_decode(value=_dns_host[0])}"

    _tgt = kinit(principal=principal, password=password)
    if not _tgt.success:
        return _tgt
    _ccache_directory = _tgt.message.get("directory")

    try:
        _conn = ldap.initialize(endpoint)
        _conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        _conn.set_option(ldap.OPT_REFERRALS, 0)
        _conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 15.0)
        _conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
        _ssf = _conn.get_option(ldap.OPT_X_SASL_SSF)
        _conn.unbind_s()
    except Exception as err:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"GSSAPI bind refused on {endpoint} due to {err}"
        )
    finally:
        release_ccache(directory=_ccache_directory)
    return SocaResponse(success=True, message={"endpoint": endpoint, "sasl_ssf": _ssf})


def _try_simple(
    endpoint: str,
    principal: str,
    password: str,
    ca_cert_file=None,
    verify=False,
) -> SocaResponse:
    # Per-connection only. ldap.set_option is process-wide, so a CA set here
    # would stay on every connection the process opens afterwards.
    try:
        _require = ldap.OPT_X_TLS_DEMAND if verify else ldap.OPT_X_TLS_NEVER
        _conn = ldap.initialize(endpoint)
        _conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        _conn.set_option(ldap.OPT_REFERRALS, 0)
        _conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 15.0)
        if endpoint.startswith("ldaps://"):
            _conn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, _require)
            if ca_cert_file:
                _conn.set_option(ldap.OPT_X_TLS_CACERTFILE, ca_cert_file)
            # Last: it rebuilds the context from the options set above.
            _conn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
        _conn.bind_s(principal, password, ldap.AUTH_SIMPLE)
        _conn.unbind_s()
    except Exception as err:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Simple bind refused on {endpoint} due to {err}"
        )
    return SocaResponse(success=True, message={"endpoint": endpoint})


def probe_bind_methods(
    endpoint: str,
    principal: str,
    password: str,
    ca_cert_file=None,
    allow_plaintext: bool = False,
) -> SocaResponse:
    """Walk the bind methods strongest first and report what the directory accepts.

    Fails when nothing above a plaintext simple bind works and the operator has
    not opted into plaintext.
    """
    _host = _preflight_host_of(endpoint=endpoint)
    # The configured endpoint is probed as given, port and all. The other
    # scheme gets its own default: a port is per-scheme, so copying 3268 onto
    # ldaps:// would probe a port the directory does not serve TLS on.
    if not _host:
        _ldap_endpoint = _ldaps_endpoint = endpoint
    elif endpoint.startswith("ldaps://"):
        _ldaps_endpoint = endpoint
        _ldap_endpoint = f"ldap://{_host}"
    else:
        _ldap_endpoint = endpoint
        _ldaps_endpoint = f"ldaps://{_host}"

    _attempts = []
    _selected = None

    def _record(method, result) -> bool:
        _attempts.append(
            {
                "method": method,
                "success": result.success,
                "detail": result.get("message"),
            }
        )
        return result.success

    # Stops at the first method that works, and never reaches a rung that puts
    # the password on a channel an eavesdropper can read unless the operator
    # asked for it. Probing every rung would send the password in the clear
    # before the gate that refuses plaintext had anything to refuse.
    if _record(
        method=GSSAPI,
        result=_try_gssapi(
            endpoint=_ldap_endpoint, principal=principal, password=password
        ),
    ):
        _selected = GSSAPI

    if _selected is None:
        _verified = SocaResponse(success=False, message="no CA supplied")
        if ca_cert_file:
            _verified = _try_simple(
                endpoint=_ldaps_endpoint,
                principal=principal,
                password=password,
                ca_cert_file=ca_cert_file,
                verify=True,
            )
        if _record(method=LDAPS_VERIFIED, result=_verified):
            _selected = LDAPS_VERIFIED

    if _selected is None and allow_plaintext:
        if _record(
            method=LDAPS_UNVERIFIED,
            result=_try_simple(
                endpoint=_ldaps_endpoint,
                principal=principal,
                password=password,
                verify=False,
            ),
        ):
            _selected = LDAPS_UNVERIFIED

    if _selected is None and allow_plaintext:
        if _record(
            method=SIMPLE,
            result=_try_simple(
                endpoint=_ldap_endpoint, principal=principal, password=password
            ),
        ):
            _selected = SIMPLE

    for _method in METHOD_ORDER:
        if not any(_attempt["method"] == _method for _attempt in _attempts):
            _attempts.append(
                {
                    "method": _method,
                    "success": False,
                    "detail": (
                        "not attempted: a stronger method was accepted"
                        if _selected
                        and METHOD_ORDER.index(_method) > METHOD_ORDER.index(_selected)
                        else "not attempted: sends the password where it can be read, needs --allow-plaintext"
                    ),
                }
            )
    _attempts.sort(key=lambda _attempt: METHOD_ORDER.index(_attempt["method"]))

    _certificate = describe_server_certificate(endpoint=_ldaps_endpoint)
    if _certificate.success:
        _summary = _certificate.message.get("summary") or "no certificate detail"
    else:
        _summary = f"not available: {_certificate.get('message')}"

    if _selected is None:
        if allow_plaintext:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"No bind method succeeded against {endpoint}. Attempts: {_attempts}"
            )
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"No protected bind method succeeded against {endpoint}. Supply the directory's CA in ldap_tls_ca_pem, or re-run with --allow-plaintext to also try the methods that put the service account password where it can be read. Attempts: {_attempts}"
        )

    logger.info("Directory bind preflight selected %s for %s", _selected, endpoint)
    return SocaResponse(
        success=True,
        message={
            "selected": _selected,
            "attempts": _attempts,
            "server_certificate": _summary,
        },
    )
