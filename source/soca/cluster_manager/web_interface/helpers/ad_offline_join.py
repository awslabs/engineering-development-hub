# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Offline Domain Join (ODJ) provisioning service.

Mints a [MS-ODJ] provisioning blob via Samba `net offlinejoin provision` (already
present on EDH controllers as a `realm` dependency) so Windows nodes join without
the NTLM null-session that Windows Server 2025 blocks. Shared by the machine-facing
route (api/v1/ad/offline_join) and any future admin troubleshooting surface.

Design: doc section 10 (EDH-VDI-OTP-ADJoin-Design). Identity ownership stays with
the authority Lambda -- it passes the exact machine_name + OU it decided; this
module only turns (name, ou) into blob bytes.
"""

import logging
import os
import stat
import tempfile
from typing import Optional

from utils.cast import SocaCastEngine
from utils.config import SocaConfig, get_optional_config
from utils.aws.secretsmanager_client import SocaSecret
from utils.subprocess_client import SocaSubprocessClient
from utils.response import SocaResponse
from utils.error import SocaError

logger = logging.getLogger("soca_logger")

# net offlinejoin exits 0 on success but writes a benign self-check line to stderr
# ("kerberos_kinit_password <machine>$ ... Client not found"); treat rc=0 as success
# and verify via the savefile rather than trusting an empty stderr.
_NET_NONFATAL_RCS = [0]
_NET_TIMEOUT_SECONDS = 60


def _netbios_domain(dns_domain_name: str) -> Optional[str]:
    """NETBIOS short name for the domain.

    Prefers the explicit config key when present; otherwise derives it from the
    first DNS label upper-cased (<cluster>.local becomes <CLUSTER>). Managed AD
    sets NETBIOS at creation time, so the config key is authoritative when set.

    None when neither source casts to a string. The caller turns that into an
    error rather than handing `net` a name derived from something that is not
    one.
    """
    _configured_result = get_optional_config(
        key="/configuration/UserDirectory/short_name"
    )
    if not _configured_result.success:
        logger.error("Unable to read short_name: %s", _configured_result.message)
    _configured = _configured_result.message if _configured_result.success else None
    if _configured:
        _cast = SocaCastEngine(data=_configured).cast_as(expected_type=str)
        if _cast.get("success"):
            return _cast.get("message").upper()
        logger.warning(
            "UserDirectory/short_name is not a string; deriving NETBIOS from the domain name"
        )
    _derived = SocaCastEngine(data=dns_domain_name).cast_as(expected_type=str)
    if not _derived.get("success"):
        logger.error("Domain name %s is not a string", dns_domain_name)
        return None
    return _derived.get("message").split(".")[0].upper()


def provision_odj_blob(machine_name: str, ou: str = None) -> SocaResponse:
    """Provision an AD computer account and return its ODJ provisioning blob.

    Args:
        machine_name: sAMAccountName-less computer name the authority decided
            (e.g. EDH-93AFBBB33B). Owned by the caller (attested context).
        ou: Optional distinguished name of the OU to place the account in
            (e.g. "OU=Computers,OU=<NETBIOS>,DC=<cluster>,DC=local"). When
            omitted, the directory default computers container is used.

    Returns:
        SocaResponse(success=True, message={"machine_name", "blob"}) where blob is
        the djoin-native savefile content (base64 text, UTF-16LE + BOM) ready to be
        written to disk for `djoin /requestODJ /loadfile`.

    Reads both config keys directly rather than through
    SocaIdentityProviderClient: only these two values are needed, and that
    client's initialize() opens an LDAP connection this path never uses -- on
    an odj cluster the web tier has no reason to bind.
    """
    _domain_result = get_optional_config(
        key="/configuration/UserDirectory/domain_name"
    )
    if not _domain_result.success:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to read UserDirectory/domain_name: {_domain_result.message}"
        )
    _domain = _domain_result.message
    if not _domain:
        return SocaError.GENERIC_ERROR(
            helper="UserDirectory/domain_name is not configured; cannot provision ODJ blob"
        )

    _secret_arn_result = get_optional_config(
        key="/configuration/UserDirectory/service_account_secret_arn"
    )
    if not _secret_arn_result.success:
        return SocaError.GENERIC_ERROR(
            helper=(
                "Unable to read UserDirectory/service_account_secret_arn: "
                f"{_secret_arn_result.message}"
            )
        )
    _secret_arn = _secret_arn_result.message
    if not _secret_arn:
        return SocaError.GENERIC_ERROR(
            helper="UserDirectory/service_account_secret_arn is not configured"
        )

    # Full ARN -> pass empty prefix so SocaSecret does not prepend /edh/<cluster>/.
    _secret = SocaSecret(secret_id=_secret_arn, secret_id_prefix="").get_secret()
    if not _secret.get("success"):
        return _secret
    _creds = _secret.get("message") or {}
    _username = _creds.get("username")
    _password = _creds.get("password")
    if not _username or not _password:
        return SocaError.GENERIC_ERROR(
            helper="Service-account secret is missing username/password"
        )

    _netbios = _netbios_domain(dns_domain_name=_domain)
    if not _netbios:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to derive a NETBIOS short name from {_domain}"
        )

    # net accepts the AD service-account username as stored (UPN like
    # user@domain, or a bare sAMAccountName). Do NOT reduce it -- stripping a
    # UPN to its account label breaks authentication against Managed AD.

    _authfile = None
    _savefile = None
    try:
        # Credentials via a 0600 auth file (-A) so the password never appears on
        # argv / in `ps`. Format is Samba's authentication-file schema.
        _fd, _authfile = tempfile.mkstemp(prefix="edh_odj_auth_", suffix=".conf")
        os.write(
            _fd,
            (
                f"username = {_username}\n"
                f"password = {_password}\n"
                f"domain = {_netbios}\n"
            ).encode("utf-8"),
        )
        os.close(_fd)
        os.chmod(_authfile, stat.S_IRUSR | stat.S_IWUSR)

        _sfd, _savefile = tempfile.mkstemp(prefix="edh_odj_blob_", suffix=".txt")
        os.close(_sfd)
        # net offlinejoin refuses to overwrite an existing savefile; mkstemp just
        # created it, so remove it (keep the unique path) and let net write fresh.
        os.remove(_savefile)

        # Samba builds the account's dNSHostName and HOST SPNs from its OWN
        # `realm`, not from the domain= argument below. A controller's smb.conf
        # is stock (no realm), so without these overrides every account gets
        # dNSHostName "<machine>." and SPN "HOST/<machine>." -- domain missing.
        # The machine password is unaffected, so the secure channel and
        # `nltest /sc_verify` both pass while Kerberos interactive logon fails
        # with STATUS_NO_TRUST_SAM_ACCOUNT, which Windows shows the user as
        # "the trust relationship between this workstation and the primary
        # domain failed".
        #
        # Setting the realm makes `net` validate that smb.conf describes the
        # machine being provisioned, so `netbios name`, `workgroup` and
        # `security` have to be supplied too or it exits 134. Passing all four
        # per invocation keeps the global smb.conf untouched, which matters
        # because `netbios name` must equal THIS machine_name -- a shared file
        # could not serve concurrent requests.
        _args = [
            "net",
            f'--option="netbios name={machine_name}"',
            f"--option=workgroup={_netbios}",
            "--option=security=ads",
            f"--option=realm={_domain}",
            "offlinejoin",
            "provision",
            f"domain={_domain}",
            f"machine_name={machine_name}",
        ]
        if ou:
            # Quote the OU: it contains commas/spaces and the subprocess client
            # shlex.splits the command string.
            _args.append(f'machine_account_ou="{ou}"')
        _args.append(f"savefile={_savefile}")
        _args.extend(["-A", _authfile])

        _cmd = " ".join(_args)
        logger.info(
            f"Provisioning ODJ blob for machine={machine_name} ou={ou or '(default)'} "
            f"domain={_domain}"
        )

        _result = SocaSubprocessClient(run_command=_cmd).run(
            timeout=_NET_TIMEOUT_SECONDS,
            non_fatal_rcs=_NET_NONFATAL_RCS,
        )
        if not _result.get("success"):
            return _result

        # Authoritative success signal: a non-empty savefile.
        if not os.path.exists(_savefile) or os.path.getsize(_savefile) == 0:
            _msg = _result.get("message", {})
            return SocaError.GENERIC_ERROR(
                helper=(
                    "net offlinejoin returned but produced no savefile "
                    f"(stdout={_msg.get('stdout')!r} stderr={_msg.get('stderr')!r})"
                )
            )

        with open(_savefile, "rb") as _fh:
            _blob_bytes = _fh.read()
        # djoin savefile is UTF-16LE + BOM base64 text. Samba writes the base64
        # as a C string, so the decoded text ends in a NUL that djoin rejects
        # once the consumer re-encodes it into a savefile.
        _blob = _blob_bytes.decode("utf-16").rstrip("\x00")

        logger.info(
            f"ODJ blob provisioned for machine={machine_name} ({len(_blob_bytes)} bytes)"
        )

        return SocaResponse(
            success=True, message={"machine_name": machine_name, "blob": _blob}
        )

    except Exception as e:
        return SocaError.GENERIC_ERROR(
            helper=f"Failed to provision ODJ blob for {machine_name}: {e}"
        )
    finally:
        for _path in (_authfile, _savefile):
            if _path and os.path.exists(_path):
                try:
                    os.remove(_path)
                except OSError as _e:
                    logger.warning(f"Failed to remove temp file {_path}: {_e}")
