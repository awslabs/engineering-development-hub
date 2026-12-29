# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import click
import datetime
import logging
import os
import re
import secrets as _secrets
import shlex
import time

from commands.common import print_output, is_controller_instance, get_cluster_id
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.aws.secretsmanager_client import SocaSecret
from utils.aws.ssm_helper import execute_ssm_document
from utils.subprocess_client import SocaSubprocessClient
from utils.validators import Validators
from utils.response import SocaResponse
from utils.error import SocaError
import utils.aws.boto3_wrapper as utils_boto3

from cryptography import x509
from cryptography.hazmat.primitives import serialization

logger = logging.getLogger("soca_logger")

# On-host apply script installed by the DCV gateway bootstrap. Running it forces
# an immediate sha-gated re-pull + hot reload (otherwise the timer picks it up).
_GATEWAY_APPLY_SCRIPT = "/usr/local/sbin/edh-dcv-cert-apply.sh"

# The on-controller ACME renewer, installed by the gateway bootstrap only when a
# target has provider 'letsencrypt'. `cert renew` runs this rather than
# reimplementing grouping, issuance and apply: the script is the single place
# that knows how tls_certs.acme.mode turns targets into certificates.
_RENEWER_PATH = "/usr/local/sbin/edh-dcv-le-renew.sh"

# One lego run takes a minute or so and discrete mode runs one per hostname, so
# the budget covers several plus the apply that follows each. The renewer has no
# timeout of its own; this bounds a DNS-01 validation that never resolves.
_RENEWER_TIMEOUT_SECONDS = 900

# Target registry. Generic on purpose, because the two kinds apply a certificate
# in genuinely different ways:
#
#   host         TLS terminates on a cluster host, which therefore needs the
#                private key. The key material goes to Secrets Manager and the
#                host pulls, validates, swaps and hot-reloads it.
#   acm_listener TLS terminates on an ALB, which never sees a private key -- it
#                references an ACM certificate. The key material is imported
#                into ACM and the certificate is attached to the listener.
_TARGETS = {
    "dcv-gateway": {
        "kind": "host",
        "secret_id": "tls_certs/dcv_gateway",
        "ssm_prefix": "tls_certs/dcv_gateway",
        "node_type": "dcv_gateway",
        "unmanaged_providers": ["", "self_signed"],
    },
    "web-ui": {
        "kind": "acm_listener",
        "ssm_prefix": "tls_certs/web_ui",
        "unmanaged_providers": ["", "existing"],
    },
}

_HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _target_or_exit(target: str) -> dict:
    _t = _TARGETS.get(target)
    if _t is None:
        print_output(
            message=f"Unknown target '{target}'. Known targets: {', '.join(_TARGETS.keys())}",
            error=True,
        )
    return _t


def _ssm_value(prefix: str, leaf: str) -> str:
    """Read /edh/<cluster>/<prefix>/<leaf> (empty string when absent)."""
    _cid = get_cluster_id()
    _res = SocaConfig(key=f"/edh/{_cid}/{prefix}/{leaf}").get_value(default="")
    if _res.get("success") is True:
        return _res.get("message") or ""
    return ""


def _ssm_put(prefix: str, leaf: str, value: str) -> SocaResponse:
    """
    Write /edh/<cluster>/<prefix>/<leaf> through SocaConfig.

    NOT a raw ssm put_parameter. _ssm_value reads through SocaConfig, which is
    backed by ElastiCache, so a raw write left the cache holding the old value
    and every read afterwards returned it. A live renewal showed it exactly:
    the new certificate was attached and recorded in Parameter Store, and
    `edhctl cert list-targets` kept reporting the superseded one.

    SocaConfig.set_value writes the parameter AND updates both cache layers, so
    the write path and the read path agree. It also runs the key validator,
    which is why every key written here is registered in
    socaconfig_key_validator.yml under the tls_certs tree.
    """
    _cid = get_cluster_id()
    _param = f"/edh/{_cid}/{prefix}/{leaf}"
    try:
        _res = SocaConfig(key=_param).set_value(value=value)
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="ssm", helper=f"set_value failed for {_param}: {_e}"
        )
    if _res.get("success") is True:
        return SocaResponse(success=True, message=_param)
    # set_value reports "already <value>" as a failure. For a renewal that is
    # the desired end state, not an error: re-applying the same certificate ARN
    # must not fail the apply.
    _cast = SocaCastEngine(data=_res.get("message") or "").cast_as(expected_type=str)
    _msg = _cast.get("message") if _cast.get("success") else ""
    if "is already" in _msg:
        return SocaResponse(success=True, message=_param)
    return SocaError.AWS_API_ERROR(
        service_name="ssm", helper=f"set_value failed for {_param}: {_msg}"
    )


def _remember_acm_arn(acm_arn: str, prefix: str = "tls_certs/dcv_gateway") -> SocaResponse:
    """Persist the ACM cert ARN so the renewal Lambda can re-export on renewal.

    Consumed in-process by set_cert; never an HTTP response (no .as_flask()).
    """
    return _ssm_put(prefix=prefix, leaf="acm_certificate_arn", value=acm_arn)


def _normalize_hostname(hostname: str) -> SocaResponse:
    _h = (hostname or "").strip().lower()
    if not _h:
        return SocaError.GENERIC_ERROR(helper="--hostname is empty")
    if _h.startswith("*.") or "://" in _h or "/" in _h or ":" in _h or _h.endswith("."):
        return SocaError.GENERIC_ERROR(
            helper=f"--hostname must be a bare hostname such as dcv.example.com, got {hostname!r}"
        )
    _labels = _h.split(".")
    if (
        Validators.is_string_length_greater_than(value=_h, number=253)
        or Validators.is_list_length_lower_than(value=_labels, number=2)
        or not all(_HOSTNAME_LABEL_RE.match(_l) for _l in _labels)
    ):
        return SocaError.GENERIC_ERROR(
            helper=f"--hostname {hostname!r} is not a valid fully qualified name"
        )
    return SocaResponse(success=True, message=_h)


def _record_hostname(target: str, spec: dict, hostname: str) -> None:
    """Record the hostname, and provider byo when the target is unmanaged."""
    _prefix = spec["ssm_prefix"]
    _put = _ssm_put(prefix=_prefix, leaf="hostname", value=hostname)
    if _put.get("success") is False:
        print_output(
            message=f"Certificate applied, but recording hostname {hostname} failed: "
            f"{_put.get('message')}",
            error=True,
        )
    _provider = _ssm_value(prefix=_prefix, leaf="provider").strip().lower()
    if _provider in spec["unmanaged_providers"]:
        _put = _ssm_put(prefix=_prefix, leaf="provider", value="byo")
        if _put.get("success") is False:
            print_output(
                message=f"Hostname recorded, but setting provider byo failed: "
                f"{_put.get('message')}",
                error=True,
            )
        _provider = "byo"
    print_output(message=f"{target}: hostname={hostname} provider={_provider}")


def _san_covers(host: str, sans: list) -> bool:
    """Wildcard-aware match (single leftmost-label wildcard)."""
    _h = host.lower()
    for _s in sans:
        _sl = _s.lower()
        if _sl == _h:
            return True
        if _sl.startswith("*."):
            _sandom = _sl[2:]
            if "." in _h and _h.split(".", 1)[1] == _sandom:
                return True
    return False


def _cert_summary(cert_pem: str) -> SocaResponse:
    """Parse a leaf cert PEM -> subject / SANs / not_after / days_left."""
    try:
        _cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        try:
            _sans = _cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            _sans = []
        try:
            _not_after = _cert.not_valid_after_utc
            _now = datetime.datetime.now(datetime.timezone.utc)
        except AttributeError:
            _not_after = _cert.not_valid_after
            _now = datetime.datetime.utcnow()
        _days_left = (_not_after - _now).days
        return SocaResponse(
            success=True,
            message={
                "subject": _cert.subject.rfc4514_string(),
                "issuer": _cert.issuer.rfc4514_string(),
                "sans": _sans,
                "not_after": _not_after.isoformat(),
                "days_left": _days_left,
                "self_signed": _cert.subject == _cert.issuer,
            },
        )
    except Exception as e:
        return SocaError.GENERIC_ERROR(helper=f"Unable to parse certificate: {e}")


def _validate_pair(cert_pem: str, key_pem: str, expected_host: str) -> SocaResponse:
    """Safe-apply validation: parse, key matches cert, not expired, SAN covers
    the expected stream hostname (wildcard-aware)."""
    _summary = _cert_summary(cert_pem=cert_pem)
    if _summary.get("success") is False:
        return _summary
    try:
        _cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        _key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    except Exception as e:
        return SocaError.GENERIC_ERROR(helper=f"cert/key does not parse: {e}")

    _cert_pub = _cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    _key_pub = _key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if _cert_pub != _key_pub:
        return SocaError.GENERIC_ERROR(helper="cert/key mismatch (public keys differ)")

    _info = _summary.get("message")
    if _info.get("days_left") < 0:
        return SocaError.GENERIC_ERROR(helper="certificate is expired")

    if expected_host:
        if _san_covers(host=expected_host, sans=_info.get("sans")) is False:
            return SocaError.GENERIC_ERROR(
                helper=f"cert SAN {_info.get('sans')} does not cover expected stream hostname {expected_host}"
            )
    else:
        logger.warning("No hostname configured; skipping SAN-vs-expected check")

    return SocaResponse(success=True, message=_info)


def _export_acm(acm_arn: str) -> SocaResponse:
    """Export an ACM exportable cert -> {cert_pem (leaf+chain), key_pem}."""
    _boto = utils_boto3.get_boto(service_name="acm")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    _acm = _boto.get("message")
    _passphrase = _secrets.token_urlsafe(32).encode("ascii")
    try:
        _resp = _acm.export_certificate(CertificateArn=acm_arn, Passphrase=_passphrase)
    except Exception as e:
        return SocaError.AWS_API_ERROR(
            service_name="acm",
            helper=f"export_certificate failed for {acm_arn} (is it an exportable cert?): {e}",
        )
    try:
        _key = serialization.load_pem_private_key(
            _resp["PrivateKey"].encode("ascii"), password=_passphrase
        )
        _key_pem = _key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode("ascii")
    except Exception as e:
        return SocaError.GENERIC_ERROR(helper=f"Unable to decrypt exported key: {e}")
    _leaf = _resp["Certificate"]
    _chain = _resp.get("CertificateChain", "") or ""
    _cert_pem = _leaf if _leaf.endswith("\n") else _leaf + "\n"
    if _chain:
        _cert_pem = _cert_pem + _chain
    return SocaResponse(success=True, message={"cert_pem": _cert_pem, "key_pem": _key_pem})


def _split_pem_chain(cert_pem: str) -> tuple:
    """
    Split a PEM bundle into (leaf, chain), where chain may be empty.

    ACM's ImportCertificate takes the leaf in Certificate and the intermediates
    in CertificateChain, and rejects a bundle in the first field outright:
    "The certificate field contains more than one certificate." lego writes
    leaf + chain concatenated into one .crt, which is exactly right for a host
    target -- the gateway serves the bundle from its secret -- so the renewer
    hands that same file to both kinds and this is where the shapes diverge.

    This is the inverse of what _export_acm does when it joins the two fields
    back into one bundle.
    """
    _marker = "-----BEGIN CERTIFICATE-----"
    _parts = cert_pem.split(_marker)
    # _parts[0] is whatever preceded the first marker (normally empty).
    _blocks = [_marker + _p for _p in _parts[1:] if _p.strip()]
    if not _blocks:
        return "", ""
    _leaf = _blocks[0]
    if not _leaf.endswith("\n"):
        _leaf += "\n"
    _chain = "".join(_blocks[1:])
    if _chain and not _chain.endswith("\n"):
        _chain += "\n"
    return _leaf, _chain


def _import_acm(cert_pem: str, key_pem: str, existing_arn: str = "") -> SocaResponse:
    """
    Import key material into ACM and return the certificate ARN.

    Passing existing_arn re-imports OVER that certificate, which preserves the
    ARN, its tags and every association it already has. That is what the
    listener path uses, so a target holds ONE certificate for its whole life
    instead of gaining one per renewal, each carrying a private key that nothing
    reaps. Omitting it mints a new ARN, which is needed only for a target's
    first import and to replace a recorded certificate deleted out of band.

    The two forms are authorized by separate IAM statements, because a create
    carries Tags and matches aws:RequestTag while a re-import carries none and
    matches aws:ResourceTag. See the web_ui grants in helpers/dcv.py.
    """
    _boto = utils_boto3.get_boto(service_name="acm")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    # ACM wants the leaf and the intermediates in separate fields; a bundle in
    # Certificate is rejected. See _split_pem_chain.
    _leaf_pem, _chain_pem = _split_pem_chain(cert_pem=cert_pem)
    if not _leaf_pem:
        return SocaError.GENERIC_ERROR(
            helper="No PEM certificate block found in the material to import"
        )
    _kwargs = {
        "Certificate": _leaf_pem.encode("ascii"),
        "PrivateKey": key_pem.encode("ascii"),
    }
    if _chain_pem:
        _kwargs["CertificateChain"] = _chain_pem.encode("ascii")
    if existing_arn:
        _kwargs["CertificateArn"] = existing_arn
    else:
        # Tag on create so the IAM grant can be conditioned on it. A brand new
        # certificate has no ARN to scope a policy to, so the cluster tag is the
        # only thing that keeps acm:ImportCertificate from meaning "any
        # certificate in the account". ACM rejects Tags on a re-import, which is
        # why this is only set when minting.
        _kwargs["Tags"] = [
            {"Key": "edh:ClusterId", "Value": get_cluster_id()},
            {"Key": "Name", "Value": f"EDH {get_cluster_id()} managed"},
        ]
    try:
        _resp = _boto.get("message").import_certificate(**_kwargs)
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper=f"import_certificate failed: {_e}"
        )
    _arn = _resp.get("CertificateArn") or existing_arn
    if not _arn:
        return SocaError.GENERIC_ERROR(helper="ACM import returned no certificate ARN")
    return SocaResponse(success=True, message=_arn)


def _listener_cert_arns(listener_arn: str) -> SocaResponse:
    """Every certificate currently attached to a listener, default included."""
    _boto = utils_boto3.get_boto(service_name="elbv2")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2", helper="Failed to get elbv2 client"
        )
    try:
        _resp = _boto.get("message").describe_listener_certificates(
            ListenerArn=listener_arn
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2",
            helper=f"describe_listener_certificates failed for {listener_arn}: {_e}",
        )
    return SocaResponse(
        success=True,
        message=[_c.get("CertificateArn") for _c in _resp.get("Certificates", [])],
    )


def _attach_listener_cert(listener_arn: str, cert_arn: str) -> SocaResponse:
    """
    Attach a certificate to the listener's SNI list.

    Deliberately NOT ModifyListener. An ALB selects per-hostname via SNI, so a
    certificate attached for this target's hostname is what a browser gets
    without touching the listener's default. That leaves the default as an
    untouched catch-all for clients that send no SNI, keeps this path to one
    reversible write, and means the controller never needs ModifyListener at all.
    """
    _boto = utils_boto3.get_boto(service_name="elbv2")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2", helper="Failed to get elbv2 client"
        )
    try:
        _boto.get("message").add_listener_certificates(
            ListenerArn=listener_arn, Certificates=[{"CertificateArn": cert_arn}]
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2",
            helper=f"add_listener_certificates failed for {cert_arn}: {_e}",
        )
    return SocaResponse(success=True, message=cert_arn)


def _detach_listener_cert(listener_arn: str, cert_arn: str) -> SocaResponse:
    """Back out an attach. Used only on the failure path."""
    _boto = utils_boto3.get_boto(service_name="elbv2")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2", helper="Failed to get elbv2 client"
        )
    try:
        _boto.get("message").remove_listener_certificates(
            ListenerArn=listener_arn, Certificates=[{"CertificateArn": cert_arn}]
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="elbv2",
            helper=f"remove_listener_certificates failed for {cert_arn}: {_e}",
        )
    return SocaResponse(success=True, message=cert_arn)


def _describe_acm(acm_arn: str) -> SocaResponse:
    """Subject, SANs and expiry for a certificate ACM already holds."""
    _boto = utils_boto3.get_boto(service_name="acm")
    if _boto.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    try:
        _detail = (
            _boto.get("message")
            .describe_certificate(CertificateArn=acm_arn)
            .get("Certificate", {})
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper=f"describe_certificate failed for {acm_arn}: {_e}"
        )
    _not_after = _detail.get("NotAfter")
    _days_left = None
    if _not_after is not None:
        _days_left = (
            _not_after - datetime.datetime.now(datetime.timezone.utc)
        ).days
    return SocaResponse(
        success=True,
        message={
            "certificate_arn": acm_arn,
            "subject": _detail.get("DomainName", ""),
            # Reported for the same reason the host target reports it: it is the
            # only field that distinguishes a staging certificate from a real
            # one, which is what an operator checks after correcting
            # tls_certs.acme.directory_url.
            "issuer": _detail.get("Issuer", ""),
            "sans": _detail.get("SubjectAlternativeNames", []) or [],
            "not_after": _not_after.isoformat() if _not_after else "",
            "days_left": _days_left,
            "in_use_by": _detail.get("InUseBy", []) or [],
        },
    )


def _push_reload(node_type: str) -> SocaResponse:
    """SSM-run the on-host apply script on the target node type for an immediate
    sha-gated re-pull + hot reload."""
    return execute_ssm_document(
        document_name="AWS-RunShellScript",
        parameters={"commands": [_GATEWAY_APPLY_SCRIPT]},
        timeout=120,
        node_type=node_type,
    )


def _apply_listener_cert(
    target: str, spec: dict, cert_arn: str, minted: bool, hostname: str = ""
) -> None:
    """
    Attach a certificate to an ALB target's listener, verify it took, and leave
    exactly one EDH-managed certificate attached.

    A renewal re-imports over the ARN this target already manages, so the ARN
    does not change and nothing is detached. The attach and detach steps serve
    the two paths that do change it: a target's first certificate, and an
    operator pointing the target at a different ACM certificate.

    When the ARN does change the order is deliberate: attach the new one,
    confirm the listener reports it, and only then detach the previously managed
    one, because two certificates covering one name leave which is served
    undefined. The detached one stays in ACM, so rolling back is re-attaching
    it. The listener's own default is never touched, so the worst outcome of a
    failure here is that the install-time certificate keeps serving.
    """
    _prefix = spec["ssm_prefix"]
    _listener = _ssm_value(prefix=_prefix, leaf="listener_arn")
    if not _listener:
        print_output(
            message=f"Target '{target}' has no listener ARN in SSM, so there is nothing to "
            "attach to. This is published at install time; a cluster built before "
            "this feature will not have it.",
            error=True,
        )
    _hostname = hostname or _ssm_value(prefix=_prefix, leaf="hostname")

    _desc = _describe_acm(acm_arn=cert_arn)
    if _desc.get("success") is False:
        print_output(message=f"{_desc.get('message')}", error=True)
    _info = _desc.get("message")

    # Check coverage BEFORE touching the listener. Attaching a certificate that
    # does not cover the hostname would serve browsers a name mismatch, which is
    # a worse failure than refusing here.
    if _hostname and not _san_covers(host=_hostname, sans=_info.get("sans") or []):
        _note = ""
        if minted:
            _note = (
                f" The certificate was imported as {cert_arn} and is NOT attached; "
                "delete it if you do not want it."
            )
        print_output(
            message=f"Certificate does not cover {_hostname} (names: "
            f"{', '.join(_info.get('sans') or []) or 'none'}).{_note}",
            error=True,
        )

    _previous = _ssm_value(prefix=_prefix, leaf="managed_certificate_arn")

    _attach = _attach_listener_cert(listener_arn=_listener, cert_arn=cert_arn)
    if _attach.get("success") is False:
        print_output(message=f"{_attach.get('message')}", error=True)

    # Verify from the listener rather than trusting the call that just succeeded.
    _attached = _listener_cert_arns(listener_arn=_listener)
    if _attached.get("success") is False:
        print_output(
            message=f"Attached {cert_arn} but could not read the listener back to confirm: "
            f"{_attached.get('message')}",
            error=True,
        )
    if cert_arn not in _attached.get("message"):
        _detach_listener_cert(listener_arn=_listener, cert_arn=cert_arn)
        print_output(
            message=f"Attach reported success but {cert_arn} is not on the listener. Backed "
            "out; the previous certificate is untouched.",
            error=True,
        )

    _record = _ssm_put(prefix=_prefix, leaf="managed_certificate_arn", value=cert_arn)
    if _record.get("success") is False:
        _stale = ""
        if _previous and _previous != cert_arn:
            _drop = _detach_listener_cert(listener_arn=_listener, cert_arn=_previous)
            if _drop.get("success") is True:
                _stale = f" Detached the previous certificate ({_previous})."
            else:
                _stale = (
                    f" The previous certificate ({_previous}) is also still attached; "
                    "detach one of them."
                )
        print_output(
            message=f"Certificate {cert_arn} is attached and serving, but recording it in SSM "
            f"failed: {_record.get('message')}. Renewals will mint a new certificate "
            f"instead of replacing this one until that is fixed.{_stale}",
            error=True,
        )

    print_output(
        message=f"Certificate attached for {target}: {_info.get('subject')} expires "
        f"{_info.get('not_after')} ({_info.get('days_left')}d) arn={cert_arn}"
    )

    if _previous and _previous != cert_arn:
        _ssm_put(prefix=_prefix, leaf="previous_certificate_arn", value=_previous)
        _drop = _detach_listener_cert(listener_arn=_listener, cert_arn=_previous)
        if _drop.get("success") is True:
            print_output(
                message=f"Detached the previously managed certificate ({_previous}). It still "
                "exists in ACM, so to roll back re-attach it and detach the new one."
            )
        else:
            print_output(
                message=f"New certificate is serving, but detaching the previous one "
                f"({_previous}) failed: {_drop.get('message')}. Both now cover this "
                "hostname and which one the listener serves is not defined -- detach "
                "one of them.",
                error=True,
            )


@click.group()
def cert():
    """Manage TLS certificates for cluster endpoints (front of ACM)."""
    pass


@cert.command(name="list-targets")
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def list_targets(output):
    """List TLS targets and the certificate each is currently serving."""
    _rows = []
    for _name, _spec in _TARGETS.items():
        _row = {"target": _name, "kind": _spec["kind"], "status": "not-configured"}
        if _spec["kind"] == "host":
            _arn = _ssm_value(prefix=_spec["ssm_prefix"], leaf="secret_arn")
            if _arn:
                _secret = SocaSecret(secret_id=_spec["secret_id"]).get_secret()
                if _secret.get("success") is True:
                    _summary = _cert_summary(cert_pem=_secret.get("message").get("cert_pem", ""))
                    if _summary.get("success") is True:
                        _info = _summary.get("message")
                        _row["status"] = "self-signed" if _info["self_signed"] else "operator-cert"
                        _row["subject"] = _info["subject"]
                        _row["expires"] = _info["not_after"]
                        _row["days_left"] = _info["days_left"]
                    else:
                        _row["status"] = "secret-unparseable"
                else:
                    _row["status"] = "configured-secret-empty"
        elif _spec["kind"] == "acm_listener":
            _arn = _ssm_value(prefix=_spec["ssm_prefix"], leaf="managed_certificate_arn")
            if _arn:
                _desc = _describe_acm(acm_arn=_arn)
                if _desc.get("success") is True:
                    _info = _desc.get("message")
                    _row["status"] = "operator-cert"
                    _row["subject"] = _info["subject"]
                    _row["expires"] = _info["not_after"]
                    _row["days_left"] = _info["days_left"]
                    _row["certificate_arn"] = _arn
                else:
                    _row["status"] = "acm-cert-unreadable"
            else:
                # The listener always serves SOMETHING (the install-time cert).
                # "not-configured" here means nothing EDH manages, not no TLS.
                _row["status"] = "not-managed"
        _rows.append(_row)
    print_output(message=_rows, output=output)


@cert.command()
@click.option("--target", required=True, help=f"One of: {', '.join(_TARGETS.keys())}")
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def show(target, output):
    """Show the certificate a target is currently serving (subject/SAN/expiry)."""
    _spec = _target_or_exit(target=target)
    if _spec["kind"] == "acm_listener":
        _arn = _ssm_value(prefix=_spec["ssm_prefix"], leaf="managed_certificate_arn")
        if not _arn:
            print_output(
                message=f"Target '{target}' has no EDH-managed certificate. The listener is "
                "serving whatever was set at install time; nothing here manages it yet."
            )
            return
        _desc = _describe_acm(acm_arn=_arn)
        if _desc.get("success") is False:
            print_output(message=f"{_desc.get('message')}", error=True)
        _info = _desc.get("message")
        _info["hostname"] = _ssm_value(prefix=_spec["ssm_prefix"], leaf="hostname")
        _listener = _ssm_value(prefix=_spec["ssm_prefix"], leaf="listener_arn")
        if _listener:
            _attached = _listener_cert_arns(listener_arn=_listener)
            if _attached.get("success") is True:
                # Attached is the question that matters: an ACM certificate that
                # exists but is not on the listener is serving nobody.
                _info["attached_to_listener"] = _arn in _attached.get("message")
        print_output(message=_info, output=output)
        return
    if _spec["kind"] != "host":
        print_output(message=f"Target '{target}' is not yet supported", error=True)
    _arn = _ssm_value(prefix=_spec["ssm_prefix"], leaf="secret_arn")
    if not _arn:
        print_output(message=f"Target '{target}' has no operator cert configured (self-signed).")
        return
    _secret = SocaSecret(secret_id=_spec["secret_id"]).get_secret()
    if _secret.get("success") is False:
        print_output(message=f"Cert secret unreadable: {_secret.get('message')}", error=True)
    _summary = _cert_summary(cert_pem=_secret.get("message").get("cert_pem", ""))
    if _summary.get("success") is False:
        print_output(message=f"{_summary.get('message')}", error=True)
    _info = _summary.get("message")
    _info["hostname"] = _ssm_value(prefix=_spec["ssm_prefix"], leaf="hostname")
    _info["strict"] = _ssm_value(prefix=_spec["ssm_prefix"], leaf="strict")
    print_output(message=_info, output=output)


@cert.command(name="set")
@click.option("--target", required=True, help=f"One of: {', '.join(_TARGETS.keys())}")
@click.option("--from-acm", "from_acm", help="ACM certificate ARN. For a host target it must be EXPORTABLE (the key is needed on the host); for an ALB target any ACM certificate works, because the listener never sees a private key.")
@click.option("--cert-file", "cert_file", type=click.Path(exists=True), help="Leaf(+chain) PEM file")
@click.option("--key-file", "key_file", type=click.Path(exists=True), help="Private key PEM file")
@click.option("--chain-file", "chain_file", type=click.Path(exists=True), help="Intermediate chain PEM (appended to the leaf; use when the chain is separate from --cert-file)")
@click.option("--hostname", "hostname", help="Hostname browsers use for this target. Recorded with the certificate, and sets provider byo on a target that EDH does not manage yet.")
@click.option("--now", is_flag=True, help="Immediately hot-reload gateways (else the on-host timer applies within ~10 min). Ignored for an ALB target, which takes effect as soon as the certificate is attached.")
def set_cert(target, from_acm, cert_file, key_file, chain_file, hostname, now):
    """Deploy a certificate to a target: validate, apply it, optionally hot-reload."""
    if not is_controller_instance():
        print_output(message="This command can only be executed from the SOCA controller host", error=True)
    _spec = _target_or_exit(target=target)
    if _spec["kind"] not in {"host", "acm_listener"}:
        print_output(message=f"Target '{target}' is not yet supported", error=True)

    if from_acm and (cert_file or key_file or chain_file):
        print_output(message="Provide either --from-acm OR --cert-file/--key-file (+optional --chain-file), not both", error=True)
    if not from_acm and not (cert_file and key_file):
        print_output(message="Provide --from-acm ARN, or both --cert-file and --key-file", error=True)

    _hostname = ""
    if hostname is not None:
        _norm = _normalize_hostname(hostname=hostname)
        if _norm.get("success") is False:
            print_output(message=f"{_norm.get('message')}", error=True)
        _hostname = _norm.get("message")

    # An ALB target handed an existing ACM ARN needs no key material at all:
    # attach the ARN and stop. Exporting it only to import it again would demand
    # an exportable certificate for no reason, which is precisely the constraint
    # a listener does not have.
    if _spec["kind"] == "acm_listener" and from_acm:
        _apply_listener_cert(
            target=target, spec=_spec, cert_arn=from_acm, minted=False, hostname=_hostname
        )
        if _hostname:
            _record_hostname(target=target, spec=_spec, hostname=_hostname)
        return

    if from_acm:
        _exp = _export_acm(acm_arn=from_acm)
        if _exp.get("success") is False:
            print_output(message=f"{_exp.get('message')}", error=True)
        _cert_pem = _exp.get("message").get("cert_pem")
        _key_pem = _exp.get("message").get("key_pem")
    else:
        with open(cert_file, "r", encoding="utf-8") as _cf:
            _cert_pem = _cf.read()
        with open(key_file, "r", encoding="utf-8") as _kf:
            _key_pem = _kf.read()
        if chain_file:
            if not _cert_pem.endswith("\n"):
                _cert_pem = _cert_pem + "\n"
            with open(chain_file, "r", encoding="utf-8") as _chf:
                _cert_pem = _cert_pem + _chf.read()

    _expected_host = _hostname or _ssm_value(prefix=_spec["ssm_prefix"], leaf="hostname")
    _valid = _validate_pair(cert_pem=_cert_pem, key_pem=_key_pem, expected_host=_expected_host)
    if _valid.get("success") is False:
        print_output(message=f"Validation failed: {_valid.get('message')}", error=True)

    # An ALB target re-imports over the certificate it already manages, so one
    # ARN serves the target for its whole life rather than one per renewal. The
    # ARN keeps its listener attachment and its tags across the import, so the
    # steady path attaches nothing and detaches nothing.
    if _spec["kind"] == "acm_listener":
        _existing = _ssm_value(prefix=_spec["ssm_prefix"], leaf="managed_certificate_arn")
        _imported = _import_acm(cert_pem=_cert_pem, key_pem=_key_pem, existing_arn=_existing)
        if _imported.get("success") is False and _existing:
            # Re-importing over a certificate ACM no longer holds can never
            # succeed, so an out-of-band delete would otherwise break every
            # future renewal. Mint a replacement instead.
            print_output(
                message=f"Re-import over {_existing} failed "
                f"({_imported.get('message')}); minting a replacement."
            )
            _imported = _import_acm(cert_pem=_cert_pem, key_pem=_key_pem)
            _existing = ""
        if _imported.get("success") is False:
            print_output(message=f"{_imported.get('message')}", error=True)
        _apply_listener_cert(
            target=target,
            spec=_spec,
            cert_arn=_imported.get("message"),
            minted=not _existing,
            hostname=_hostname,
        )
        if _hostname:
            _record_hostname(target=target, spec=_spec, hostname=_hostname)
        return

    _write = SocaSecret(secret_id=_spec["secret_id"]).put_secret(
        secret_value={"cert_pem": _cert_pem, "key_pem": _key_pem}
    )
    if _write.get("success") is False:
        print_output(message=f"Failed to write cert secret: {_write.get('message')}", error=True)

    _info = _valid.get("message")
    print_output(
        message=f"Cert written for {target}: subject={_info.get('subject')} expires={_info.get('not_after')} ({_info.get('days_left')}d)"
    )
    if _hostname:
        _record_hostname(target=target, spec=_spec, hostname=_hostname)

    # Deferred ACM: remember the ARN so the renewal Lambda re-exports on ACM's
    # managed renewal. Without this a --from-acm apply would be one-shot.
    if from_acm:
        _remember = _remember_acm_arn(acm_arn=from_acm)
        if _remember.get("success") is True:
            print_output(message="ACM ARN recorded; renewals will auto-apply.")
        else:
            print_output(
                message=f"Cert applied, but recording the ACM ARN failed: "
                f"{_remember.get('message')}. Auto-renewal will not fire until "
                "the ARN is set in SSM.",
                error=True,
            )

    if now:
        _reload = _push_reload(node_type=_spec["node_type"])
        if _reload.get("success") is True:
            print_output(message="Gateways reloaded (hot swap, existing sessions preserved).")
        else:
            print_output(
                message=f"Cert stored, but immediate reload failed: {_reload.get('message')}. "
                "The on-host timer will apply it within ~10 min.",
                error=True,
            )
    else:
        print_output(message="The on-host timer will apply this within ~10 min. Use --now to reload immediately.")


def _acm_tags() -> list:
    """Tags for the ACME control-plane resources this cluster creates."""
    _cid = get_cluster_id()
    return [
        {"Key": "edh:ClusterId", "Value": _cid},
        {"Key": "Name", "Value": f"EDH {_cid} ACME"},
    ]


_ACME_KEY_TYPES: dict = {
    "ec384": "EC_secp384r1",
    "ec256": "EC_prime256v1",
    "rsa2048": "RSA_2048",
}
_ACME_KEY_TYPE_DEFAULT: str = "ec384"


def _acme_key_type() -> str:
    """Key the ACME path asks for, as the renewer's lego names it."""
    _value = _ssm_value(prefix="tls_certs/acme", leaf="key_type")
    if _value in _ACME_KEY_TYPES:
        return _value
    return _ACME_KEY_TYPE_DEFAULT


def _record_or_error(prefix: str, leaf: str, value: str, created: str):
    """None once written, else an error naming the resource left unrecorded."""
    _put = _ssm_put(prefix=prefix, leaf=leaf, value=value)
    if _put.get("success") is False:
        return SocaError.GENERIC_ERROR(
            helper=f"{created} exists but recording {leaf} failed: {_put.get('message')}"
        )
    return None


def _ensure_acm_endpoint() -> SocaResponse:
    """Create the cluster's ACM ACME endpoint once, then reuse it."""
    _client_resp = utils_boto3.get_boto(service_name="acm")
    if _client_resp.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    _acm = _client_resp.get("message")
    _algorithm = _ACME_KEY_TYPES[_acme_key_type()]
    _authority = {
        "PublicCertificateAuthority": {"AllowedKeyAlgorithms": [_algorithm]}
    }

    _arn = _ssm_value(prefix="tls_certs/acme", leaf="aws_endpoint_arn")
    if _arn:
        try:
            _ep = _acm.describe_acme_endpoint(AcmeEndpointArn=_arn).get(
                "AcmeEndpoint", {}
            )
            if _ep.get("Status") == "ACTIVE":
                # An endpoint that allows a key the renewer no longer asks for
                # answers badCSR on every order, and the endpoint is not
                # recreated by anything, so reconcile it in place.
                _allowed = (
                    (_ep.get("CertificateAuthority") or {})
                    .get("PublicCertificateAuthority", {})
                    .get("AllowedKeyAlgorithms", [])
                )
                if _algorithm not in _allowed:
                    try:
                        _acm.update_acme_endpoint(
                            AcmeEndpointArn=_arn, CertificateAuthority=_authority
                        )
                    except Exception as _e:
                        return SocaError.AWS_API_ERROR(
                            service_name="acm",
                            helper=f"update_acme_endpoint failed: {_e}",
                        )
                return SocaResponse(
                    success=True,
                    message={"arn": _arn, "url": _ep.get("EndpointUrl", "")},
                )
        except Exception:
            # Deleted out from under us: fall through and create a new one.
            pass

    try:
        _created = _acm.create_acme_endpoint(
            AuthorizationBehavior="PRE_APPROVED",
            Contact="NOT_REQUIRED",
            CertificateAuthority=_authority,
            Tags=_acm_tags(),
            CertificateTags=[{"Key": "edh:ClusterId", "Value": get_cluster_id()}],
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper=f"create_acme_endpoint failed: {_e}"
        )
    _arn = _created.get("AcmeEndpointArn")
    if not _arn:
        return SocaError.GENERIC_ERROR(
            helper="create_acme_endpoint returned no endpoint ARN"
        )
    _err = _record_or_error(
        prefix="tls_certs/acme", leaf="aws_endpoint_arn", value=_arn, created=f"ACME endpoint {_arn}"
    )
    if _err:
        return _err

    _url = ""
    for _ in range(30):
        try:
            _ep = _acm.describe_acme_endpoint(AcmeEndpointArn=_arn).get(
                "AcmeEndpoint", {}
            )
        except Exception as _e:
            return SocaError.AWS_API_ERROR(
                service_name="acm", helper=f"describe_acme_endpoint failed: {_e}"
            )
        if _ep.get("Status") == "ACTIVE":
            _url = _ep.get("EndpointUrl", "")
            break
        if _ep.get("Status") == "FAILED":
            return SocaError.GENERIC_ERROR(
                helper=f"ACME endpoint failed: {_ep.get('FailureReason')}"
            )
        time.sleep(2)
    if not _url:
        return SocaError.GENERIC_ERROR(
            helper="ACME endpoint did not become ACTIVE within 60 seconds"
        )
    _err = _record_or_error(
        prefix="tls_certs/acme", leaf="aws_endpoint_url", value=_url, created=f"ACME endpoint {_arn}"
    )
    if _err:
        return _err
    return SocaResponse(success=True, message={"arn": _arn, "url": _url})


def _ensure_acm_domain_validation(
    endpoint_arn: str, hostname: str, ssm_prefix: str
) -> SocaResponse:
    """
    Pre-authorize exactly the target's hostname on the endpoint.

    The CNAME is persistent, so this is a one-time record per cluster rather
    than one per renewal. The caller prints it; ACM validates for up to 72
    hours before marking the resource INVALID.
    """
    _client_resp = utils_boto3.get_boto(service_name="acm")
    if _client_resp.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    _acm = _client_resp.get("message")

    _arn = _ssm_value(prefix=ssm_prefix, leaf="aws_domain_validation_arn")
    if _arn:
        try:
            _dv = _acm.describe_acme_domain_validation(
                AcmeDomainValidationArn=_arn
            ).get("AcmeDomainValidation", {})
            if _dv.get("DomainName") == hostname and _dv.get("Status") in (
                "VALID",
                "VALIDATING",
            ):
                return SocaResponse(
                    success=True, message=_acm_validation_details(dv=_dv)
                )
        except Exception:
            pass

    try:
        _created = _acm.create_acme_domain_validation(
            AcmeEndpointArn=endpoint_arn,
            DomainName=hostname,
            PrevalidationOptions={
                "DnsPrevalidation": {
                    "DomainScope": {
                        "ExactDomain": "ENABLED",
                        "Subdomains": "DISABLED",
                        "Wildcards": "DISABLED",
                    }
                }
            },
            Tags=_acm_tags(),
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper=f"create_acme_domain_validation failed: {_e}"
        )
    _arn = _created.get("AcmeDomainValidationArn")
    if not _arn:
        return SocaError.GENERIC_ERROR(
            helper="create_acme_domain_validation returned no ARN"
        )

    _details = {}
    for _ in range(15):
        try:
            _dv = _acm.describe_acme_domain_validation(
                AcmeDomainValidationArn=_arn
            ).get("AcmeDomainValidation", {})
        except Exception as _e:
            return SocaError.AWS_API_ERROR(
                service_name="acm", helper=f"describe_acme_domain_validation failed: {_e}"
            )
        _details = _acm_validation_details(dv=_dv)
        if _details.get("cname_name"):
            break
        time.sleep(2)

    _records = [("aws_domain_validation_arn", _arn)]
    if _details.get("cname_name"):
        _records += [
            ("aws_validation_cname_name", _details["cname_name"]),
            ("aws_validation_cname_value", _details.get("cname_value", "")),
        ]
    for _leaf, _value in _records:
        _err = _record_or_error(
            prefix=ssm_prefix, leaf=_leaf, value=_value, created=f"Domain validation {_arn}"
        )
        if _err:
            return _err
    return SocaResponse(success=True, message=_details)


def _acm_validation_details(dv: dict) -> dict:
    _dns = (dv.get("PrevalidationDetails") or {}).get("DnsPrevalidation") or {}
    _record = _dns.get("ResourceRecord") or {}
    return {
        "status": dv.get("Status", ""),
        "cname_name": _record.get("Name", ""),
        "cname_value": _record.get("Value", ""),
    }


def _ensure_acm_eab(endpoint_arn: str) -> SocaResponse:
    """
    Create the EAB once and keep its credentials in the cluster secret.

    The same EAB can register the renewer's account on every run, so it has no
    expiration. The renewer persists the registered account back into this
    secret, which is what stops one ACME account accumulating per renewal.
    """
    _secret = SocaSecret(secret_id="tls_certs/acme/eab")
    _current = _secret.get_secret()
    _current_value = _current.get("message") if _current.get("success") else {}
    # Credentials belong to one endpoint. A recreated endpoint has a new ARN, so
    # the stored binding and the account registered with it are dead.
    if (
        Validators.is_dict(value=_current_value)
        and _current_value.get("key_id")
        and _current_value.get("mac_key")
        and _current_value.get("endpoint_arn") == endpoint_arn
    ):
        return SocaResponse(success=True, message="EAB credentials already stored")

    _role_arn = _ssm_value(prefix="tls_certs/acme", leaf="aws_eab_role_arn")
    if not _role_arn:
        return SocaError.GENERIC_ERROR(
            helper=(
                "No ACME issuance role ARN at /tls_certs/acme/aws_eab_role_arn. "
                "It is published at install when provider is acm_acme."
            )
        )
    _client_resp = utils_boto3.get_boto(service_name="acm")
    if _client_resp.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper="Failed to get acm client"
        )
    _acm = _client_resp.get("message")
    try:
        _created = _acm.create_acme_external_account_binding(
            AcmeEndpointArn=endpoint_arn,
            RoleArn=_role_arn,
            Tags=_acm_tags(),
        )
        _eab_arn = _created.get("ExternalAccountBinding", {}).get(
            "AcmeExternalAccountBindingArn"
        )
        if not _eab_arn:
            return SocaError.GENERIC_ERROR(
                helper="create_acme_external_account_binding returned no ARN"
            )
        _creds = _acm.get_acme_external_account_binding_credentials(
            AcmeExternalAccountBindingArn=_eab_arn
        )
    except Exception as _e:
        return SocaError.AWS_API_ERROR(
            service_name="acm", helper=f"EAB creation failed: {_e}"
        )

    _payload = {
        "key_id": _creds.get("KeyId", ""),
        "mac_key": _creds.get("MacKey", ""),
        "endpoint_arn": endpoint_arn,
        "account_label": "",
        "account_json": "",
        "account_key": "",
    }
    if not _payload["key_id"] or not _payload["mac_key"]:
        return SocaError.GENERIC_ERROR(
            helper="EAB credentials response was missing KeyId or MacKey"
        )
    _put = _secret.put_secret(secret_value=_payload)
    if _put.get("success") is False:
        return _put
    _err = _record_or_error(
        prefix="tls_certs/acme", leaf="aws_eab_arn", value=_eab_arn, created=f"EAB {_eab_arn}"
    )
    if _err:
        return _err
    return SocaResponse(success=True, message=_eab_arn)


@cert.command("acm-setup")
@click.option(
    "--target",
    required=True,
    help=f"One of: {', '.join(_TARGETS.keys())}",
)
def acm_setup(target):
    """
    Create or repair the ACM ACME endpoint, domain validation and EAB.

    Idempotent, and safe to re-run after an endpoint or a validation was deleted
    out of band. Prints the CNAME record the operator must create; ACM validates
    it for up to 72 hours.
    """
    if not is_controller_instance():
        print_output(
            message="This command can only be executed from the SOCA controller host",
            error=True,
        )
    _spec = _target_or_exit(target=target)
    _provider = _ssm_value(prefix=_spec["ssm_prefix"], leaf="provider")
    if _provider != "acm_acme":
        print_output(
            message=f"Target '{target}' uses provider '{_provider}', not 'acm_acme'.",
            error=True,
        )
    _hostname = _ssm_value(prefix=_spec["ssm_prefix"], leaf="hostname")
    if not _hostname:
        print_output(
            message=f"Target '{target}' has no hostname; set "
            f"Config.tls_certs.dcv_gateway.hostname.",
            error=True,
        )

    _endpoint = _ensure_acm_endpoint()
    if _endpoint.get("success") is False:
        print_output(message=f"{_endpoint.get('message')}", error=True)
    _endpoint_info = _endpoint.get("message")

    _validation = _ensure_acm_domain_validation(
        endpoint_arn=_endpoint_info["arn"],
        hostname=_hostname,
        ssm_prefix=_spec["ssm_prefix"],
    )
    if _validation.get("success") is False:
        print_output(message=f"{_validation.get('message')}", error=True)
    _validation_info = _validation.get("message")

    _eab = _ensure_acm_eab(endpoint_arn=_endpoint_info["arn"])
    if _eab.get("success") is False:
        print_output(message=f"{_eab.get('message')}", error=True)

    print_output(message=f"ACM ACME endpoint: {_endpoint_info.get('url')}")
    print_output(
        message=f"Domain validation ({_validation_info.get('status')}): create this DNS "
        "record and leave it in place"
    )
    print_output(
        message=f"  {_validation_info.get('cname_name')}  CNAME  "
        f"{_validation_info.get('cname_value')}"
    )
    print_output(
        message="The renewer issues as soon as ACM reports the validation VALID, then "
        "every day after."
    )


@cert.command()
@click.option(
    "--force",
    is_flag=True,
    help="Re-issue even when the current certificate is not due. Needed when "
    "the certificate is wrong rather than old -- issued by the staging CA before "
    "tls_certs.acme.directory_url was corrected, for example -- because the due "
    "check reads the SANs and the expiry and such a certificate reads as current.",
)
def renew(force):
    """
    Run the ACME renewer now instead of waiting for the daily timer.

    Renewal is per CERTIFICATE, not per target: tls_certs.acme.mode decides how
    targets are grouped into certificates, and in shared or wildcard mode one
    certificate serves several targets. So this covers every target whose
    provider is letsencrypt, and there is deliberately no --target flag that
    would imply otherwise.

    Only for the letsencrypt provider. The ACM provider renews through the
    ACM Certificate Available event and its Lambda, and needs nothing here.
    """
    if not is_controller_instance():
        print_output(
            message="This command can only be executed from the SOCA controller host",
            error=True,
        )
    if not os.path.isfile(_RENEWER_PATH):
        print_output(
            message=f"The ACME renewer is not installed at {_RENEWER_PATH}. It ships only "
            "when a certificate target has provider 'letsencrypt'; check "
            "`edhctl config show Config.tls_certs` and `edhctl cert list-targets`.",
            error=True,
        )

    _cmd = [_RENEWER_PATH]
    if force:
        _cmd.append("--force")
    _command = shlex.join(_cmd)
    print_output(message=f"Running {_command} ...")

    # The renewer's own exit codes, so the operator is not left reading a bare
    # number. Declared before the run because they are also what the wrapper is
    # told to treat as non-fatal: without that, a mapped code comes back as a
    # generic subprocess error and the mapping below never runs.
    _known = {
        2: "configuration or grouping problem (see the output above)",
        3: "lego is not installed on this host",
        4: "at least one target failed to renew",
        5: "edhctl not found at the expected path",
    }

    # capture_output=False leaves stdout and stderr on this process's streams, so
    # a run that takes minutes is watched as it progresses rather than arriving
    # as a wall of text once it ends.
    _run = SocaSubprocessClient(run_command=_command).run(
        capture_output=False,
        timeout=_RENEWER_TIMEOUT_SECONDS,
        non_fatal_rcs=list(_known.keys()),
    )
    if _run.get("success") is False:
        print_output(message=f"Unable to run the renewer: {_run.get('message')}", error=True)

    _rc = _run.get("message").get("returncode")
    if _rc == 0:
        print_output(message="Renewer finished. Use `edhctl cert list-targets` to confirm.")
        return
    print_output(
        message=f"Renewer exited {_rc}: {_known.get(_rc, 'unmapped exit code')}.",
        error=True,
    )


@cert.command()
@click.option("--target", required=True, help=f"One of: {', '.join(_TARGETS.keys())}")
def reload(target):
    """Force an immediate on-host re-pull + hot reload for a target."""
    if not is_controller_instance():
        print_output(message="This command can only be executed from the SOCA controller host", error=True)
    _spec = _target_or_exit(target=target)
    if _spec["kind"] == "acm_listener":
        # Nothing to reload: an ALB serves whatever is attached to the listener
        # as soon as it is attached. Saying "not supported" would read as a gap.
        print_output(
            message=f"Target '{target}' needs no reload. An ALB serves a certificate as "
            "soon as it is attached to the listener, so `cert set` takes effect "
            "immediately."
        )
        return
    if _spec["kind"] != "host":
        print_output(message=f"Target '{target}' is not yet supported", error=True)
    _reload = _push_reload(node_type=_spec["node_type"])
    if _reload.get("success") is True:
        print_output(message="Reload triggered on gateways (hot swap, existing sessions preserved).")
    else:
        print_output(message=f"Reload failed: {_reload.get('message')}", error=True)
