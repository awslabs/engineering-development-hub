# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
DcvGatewayCertRenewal -- exports an ACM *exportable* public certificate and
writes the (cert_pem + key_pem) pair into the DCV high-scale gateway TLS secret.

Two invocation paths, one handler:
  1. CloudFormation custom resource (Create/Update) -- initial export at deploy,
     so the secret is populated before the first gateway boots. Delete is a
     retain no-op (the gateway may still be serving the cert; the secret is
     cleaned up with the stack's secret resource).
  2. EventBridge "ACM Certificate Available" (Action=RENEWAL) -- ACM renews the
     exportable cert in place (same ARN) roughly every ~198 days and mints a NEW
     private key each time, but cannot push it to the host. This Lambda re-exports
     and overwrites the secret; the on-host poll timer then hot-reloads the
     gateway (cert-file/cert-key-file are Requires-Restart=No, zero disruption).

Why re-export instead of push: ACM never pushes exported material. Each renewal
produces new key material, so re-export is mandatory, not optional.

ACM returns the exported private key PEM-encrypted under a caller-supplied
passphrase. It is decrypted in memory and the cleartext key is stored in the
secret, which is protected at rest by a dedicated CMK (design Decision 2).

Requires the cryptography Lambda layer.
"""

import json
import logging
import os
import secrets as _secrets
import ssl
import time
import urllib.request

import boto3
from cryptography.hazmat.primitives import serialization

logger = logging.getLogger()
logger.setLevel(logging.INFO)

_acm = boto3.client("acm")
_sm = boto3.client("secretsmanager")

CERT_SECRET_ARN = os.environ["CERT_SECRET_ARN"]
ACM_CERTIFICATE_ARN = os.environ.get("ACM_CERTIFICATE_ARN", "")
ACM_ARN_SSM_PARAM = os.environ.get("ACM_ARN_SSM_PARAM", "")
PROVIDER_SSM_PARAM = os.environ.get("PROVIDER_SSM_PARAM", "")
EDH_CLUSTER_ID = os.environ.get("EDH_CLUSTER_ID", "")


def _provider_is_acm() -> bool:
    """True only while the gateway's live provider is acm.

    The Lambda exists on every cluster so the provider can change after
    install, and exporting over a certificate another provider manages would
    replace it on the next ACM renewal.
    """
    if not PROVIDER_SSM_PARAM:
        return False
    try:
        _v = (
            boto3.client("ssm")
            .get_parameter(Name=PROVIDER_SSM_PARAM)["Parameter"]["Value"]
            .strip()
            .lower()
        )
    except Exception as _e:
        logger.info("Provider not resolvable from %s: %s", PROVIDER_SSM_PARAM, _e)
        return False
    return _v == "acm"


def _resolve_cert_arn() -> str:
    """Resolve the ACM cert ARN: the SSM param, else the config-time env value.

    Deferred-ACM support: operators may leave acm_certificate_arn empty at
    deploy and set it later via `edhctl cert set --from-acm`, which writes the
    SSM param. Returns "" when not configured yet (caller no-ops).
    """
    if not ACM_ARN_SSM_PARAM:
        return ACM_CERTIFICATE_ARN
    try:
        _v = (
            boto3.client("ssm")
            .get_parameter(Name=ACM_ARN_SSM_PARAM)["Parameter"]["Value"]
            .strip()
        )
        # "~" is the SOCA null placeholder (SSM rejects empty values).
        return "" if _v == "~" else _v
    except Exception as _e:
        logger.info("ACM ARN not resolvable from %s: %s", ACM_ARN_SSM_PARAM, _e)
        return ACM_CERTIFICATE_ARN


def _cluster_tag_ok(cert_arn: str) -> bool:
    """Confirm the cert carries edh:ClusterId for this cluster.

    IAM already enforces this via an aws:ResourceTag condition; this check just
    turns an AccessDenied into an explicit, diagnosable log line.
    """
    if not EDH_CLUSTER_ID:
        return True
    try:
        _tags = _acm.list_tags_for_certificate(CertificateArn=cert_arn).get("Tags", [])
    except Exception as _e:
        logger.warning("Could not read tags for %s: %s", cert_arn, _e)
        return True
    for _t in _tags:
        if _t.get("Key") == "edh:ClusterId" and _t.get("Value") == EDH_CLUSTER_ID:
            return True
    logger.error(
        "Cert %s is not tagged edh:ClusterId=%s; refusing to export. Tag the "
        "certificate so this cluster is authorized to export it.",
        cert_arn,
        EDH_CLUSTER_ID,
    )
    return False


def _export_to_secret(cert_arn: str) -> str:
    """Export the ACM cert, decrypt the key, and overwrite the gateway secret.

    Returns a short status string ("exported") for logging / CFN Data.
    """
    # Ephemeral passphrase: ACM returns the private key PEM-encrypted with it.
    # It never leaves this invocation: decrypted in memory, then discarded.
    _passphrase = _secrets.token_urlsafe(32).encode("ascii")
    _resp = _acm.export_certificate(
        CertificateArn=cert_arn, Passphrase=_passphrase
    )
    _leaf = _resp["Certificate"]
    _chain = _resp.get("CertificateChain", "") or ""
    _enc_key_pem = _resp["PrivateKey"].encode("ascii")

    # Decrypt the passphrase-protected key and re-serialize it unencrypted.
    _key = serialization.load_pem_private_key(_enc_key_pem, password=_passphrase)
    _key_pem = _key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii")

    # cert_pem = leaf + intermediate chain (full chain, leaf first).
    _cert_pem = _leaf if _leaf.endswith("\n") else _leaf + "\n"
    if _chain:
        _cert_pem = _cert_pem + _chain

    _sm.put_secret_value(
        SecretId=CERT_SECRET_ARN,
        SecretString=json.dumps({"cert_pem": _cert_pem, "key_pem": _key_pem}),
    )
    logger.info(
        "Exported ACM cert %s into gateway secret %s (cluster %s)",
        cert_arn,
        CERT_SECRET_ARN,
        EDH_CLUSTER_ID,
    )
    return "exported"


def _cfn_respond(event, context, status, data=None, reason=None) -> None:
    """Send a CloudFormation custom-resource response to the pre-signed URL."""
    body = json.dumps(
        {
            "Status": status,
            "Reason": reason or f"See CloudWatch log stream: {context.log_stream_name}",
            "PhysicalResourceId": event.get("PhysicalResourceId")
            or f"dcv-gateway-cert-{EDH_CLUSTER_ID}",
            "StackId": event["StackId"],
            "RequestId": event["RequestId"],
            "LogicalResourceId": event["LogicalResourceId"],
            "Data": data or {},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        event["ResponseURL"],
        data=body,
        method="PUT",
        headers={"content-type": "", "content-length": str(len(body))},
    )
    _last_err = None
    for _attempt in range(3):
        try:
            urllib.request.urlopen(
                req, timeout=15, context=ssl.create_default_context()
            )
            return
        except Exception as _e:  # noqa: BLE001 -- must try hard to answer CFN
            _last_err = _e
            logger.warning("CFN response attempt %d failed: %s", _attempt + 1, _e)
            time.sleep(2 ** _attempt)
    logger.error("CFN response not delivered after 3 attempts: %s", _last_err)


def handler(event, context):
    """Entry point for both the CFN custom resource and the EventBridge rule."""
    # CloudFormation custom-resource path (has RequestType + ResponseURL).
    if isinstance(event, dict) and event.get("RequestType"):
        _rt = event["RequestType"]
        _status, _data, _reason = "SUCCESS", {}, None
        try:
            if _rt in ("Create", "Update"):
                # The provider parameter may not be written yet at deploy, so
                # the stack passes the install-time value.
                _props = event.get("ResourceProperties", {}) or {}
                _is_acm = str(_props.get("provider", "")).strip().lower() == "acm"
                _arn = _resolve_cert_arn() if _is_acm else ""
                if not _arn:
                    # Deferred ACM: operator sets the ARN post-deploy via
                    # `edhctl cert set --from-acm`. Never block the deploy.
                    _data = {"Cert": "deferred"}
                elif not _cluster_tag_ok(_arn):
                    _data = {"Cert": "tag_mismatch_skipped"}
                else:
                    _data = {"Cert": _export_to_secret(_arn)}
            else:
                # Delete: retain. The running gateway may still serve this cert;
                # the secret is removed with the stack's secret resource.
                _data = {"Cert": "retained"}
        except Exception as _e:  # noqa: BLE001 -- must always answer CFN
            logger.exception("DcvGatewayCertRenewal (CFN) failed")
            _status, _data, _reason = "FAILED", {}, str(_e)
        _cfn_respond(event, context, _status, _data, reason=_reason)
        return

    # EventBridge path -- "ACM Certificate Available". The rule is NOT pinned to
    # a cert ARN (the ARN may be set after deploy), so filter here: act only on
    # RENEWAL for the currently-configured cert.
    _detail = event.get("detail", {}) if isinstance(event, dict) else {}
    _action = _detail.get("Action")
    _resources = event.get("resources", []) if isinstance(event, dict) else []
    if _action and _action != "RENEWAL":
        logger.info("Ignoring ACM event Action=%s (not RENEWAL)", _action)
        return {"status": "ignored", "action": _action}
    if not _provider_is_acm():
        logger.info("Gateway provider is not acm; ignoring event")
        return {"status": "ignored", "reason": "provider_not_acm"}
    _arn = _resolve_cert_arn()
    if not _arn:
        logger.info("No ACM cert configured for this cluster yet; ignoring event")
        return {"status": "ignored", "reason": "acm_arn_not_configured"}
    if _resources and _arn not in _resources:
        logger.info("Ignoring ACM event for other cert(s): %s", _resources)
        return {"status": "ignored", "resources": _resources}
    if not _cluster_tag_ok(_arn):
        return {"status": "ignored", "reason": "cluster_tag_mismatch"}

    _result = _export_to_secret(_arn)
    return {"status": _result, "certificate_arn": _arn}
