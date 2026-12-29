# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
AdOtpWebTokenRotation -- Secrets Manager rotation Lambda for the offline_join
route token (the shared auth between the AdOtpAuthority Lambda and the web
tier).

Standard 4-step contract, same shape as DcvEventRelayRotation:

  createSecret  - generate a new token and stage it AWSPENDING, preserving the
                  JSON shape both readers expect ({"principal", "token"})
  setSecret     - no-op: the secret value IS the credential, there is no
                  external system to push it to
  testSecret    - POST the AWSPENDING token to the web tier's rotation probe,
                  which confirms it is the token that tier would accept and
                  that AWSCURRENT is still readable
  finishSecret  - move AWSPENDING to AWSCURRENT; Secrets Manager demotes the
                  old AWSCURRENT to AWSPREVIOUS

Any failing step aborts the rotation with the old AWSCURRENT intact. The web
tier accepts AWSCURRENT and AWSPREVIOUS, and the authority reads AWSCURRENT per
mint with no cache, so a completed rotation never strands an in-flight caller.
"""

import json
import logging
import os
import secrets
import ssl
import string
import time
import urllib.error
import urllib.request

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

EDH_CLUSTER_ID = os.environ["EDH_CLUSTER_ID"]
WEB_API_ENDPOINT = os.environ["EDH_WEB_API_ENDPOINT"]
HTTP_TIMEOUT_SEC = int(os.environ.get("HTTP_TIMEOUT_SEC", "30"))
# No certificate on the load balancer names its own DNS name, so the listener's
# current certificate is read from the control plane and pinned for the probe.
WEB_API_LB_ARN = os.environ.get("EDH_WEB_API_LB_ARN")
WEB_API_CERT_TTL = int(os.environ.get("EDH_WEB_API_CERT_TTL_SECONDS", "300"))
WEB_API_DEFAULT_PORT = 443
_web_api_cert_cache: dict = {"pem": None, "fetched_at": 0.0}

# Matches the generate_secret_string the installer uses for the first version.
TOKEN_LENGTH = 48
TOKEN_ALPHABET = string.ascii_letters + string.digits
PRINCIPAL = "ad-otp-authority"

_sm = boto3.client("secretsmanager")
_elbv2 = boto3.client("elbv2")
_acm = boto3.client("acm")


def _web_api_listener_certificate_arn() -> str:
    """The certificate the load balancer's HTTPS listener serves right now."""
    _port = WEB_API_DEFAULT_PORT
    if ":" in WEB_API_ENDPOINT:
        _port = int(WEB_API_ENDPOINT.rsplit(":", 1)[1])

    for _page in _elbv2.get_paginator("describe_listeners").paginate(
        LoadBalancerArn=WEB_API_LB_ARN
    ):
        for _listener in _page.get("Listeners", []):
            if _listener.get("Protocol") != "HTTPS":
                continue
            if _listener.get("Port") != _port:
                continue
            for _certificate in _listener.get("Certificates", []):
                if _certificate.get("CertificateArn"):
                    return _certificate["CertificateArn"]
    raise RuntimeError(f"no HTTPS listener certificate on port {_port} of the web tier")


def _web_api_certificate() -> str:
    """The pinned certificate body, re-read after WEB_API_CERT_TTL seconds."""
    _now = time.time()
    _cached = _web_api_cert_cache.get("pem")
    if _cached and _now - _web_api_cert_cache.get("fetched_at", 0.0) < WEB_API_CERT_TTL:
        return _cached

    if not WEB_API_LB_ARN:
        raise RuntimeError(
            "EDH_WEB_API_LB_ARN unset; the web tier certificate cannot be pinned"
        )
    _arn = _web_api_listener_certificate_arn()
    _pem = _acm.get_certificate(CertificateArn=_arn).get("Certificate")
    if not _pem:
        raise RuntimeError(f"{_arn} carries no certificate body")

    _web_api_cert_cache["pem"] = _pem
    _web_api_cert_cache["fetched_at"] = _now
    return _pem


def _web_api_context() -> ssl.SSLContext:
    """Trust the pinned listener certificate and nothing else."""
    _ctx = ssl.create_default_context(cadata=_web_api_certificate())
    # The pinned leaf is the trust anchor, and it names the cluster rather than
    # the load balancer's own DNS name.
    _ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    _ctx.check_hostname = False
    return _ctx


def handler(event, _context):
    step = event["Step"]
    arn = event["SecretId"]
    # Secrets Manager names this ClientRequestToken, not Token. Logging the
    # keys (never the values) makes the event shape evidence rather than
    # assumption if the contract ever changes.
    logger.info("rotation event: step=%s keys=%s", step, sorted(event))
    token = event["ClientRequestToken"]

    meta = _sm.describe_secret(SecretId=arn)
    if not meta.get("RotationEnabled", False):
        raise ValueError(f"rotation not enabled on {arn}")
    versions = meta.get("VersionIdsToStages", {})
    if token not in versions:
        logger.info("version %s not in VersionIdsToStages; idempotent return", token)
        return
    if "AWSCURRENT" in versions[token]:
        logger.info("version %s is already AWSCURRENT; nothing to do", token)
        return
    if "AWSPENDING" not in versions[token]:
        raise ValueError(f"version {token} is not staged AWSPENDING")

    if step == "createSecret":
        _create(arn, token)
    elif step == "setSecret":
        logger.info("setSecret: the token IS the credential (no-op)")
    elif step == "testSecret":
        _test(arn, token)
    elif step == "finishSecret":
        _finish(arn, token)
    else:
        raise ValueError(f"unknown step: {step}")


def _create(arn: str, token: str) -> None:
    try:
        _sm.get_secret_value(SecretId=arn, VersionId=token, VersionStage="AWSPENDING")
        logger.info("createSecret: AWSPENDING already staged; idempotent return")
        return
    except _sm.exceptions.ResourceNotFoundException:
        pass

    _new = "".join(secrets.choice(TOKEN_ALPHABET) for _ in range(TOKEN_LENGTH))
    _sm.put_secret_value(
        SecretId=arn,
        ClientRequestToken=token,
        SecretString=json.dumps({"principal": PRINCIPAL, "token": _new}),
        VersionStages=["AWSPENDING"],
    )
    logger.info("createSecret: staged a new %d-char token as AWSPENDING", TOKEN_LENGTH)


def _test(arn: str, token: str) -> None:
    _pending = json.loads(
        _sm.get_secret_value(
            SecretId=arn, VersionId=token, VersionStage="AWSPENDING"
        )["SecretString"]
    ).get("token")
    if not _pending:
        raise RuntimeError("AWSPENDING version carries no token field")

    _url = f"https://{WEB_API_ENDPOINT}/api/ad/offline_join-rotation-test"
    _req = urllib.request.Request(
        _url,
        data=b"",
        headers={
            "X-EDH-TOKEN": _pending,
            "User-Agent": f"AdOtpWebTokenRotation/{EDH_CLUSTER_ID}",
        },
        method="POST",
    )
    _ctx = _web_api_context()
    try:
        with urllib.request.urlopen(
            _req, timeout=HTTP_TIMEOUT_SEC, context=_ctx
        ) as _resp:
            if 200 <= _resp.status < 300:
                logger.info("testSecret: rotation probe ok (%s)", _resp.status)
                return
            raise RuntimeError(f"rotation probe HTTP {_resp.status}")
    except urllib.error.HTTPError as _err:
        raise RuntimeError(f"rotation probe HTTP {_err.code}: {_err.reason}")


def _finish(arn: str, token: str) -> None:
    meta = _sm.describe_secret(SecretId=arn)
    _current = None
    for _ver, _stages in meta.get("VersionIdsToStages", {}).items():
        if "AWSCURRENT" in _stages:
            _current = _ver
            break
    if _current == token:
        logger.info("finishSecret: already AWSCURRENT; idempotent return")
        return
    _sm.update_secret_version_stage(
        SecretId=arn,
        VersionStage="AWSCURRENT",
        MoveToVersionId=token,
        RemoveFromVersionId=_current,
    )
    logger.info("finishSecret: AWSCURRENT moved; old version is now AWSPREVIOUS")
