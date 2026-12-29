# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
edhctl crypto -- report the cluster's transport cryptography, and name the
settings an operator can actually turn.

    edhctl crypto list                  the settings, their values, what moves
    edhctl crypto list --policies       TLS policies this region offers
    edhctl crypto show -s alb_tls_policy    one setting in detail
    edhctl crypto report                configured intent versus what is live
    edhctl crypto report --include-nodes    add the node-side posture
    edhctl crypto report --output json  machine readable

CONFIGURED INTENT VERSUS THE LIVE RESOURCE. EDH never performs a
CloudFormation stack update, so a template value and the live resource can
diverge with nothing to reconcile them. `report` compares the two. The same
property means a change made directly against the resource is never reverted,
which is what makes `edhctl crypto set` viable.

THREE OUTCOMES PER AXIS. Reads here can be refused by IAM, so an axis reports
ok, attention, no-pq-option or undetermined. A refused read scored as
"attention" sends an operator to fix something that may be correct; scored as
"ok" it hides a gap.

HOW POST-QUANTUM SUPPORT IS DETERMINED. DescribeSSLPolicies returns protocols
and cipher suites, NOT key exchange groups, so no API field states whether a
policy negotiates ML-KEM. Two signals stand in: AWS's -PQ- naming convention,
and the presence of TLS 1.3, without which a hybrid exchange cannot happen.
Both are conventions, so the report prints the handshake command that settles
it.

NOT A QUANTUM PROBLEM. At-rest encryption is AES-256-GCM under KMS, and the
HMAC-SHA256 and SigV4 request authentication between components is symmetric.
Neither needs migration. The exposure is asymmetric key establishment, governed
by the TLS policy, and asymmetric authentication, governed by the certificate.
At-rest encryption is still audited here, as a compliance question.

NOTHING IN report, resources, list OR show WRITES. `set` is the only command that
changes anything. Remediation commands are printed for an administrator.
"""

import logging

import click
from botocore.exceptions import BotoCoreError, ClientError

from commands.common import (
    confirm,
    get_cluster_id,
    is_controller_instance,
    print_output,
)
from commands.config import set as config_set
from commands import crypto_resources
from utils.aws import boto3_wrapper as utils_boto3
from utils.aws.ec2_helper import describe_instances_paginate
from utils.aws.ssm_helper import describe_instance_platforms, execute_ssm_document
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# AWS marks the TLS policies that carry a hybrid ML-KEM key exchange with this
# in the policy name. It is a naming convention and not an API guarantee, which
# is why it only ever produces a label here and never the sole basis of a
# verdict. The policies were introduced in September 2025 and carry a 2025-09 or
# later date suffix.
_PQ_NAME_MARKER = "-PQ-"

# A hybrid key exchange happens on TLS 1.3 only. A client that reaches a PQ
# policy over TLS 1.2 gets a classical group, so a policy without TLS 1.3 in its
# protocol list cannot deliver post-quantum key establishment whatever its name
# says.
_TLS13 = "TLSv1.3"

# Runtime mirror of the CDK-time key Config.network.alb_tls_policy, written by
# the installer. Present on a cluster installed from this version forward; an
# older cluster has no such key, which is reported rather than treated as empty.
_ALB_POLICY_KEY = "/configuration/network/alb_tls_policy"

# The viewer ALB, recorded by the installer.
_ALB_ARN_KEY = "/configuration/LoadBalancerArn"

# The controller, probed by instance id because execute_ssm_document's
# node_type filter does not cover it. Written at install.
_CONTROLLER_INSTANCE_KEY = "/configuration/ControllerInstanceId"

# Whether this cluster is part of a cross-region mesh. Absent or false on a
# single-region cluster, which is the common case, and the overlay axis is
# omitted entirely rather than reported as a non-issue.
_CROSS_REGION_KEY = "/configuration/Overlay/enabled"

# Runtime mirror of Config.system.crypto_policy, read by the node bootstrap.
_NODE_CRYPTO_POLICY_KEY = "/system/crypto_policy"

# Minimum TLS policy on the analytics domain endpoint.
_OPENSEARCH_POLICY_KEY = "/configuration/Analytics/tls_security_policy"

# Markers in an OpenSearch TLSSecurityPolicy name. A policy carrying either one
# requires forward secrecy, which is what brings TLS 1.3 with it.
_PFS_MARKER = "PFS"
_FIPS_MARKER = "FIPS"
_OPENSEARCH_PFS_CHOICE = "TLS_1_2_PFS"

_OK = "ok"
_ATTENTION = "attention"
_UNDETERMINED = "undetermined"

# Classical, and there is no post-quantum option to move to on this surface.
#
# This state is the whole difference between a report and an audit. Without it,
# a certificate that cannot be anything but RSA scores the same as a listener
# sitting on a classical policy while a drop-in post-quantum one is offered in
# the same region. An audit that cries wolf on the first gets ignored before it
# can be believed about the second, so the two are never merged: attention means
# a remedy exists and is named, no-pq-option means the ecosystem has not shipped
# one and nobody should be paged about it.
_NO_PQ_OPTION = "no-pq-option"

# Nothing to judge, because the subject is not present. Deliberately absent
# from the counted states in _summarize: a node type the cluster is not running
# is neither a pass nor a gap, and scoring it ok added a phantom passing check
# per idle node type.
_NOT_APPLICABLE = "not-applicable"

# States that represent work an administrator can actually do. Drives both the
# summary and the --exit-code behavior, so a scheduled run alerts on a closable
# gap and stays quiet about a structural one.
_ACTIONABLE_STATES = (_ATTENTION,)

# OpenSSL first carried ML-KEM and ML-DSA in 3.5. Below this a node cannot
# negotiate a hybrid key exchange however the system crypto policy is set, so
# the finding is "this OS cannot" and not "someone should turn it on".
_OPENSSL_PQ_MAJOR = 3
_OPENSSL_PQ_MINOR = 5

# The crypto surface of a cluster, and which parts of it are a setting at all.
#
# "takes_effect" says when a change to the setting actually reaches the thing
# it governs, which is what stops a setting from looking settable when it is
# not.
_SETTINGS = (
    {
        "setting": "alb_tls_policy",
        "surface": "Viewer ALB HTTPS listener",
        "config_key": _ALB_POLICY_KEY,
        "installer_key": "Config.network.alb_tls_policy",
        "shipped_default": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
        "configurable": True,
        "takes_effect": "on edhctl crypto set",
    },
    {
        "setting": "system_crypto_policy",
        "surface": "OpenSSL on every Linux node",
        "config_key": _NODE_CRYPTO_POLICY_KEY,
        "installer_key": "Parameters.system.crypto_policy",
        "shipped_default": "DEFAULT:PQ",
        "configurable": True,
        "takes_effect": "on node replacement, or set --now",
    },
    {
        "setting": "opensearch_tls_policy",
        "surface": "Analytics domain endpoint",
        "config_key": _OPENSEARCH_POLICY_KEY,
        "installer_key": "Config.analytics.tls_security_policy",
        "shipped_default": "TLS_1_2_PFS",
        "configurable": True,
        "takes_effect": "on edhctl crypto set",
    },
)


@click.group()
def crypto():
    """Report and set this cluster's cryptography, at rest and in transit."""
    pass


_SSM_TIMEOUT_FALLBACK = "600"


def _timeout_text(seconds: int) -> str:
    """The SSM executionTimeout as the string the API wants."""
    _cast = SocaCastEngine(data=seconds).cast_as(expected_type=str)
    if _cast.success is False:
        logger.error("Could not cast the SSM timeout %s to a string", seconds)
        return _SSM_TIMEOUT_FALLBACK
    return _cast.message


def _emit_note(plan: dict, note: str, output: str) -> None:
    """The note on its own in text mode, carried on the plan otherwise."""
    if Validators.is_string_equal(value=output, other="text"):
        print_output(message=note, output=output)
        return
    plan["outcome"] = note
    print_output(message=plan, output=output)


def _build_client(service_name: str, output: str = "text", required: bool = True):
    """Return a boto client, or None when one axis can report without it.

    output is threaded in so a report asked for as JSON fails as JSON too:
    print_output writes to stdout, and an error path pinned to text would put
    prose into the stream the caller is parsing.

    required=False is what keeps an audit alive: print_output with error=True
    exits, so one unbuildable client would end a report that is designed to
    call the axis undetermined and carry on.
    """
    _response = utils_boto3.get_boto(service_name=service_name)
    if _response.get("success") is False:
        if required is False:
            logger.error(
                "Unable to create a %s client: %s",
                service_name,
                _response.get("message"),
            )
            return None
        print_output(
            message=(
                f"Unable to create a {service_name} client: {_response.get('message')}"
            ),
            output=output,
            error=True,
        )
    return _response.get("message")


def _setting_by_name(name: str):
    """The catalog row for one setting name, or None."""
    for _row in _SETTINGS:
        if Validators.is_string_equal(value=_row.get("setting"), other=name):
            return _row
    return None


def _config_value(key: str):
    """A Config value, or None when the key is absent.

    An absent key is a real state here and not an error: the ALB policy mirror
    is written by the installer, so a cluster installed before it existed simply
    has no such key. Returning None lets the caller say "not recorded" instead
    of reporting an empty policy name.
    """
    _response = SocaConfig(key=key).get_value()
    if _response.get("success") is False:
        logger.debug("Config key %s is not set: %s", key, _response.get("message"))
        return None
    _value = _response.get("message")
    if not Validators.is_string_not_empty(value=_value):
        return None
    return _value


def _denial_hint(err: Exception) -> str:
    """Whether a failed describe was a refusal, and which action to grant.

    Separating a refusal from a fault matters because the remedies are
    opposite: a refusal needs a grant, a fault needs a retry. Only the error
    code is trusted for that split. The message text is not parsed -- unlike
    KMS, these services answer with distinct codes, so there is nothing to
    disambiguate and nothing to go stale when AWS rewords a string.
    """
    _response = getattr(err, "response", None)
    if not Validators.is_dict(value=_response):
        return f"{type(err).__name__} (not an access denial)"
    _code = _response.get("Error", {}).get("Code", "")
    if not Validators.is_string_not_empty(value=_code):
        return "the call failed without an error code"
    if _code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        return f"access denied ({_code})"
    if _code in ("SSLPolicyNotFound", "ListenerNotFound", "LoadBalancerNotFound"):
        return f"not found in this region ({_code})"
    # Deliberately does not claim the error is retryable. Several of these are
    # permanent (a malformed ARN, an unsupported parameter), and telling an
    # operator to retry a call that can never succeed costs them more than
    # saying only what is known.
    return f"{_code} (not an access denial)"


def _is_pq_policy(policy_name: str) -> bool:
    """Whether a policy name is one of AWS's post-quantum policies."""
    if not Validators.is_string_not_empty(value=policy_name):
        return False
    return _PQ_NAME_MARKER in policy_name


def _available_policies(elbv2_client) -> dict:
    """Every TLS policy this region offers, split into PQ and classical.

    Returned as a dict carrying an error rather than raising, because this is
    enrichment: a report whose other axes answered is still worth printing when
    the policy catalog could not be read.
    """
    _offered = []
    try:
        _paginator = elbv2_client.get_paginator("describe_ssl_policies")
        for _page in _paginator.paginate(LoadBalancerType="application"):
            _offered.extend(_page.get("SslPolicies", []))
    except (ClientError, BotoCoreError) as _err:
        return {
            "readable": False,
            "reason": _denial_hint(err=_err),
            "action": "elasticloadbalancing:DescribeSSLPolicies",
            "post_quantum": [],
            "classical": [],
        }

    _pq = []
    _classical = []
    for _policy in _offered:
        _name = _policy.get("Name", "")
        _protocols = _policy.get("SslProtocols", [])
        _row = {"name": _name, "protocols": _protocols}
        if _is_pq_policy(policy_name=_name):
            _pq.append(_row)
        else:
            _classical.append(_row)
    return {
        "readable": True,
        "reason": None,
        "action": None,
        "post_quantum": sorted(_pq, key=lambda _r: _r.get("name")),
        "classical": sorted(_classical, key=lambda _r: _r.get("name")),
    }


def _https_listeners(elbv2_client, alb_arn: str) -> dict:
    """Every HTTPS listener on the viewer ALB, in the order AWS returns them.

    Only HTTPS listeners matter: port 80 is a redirect and carries no TLS
    policy, so it is skipped rather than reported as a listener with no policy.

    A list rather than a single listener because apply has to change all of
    them. EDH builds one HTTPS listener today, so returning the first would work
    right now and would silently leave a second one on the old policy the day
    that changes -- a half-applied TLS policy is worse than a refused one.
    """
    try:
        _response = elbv2_client.describe_listeners(LoadBalancerArn=alb_arn)
    except (ClientError, BotoCoreError) as _err:
        return {
            "readable": False,
            "reason": _denial_hint(err=_err),
            "action": "elasticloadbalancing:DescribeListeners",
            "listeners": [],
        }

    _listeners = []
    for _listener in _response.get("Listeners", []):
        if not Validators.is_string_equal(
            value=_listener.get("Protocol"), other="HTTPS"
        ):
            continue
        _certificates = _listener.get("Certificates", [])
        _certificate_arn = None
        if Validators.is_list_not_empty(value=_certificates):
            _certificate_arn = _certificates[0].get("CertificateArn")
        _listeners.append(
            {
                "listener_arn": _listener.get("ListenerArn"),
                "port": _listener.get("Port"),
                "ssl_policy": _listener.get("SslPolicy"),
                "certificate_arn": _certificate_arn,
            }
        )

    if not Validators.is_list_not_empty(value=_listeners):
        return {
            "readable": False,
            "reason": "the viewer ALB has no HTTPS listener",
            "action": None,
            "listeners": [],
        }

    return {
        "readable": True,
        "reason": None,
        "action": None,
        "listeners": _listeners,
    }


def _primary_https_listener(elbv2_client, alb_arn: str) -> dict:
    """The first HTTPS listener, flattened, for the axes that judge one value.

    report compares one configured policy against what is being served, so it
    needs a single listener. Built on _https_listeners so the two cannot
    disagree about which listeners count.
    """
    _found = _https_listeners(elbv2_client=elbv2_client, alb_arn=alb_arn)
    if _found.get("readable") is False:
        return _found
    _first = _found.get("listeners")[0]
    return {
        "readable": True,
        "reason": None,
        "action": None,
        "listener_arn": _first.get("listener_arn"),
        "port": _first.get("port"),
        "ssl_policy": _first.get("ssl_policy"),
        "certificate_arn": _first.get("certificate_arn"),
    }


def _policy_protocols(elbv2_client, policy_name: str) -> dict:
    """The protocol list of one named policy."""
    if not Validators.is_string_not_empty(value=policy_name):
        return {"readable": False, "reason": "no policy name to look up"}
    try:
        _response = elbv2_client.describe_ssl_policies(Names=[policy_name])
    except (ClientError, BotoCoreError) as _err:
        return {"readable": False, "reason": _denial_hint(err=_err)}
    _policies = _response.get("SslPolicies", [])
    if not Validators.is_list_not_empty(value=_policies):
        return {"readable": False, "reason": f"{policy_name} is not offered here"}
    return {
        "readable": True,
        "reason": None,
        "protocols": _policies[0].get("SslProtocols", []),
    }


def _certificate_algorithm(acm_client, certificate_arn: str) -> dict:
    """The key algorithm of the certificate the listener presents.

    Metadata only. The private key is never retrievable through this call, and
    acm:DescribeCertificate is the whole grant needed.
    """
    if acm_client is None:
        return {"readable": False, "reason": "an acm client could not be built"}
    if not Validators.is_string_not_empty(value=certificate_arn):
        return {"readable": False, "reason": "the listener presents no certificate"}
    try:
        _response = acm_client.describe_certificate(CertificateArn=certificate_arn)
    except (ClientError, BotoCoreError) as _err:
        return {"readable": False, "reason": _denial_hint(err=_err)}
    _certificate = _response.get("Certificate", {})
    return {
        "readable": True,
        "reason": None,
        "key_algorithm": _certificate.get("KeyAlgorithm"),
        "signature_algorithm": _certificate.get("SignatureAlgorithm"),
        "type": _certificate.get("Type"),
        "not_after": _certificate.get("NotAfter"),
    }


# One probe per node, run through SSM. Kept to three reads with no writes: the
# OpenSSH key exchange list, the OpenSSL version, and the system crypto policy
# where the distribution has one. Every line is prefixed so a single stdout
# blob can be parsed back without depending on line order.
_NODE_PROBE = (
    "echo \"openssl=$(openssl version 2>/dev/null | head -1)\"; "
    "echo \"ssh_pq_kex=$(ssh -Q kex 2>/dev/null "
    "| grep -E 'mlkem|sntrup' | tr '\\n' ',' | sed 's/,$//')\"; "
    "echo \"crypto_policy=$(update-crypto-policies --show 2>/dev/null "
    "|| echo not-applicable)\"; "
    # The EFFECTIVE OpenSSL group list, not the policy's name. A distribution
    # can carry ML-KEM in its base policy with no subpolicy applied, in which
    # case the name says DEFAULT and the groups say X25519MLKEM768.
    "echo \"openssl_pq_groups=$(grep -im1 Groups "
    "/etc/crypto-policies/back-ends/opensslcnf.config 2>/dev/null "
    "| grep -ioE '[A-Za-z0-9_]*mlkem[A-Za-z0-9_]*' | sort -u "
    "| tr '\\n' ',' | sed 's/,$//')\"; "
    # Whether a ':PQ' subpolicy can be applied here at all.
    "echo \"pq_module=$(test -f "
    "/usr/share/crypto-policies/policies/modules/PQ.pmod "
    "&& echo yes || echo no)\"; "
    # The build's own TLS groups, for a host with no crypto policy layer at
    # all. OpenSSL 3.5 prefers a hybrid group by default, so on such a host
    # the absence of a policy is not the absence of post-quantum.
    "echo \"openssl_tls_groups=$(openssl list -tls-groups 2>/dev/null "
    "| grep -ioE '[A-Za-z0-9_]*mlkem[A-Za-z0-9_]*' | sort -u "
    "| tr '\\n' ',' | sed 's/,$//')\""
)


# The Windows equivalent. Windows has no crypto-policies tool: Schannel keeps
# its supported key exchange groups in the SSL\00010002 EccCurves value, in
# preference order, and Windows Server 2025 and later ship X25519_MLKEM768
# there by default. Same prefixed-field output shape as the Linux probe so one
# parser handles both.
_WINDOWS_PROBE = (
    "$p='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Cryptography"
    "\\Configuration\\Local\\SSL\\00010002'; "
    "$c=(Get-ItemProperty -Path $p -Name EccCurves "
    "-ErrorAction SilentlyContinue).EccCurves; "
    "Write-Output \"groups=$($c -join ',')\"; "
    "Write-Output \"pq_groups=$(($c | Where-Object "
    "{ $_ -match 'MLKEM|Kyber' }) -join ',')\"; "
    "Write-Output \"os=$((Get-CimInstance Win32_OperatingSystem).Caption)\"; "
    # The build decides whether a missing group is a limit or a setting. The
    # configured order alone cannot tell those apart, because Schannel ships
    # the ML-KEM groups disabled.
    "Write-Output \"os_build="
    "$([System.Environment]::OSVersion.Version.Build)\""
)

# Schannel carries the hybrid ML-KEM groups from this build on, which is
# Windows Server 2025 and Windows 11 24H2. They ship DISABLED, so a node at or
# above it that offers none has a setting to change rather than a limit to live
# with.
_WINDOWS_PQ_BUILD = 26100

# What to put in front of the classical curves. The registry value takes the
# whole order, so a remedy naming only the group would be unusable.
_WINDOWS_PQ_GROUP = "X25519_MLKEM768"
_WINDOWS_ECC_CURVES_KEY = (
    "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Cryptography"
    "\\Configuration\\Local\\SSL\\00010002"
)


def _judge_windows_node(node_type: str, instance_id: str, parsed: dict) -> dict:
    """Score a Windows node on whether Schannel offers a PQ key exchange group.

    Preference order matters as well as presence: a group listed after the
    classical ones is only reached when the peer offers nothing else, so the
    first entry is what a normal handshake uses.

    Capability comes from the BUILD, not from the configured order. Schannel
    ships the hybrid ML-KEM groups disabled, so a build that has them and
    offers none is a setting nobody turned on. Reading the order alone scored
    that as no-pq-option and told the operator there was nothing to do.
    """
    _groups = parsed.get("groups") or ""
    _pq = parsed.get("pq_groups") or ""
    _first = _groups.split(",")[0] if _groups else ""
    _has_pq = Validators.is_string_not_empty(value=_pq)
    _prefers_pq = "MLKEM" in _first or "Kyber" in _first

    _build = SocaCastEngine(data=parsed.get("os_build")).cast_as(expected_type=int)
    _build_capable = _build.success is True and Validators.is_int_greater_or_equal(
        value=_build.message, other=_WINDOWS_PQ_BUILD
    )

    _row = {
        "node_type": node_type,
        "instance_id": instance_id,
        "openssl": parsed.get("os") or "Windows",
        "ssh_pq_kex": "n/a",
        "crypto_policy": _groups or "not reported",
        "pq_available": _has_pq or _build_capable,
        "remedy": None,
        "rollback": None,
    }

    if _prefers_pq:
        _row["state"] = _OK
        _row["detail"] = (
            f"Schannel prefers {_first}."
        )
        return _row

    if _has_pq:
        _row["state"] = _ATTENTION
        _row["remedy"] = (
            "Move the ML-KEM group to the front of the EccCurves value under "
            "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Cryptography"
            "\\Configuration\\Local\\SSL\\00010002"
        )
        _row["rollback"] = f"Restore EccCurves to: {_groups}"
        _row["detail"] = (
            f"Schannel supports {_pq} but prefers {_first}."
        )
        return _row

    if _build_capable:
        # The group exists on this build and is simply not in the order. The
        # registry value takes the whole list, so the remedy carries the
        # observed curves after the hybrid one rather than naming it alone.
        _order = (
            f"{_WINDOWS_PQ_GROUP},{_groups}" if _groups else _WINDOWS_PQ_GROUP
        )
        _row["state"] = _ATTENTION
        _row["remedy"] = (
            f"Set EccCurves to '{_order}' under {_WINDOWS_ECC_CURVES_KEY}, "
            f"or set the ECC Curve Order group policy to the same list"
        )
        _row["rollback"] = f"Restore EccCurves to: {_groups or 'unset'}"
        _row["detail"] = (
            f"Build {_build.message} carries the hybrid ML-KEM groups "
            f"disabled; none is in the curve order."
        )
        return _row

    _row["state"] = _NO_PQ_OPTION
    _row["detail"] = (
        "Schannel advertises no post-quantum key exchange group."
    )
    return _row


def _parse_node_probe(stdout: str) -> dict:
    """Pull the prefixed fields out of one node's probe output.

    Covers both probes: the Linux fields and the Windows ones share one parser
    because both emit `field=value` lines.
    """
    _parsed = {
        "openssl": "",
        "ssh_pq_kex": "",
        "crypto_policy": "",
        "openssl_pq_groups": "",
        "openssl_tls_groups": "",
        "pq_module": "",
        "groups": "",
        "pq_groups": "",
        "os": "",
        "os_build": "",
    }
    if not Validators.is_string_not_empty(value=stdout):
        return _parsed
    for _line in stdout.splitlines():
        for _field in _parsed:
            if _line.startswith(f"{_field}="):
                _parsed[_field] = _line.split("=", 1)[1].strip()
    return _parsed


def _node_posture(
    timeout: int, node_type: str = None, instance_ids: list = None, label: str = None
) -> list:
    """Probe a node type, or named instances, for SSH and OpenSSL posture.

    instance_ids covers the controller, which execute_ssm_document's node_type
    filter does not reach. A failed probe is reported as a row rather than
    dropped: an unreachable node is not a passing node.
    """
    _label = label or node_type or "instances"

    # Split by platform before sending anything. A Windows node in the target
    # set fails AWS-RunShellScript for the WHOLE batch with
    # UnsupportedPlatformType, so a mixed node type (VDI can be either) would
    # report nothing at all rather than reporting each node.
    if node_type is not None:
        _resolved = _instances_by_platform(node_type=node_type)
        if _resolved.get("readable") is False:
            return [
                {
                    "node_type": _label,
                    "instance_id": "-",
                    "state": _UNDETERMINED,
                    "detail": f"{_resolved.get('reason')}",
                }
            ]
        _linux = _resolved.get("linux")
        _windows = _resolved.get("windows")
        if not Validators.is_list_not_empty(
            value=_linux
        ) and not Validators.is_list_not_empty(value=_windows):
            return [
                {
                    "node_type": _label,
                    "instance_id": "-",
                    "state": _NOT_APPLICABLE,
                    "detail": "No running nodes of this type.",
                }
            ]
        _rows = []
        if Validators.is_list_not_empty(value=_linux):
            _rows.extend(
                _node_posture(timeout=timeout, instance_ids=_linux, label=_label)
            )
        if Validators.is_list_not_empty(value=_windows):
            _rows.extend(
                _windows_posture(
                    timeout=timeout, instance_ids=_windows, label=_label
                )
            )
        return _rows

    _response = execute_ssm_document(
        document_name="AWS-RunShellScript",
        parameters={
            "commands": [_NODE_PROBE],
            "executionTimeout": [_timeout_text(seconds=timeout)],
        },
        # Same split as edhctl filesystems apply: TimeoutSeconds bounds
        # DELIVERY to the agent, and max_attempts is the waiter, which runs at a
        # one second delay and so is the caller's --timeout in seconds. The
        # probe itself is three local reads, so delivery is the slow part.
        timeout=600,
        max_attempts=timeout,
        node_type=node_type,
        instance_ids=instance_ids,
    )

    if _response.get("success") is False:
        _message = f"{_response.get('message')}"
        # Two of these are normal states, not failures, and reading them as
        # breakage sends an operator looking for a problem that is not there.
        if "No valid instances found" in _message:
            # Shown so an operator can see the type was considered, but scored
            # with a state _summarize does not count: an absent node type is
            # not a passing check, and counting it as one inflates the tally
            # by every node type the cluster does not currently run.
            return [
                {
                    "node_type": _label,
                    "instance_id": "-",
                    "state": _NOT_APPLICABLE,
                    "detail": (
                        "No running nodes of this type, so nothing to probe."
                    ),
                }
            ]
        if "UnsupportedPlatformType" in _message:
            return [
                {
                    "node_type": _label,
                    "instance_id": "-",
                    "state": _UNDETERMINED,
                    "detail": "Windows node; shell probe not applicable.",
                }
            ]
        return [
            {
                "node_type": _label,
                "instance_id": "-",
                "state": _UNDETERMINED,
                "detail": _message,
            }
        ]

    _rows = []
    for _node in _response.get("message", []):
        if not Validators.is_string_equal(value=_node.get("status"), other="Success"):
            _rows.append(
                {
                    "node_type": _label,
                    "instance_id": _node.get("instance_id"),
                    "state": _UNDETERMINED,
                    "detail": f"probe status {_node.get('status')}",
                }
            )
            continue

        _parsed = _parse_node_probe(stdout=_node.get("stdout"))
        _rows.append(
            _judge_node(
                node_type=_label,
                instance_id=_node.get("instance_id"),
                parsed=_parsed,
            )
        )
    return _rows


def _instances_by_platform(node_type: str) -> dict:
    """Running instances of one node type, split into Linux and Windows.

    The platform comes from the SSM agent's own registration rather than from
    the EC2 platform field: a Windows AMI billed as Linux/UNIX reports
    Linux/UNIX to EC2 while SSM correctly reports Windows, and sending a shell
    script to it fails the batch.
    """
    _cluster_id = get_cluster_id()
    _described = describe_instances_paginate(
        filters=[
            {"Name": "tag:edh:ClusterId", "Values": [_cluster_id]},
            {"Name": "tag:edh:NodeType", "Values": [node_type]},
            {"Name": "instance-state-name", "Values": ["running"]},
        ]
    )
    if _described.get("success") is False:
        return {
            "readable": False,
            "reason": f"{_described.get('message')}",
            "linux": [],
            "windows": [],
        }

    _ids = [
        _instance.get("InstanceId")
        for _instance in (_described.get("message") or [])
        if Validators.is_string_not_empty(value=_instance.get("InstanceId"))
    ]
    if not Validators.is_list_not_empty(value=_ids):
        return {"readable": True, "reason": None, "linux": [], "windows": []}

    _platforms = describe_instance_platforms(instance_ids=_ids)
    if _platforms.get("success") is False:
        # Fall back to treating them all as Linux rather than reporting
        # nothing: the shell probe is the common case, and a Windows node in
        # the set degrades to one undetermined row instead of losing the type.
        return {"readable": True, "reason": None, "linux": _ids, "windows": []}

    _linux = []
    _windows = []
    for _instance_id, _info in (_platforms.get("message") or {}).items():
        if Validators.is_string_equal(
            value=_info.get("platform_type"), other="Windows"
        ):
            _windows.append(_instance_id)
        else:
            _linux.append(_instance_id)
    return {"readable": True, "reason": None, "linux": _linux, "windows": _windows}


def _windows_posture(timeout: int, instance_ids: list, label: str) -> list:
    """Probe Windows nodes for their Schannel key exchange groups."""
    _response = execute_ssm_document(
        document_name="AWS-RunPowerShellScript",
        parameters={
            "commands": [_WINDOWS_PROBE],
            "executionTimeout": [_timeout_text(seconds=timeout)],
        },
        timeout=600,
        max_attempts=timeout,
        instance_ids=instance_ids,
    )
    if _response.get("success") is False:
        return [
            {
                "node_type": label,
                "instance_id": "-",
                "state": _UNDETERMINED,
                "detail": f"{_response.get('message')}",
            }
        ]

    _rows = []
    for _node in _response.get("message", []):
        if not Validators.is_string_equal(value=_node.get("status"), other="Success"):
            _rows.append(
                {
                    "node_type": label,
                    "instance_id": _node.get("instance_id"),
                    "state": _UNDETERMINED,
                    "detail": f"probe status {_node.get('status')}",
                }
            )
            continue
        _rows.append(
            _judge_windows_node(
                node_type=label,
                instance_id=_node.get("instance_id"),
                parsed=_parse_node_probe(stdout=_node.get("stdout")),
            )
        )
    return _rows


def _controller_posture(timeout: int) -> list:
    """Probe the controller by instance id, read from this cluster's own config.

    Read rather than discovered: /configuration/ControllerInstanceId is written
    at install, and describing instances to find the controller would be a
    broader grant for a value the cluster already records.
    """
    _instance_id = _config_value(key=_CONTROLLER_INSTANCE_KEY)
    if _instance_id is None:
        return [
            {
                "node_type": "controller",
                "instance_id": "-",
                "state": _UNDETERMINED,
                "detail": (
                    f"{_CONTROLLER_INSTANCE_KEY} is not set, so the controller "
                    "could not be probed."
                ),
            }
        ]
    return _node_posture(
        timeout=timeout, instance_ids=[_instance_id], label="controller"
    )


def _judge_node(node_type: str, instance_id: str, parsed: dict) -> dict:
    """Score one node, separating "cannot" from "should be turned on".

    Two capabilities, judged separately because they fail for different reasons:

      sshd      offers a post-quantum key exchange or not, purely a function of
                the OpenSSH build on the AMI. EDH pins no KexAlgorithms, so
                there is nothing to enable
      OpenSSL   decides whether Python, the AWS CLI and anything else linking
                the system library negotiates ML-KEM to AWS endpoints. On a
                capable build the system crypto policy IS a lever, and that is
                the one finding this probe can produce

    OpenSSL older than 3.5 cannot reach ML-KEM whatever the policy says, so it
    is a base OS limitation rather than work.

    Post-quantum is read from the EFFECTIVE group list first and the policy's
    name only as a fallback. A base policy can carry ML-KEM with no subpolicy
    applied, and on such a distribution ':PQ' is not merely redundant, it does
    not exist: asking for it fails with an unknown-policy error. Judging on the
    name alone reported a finding against an already post-quantum node and
    handed over a remedy that errors.
    """
    _has_pq_kex = Validators.is_string_not_empty(value=parsed.get("ssh_pq_kex"))
    _openssl = parsed.get("openssl")
    _openssl_capable = _openssl_supports_pq(version_line=_openssl)
    _policy = parsed.get("crypto_policy")
    _pq_groups = parsed.get("openssl_pq_groups")

    # Either signal is proof. The groups are authoritative and catch a base
    # policy that is already post-quantum; the name covers a host whose
    # back-end config could not be read, which is what every probe written
    # before this field reports.
    _negotiates_pq = Validators.is_string_not_empty(
        value=_pq_groups
    ) or ":PQ" in (_policy or "")

    # Only an explicit "no" counts. An absent field means the host was asked by
    # an older probe, and treating that as absent would hide real findings.
    _pq_module_absent = Validators.is_string_equal(
        value=parsed.get("pq_module"), other="no"
    )
    _policy_manageable = Validators.is_string_not_empty(
        value=_policy
    ) and not Validators.is_string_equal(value=_policy, other="not-applicable")

    _row = {
        "node_type": node_type,
        "instance_id": instance_id,
        "openssl": _openssl,
        "ssh_pq_kex": parsed.get("ssh_pq_kex") or "none offered",
        "crypto_policy": _policy or "not reported",
        "pq_available": _openssl_capable,
        "remedy": None,
        "rollback": None,
    }

    # An unread version is a gap in what is known, never a structural limit.
    _reported = _openssl.strip() if Validators.is_string(value=_openssl) else ""
    if not Validators.is_string_not_empty(value=_reported):
        _row["state"] = _UNDETERMINED
        _row["pq_available"] = None
        _row["detail"] = "OpenSSL version not reported."
        return _row

    if not _openssl_capable:
        _row["state"] = _NO_PQ_OPTION
        _row["detail"] = f"OpenSSL {_reported} predates ML-KEM support."
        if not _has_pq_kex:
            _row["detail"] = (
                f"{_row.get('detail')} sshd offers none either."
            )
        return _row

    if _negotiates_pq:
        _row["state"] = _OK
        # The way back, recorded even on a clean report: an operator hitting a
        # client compatibility problem has only the clean report on hand. There
        # is nothing to undo when the groups come from the base policy rather
        # than a subpolicy this cluster applied.
        if ":" in (_policy or ""):
            _row["rollback"] = (
                f"update-crypto-policies --set {_policy.split(':')[0]}"
            )
        _row["detail"] = f"Crypto policy {_policy}."
        if Validators.is_string_not_empty(value=_pq_groups) and ":PQ" not in (
            _policy or ""
        ):
            _row["detail"] = f"{_row.get('detail')} ML-KEM in {_pq_groups}."
        if not _has_pq_kex:
            _row["detail"] = (
                f"{_row.get('detail')} sshd offers no post-quantum key exchange."
            )
        return _row

    if not _policy_manageable:
        # No crypto policy layer to point anyone at. That is not the same as
        # no post-quantum: OpenSSL 3.5 prefers a hybrid group out of the box,
        # so a host with a capable build and no policy is already negotiating
        # ML-KEM and has nothing to close.
        _build_groups = parsed.get("openssl_tls_groups")
        if Validators.is_string_not_empty(value=_build_groups):
            _row["state"] = _OK
            _row["detail"] = (
                f"No system crypto policy. OpenSSL offers {_build_groups}."
            )
            if not _has_pq_kex:
                _row["detail"] = (
                    f"{_row.get('detail')} sshd offers no post-quantum key exchange."
                )
            return _row

        _row["state"] = _NO_PQ_OPTION
        _row["detail"] = (
            "OpenSSL supports ML-KEM. No system crypto policy on this base OS."
        )
        return _row

    if _pq_module_absent:
        _row["state"] = _NO_PQ_OPTION
        _row["detail"] = (
            f"OpenSSL supports ML-KEM, crypto policy is {_policy}. "
            "No PQ subpolicy module on this base OS."
        )
        return _row

    # The rollback carries the policy this node is on RIGHT NOW, not a
    # placeholder. After the change that value is gone from the host, so if the
    # audit does not record it here nobody can say what to go back to.
    _row["state"] = _ATTENTION
    _row["remedy"] = f"update-crypto-policies --set {_policy}:PQ"
    _row["rollback"] = f"update-crypto-policies --set {_policy}"
    _row["detail"] = f"OpenSSL supports ML-KEM, crypto policy is {_policy}."
    return _row


def _recommended_pq_policy(catalog: dict, current: str):
    """The post-quantum policy to move to from the policy in force, or None.

    Two properties of the current policy are carried across:

      FIPS       a cluster on a FIPS policy needs a FIPS replacement
      TLS 1.3    the resilient variant also serves TLS-1.2-only clients, so it
                 is preferred over the TLS-1.3-only policies, which would cut
                 off older clients that work today

    Returns None when the region offers nothing suitable, which is expected in
    GovCloud and China rather than an error.
    """
    _offered = catalog.get("post_quantum") or []
    if not Validators.is_list_not_empty(value=_offered):
        return None

    _wants_fips = "FIPS" in (current or "")
    _candidates = [
        _policy.get("name")
        for _policy in _offered
        if ("FIPS" in _policy.get("name")) == _wants_fips
        and _TLS13 in (_policy.get("protocols") or [])
    ]
    if not Validators.is_list_not_empty(value=_candidates):
        return None

    # The resilient variant serves hybrid, TLS-1.3-only and TLS-1.2-only
    # clients from one policy. CNSA 2.0 policies are excluded: they carry no
    # classical fallback.
    for _name in sorted(_candidates):
        if "-Res-" in _name and "CNSA" not in _name:
            return _name
    for _name in sorted(_candidates):
        if "CNSA" not in _name:
            return _name
    return None


def _openssl_supports_pq(version_line: str) -> bool:
    """Whether an `openssl version` line reports a build that can do ML-KEM.

    Parsed rather than string-matched: the line carries a build date, and
    LibreSSL uses unrelated version numbering in the same shape. An
    unparseable line returns False, so an unrecognized build is treated as
    incapable rather than assumed capable.
    """
    if not Validators.is_string_not_empty(value=version_line):
        return False
    if not version_line.startswith("OpenSSL "):
        return False
    _parts = version_line.split()
    if not Validators.is_list_length_greater_than(value=_parts, number=1):
        return False
    _numbers = _parts[1].split(".")
    if not Validators.is_list_length_greater_than(value=_numbers, number=1):
        return False
    _major = SocaCastEngine(data=_numbers[0]).cast_as(expected_type=int)
    _minor = SocaCastEngine(data=_numbers[1]).cast_as(expected_type=int)
    if _major.success is False or _minor.success is False:
        return False
    if Validators.is_int_greater_than(
        value=_major.message, other=_OPENSSL_PQ_MAJOR
    ):
        return True
    if Validators.is_int_equal(value=_major.message, other=_OPENSSL_PQ_MAJOR):
        return Validators.is_int_greater_or_equal(
            value=_minor.message, other=_OPENSSL_PQ_MINOR
        )
    return False


def _render_table(headers: list, rows: list) -> list:
    """A plain fixed-width table whose columns are sized to their contents.

    Every column is as wide as its widest cell, so nothing is truncated and
    every row has the same shape. Values are never abbreviated: a policy name
    cut to fit is not something an operator can act on, and a table that groups
    rows under inline separator lines cannot be parsed by anything.
    """
    _widths = []
    for _index, _header in enumerate(headers):
        _widest = len(_header)
        for _row in rows:
            _cell = f"{_row[_index]}" if _row[_index] is not None else "-"
            if Validators.is_string_length_greater_than(
                value=_cell, number=_widest
            ):
                _widest = len(_cell)
        _widths.append(_widest)

    _lines = []
    _lines.append(
        "  ".join(
            f"{_header:<{_widths[_index]}}"
            for _index, _header in enumerate(headers)
        ).rstrip()
    )
    _lines.append("  ".join("-" * _width for _width in _widths))
    for _row in rows:
        _cells = []
        for _index, _value in enumerate(_row):
            _cell = f"{_value}" if _value is not None else "-"
            _cells.append(f"{_cell:<{_widths[_index]}}")
        _lines.append("  ".join(_cells).rstrip())
    return _lines


def _value_history(key: str, limit: int = 5) -> list:
    """Every value a config key has held, newest first, as rollback targets."""
    _history = SocaConfig(key=key).get_value_history(sort="desc")
    if _history.get("success") is False:
        return []
    _rows = []
    for _version, _entry in (_history.get("message") or {}).items():
        _rows.append(
            {
                "version": _version,
                "value": _entry.get("Value"),
                "modified": f"{_entry.get('LastModifiedDate')}",
            }
        )
    return _rows[:limit]


def _previous_policy_value() -> str:
    """The value this cluster's TLS policy key held before its current one.

    Read from the key's own SSM version history.
    """
    _history = SocaConfig(key=_ALB_POLICY_KEY).get_value_history(sort="desc")
    if _history.get("success") is False:
        return None
    _versions = _history.get("message") or {}
    _values = [
        _entry.get("Value")
        for _entry in _versions.values()
        if Validators.is_string_not_empty(value=_entry.get("Value"))
    ]
    # Index 0 is the live value; the first one that differs from it is the
    # rollback target. A key rewritten with the same value more than once would
    # otherwise offer a rollback that changes nothing.
    if not Validators.is_list_length_greater_than(value=_values, number=1):
        return None
    for _value in _values[1:]:
        if not Validators.is_string_equal(value=_value, other=_values[0]):
            return _value
    return None


def _alb_policy_axis(
    configured: str, live: dict, protocols: dict, catalog: dict, previous: str = None
) -> dict:
    """Judge the listener policy: drift first, then whether it is post-quantum.

    Drift outranks the post-quantum question. A cluster whose configuration and
    listener disagree has a correctness problem to settle before anyone argues
    about algorithms, and reporting only "post-quantum: yes" on a listener
    nobody configured that way would hide how it got there.

    catalog is the region's own policy list, which is what turns this from a
    report into an audit: a classical listener is only a finding when the region
    actually offers a post-quantum replacement, and then the finding carries the
    command that applies it.
    """
    if live.get("readable") is False:
        return {
            "axis": "alb-tls-policy",
            "state": _UNDETERMINED,
            "pq_available": None,
            "configured": configured or "not recorded",
            "live": "could not read",
            "remedy": None,
            "detail": f"{live.get('reason')}",
        }

    _live_policy = live.get("ssl_policy")
    _is_pq = _is_pq_policy(policy_name=_live_policy)
    _recommended = _recommended_pq_policy(catalog=catalog, current=_live_policy)

    # An unreadable protocol list is not an empty one. DescribeSSLPolicies is a
    # grant a cluster can be missing, so readability is tracked separately from
    # content; otherwise a permissions gap reports "no TLS 1.3" about a policy
    # that has it.
    _protocols_readable = protocols.get("readable") is True
    _has_tls13 = _TLS13 in (protocols.get("protocols") or [])

    # A cluster installed before the runtime mirror existed has no recorded
    # intent, which is not drift -- there is simply nothing to compare against.
    # Checked explicitly because an absent value is unequal to every policy
    # name, so folding it into the comparison below would report every such
    # cluster as drifted.
    _has_intent = Validators.is_string_not_empty(value=configured)

    if _has_intent and not Validators.is_string_equal(
        value=configured, other=_live_policy
    ):
        # Drift outranks everything below. Reported even when the live policy
        # happens to be post-quantum, because a listener nobody configured is a
        # correctness problem whatever algorithm it landed on.
        return {
            "axis": "alb-tls-policy",
            "state": _ATTENTION,
            "pq_available": True,
            "configured": configured or "not recorded",
            "live": _live_policy,
            "remedy": "edhctl crypto set",
            "detail": (
                "Drift: the listener is not serving the configured policy."
            ),
        }

    if not _is_pq:
        # The audit question: classical, but is there anything better offered
        # here? A named replacement makes this a closable finding. No
        # replacement makes it a regional limitation nobody can act on, and it
        # is scored accordingly so it stops showing up as work.
        # An unread catalog is not an empty one: a denied DescribeSSLPolicies
        # would otherwise read as a region offering nothing.
        if catalog.get("readable") is False:
            return {
                "axis": "alb-tls-policy",
                "state": _UNDETERMINED,
                "pq_available": None,
                "configured": configured or "not recorded",
                "live": _live_policy,
                "remedy": None,
                "detail": (
                    "Classical key exchange, and the region's policy catalog "
                    f"could not be read: {catalog.get('reason')}"
                ),
            }

        if _recommended is None:
            return {
                "axis": "alb-tls-policy",
                "state": _NO_PQ_OPTION,
                "pq_available": False,
                "configured": configured or "not recorded",
                "live": _live_policy,
                "remedy": None,
                "detail": (
                    "Classical key exchange. No post-quantum policy in this "
                    "region preserves the current FIPS and protocol posture."
                ),
            }
        return {
            "axis": "alb-tls-policy",
            "state": _ATTENTION,
            "pq_available": True,
            "configured": configured or "not recorded",
            "live": _live_policy,
            "remedy": f"edhctl crypto set -p {_recommended}",
            "detail": (
                f"Classical key exchange. {_recommended} is available here."
            ),
        }

    if _protocols_readable and not _has_tls13:
        return {
            "axis": "alb-tls-policy",
            "state": _ATTENTION,
            "pq_available": True,
            "configured": configured or "not recorded",
            "live": _live_policy,
            "remedy": None,
            "detail": (
                "Post-quantum policy name but no TLS 1.3 in its protocol list."
            ),
        }

    if not _protocols_readable:
        return {
            "axis": "alb-tls-policy",
            "state": _OK,
            "pq_available": True,
            "configured": configured or "not recorded",
            "live": _live_policy,
            "remedy": None,
            "detail": (
                f"Post-quantum policy by name. TLS 1.3 unverified: "
                f"{protocols.get('reason')}, needs "
                "elasticloadbalancing:DescribeSSLPolicies."
            ),
        }

    return {
        "axis": "alb-tls-policy",
        "state": _OK,
        "pq_available": True,
        "configured": configured or "not recorded",
        "live": _live_policy,
        "remedy": None,
        "previous": previous,
        "rollback": (
            f"edhctl crypto set -p {previous}"
            if Validators.is_string_not_empty(value=previous)
            else None
        ),
        "detail": (
            "Hybrid ML-KEM on TLS 1.3, classical groups retained."
        ),
    }


def _certificate_axis(certificate: dict) -> dict:
    """Report the certificate algorithm without pretending it is changeable.

    Scored no-pq-option: post-quantum certificate algorithms are not yet
    available from publicly trusted certificate authorities, so there is no
    remedy to name and this is not work. Change the state when they are.
    """
    if certificate.get("readable") is False:
        return {
            "axis": "alb-certificate",
            "state": _UNDETERMINED,
            "pq_available": None,
            "remedy": None,
            "detail": f"{certificate.get('reason')}",
        }
    return {
        "axis": "alb-certificate",
        "state": _NO_PQ_OPTION,
        "pq_available": False,
        "remedy": None,
        "key_algorithm": certificate.get("key_algorithm"),
        "signature_algorithm": certificate.get("signature_algorithm"),
        "detail": (
            "Classical certificate. No publicly trusted CA issues a "
            "post-quantum signature algorithm yet."
        ),
    }


def _opensearch_axis(cluster_id: str, output: str) -> dict:
    """The analytics domain's minimum TLS policy, read live.

    Reported whether or not this cluster created the domain. An installer that
    reused one never applied the configured policy, and a domain this cluster
    did create can be changed afterwards, so the recorded value is not evidence
    of what the endpoint is serving.
    """
    _configured = _config_value(key=_OPENSEARCH_POLICY_KEY)
    _client = _build_client(
        service_name="opensearch", output=output, required=False
    )
    _domain = (cluster_id or "").lower()
    if _client is None:
        return {
            "axis": "analytics-tls-policy",
            "state": _UNDETERMINED,
            "pq_available": None,
            "configured": _configured or "not recorded",
            "live": "could not read",
            "remedy": None,
            "detail": "An opensearch client could not be built.",
        }

    try:
        _live = (
            _client.describe_domain_config(DomainName=_domain)
            .get("DomainConfig", {})
            .get("DomainEndpointOptions", {})
            .get("Options", {})
            .get("TLSSecurityPolicy")
        )
    except (ClientError, BotoCoreError) as _err:
        return {
            "axis": "analytics-tls-policy",
            "state": _UNDETERMINED,
            "pq_available": None,
            "configured": _configured or "not recorded",
            "live": "could not read",
            "remedy": None,
            "detail": (
                f"{_denial_hint(err=_err)}, needs es:DescribeDomainConfig."
            ),
        }

    if not Validators.is_string_not_empty(value=_live):
        return {
            "axis": "analytics-tls-policy",
            "state": _UNDETERMINED,
            "pq_available": None,
            "configured": _configured or "not recorded",
            "live": "not reported",
            "remedy": None,
            "detail": f"Domain '{_domain}' reported no endpoint TLS policy.",
        }

    _row = {
        "axis": "analytics-tls-policy",
        "state": _OK,
        "pq_available": False,
        "configured": _configured or "not recorded",
        "live": _live,
        "remedy": None,
        "rollback": None,
        "detail": f"Minimum TLS policy {_live}.",
    }

    # Forward secrecy is the property that matters here and the only one in the
    # name. A domain without it has no TLS 1.3 either, so it cannot reach a
    # hybrid key exchange whatever the service offers later.
    if _PFS_MARKER in _live or _FIPS_MARKER in _live:
        return _row

    _row["state"] = _ATTENTION
    _row["remedy"] = (
        f"edhctl crypto set -s opensearch_tls_policy -v {_OPENSEARCH_PFS_CHOICE}"
    )
    _row["rollback"] = f"edhctl crypto set -s opensearch_tls_policy -v {_live}"
    _row["detail"] = (
        f"Minimum TLS policy {_live}, no forward secrecy and no TLS 1.3."
    )
    return _row


def _overlay_axis():
    """The cross-region overlay, reported only when the cluster actually has one.

    Returns None on a single-region cluster. An axis describing a feature that
    is not enabled is noise in an audit: it invites an operator to act on
    something their cluster does not run, and it pads the counts.
    """
    _enabled = _config_value(key=_CROSS_REGION_KEY)
    if not Validators.is_string_not_empty(value=_enabled):
        return None
    if _enabled.strip().lower() not in ("true", "yes", "1"):
        return None
    return {
        "axis": "cross-region-overlay",
        "state": _NO_PQ_OPTION,
        "pq_available": False,
        "remedy": None,
        "detail": (
            "Fixed cipher suite, no algorithm negotiation."
        ),
    }


def _audit_resources(cluster_id: str, output: str) -> dict:
    """Audit the encryption posture of every resource this cluster owns.

    Tag discovery first, then one auditor per service over only the ARNs that
    came back. A service the cluster does not use costs nothing, which is why
    this is driven by discovery rather than by a fixed list of describes: a
    cluster on EFS should not be reporting FSx denials, and a cluster with no
    Aurora should not mention RDS at all.

    Every client is built independently and a failure to build one is recorded
    rather than fatal. A compliance report that dies because one service is
    unreachable is worth less than one that reports eleven areas and names the
    twelfth as unread.
    """
    _tagging = _build_client(
        service_name="resourcegroupstaggingapi", output=output, required=False
    )
    if _tagging is None:
        return {
            "readable": False,
            "reason": "a resourcegroupstaggingapi client could not be built",
            "action": "tag:GetResources",
            "rows": [],
        }
    _discovered = crypto_resources.discover(
        tagging_client=_tagging, cluster_id=cluster_id
    ).message
    if _discovered.get("readable") is False:
        return {
            "readable": False,
            "reason": _discovered.get("reason"),
            "action": _discovered.get("action"),
            "rows": [],
        }

    _resources = _discovered.get("resources")

    # (resource key, auditor, boto service). Order decides report order, so
    # at-rest storage leads: it is what a compliance reader opens the report
    # looking for.
    _plan = (
        ("ec2:volume", crypto_resources.audit_ebs, "ec2"),
        ("ec2:snapshot", crypto_resources.audit_snapshots, "ec2"),
        ("s3:", crypto_resources.audit_s3, "s3"),
        ("elasticfilesystem:file-system", crypto_resources.audit_efs, "efs"),
        ("rds:cluster", crypto_resources.audit_rds, "rds"),
        ("dynamodb:table", crypto_resources.audit_dynamodb, "dynamodb"),
        (
            "elasticache:serverlesscache",
            crypto_resources.audit_elasticache,
            "elasticache",
        ),
        ("sns:", crypto_resources.audit_sns, "sns"),
        ("sqs:", crypto_resources.audit_sqs, "sqs"),
        ("logs:log-group", crypto_resources.audit_log_groups, "logs"),
        ("acm:certificate", crypto_resources.audit_certificates, "acm"),
    )

    _rows = []
    for _key, _auditor, _service in _plan:
        # S3, SNS and SQS ARNs carry the resource name directly in the last
        # field rather than a "type/name" pair, so their discovery keys are
        # "<service>:<name>" and have to be matched by prefix.
        if _key.endswith(":"):
            _arns = [
                _arn
                for _group_key, _group in _resources.items()
                if _group_key.startswith(_key)
                for _arn in _group
            ]
        else:
            _arns = _resources.get(_key, [])
        if not Validators.is_list_not_empty(value=_arns):
            continue
        _client = _build_client(
            service_name=_service, output=output, required=False
        )
        if _client is None:
            _rows.append(
                {
                    "area": _key,
                    "category": "at-rest",
                    "resource": "all",
                    "state": _UNDETERMINED,
                    "detail": f"a {_service} client could not be built",
                    "remedy": None,
                }
            )
            continue
        try:
            _rows.extend(_auditor(client=_client, arns=_arns).message)
        except Exception as _err:
            logger.error("Crypto audit of %s failed: %s", _key, _err)
            _rows.append(
                {
                    "area": _key,
                    "category": "at-rest",
                    "resource": "all",
                    "state": _UNDETERMINED,
                    "detail": f"the audit of this area failed: {_err}",
                    "remedy": None,
                }
            )

    # Secrets are read through SocaSecret, which builds its own client, so
    # this area is audited outside the client dispatch above.
    _secret_arns = _resources.get("secretsmanager:secret", [])
    if Validators.is_list_not_empty(value=_secret_arns):
        _rows.extend(crypto_resources.audit_secrets(arns=_secret_arns).message)

    # Listeners last: they are in-transit and the main axes already cover the
    # viewer ALB, so this is the other load balancers.
    _listener_arns = _resources.get("elasticloadbalancing:listener", [])
    if Validators.is_list_not_empty(value=_listener_arns):
        _elbv2 = _build_client(
            service_name="elbv2", output=output, required=False
        )
        if _elbv2 is None:
            _rows.append(
                {
                    "area": "elasticloadbalancing:listener",
                    "category": "in-transit",
                    "resource": "all",
                    "state": _UNDETERMINED,
                    "detail": "an elbv2 client could not be built",
                    "remedy": None,
                }
            )
        else:
            _rows.extend(
                crypto_resources.audit_listeners(
                    client=_elbv2,
                    arns=_listener_arns,
                    pq_marker=_PQ_NAME_MARKER,
                ).message
            )

    return {
        "readable": True,
        "reason": None,
        "action": None,
        "discovered_types": sorted(_resources.keys()),
        "rows": _rows,
    }


def _summarize(axes: list, nodes: list, resources: list = None) -> dict:
    """Counts by state, and the findings an administrator can actually close.

    The actionable list is the point of the whole command. Everything else is
    context: an operator reading an audit needs to know what to do, and a flat
    list of states mixed with structural limits does not tell them.
    """
    _counts = {_OK: 0, _ATTENTION: 0, _NO_PQ_OPTION: 0, _UNDETERMINED: 0}
    _actionable = []

    for _row in list(axes) + list(nodes or []) + list(resources or []):
        _state = _row.get("state")
        if _state in _counts:
            _counts[_state] = _counts[_state] + 1
        if _state in _ACTIONABLE_STATES:
            _actionable.append(
                {
                    "subject": _row.get("axis")
                    or (
                        f"{_row.get('area')} {_row.get('resource')}"
                        if _row.get("area")
                        else f"{_row.get('node_type')} {_row.get('instance_id')}"
                    ),
                    "category": _row.get("category") or "in-transit",
                    "detail": _row.get("detail"),
                    "remedy": _row.get("remedy"),
                    "rollback": _row.get("rollback"),
                }
            )

    # Split the verdict by category. An unencrypted volume and a classical TLS
    # policy are both work, but they answer to different frameworks and a
    # single sentence covering both tells a compliance reader nothing useful.
    _at_rest_findings = [
        _finding
        for _finding in _actionable
        if _finding.get("category") == "at-rest"
    ]
    _in_transit_findings = [
        _finding
        for _finding in _actionable
        if _finding.get("category") != "at-rest"
    ]

    if not Validators.is_list_not_empty(value=_actionable):
        _verdict = "no findings"
    else:
        _parts = []
        if Validators.is_list_not_empty(value=_at_rest_findings):
            _parts.append(
                f"{len(_at_rest_findings)} at-rest encryption finding(s)"
            )
        if Validators.is_list_not_empty(value=_in_transit_findings):
            _parts.append(
                f"{len(_in_transit_findings)} in-transit finding(s) where a "
                "stronger option exists"
            )
        _verdict = " and ".join(_parts)

    return {
        "counts": _counts,
        "actionable": _actionable,
        "at_rest_findings": len(_at_rest_findings),
        "in_transit_findings": len(_in_transit_findings),
        "verdict": _verdict,
    }


@crypto.command(
    name="list",
    short_help="List the crypto settings and what each one controls",
)
@click.option(
    "--policies",
    is_flag=True,
    default=False,
    help="Also list the TLS policies this region offers, split post-quantum and classical",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def list_settings(policies, output):
    """List the cryptography settings on this cluster and what each one moves.

    Includes the parts of the crypto surface that are NOT settings, because
    "there is no lever here" is an answer an operator needs and should not have
    to find by reading the source.

    \b
    Everything listed here can be set. TAKES EFFECT says when a change reaches
    the thing it governs: on the next 'edhctl crypto set', when a node is next
    replaced, or at the next install.
    """
    _rows = []
    for _setting in _SETTINGS:
        _key = _setting.get("config_key")
        _row = {
            "setting": _setting.get("setting"),
            "surface": _setting.get("surface"),
            "configurable": _setting.get("configurable"),
            "takes_effect": _setting.get("takes_effect"),
            "shipped_default": _setting.get("shipped_default"),
            "current_value": "-",
        }
        if Validators.is_string_not_empty(value=_key):
            _row["current_value"] = _config_value(key=_key) or "not recorded"
        _rows.append(_row)

    _result = {"cluster_id": get_cluster_id(), "settings": _rows}

    if policies:
        _elbv2 = _build_client(service_name="elbv2", output=output)
        _result["available_policies"] = _available_policies(elbv2_client=_elbv2)

    if not Validators.is_string_equal(value=output, other="text"):
        print_output(message=_result, output=output)
        return

    _lines = [f"Cluster: {_result.get('cluster_id')}", ""]
    _lines.extend(
        _render_table(
            headers=["SETTING", "SURFACE", "TAKES EFFECT", "CURRENT"],
            rows=[
                [
                    _row.get("setting"),
                    _row.get("surface"),
                    _row.get("takes_effect"),
                    _row.get("current_value"),
                ]
                for _row in _rows
            ],
        )
    )
    _lines.append("")
    _lines.append("Run 'edhctl crypto show -s <setting>' for the detail on one row.")

    if policies:
        _catalog = _result.get("available_policies")
        _lines.append("")
        if _catalog.get("readable") is False:
            _lines.append(
                f"TLS policies in this region: {_catalog.get('reason')}. "
                f"The controller role needs {_catalog.get('action')}."
            )
        else:
            _lines.append("Post-quantum TLS policies offered in this region:")
            for _policy in _catalog.get("post_quantum"):
                _lines.append(
                    f"  {_policy.get('name')}  "
                    f"[{', '.join(_policy.get('protocols'))}]"
                )
            _lines.append("")
            _lines.append(
                "Classical policies are also offered and are not listed here. "
                "Use --output json for the full catalog."
            )

    print_output(message="\n".join(_lines), output=output)


@crypto.command(
    short_help="Show one setting, its value and its version history",
)
@click.option(
    "-s",
    "--setting",
    required=True,
    help="Setting name as printed by 'edhctl crypto list'",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def show(setting, output):
    """Show one cryptography setting: its value, its default, and how to change it.

    For a configurable setting this prints the exact commands to change it and
    to roll it back, so neither has to be reconstructed under pressure.
    """
    _setting = _setting_by_name(name=setting)
    if _setting is None:
        print_output(
            message=(
                f"Unknown setting '{setting}'. Known settings: "
                f"{', '.join(_row.get('setting') for _row in _SETTINGS)}"
            ),
            output=output,
            error=True,
        )

    _key = _setting.get("config_key")
    _current = None
    if Validators.is_string_not_empty(value=_key):
        _current = _config_value(key=_key)

    _result = {
        "setting": _setting.get("setting"),
        "surface": _setting.get("surface"),
        "configurable": _setting.get("configurable"),
        "takes_effect": _setting.get("takes_effect"),
        "config_key": _key or "not a runtime configuration key",
        "installer_key": _setting.get("installer_key") or "not an installer key",
        "shipped_default": _setting.get("shipped_default"),
        "current_value": _current or "not recorded",
    }

    if _setting.get("configurable") is True and Validators.is_string_not_empty(
        value=_key
    ):
        _result["change_command"] = f"edhctl config set --key {_key} --value <value>"
        _result["rollback_command"] = f"edhctl config rollback --key {_key}"
        _result["history_command"] = f"edhctl config history --key {_key}"
        # The values themselves, not just the command that would show them.
        # An operator asking "what was this before" should get the answer here.
        _result["previous_values"] = _value_history(key=_key)

    if not Validators.is_string_equal(value=output, other="text"):
        print_output(message=_result, output=output)
        return

    _lines = [
        f"Setting:         {_result.get('setting')}",
        f"Surface:         {_result.get('surface')}",
        f"Takes effect:    {_result.get('takes_effect')}",
        f"Config key:      {_result.get('config_key')}",
        f"Installer key:   {_result.get('installer_key')}",
        f"Shipped default: {_result.get('shipped_default')}",
        f"Current value:   {_result.get('current_value')}",
    ]
    if _result.get("change_command"):
        _history = _result.get("previous_values") or []
        _lines.append("")
        if Validators.is_list_not_empty(value=_history):
            _lines.append("Values this key has held, newest first:")
            _lines.append("")
            _lines.extend(
                _render_table(
                    headers=["VERSION", "VALUE", "SET AT"],
                    rows=[
                        [
                            f"v{_entry.get('version')}",
                            _entry.get("value"),
                            # Seconds are enough; the microseconds SSM returns
                            # make the column twice as wide and say nothing.
                            f"{_entry.get('modified')}".split(".")[0],
                        ]
                        for _entry in _history
                    ],
                )
            )
        else:
            _lines.append(
                "No recorded history for this key yet, so there is no prior "
                "value to roll back to. The first change through "
                "'edhctl crypto set' records one."
            )
        _lines.extend(
            [
                "",
                "Change it:",
                f"  {_result.get('change_command')}",
                "Roll it back to the previous value:",
                f"  {_result.get('rollback_command')}",
                "After a rollback, apply it to the listener:",
                "  edhctl crypto set",
            ]
        )
    print_output(message="\n".join(_lines), output=output)


_OPENSEARCH_POLICY_CHOICES = ("TLS_1_0", "TLS_1_2", "TLS_1_2_PFS")


def _set_opensearch_policy(ctx, value: str, dry_run: bool, output: str) -> dict:
    """Record and apply the analytics domain's minimum TLS policy.

    Applied live through es:UpdateDomainConfig, which the service supports on a
    running domain. The domain name is the lowercased cluster id, which is what
    the installer names it.
    """
    _cluster_id = get_cluster_id()
    _recorded = _config_value(key=_OPENSEARCH_POLICY_KEY)
    _target = value or _recorded
    if _target is None:
        print_output(
            message=(
                "No value to apply and none recorded. Name one with --value: "
                f"{', '.join(_OPENSEARCH_POLICY_CHOICES)}"
            ),
            output=output,
            error=True,
        )
    _target = _target.upper()
    if _target not in _OPENSEARCH_POLICY_CHOICES:
        print_output(
            message=(
                f"'{_target}' is not a valid policy. Choices: "
                f"{', '.join(_OPENSEARCH_POLICY_CHOICES)}"
            ),
            output=output,
            error=True,
        )

    _client = _build_client(service_name="opensearch", output=output)
    _domain = _cluster_id.lower()
    try:
        _current = (
            _client.describe_domain_config(DomainName=_domain)
            .get("DomainConfig", {})
            .get("DomainEndpointOptions", {})
            .get("Options", {})
            .get("TLSSecurityPolicy")
        )
    except (ClientError, BotoCoreError) as _err:
        print_output(
            message=(
                f"Unable to read the analytics domain '{_domain}': "
                f"{_denial_hint(err=_err)}. The controller role needs "
                "es:DescribeDomainConfig."
            ),
            output=output,
            error=True,
        )

    _plan = {
        "setting": "opensearch_tls_policy",
        "domain": _domain,
        "from": _current,
        "to": _target,
        "rollback_command": (
            f"edhctl crypto set -s opensearch_tls_policy -v {_current}"
            if Validators.is_string_not_empty(value=_current)
            else None
        ),
    }
    if Validators.is_string_equal(value=output, other="text"):
        _lines = [
            f"Domain:        {_domain}",
            f"From:          {_current or 'not reported'}",
            f"To:            {_target}",
        ]
        if _plan.get("rollback_command"):
            _lines.append(f"Rolls back:    {_plan.get('rollback_command')}")
        print_output(message="\n".join(_lines), output=output)

    if dry_run:
        _emit_note(
            plan=_plan, note="--dry-run: nothing was changed.", output=output
        )
        return _plan
    if Validators.is_string_equal(value=_current, other=_target):
        _emit_note(
            plan=_plan,
            note=f"Domain already on {_target}. Nothing to change.",
            output=output,
        )
        return _plan

    if not Validators.is_string_equal(value=_recorded, other=_current):
        ctx.meta["echo"] = False
        ctx.invoke(
            config_set,
            key=_OPENSEARCH_POLICY_KEY,
            value=_current,
            called_from="crypto",
        )
    ctx.meta["echo"] = False
    ctx.invoke(
        config_set, key=_OPENSEARCH_POLICY_KEY, value=_target, called_from="crypto"
    )

    try:
        _client.update_domain_config(
            DomainName=_domain,
            DomainEndpointOptions={"TLSSecurityPolicy": _target},
        )
    except (ClientError, BotoCoreError) as _err:
        print_output(
            message=(
                f"Unable to update the analytics domain: "
                f"{_denial_hint(err=_err)}. The controller role needs "
                "es:UpdateDomainConfig."
            ),
            output=output,
            error=True,
        )

    _emit_note(
        plan=_plan,
        note=f"Applied {_target} to domain {_domain}.",
        output=output,
    )
    return _plan


def _set_node_policy(
    ctx, value: str, now: bool, dry_run: bool, timeout: int, output: str
) -> dict:
    """Record the node crypto policy, and optionally push it to running nodes.

    Recording it governs every node built from here on. Running nodes keep
    their current policy until replaced, so --now pushes it to the nodes that
    are already up.
    """
    _recorded = _config_value(key=_NODE_CRYPTO_POLICY_KEY)
    _target = value or _recorded
    if _target is None:
        print_output(
            message=(
                "No value to apply and none recorded. Name one with --value, "
                "such as DEFAULT:PQ, FIPS:PQ, DEFAULT or unmanaged."
            ),
            output=output,
            error=True,
        )

    _plan = {
        "setting": "system_crypto_policy",
        "from": _recorded or "not recorded",
        "to": _target,
        "applies_to_running_nodes": bool(now),
        "rollback_command": (
            f"edhctl crypto set -s system_crypto_policy -v {_recorded}"
            if Validators.is_string_not_empty(value=_recorded)
            else None
        ),
    }
    if Validators.is_string_equal(value=output, other="text"):
        _lines = [
            f"From:          {_plan.get('from')}",
            f"To:            {_target}",
            f"Running nodes: {'pushed now' if now else 'on replacement'}",
        ]
        if _plan.get("rollback_command"):
            _lines.append(f"Rolls back:    {_plan.get('rollback_command')}")
        print_output(message="\n".join(_lines), output=output)

    if dry_run:
        _emit_note(
            plan=_plan, note="--dry-run: nothing was changed.", output=output
        )
        return _plan

    ctx.meta["echo"] = False
    ctx.invoke(
        config_set,
        key=_NODE_CRYPTO_POLICY_KEY,
        value=_target,
        called_from="crypto",
    )

    if not now:
        _emit_note(
            plan=_plan,
            note=(
                f"Recorded {_target}. Nodes pick it up when replaced; add "
                "--now to push it to the nodes already running."
            ),
            output=output,
        )
        return _plan

    _command = (
        "update-crypto-policies --show"
        if Validators.is_string_equal(value=_target, other="unmanaged")
        else f"update-crypto-policies --set {_target}"
    )
    _results = []
    for _node_type in ("login_node", "dcv_node", "compute_node"):
        _resolved = _instances_by_platform(node_type=_node_type)
        _linux = _resolved.get("linux") or []
        if not Validators.is_list_not_empty(value=_linux):
            continue
        _run = execute_ssm_document(
            document_name="AWS-RunShellScript",
            parameters={
                "commands": [_command, "update-crypto-policies --show"],
                "executionTimeout": [_timeout_text(seconds=timeout)],
            },
            timeout=600,
            max_attempts=timeout,
            instance_ids=_linux,
        )
        if _run.get("success") is False:
            _results.append(
                {"node_type": _node_type, "status": f"{_run.get('message')}"}
            )
            continue
        for _node in _run.get("message", []):
            _results.append(
                {
                    "node_type": _node_type,
                    "instance_id": _node.get("instance_id"),
                    "status": _node.get("status"),
                    "policy": (_node.get("stdout") or "").strip().splitlines()[-1:],
                }
            )

    _controller = _config_value(key=_CONTROLLER_INSTANCE_KEY)
    if Validators.is_string_not_empty(value=_controller):
        _run = execute_ssm_document(
            document_name="AWS-RunShellScript",
            parameters={
                "commands": [_command, "update-crypto-policies --show"],
                "executionTimeout": [_timeout_text(seconds=timeout)],
            },
            timeout=600,
            max_attempts=timeout,
            instance_ids=[_controller],
        )
        if _run.get("success") is False:
            logger.error(
                "Could not read the controller's crypto policy: %s",
                _run.get("message"),
            )
            _run = {"message": []}
        for _node in _run.get("message", []) or []:
            _results.append(
                {
                    "node_type": "controller",
                    "instance_id": _node.get("instance_id"),
                    "status": _node.get("status"),
                    "policy": (_node.get("stdout") or "").strip().splitlines()[-1:],
                }
            )

    _plan["results"] = _results
    if Validators.is_string_equal(value=output, other="text"):
        _lines = [""]
        _lines.extend(
            _render_table(
                headers=["NODE TYPE", "INSTANCE", "STATUS", "POLICY"],
                rows=[
                    [
                        _r.get("node_type"),
                        _r.get("instance_id"),
                        _r.get("status"),
                        ", ".join(_r.get("policy") or []),
                    ]
                    for _r in _results
                ],
            )
        )
        print_output(message="\n".join(_lines), output=output)
    else:
        print_output(message=_plan, output=output)
    return _plan


def _policy_is_offered(elbv2_client, policy_name: str) -> dict:
    """Whether this region offers a policy by that exact name.

    Checked before any listener is touched. ModifyListener rejects an unknown
    policy, but it rejects it with a generic message after the operator has
    already confirmed a change, and the policy catalog differs by region and
    partition -- a name copied from the commercial docs can be absent in
    GovCloud. Failing here names the problem instead.
    """
    _protocols = _policy_protocols(
        elbv2_client=elbv2_client, policy_name=policy_name
    )
    if _protocols.get("readable") is False:
        return {"offered": False, "reason": _protocols.get("reason")}
    return {
        "offered": True,
        "reason": None,
        "protocols": _protocols.get("protocols"),
    }


@crypto.command(
    name="set",
    short_help="Change a crypto setting and apply it to the live cluster",
)
@click.option(
    "-s",
    "--setting",
    type=click.Choice(
        [_row.get("setting") for _row in _SETTINGS], case_sensitive=False
    ),
    default="alb_tls_policy",
    show_default=True,
    help="Setting to change, as named by 'edhctl crypto list'",
)
@click.option(
    "-v",
    "--value",
    "-p",
    "--policy",
    "value",
    default=None,
    help=(
        "New value. Omit to apply the value already recorded in "
        "configuration, which is how drift is resolved."
    ),
)
@click.option(
    "--now",
    is_flag=True,
    default=False,
    help=(
        "For system_crypto_policy, also push it to the nodes already running "
        "instead of waiting for replacement"
    ),
)
@click.option(
    "--timeout",
    type=int,
    default=120,
    help="Seconds to wait for each node when --now is used",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would change, touch nothing",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip the confirmation prompt",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
@click.pass_context
def set_policy(ctx, setting, value, now, timeout, dry_run, force, output):
    """Change a crypto setting and apply it where the cluster can be changed.

    EDH never performs a CloudFormation stack update, so these are applied
    directly against the live resource. Because no stack update ever runs, such
    a change is never reverted.

    \b
      edhctl crypto set -s alb_tls_policy -v <policy>
          records it and calls modify-listener on the live listener
      edhctl crypto set -s opensearch_tls_policy -v TLS_1_2_PFS
          records it and calls update-domain-config on the live domain
      edhctl crypto set -s system_crypto_policy -v DEFAULT:PQ [--now]
          records it for the next node replacement; --now also pushes it to
          every running node
      edhctl crypto set -s <setting> --dry-run
          show the change, touch nothing

    \b
    Omitting --value applies the value already recorded in configuration,
    which is how drift between config and the live resource is resolved.

    The configuration key is written BEFORE the resource, and the pre-change
    value is recorded first, so a failure leaves a visible rollback point and
    'edhctl crypto report' names the drift. Rolling back to a classical value
    is accepted; this command will not block it.
    """
    if not is_controller_instance():
        print_output(
            message="This command can only be executed from the EDH controller host",
            output=output,
            error=True,
        )

    _setting = setting.lower()
    if _setting == "opensearch_tls_policy":
        return _set_opensearch_policy(
            ctx=ctx, value=value, dry_run=dry_run, output=output
        )
    if _setting == "system_crypto_policy":
        return _set_node_policy(
            ctx=ctx,
            value=value,
            now=now,
            dry_run=dry_run,
            timeout=timeout,
            output=output,
        )

    policy = value
    _cluster_id = get_cluster_id()
    _elbv2 = _build_client(service_name="elbv2", output=output)

    _alb_arn = _config_value(key=_ALB_ARN_KEY)
    if _alb_arn is None:
        print_output(
            message=(
                f"{_ALB_ARN_KEY} is not set, so the viewer ALB cannot be "
                "located. This cluster may have been installed without the "
                "web tier."
            ),
            output=output,
            error=True,
        )

    _recorded = _config_value(key=_ALB_POLICY_KEY)
    _target = policy or _recorded
    if _target is None:
        print_output(
            message=(
                "No policy to apply. This cluster has no recorded value at "
                f"{_ALB_POLICY_KEY}, which happens on a cluster installed "
                "before that key existed. Name one explicitly with --policy, "
                "and 'edhctl crypto list --policies' shows what this region "
                "offers."
            ),
            output=output,
            error=True,
        )

    _offered = _policy_is_offered(elbv2_client=_elbv2, policy_name=_target)
    if _offered.get("offered") is False:
        print_output(
            message=(
                f"'{_target}' cannot be applied: {_offered.get('reason')}. "
                "Policy names differ by region and partition; "
                "'edhctl crypto list --policies' shows what this region offers."
            ),
            output=output,
            error=True,
        )

    _found = _https_listeners(elbv2_client=_elbv2, alb_arn=_alb_arn)
    if _found.get("readable") is False:
        print_output(
            message=(
                f"Unable to read the viewer ALB listeners: "
                f"{_found.get('reason')}."
            ),
            output=output,
            error=True,
        )

    _pending = [
        _listener
        for _listener in _found.get("listeners")
        if not Validators.is_string_equal(
            value=_listener.get("ssl_policy"), other=_target
        )
    ]
    _pending_arns = {_listener.get("listener_arn") for _listener in _pending}

    _plan = {
        "cluster_id": _cluster_id,
        "target_policy": _target,
        "target_protocols": _offered.get("protocols"),
        "post_quantum": _is_pq_policy(policy_name=_target),
        "recorded_in_config": _recorded or "not recorded",
        "writes_config_key": bool(policy)
        and not Validators.is_string_equal(value=_recorded, other=_target),
        "listeners_to_change": [
            {
                "listener_arn": _listener.get("listener_arn"),
                "port": _listener.get("port"),
                "from": _listener.get("ssl_policy"),
                "to": _target,
            }
            for _listener in _pending
        ],
        "listeners_already_correct": [
            _listener.get("listener_arn")
            for _listener in _found.get("listeners")
            if _listener.get("listener_arn") not in _pending_arns
        ],
    }

    if not _plan.get("post_quantum"):
        _plan["warning"] = (
            "This policy offers classical key exchange only. Traffic recorded "
            "while it is in force can be decrypted by a future quantum "
            "adversary."
        )
    if _TLS13 not in (_offered.get("protocols") or []):
        _plan["tls13_warning"] = (
            "This policy's protocol list has no TLS 1.3, so no hybrid key "
            "exchange can be negotiated regardless of its name."
        )

    if Validators.is_string_equal(value=output, other="text"):
        _lines = [
            f"Cluster:          {_cluster_id}",
            f"Target policy:    {_target}",
            f"Protocols:        {', '.join(_offered.get('protocols') or [])}",
            f"Post-quantum:     "
            f"{'yes' if _plan.get('post_quantum') else 'NO'}",
            f"Recorded in config: {_plan.get('recorded_in_config')}",
            f"Writes config key:  "
            f"{'yes' if _plan.get('writes_config_key') else 'no'}",
            "",
        ]
        for _change in _plan.get("listeners_to_change"):
            _lines.append(
                f"  port {_change.get('port')}: "
                f"{_change.get('from')} becomes {_change.get('to')}"
            )
        for _arn in _plan.get("listeners_already_correct"):
            _lines.append(f"  already correct: {_arn}")
        if Validators.is_list_not_empty(value=_pending):
            # Printed before the confirmation, not after, so the operator sees
            # the way back while deciding rather than having to find it later.
            _lines.extend(
                [
                    "",
                    f"  Rolls back to:  {_pending[0].get('ssl_policy')}",
                    f"  with:           edhctl crypto set -p "
                    f"{_pending[0].get('ssl_policy')} --force",
                ]
            )
        if _plan.get("warning"):
            _lines.extend(["", f"WARNING: {_plan.get('warning')}"])
        if _plan.get("tls13_warning"):
            _lines.extend(["", f"WARNING: {_plan.get('tls13_warning')}"])
        print_output(message="\n".join(_lines), output=output)

    if dry_run:
        _emit_note(
            plan=_plan, note="--dry-run: nothing was changed.", output=output
        )
        return _plan

    if not Validators.is_list_not_empty(value=_pending):
        _emit_note(
            plan=_plan,
            note=(
                f"Every HTTPS listener already serves {_target}. "
                "Nothing to change."
            ),
            output=output,
        )
        return _plan

    if force is False:
        # A prompt would land on the stream the caller is parsing.
        if not Validators.is_string_equal(value=output, other="text"):
            print_output(
                message=f"--output {output} cannot prompt. Add --force.",
                output=output,
                error=True,
            )
        if (
            confirm(
                prompt=(
                    f"Change the HTTPS listener(s) listed above to {_target} "
                    "(add --force to skip this confirmation) ?"
                )
            )
            is False
        ):
            print_output(message="Exiting", output=output, error=True)

    # Establish the rollback point BEFORE changing anything.
    #
    # Where the config key was never recorded, the listener holds the only copy
    # of the pre-change value and this command is about to overwrite it. Writing
    # it first puts it in the key's SSM version history. Skipped when the key
    # already holds the live value.
    _rollback_to = _pending[0].get("ssl_policy")
    if not Validators.is_string_equal(value=_recorded, other=_rollback_to):
        ctx.meta["echo"] = False
        ctx.invoke(
            config_set,
            key=_ALB_POLICY_KEY,
            value=_rollback_to,
            called_from="crypto",
        )

    # Configuration then listener. A failure after this point leaves recorded
    # intent ahead of the resource, which report names as drift and a re-run of
    # this command fixes. The reverse order leaves a listener whose policy
    # nothing in the cluster asked for.
    ctx.meta["echo"] = False
    ctx.invoke(
        config_set,
        key=_ALB_POLICY_KEY,
        value=_target,
        called_from="crypto",
    )

    _results = []
    for _listener in _pending:
        try:
            _response = _elbv2.modify_listener(
                ListenerArn=_listener.get("listener_arn"),
                SslPolicy=_target,
            )
        except (ClientError, BotoCoreError) as _err:
            _results.append(
                {
                    "listener_arn": _listener.get("listener_arn"),
                    "changed": False,
                    "detail": (
                        f"{_denial_hint(err=_err)}. The controller role needs "
                        "elasticloadbalancing:ModifyListener on this listener, "
                        "granted in ControllerNetworking.json Sid "
                        "CryptoApplyTlsPolicyToOwnListener. On a cluster "
                        "installed before that grant existed the statement has "
                        "to be attached to the controller role by hand, because "
                        "the role's policy is a CloudFormation resource."
                    ),
                }
            )
            continue

        # Read the applied value back out of the response rather than assuming
        # the request took: a listener reporting the old policy here is a
        # failure that returned 200, and it would otherwise be reported as a
        # success until someone ran report.
        _applied = None
        for _changed in _response.get("Listeners", []):
            _applied = _changed.get("SslPolicy")
        _results.append(
            {
                "listener_arn": _listener.get("listener_arn"),
                "changed": Validators.is_string_equal(
                    value=_applied, other=_target
                ),
                "from": _listener.get("ssl_policy"),
                "applied": _applied,
                "detail": (
                    "applied"
                    if Validators.is_string_equal(value=_applied, other=_target)
                    else f"the listener reports {_applied} after the change"
                ),
            }
        )

    _failed = [_row for _row in _results if _row.get("changed") is False]
    _summary = {
        "cluster_id": _cluster_id,
        "target_policy": _target,
        "previous_policy": _rollback_to,
        "rollback_command": f"edhctl crypto set -p {_rollback_to} --force",
        "results": _results,
        "verify_command": (
            "echo | openssl s_client -connect <alb-dns>:443 "
            "-servername <alb-dns> 2>/dev/null | grep 'Negotiated TLS1.3 group'"
        ),
    }

    if Validators.is_list_not_empty(value=_failed):
        print_output(
            message=_summary,
            output=output,
            error=True,
        )

    print_output(message=_summary, output=output)
    return _summary


@crypto.command(
    short_help="Per-resource encryption table for compliance evidence",
)
@click.option(
    "--category",
    type=click.Choice(["all", "at-rest", "in-transit"]),
    default="all",
    help="Limit the table to one category",
)
@click.option(
    "--state",
    type=click.Choice(["all", _OK, _ATTENTION, _NO_PQ_OPTION, _UNDETERMINED]),
    default="all",
    help="Limit the table to one state",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def resources(category, state, output):
    """Encryption posture of every resource this cluster owns, one row each.

    This is the compliance evidence table: what is encrypted, with whose key,
    and which transport each endpoint uses. `edhctl crypto report` gives the
    verdict and the findings; this gives the per-resource detail behind it.

    Resources are discovered by this cluster's own tag, so anything EDH did not
    create is out of scope and not covered.

    \b
    CATEGORY separates the two questions a reviewer asks:
      at-rest     is stored data encrypted, and under whose key
      in-transit  what protects the connection to the endpoint

    Nothing is changed. KMS keys themselves, with their rotation and key
    policy, are covered by 'edhctl keys report'.
    """
    _cluster_id = get_cluster_id()
    _audit = _audit_resources(cluster_id=_cluster_id, output=output)

    if _audit.get("readable") is False:
        print_output(
            message=(
                f"Resource discovery failed ({_audit.get('reason')}). The "
                f"controller role needs {_audit.get('action')}."
            ),
            output=output,
            error=True,
        )

    _rows = _audit.get("rows") or []
    if not Validators.is_string_equal(value=category, other="all"):
        _rows = [_r for _r in _rows if _r.get("category") == category]
    if not Validators.is_string_equal(value=state, other="all"):
        _rows = [_r for _r in _rows if _r.get("state") == state]

    if not Validators.is_string_equal(value=output, other="text"):
        print_output(
            message={"cluster_id": _cluster_id, "resources": _rows},
            output=output,
        )
        return

    if not Validators.is_list_not_empty(value=_rows):
        print_output(
            message=f"Cluster: {_cluster_id}\n\nNo resources matched.",
            output=output,
        )
        return

    # Category is a column, not a separator line, so every row has the same
    # shape and the table can be sorted, filtered or parsed by anything.
    _table = [
        [
            _resource.get("state"),
            _resource.get("category"),
            _resource.get("area"),
            _resource.get("resource"),
            _resource.get("encryption"),
            _resource.get("key_kind"),
        ]
        for _resource in sorted(
            _rows,
            key=lambda _r: (
                _r.get("category") or "",
                _r.get("area") or "",
                _r.get("resource") or "",
            ),
        )
    ]

    _lines = [f"Cluster: {_cluster_id}", ""]
    _lines.extend(
        _render_table(
            headers=["STATE", "CATEGORY", "AREA", "RESOURCE", "ENCRYPTION", "KEY"],
            rows=_table,
        )
    )
    print_output(message="\n".join(_lines), output=output)


@crypto.command(
    short_help="Audit the cluster for crypto weaker than it could run",
)
@click.option(
    "--include-nodes",
    is_flag=True,
    default=False,
    help=(
        "Also probe the controller plus login, DCV and compute nodes for their "
        "SSH and OpenSSL posture"
    ),
)
@click.option(
    "--timeout",
    type=int,
    default=60,
    help="Seconds to wait for each node probe when --include-nodes is used",
)
@click.option(
    "--skip-resources",
    is_flag=True,
    default=False,
    help=(
        "Skip the per-resource encryption audit (EBS, S3, EFS, RDS, DynamoDB, "
        "ElastiCache, Secrets Manager, SNS, SQS, logs, certificates, listeners)"
    ),
)
@click.option(
    "--actionable-only",
    is_flag=True,
    default=False,
    help="Print only the findings that have a remedy",
)
@click.option(
    "--exit-code",
    is_flag=True,
    default=False,
    help=(
        "Exit non-zero when classical crypto is in use somewhere a "
        "post-quantum option exists. For scheduled audits"
    ),
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output result as: text, json, yaml",
)
def report(
    include_nodes, timeout, skip_resources, actionable_only, exit_code, output
):
    """Audit this cluster for classical crypto that has a post-quantum option.

    Reports classical crypto only where a post-quantum option is available, so
    a finding is always something that can be closed.

    \b
      ok            post-quantum where it is available
      attention     classical, a post-quantum option EXISTS, remedy named
      no-pq-option  classical because the ecosystem has not shipped an
                    alternative. Not a finding and not counted as work
      undetermined  a read was refused, so it could not be judged

    \b
    The split between attention and no-pq-option is the whole design. A
    certificate that can only be RSA and a listener sitting on a classical
    policy while the region offers a drop-in post-quantum one are not the same
    problem, and an audit that scores them alike gets ignored. Availability is
    checked live against the region's own policy catalog and each node's own
    OpenSSL, never against a built-in assumption about what AWS offers.

    \b
    Node probing is opt-in because it fans out over SSM Run Command and costs
    one invocation per running node. Without it the audit is local and fast.

    \b
    Use --exit-code to schedule it. Non-zero means something closable was
    found, so a cron entry or a monitor can alert on a gap opening up -- for
    instance when AWS ships a post-quantum option for a surface that had none,
    and this cluster has not moved to it.

    Nothing is changed. Remediation commands are printed to run.
    """
    _cluster_id = get_cluster_id()
    _elbv2 = _build_client(service_name="elbv2", output=output, required=False)
    _acm = _build_client(service_name="acm", output=output, required=False)

    # An absent ALB leaves this axis unread; the others still report.
    _alb_arn = _config_value(key=_ALB_ARN_KEY)
    _configured = _config_value(key=_ALB_POLICY_KEY)
    if _elbv2 is None:
        _alb_arn = None
    if _alb_arn is None:
        _live = {
            "readable": False,
            "reason": (
                f"{_ALB_ARN_KEY} is not set, so the viewer ALB cannot be "
                "located. This cluster may have been installed without the "
                "web tier."
            ),
        }
    else:
        _live = _primary_https_listener(elbv2_client=_elbv2, alb_arn=_alb_arn)
    _protocols = {"readable": False, "reason": "no live policy to look up"}
    if _live.get("readable") is True:
        _protocols = _policy_protocols(
            elbv2_client=_elbv2, policy_name=_live.get("ssl_policy")
        )

    # The region's own catalog, which is what makes this an audit rather than a
    # report. Read even when the listener is already post-quantum, because the
    # answer to "is something better available" has to come from AWS and not
    # from a list compiled when this code was written.
    _catalog = (
        {"readable": False, "reason": "no viewer ALB to read a catalog for"}
        if _alb_arn is None
        else _available_policies(elbv2_client=_elbv2)
    )

    _axes = [
        _alb_policy_axis(
            configured=_configured,
            live=_live,
            protocols=_protocols,
            catalog=_catalog,
            previous=_previous_policy_value(),
        )
    ]

    if _live.get("readable") is True:
        _axes.append(
            _certificate_axis(
                certificate=_certificate_algorithm(
                    acm_client=_acm,
                    certificate_arn=_live.get("certificate_arn"),
                )
            )
        )

    _axes.append(_opensearch_axis(cluster_id=_cluster_id, output=output))

    _overlay = _overlay_axis()
    if _overlay is not None:
        _axes.append(_overlay)

    _node_rows = []
    if include_nodes:
        # Controller first: it makes most of the cluster's outbound AWS calls,
        # and it is always running, unlike the worker types.
        _node_rows.extend(_controller_posture(timeout=timeout))
        for _node_type in ("login_node", "dcv_node", "compute_node"):
            _node_rows.extend(
                _node_posture(node_type=_node_type, timeout=timeout)
            )

    _resource_audit = {"readable": True, "rows": [], "discovered_types": []}
    if not skip_resources:
        _resource_audit = _audit_resources(
            cluster_id=_cluster_id, output=output
        )
    _resource_rows = _resource_audit.get("rows") or []

    _summary = _summarize(
        axes=_axes, nodes=_node_rows, resources=_resource_rows
    )

    _result = {
        "cluster_id": _cluster_id,
        "summary": _summary,
        "axes": _axes,
        "verify_command": (
            "echo | openssl s_client -connect <alb-dns>:443 "
            "-servername <alb-dns> 2>/dev/null | grep 'Negotiated TLS1.3 group'"
        ),
    }
    if not _catalog.get("readable"):
        _result["catalog_note"] = (
            f"The region's policy catalog could not be read "
            f"({_catalog.get('reason')}), so availability could not be checked "
            f"and a classical listener cannot be confirmed as a finding. The "
            f"controller role needs {_catalog.get('action')}."
        )
    if include_nodes:
        _result["nodes"] = _node_rows
    if not skip_resources:
        _result["resources"] = _resource_rows
        _result["discovered_resource_types"] = _resource_audit.get(
            "discovered_types"
        )
        if _resource_audit.get("readable") is False:
            _result["resource_audit_note"] = (
                f"Resource discovery failed ({_resource_audit.get('reason')}), "
                f"so no resource was audited. The controller role needs "
                f"{_resource_audit.get('action')}."
            )

    _has_findings = Validators.is_list_not_empty(
        value=_summary.get("actionable")
    )

    if not Validators.is_string_equal(value=output, other="text"):
        # error=True on print_output exits non-zero, so the serialized result
        # still reaches the caller's stdout before the exit. A scheduled run
        # parsing JSON gets the whole audit and the signal.
        print_output(
            message=_result,
            output=output,
            error=bool(exit_code) and _has_findings,
        )
        return _result

    _lines = [f"Cluster: {_cluster_id}", ""]
    _lines.append(f"VERDICT: {_summary.get('verdict')}")
    _counts = _summary.get("counts")
    _lines.append(
        f"  ok {_counts.get(_OK)} | attention {_counts.get(_ATTENTION)} | "
        f"no-pq-option {_counts.get(_NO_PQ_OPTION)} | "
        f"undetermined {_counts.get(_UNDETERMINED)}"
    )
    _lines.append("")

    if _has_findings:
        _lines.append("FINDINGS")
        _lines.append("")
        for _category in ("at-rest", "in-transit"):
            _group = [
                _finding
                for _finding in _summary.get("actionable")
                if (_finding.get("category") or "in-transit") == _category
            ]
            if not Validators.is_list_not_empty(value=_group):
                continue
            _lines.append(f"  {_category.upper()}")
            for _finding in _group:
                _lines.append(f"    {_finding.get('subject')}")
                _lines.append(f"      {_finding.get('detail')}")
                if _finding.get("remedy"):
                    _lines.append(f"      fix:      {_finding.get('remedy')}")
                if _finding.get("rollback"):
                    _lines.append(
                        f"      rollback: {_finding.get('rollback')}"
                    )
                _lines.append("")
    else:
        _lines.append("")

    if actionable_only:
        print_output(message="\n".join(_lines), output=output)
        if bool(exit_code) and _has_findings:
            click.get_current_context().exit(1)
        return _result

    _lines.append("Posture")
    _lines.append("")
    _lines.extend(
        _render_table(
            headers=["STATE", "SURFACE", "CONFIGURED", "LIVE", "PREVIOUS"],
            rows=[
                [
                    _axis.get("state"),
                    _axis.get("axis"),
                    _axis.get("configured"),
                    _axis.get("live") or _axis.get("key_algorithm"),
                    _axis.get("previous"),
                ]
                for _axis in _axes
            ],
        )
    )
    _lines.append("")

    if include_nodes:
        _lines.append("Nodes")
        _lines.append("")
        _lines.extend(
            _render_table(
                headers=[
                    "STATE",
                    "NODE TYPE",
                    "INSTANCE",
                    "CRYPTO POLICY",
                    "SSH PQ KEX",
                    "TLS LIBRARY",
                ],
                rows=[
                    [
                        _node.get("state"),
                        _node.get("node_type"),
                        _node.get("instance_id"),
                        _node.get("crypto_policy"),
                        _node.get("ssh_pq_kex"),
                        _node.get("openssl"),
                    ]
                    for _node in _node_rows
                ],
            )
        )
        _lines.append("")

    if not skip_resources:
        _at_rest = len(
            [_r for _r in _resource_rows if _r.get("category") == "at-rest"]
        )
        _in_transit = len(_resource_rows) - _at_rest
        _lines.append(
            f"Resources: {_at_rest} at rest, {_in_transit} in transit "
            "(edhctl crypto resources)"
        )
        if _result.get("resource_audit_note"):
            _lines.append(f"  {_result.get('resource_audit_note')}")
        _lines.append("")

    if _result.get("catalog_note"):
        _lines.append(_result.get("catalog_note"))
        _lines.append("")

    print_output(message="\n".join(_lines), output=output)
    if bool(exit_code) and _has_findings:
        click.get_current_context().exit(1)
    return _result
