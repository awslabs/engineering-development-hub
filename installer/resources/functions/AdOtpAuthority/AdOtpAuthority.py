# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
AdOtpAuthority -- SQS-driven AD OTP pre-create authority.

Proven end-to-end in a VPC Lambda (pure-python msldap sealed bind; pre-create
+ unicodePwd over the sealed channel), and rate-tested at parity with the DC
ceiling (~88/s).

Library choice -- msldap + minikerberos (pure-Python Kerberos + LDAP sign+seal):
their only compiled dependency (pycryptodome / cryptography) ships manylinux
abi3 wheels, so the Lambda layer builds with a plain
`pip install --platform manylinux_x86_64 --only-binary=:all:` -- no system-lib
harvest, no Docker, no build host, no committed binary blob, no out-of-band
ARN. This keeps the customer install out-of-box and CloudShell-friendly,
identical to the existing cryptography_layer pattern. msldap implements
RFC 4752 GSSAPI confidentiality (sign+seal) in pure Python, which AD requires
to accept a unicodePwd write over LDAP/389 (Managed AD Standard has no LDAPS).

Per SQS record (a node requesting to join):
  1. Extract the AWS-attested SenderId (= <role-id>:<instance-id>); trust it,
     ignore any instance_id in the body (anti-forgery -- same primitive as
     DcvEventRelay). The SenderId IS the node's aws:userid, so it is also the
     DDB partition key the node's LeadingKeys read policy pins to.
  2. Compute the authoritative name EDH-<sha1(cluster-region-instance)[-10:]>,
     byte-identical to ADComputerCleaner / the bootstrap derivations (D2).
  3. Kerberos GSSAPI SASL sign+seal bind (encrypt=1) over LDAP/389 -- no LDAPS
     (Managed AD Standard). TGT acquired from the directory service secret
     (kerberos-password), no kinit binary. D3.
  4. Idempotently pre-create / reset the computer object in the per-node-type
     OU, set the machine password to a fresh OTP + dNSHostName + SPNs over the
     sealed channel (authority owns identity -- D9; Managed AD blocks the
     joining machine from self-setting these).
  5. Write {status, hostname, otp, domain_controller, ou, ttl} to the DDB
     response table under PK = attested SenderId (short TTL -- D8b).
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import logging
import os
import secrets
import ssl
import string
import time
import urllib.parse
import urllib.request

import boto3
import dns.resolver

from msldap.commons.factory import LDAPConnectionFactory

logger = logging.getLogger()
logger.setLevel(logging.INFO)

CLUSTER_ID = os.environ["EDH_CLUSTER_ID"]
REGION = os.environ["EDH_REGION"]

# Must match the cloudwatch:namespace condition on the EmitMetrics statement in
# helpers/ad_otp_authority.py, or every publish is denied.
METRIC_NAMESPACE = "EDH/AdOtpAuthority"
_cw_client = None
_pending_metrics: list[dict] = []


def _metric(name: str, value: float, unit: str = "Count", **dimensions) -> None:
    """Buffer a datum twice: cluster-scoped, then cluster-scoped plus detail.

    CloudWatch keys a metric on its exact dimension set, so a datum carrying
    Stage or Method is invisible to an alarm or a total that names no further
    dimensions. The first copy is what alarms read; the second is the
    drill-down.

    Both carry ClusterId. The namespace is shared by every cluster in the
    account, so a datum without it is one every cluster's alarm evaluates --
    one cluster's failed mint would page the operators of all of them.
    """
    _datum = {"MetricName": name, "Value": float(value), "Unit": unit}
    _cluster_dim = [{"Name": "ClusterId", "Value": CLUSTER_ID}]
    _pending_metrics.append({**_datum, "Dimensions": list(_cluster_dim)})
    if dimensions:
        _pending_metrics.append(
            {
                **_datum,
                "Dimensions": _cluster_dim
                + [
                    {"Name": k, "Value": str(v)} for k, v in sorted(dimensions.items())
                ],
            }
        )


def _flush_metrics() -> None:
    """One publish per invocation. Never let it mask the work it measured.

    An invocation that dies before this runs emits nothing; Lambda's own Errors
    metric is what covers that case.
    """
    global _cw_client
    if not _pending_metrics:
        return
    _datums = list(_pending_metrics)
    _pending_metrics.clear()
    try:
        if _cw_client is None:
            _cw_client = boto3.client("cloudwatch", region_name=REGION)
        _cw_client.put_metric_data(Namespace=METRIC_NAMESPACE, MetricData=_datums)
    except Exception:  # noqa: BLE001
        logger.warning("metric publish failed", exc_info=True)
DOMAIN = os.environ["EDH_AD_DOMAIN"]
REALM = os.environ.get("EDH_AD_REALM") or DOMAIN.upper()
NETBIOS = os.environ.get("EDH_AD_NETBIOS") or REALM.split(".")[0]
BASE_DN = os.environ.get("EDH_AD_BASE_DN") or "DC=" + ",DC=".join(DOMAIN.split("."))
CLUSTER_OU = os.environ["EDH_AD_CLUSTER_OU"]  # e.g. EDH-VDISPLIT1
SECRET_ARN = os.environ["EDH_AD_SVC_SECRET_ARN"]
OTP_TABLE = os.environ["EDH_OTP_TABLE"]
OTP_TTL = int(os.environ.get("EDH_OTP_TTL_SECONDS", "900"))

# Mint ledger: one credential per instance launch, plus a window anchored on
# that first mint for the node's own retries.
MINT_LEDGER_PREFIX = "MINT#"
MINT_WINDOW = int(os.environ.get("EDH_OTP_MINT_WINDOW_SECONDS", "900"))
MINT_LEDGER_TTL = int(os.environ.get("EDH_OTP_MINT_LEDGER_TTL_SECONDS", "31536000"))

# Runtime overrides for OTP_TTL and MINT_WINDOW, read from SSM under this prefix.
TIMING_PARAM_PREFIX = os.environ.get("EDH_OTP_TIMING_PARAM_PREFIX")
TIMING_KEYS = ("otp_ttl_seconds", "mint_window_seconds")
TIMING_MIN_SECONDS = 300
TIMING_MAX_SECONDS = 3600
TIMING_CACHE_SECONDS = 60
_timing_cache = {"read_at": None, "values": {}}

# Body marker a node sends once its join is verified.
JOIN_COMPLETE_EVENT = "join_complete"

# Windows ODJ path (design doc 10.6/10.7): the web tier (Samba `net offlinejoin`)
# mints the provisioning blob; the authority calls it over the internal LB and
# owns only the name/OU decision. Absent on OTP-only (Linux) deployments.
WEB_API_ENDPOINT = os.environ.get("EDH_WEB_API_ENDPOINT")  # LB DNS host[:port]
WEB_API_TOKEN_SECRET_ARN = os.environ.get("EDH_WEB_API_TOKEN_SECRET_ARN")
# The installer derives this from the function's own timeout and passes it in.
# The fallback keeps headroom for a hand-deployed function with no such value:
# a call that runs the whole invocation is killed before the per-record except
# can emit Failed/Stage=odj_blob or return batchItemFailures.
WEB_API_TIMEOUT = int(os.environ.get("EDH_WEB_API_TIMEOUT_SECONDS", "45"))
# No certificate on the load balancer names its own DNS name, so the listener's
# current certificate is read from the control plane and pinned for the call.
WEB_API_LB_ARN = os.environ.get("EDH_WEB_API_LB_ARN")
WEB_API_CERT_TTL = int(os.environ.get("EDH_WEB_API_CERT_TTL_SECONDS", "300"))
WEB_API_DEFAULT_PORT = 443
_web_api_cert_cache: dict = {"pem": None, "fetched_at": 0.0}

# WORKSTATION_TRUST_ACCOUNT (enabled workstation trust computer account).
UF_WORKSTATION_TRUST = 4096

# Default placement when no computer_ou is configured. Provisioned at install
# time and auto-created on demand, unlike a configured OU.
DEFAULT_OU = f"OU=Computers,OU={CLUSTER_OU},{BASE_DN}"

# Node classes the controller can place, keyed by the unique id of the instance
# role each class assumes. SQS stamps that role id into SenderId from the
# caller's SigV4 signature, so the class is attested rather than claimed, and
# the installer writes this map from the same stack that creates the roles.
#
# Carried as a list of {"role_id", "node_class"} objects rather than an object
# keyed by role id: the ids are CloudFormation tokens at synth time, and a token
# in a key position does not survive to_json_string.
NODE_ROLE_CLASSES = {
    str(_entry.get("role_id")): str(_entry.get("node_class"))
    for _entry in json.loads(os.environ.get("EDH_NODE_ROLE_CLASSES") or "[]")
    if _entry.get("role_id") and _entry.get("node_class")
}

_sm = boto3.client("secretsmanager", region_name=REGION)
_ddb = boto3.client("dynamodb", region_name=REGION)
_ec2 = boto3.client("ec2", region_name=REGION)
_ssm = boto3.client("ssm", region_name=REGION)
_elbv2 = boto3.client("elbv2", region_name=REGION)
_acm = boto3.client("acm", region_name=REGION)


def _timing_values() -> dict:
    """In-range timing overrides from SSM, cached; the last good read on failure."""
    if not TIMING_PARAM_PREFIX:
        return {}
    _read_at = _timing_cache["read_at"]
    if _read_at is not None and time.monotonic() - _read_at < TIMING_CACHE_SECONDS:
        return _timing_cache["values"]
    try:
        _params = _ssm.get_parameters(
            Names=[f"{TIMING_PARAM_PREFIX}/{_key}" for _key in TIMING_KEYS]
        ).get("Parameters", [])
    except Exception:  # noqa: BLE001
        logger.warning("OTP timing read failed; keeping previous values", exc_info=True)
        return _timing_cache["values"]
    _values = {}
    for _param in _params:
        _key = _param["Name"].rsplit("/", 1)[-1]
        try:
            _value = int(_param["Value"])
        except (TypeError, ValueError):
            logger.warning("%s is not an integer; using the default", _param["Name"])
            continue
        if TIMING_MIN_SECONDS <= _value <= TIMING_MAX_SECONDS:
            _values[_key] = _value
        else:
            logger.warning(
                "%s=%s is outside %s-%s; using the default",
                _param["Name"],
                _value,
                TIMING_MIN_SECONDS,
                TIMING_MAX_SECONDS,
            )
    _timing_cache["read_at"] = time.monotonic()
    _timing_cache["values"] = _values
    return _values


def _otp_ttl() -> int:
    return _timing_values().get("otp_ttl_seconds", OTP_TTL)


def _mint_window() -> int:
    return _timing_values().get("mint_window_seconds", MINT_WINDOW)


def _instance_launch_epoch(instance_id: str) -> int:
    """When EC2 says this instance last started. A stop/start moves it, a
    reboot does not, and no caller on the node can influence it."""
    _resp = _ec2.describe_instances(InstanceIds=[instance_id])
    for _reservation in _resp.get("Reservations", []):
        for _inst in _reservation.get("Instances", []):
            _launch = _inst.get("LaunchTime")
            if _launch is not None:
                return int(_launch.timestamp())
    raise RuntimeError(f"EC2 reports no launch time for {instance_id}")


_LEDGER_NAMES = {
    "#launch": "launch_time",
    "#first": "first_minted_at",
    "#until": "remint_until",
    "#minted": "minted_at",
    "#ttl": "ttl",
    "#count": "mint_count",
    "#closed": "closed_at",
    "#pwd": "pwd_last_set",
}

CLAIM_REFUSED = ""
CLAIM_FIRST = "first"
CLAIM_REMINT = "remint"


def _ledger_key(instance_id: str) -> dict:
    return {"caller_id": {"S": f"{MINT_LEDGER_PREFIX}{instance_id}"}}


def _ledger_names(*keys: str) -> dict:
    # DynamoDB rejects any ExpressionAttributeNames entry the expressions do not
    # use, so each call names only its own.
    return {_key: _LEDGER_NAMES[_key] for _key in keys}


def _claim_mint(instance_id: str) -> str:
    """Reserve a mint for this instance's current launch.

    Returns CLAIM_FIRST for the first request of a launch, CLAIM_REMINT for one
    served inside the window that first mint anchored, and CLAIM_REFUSED for
    anything else. The first request of a launch always wins; a later one is
    served only inside that window and only while the node has not reported a
    verified join. Every process on a node holds the instance role, so a request
    attests the node, not its bootstrap, and a mint resets the machine account
    password of a joined node.
    """
    launch = _instance_launch_epoch(instance_id)
    now = int(time.time())
    try:
        _ddb.update_item(
            TableName=OTP_TABLE,
            Key=_ledger_key(instance_id),
            UpdateExpression=(
                "SET #launch = :launch, #first = :now, #until = :until, "
                "#minted = :now, #count = :one, #ttl = :ttl "
                "REMOVE #closed, #pwd"
            ),
            ConditionExpression=(
                "attribute_not_exists(#launch) OR #launch < :launch"
            ),
            ExpressionAttributeNames=_ledger_names(
                "#launch",
                "#first",
                "#until",
                "#minted",
                "#count",
                "#ttl",
                "#closed",
                "#pwd",
            ),
            ExpressionAttributeValues={
                ":launch": {"N": str(launch)},
                ":until": {"N": str(now + _mint_window())},
                ":now": {"N": str(now)},
                ":ttl": {"N": str(now + MINT_LEDGER_TTL)},
                ":one": {"N": "1"},
            },
        )
        return CLAIM_FIRST
    except _ddb.exceptions.ConditionalCheckFailedException:
        pass
    try:
        _ddb.update_item(
            TableName=OTP_TABLE,
            Key=_ledger_key(instance_id),
            UpdateExpression="SET #minted = :now, #ttl = :ttl ADD #count :one",
            ConditionExpression=(
                "#launch = :launch AND attribute_not_exists(#closed) "
                "AND #until >= :now"
            ),
            ExpressionAttributeNames=_ledger_names(
                "#launch", "#until", "#minted", "#count", "#ttl", "#closed"
            ),
            ExpressionAttributeValues={
                ":launch": {"N": str(launch)},
                ":now": {"N": str(now)},
                ":ttl": {"N": str(now + MINT_LEDGER_TTL)},
                ":one": {"N": "1"},
            },
        )
        return CLAIM_REMINT
    except _ddb.exceptions.ConditionalCheckFailedException:
        return CLAIM_REFUSED


def _record_pwd_last_set(instance_id: str, pwd_last_set: int) -> None:
    """Store the pwdLastSet AD holds for this instance's current credential."""
    _ddb.update_item(
        TableName=OTP_TABLE,
        Key=_ledger_key(instance_id),
        UpdateExpression="SET #pwd = :pwd",
        ConditionExpression="attribute_exists(#launch)",
        ExpressionAttributeNames=_ledger_names("#launch", "#pwd"),
        ExpressionAttributeValues={":pwd": {"N": str(pwd_last_set)}},
    )


def _match_pwd_last_set(instance_id: str, pwd_last_set: int) -> bool:
    """Whether AD still holds the credential this instance's ledger recorded.

    A join changes the computer password, so a pwdLastSet past the recorded one
    means the node consumed its credential and a re-mint would reset the machine
    account of a joined node. DynamoDB evaluates the comparison, so a concurrent
    mint cannot slip between the read and the decision. A ledger with no
    recorded value, or a row that has since expired, answers for itself.
    """
    try:
        _ddb.update_item(
            TableName=OTP_TABLE,
            Key=_ledger_key(instance_id),
            UpdateExpression="SET #pwd = :pwd",
            ConditionExpression=(
                "attribute_exists(#launch) AND "
                "(attribute_not_exists(#pwd) OR #pwd = :pwd)"
            ),
            ExpressionAttributeNames=_ledger_names("#launch", "#pwd"),
            ExpressionAttributeValues={":pwd": {"N": str(pwd_last_set)}},
        )
        return True
    except _ddb.exceptions.ConditionalCheckFailedException:
        return False


def _close_mint(instance_id: str) -> bool:
    """Close this instance's ledger: it reported a verified join.

    Only ever closes. It arms nothing, extends no window and counts no mint, so
    a node that has joined gets no further credential until a newer launch or an
    operator clears the row. A ledger already pinned to a newer launch is left
    alone.
    """
    launch = _instance_launch_epoch(instance_id)
    now = int(time.time())
    try:
        _ddb.update_item(
            TableName=OTP_TABLE,
            Key=_ledger_key(instance_id),
            UpdateExpression="SET #closed = :now, #launch = :launch, #ttl = :ttl",
            ConditionExpression=(
                "attribute_not_exists(#launch) OR #launch <= :launch"
            ),
            ExpressionAttributeNames=_ledger_names("#closed", "#launch", "#ttl"),
            ExpressionAttributeValues={
                ":launch": {"N": str(launch)},
                ":now": {"N": str(now)},
                ":ttl": {"N": str(now + MINT_LEDGER_TTL)},
            },
        )
        return True
    except _ddb.exceptions.ConditionalCheckFailedException:
        return False


def _delete_response(caller_id: str) -> None:
    """Drop the node's response row once it no longer needs the credential."""
    _ddb.delete_item(
        TableName=OTP_TABLE, Key={"caller_id": {"S": caller_id}}
    )


def _node_class(role_id: str) -> str:
    """The attested node class for a caller, or "" when the role is unknown.

    An unmapped role is refused rather than defaulted: placement depends on the
    class, and guessing it would place a computer object under policy meant for
    a different kind of node.
    """
    return NODE_ROLE_CLASSES.get(role_id, "")


def _edh_hostname(instance_id: str) -> str:
    """Byte-identical to ADComputerCleaner / bootstrap derivations (D2)."""
    payload = f"{CLUSTER_ID}-{REGION}-{instance_id}\n"
    return f"EDH-{hashlib.sha1(payload.encode()).hexdigest()[-10:].upper()}"


def _pick_dc() -> tuple[str, str]:
    """Discover a DC via _ldap._tcp SRV -> FQDN (for the ldap/ SPN), then
    A -> IP (asyauth requires an explicit KDC address). VPC resolves the AD
    zone via the EDH Route53 Resolver rule."""
    ans = dns.resolver.resolve(f"_ldap._tcp.{DOMAIN}", "SRV")
    targets = sorted(ans, key=lambda r: (r.priority, -r.weight))
    fqdn = str(targets[0].target).rstrip(".")
    ip = str(dns.resolver.resolve(fqdn, "A")[0])
    return fqdn, ip


def _svc_creds() -> tuple[str, str]:
    d = json.loads(_sm.get_secret_value(SecretId=SECRET_ARN)["SecretString"])
    return (d["username"].split("@")[0], d["password"])


def _gen_otp() -> str:
    aln = string.ascii_letters + string.digits
    return "".join(secrets.choice(aln) for _ in range(24))


def _msldap_url(dc_fqdn: str, dc_ip: str, user: str, pw: str) -> str:
    """host=FQDN (ldap/ SPN target) + dc=IP (KDC addr) + encrypt=1 (GSSAPI
    sign+seal). AD requires the sealed channel to accept unicodePwd.

    user and pw are percent-encoded. A service-account password holding / ? or
    # ends the netloc at urlparse time and the credential comes back truncated.
    asyauth unquotes each URL component before it reads username and password
    off the netloc, so an encoded value arrives intact.
    """
    _user = urllib.parse.quote(user, safe="")
    _pw = urllib.parse.quote(pw, safe="")
    return (
        f"ldap+kerberos-password://{NETBIOS}\\{_user}:{_pw}@{dc_fqdn}"
        f"/?encrypt=1&dc={dc_ip}"
    )


async def _connect_client() -> tuple:
    """Sealed bind to a discovered DC, as (client, dc_fqdn)."""
    user, pw = _svc_creds()
    dc_fqdn, dc_ip = _pick_dc()
    client = LDAPConnectionFactory.from_url(
        _msldap_url(dc_fqdn, dc_ip, user, pw)
    ).get_client()
    _, err = await client.connect()
    if err is not None:
        # msldap returns the exception as a value, so str() alone loses its
        # type, its traceback and the endpoint.
        raise RuntimeError(
            f"connect to {dc_fqdn} ({dc_ip}) as {NETBIOS}\\{user}: "
            f"{type(err).__name__}: {err}"
        ) from err
    return client, dc_fqdn


_WIN_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def _escape_filter(value: str) -> str:
    """RFC 4515 escaping for an assertion value."""
    for _char, _escaped in (
        ("\\", "\\5c"),
        ("*", "\\2a"),
        ("(", "\\28"),
        (")", "\\29"),
        ("\0", "\\00"),
    ):
        value = value.replace(_char, _escaped)
    return value


def _filetime(value) -> int:
    """pwdLastSet as its raw FILETIME integer.

    msldap decodes the attribute to a datetime, so the integer is rebuilt from
    the Windows epoch and every comparison is made on integers.
    """
    if isinstance(value, (list, tuple)):
        value = value[0]
    if isinstance(value, datetime.datetime):
        _delta = value - _WIN_EPOCH
        return (
            (_delta.days * 86400 + _delta.seconds) * 10000000
            + _delta.microseconds * 10
        )
    if isinstance(value, (bytes, bytearray)):
        return int(value.decode())
    return int(value)


def _is_already_exists(err) -> bool:
    s = str(err).lower()
    return "entryalreadyexists" in s or "already_exists" in s


def _is_no_such_object(err) -> bool:
    # LDAP result 32 (noSuchObject): the parent OU does not exist yet.
    return "nosuchobject" in str(err).lower()


async def _ensure_ou(client, ou_dn: str) -> None:
    """Idempotently create the target OU. Delegated admin can create OUs under
    the cluster OU. No-op if it exists."""
    ou_name = ou_dn.split(",", 1)[0].split("=", 1)[1]
    _, err = await client.add(
        ou_dn,
        {"objectClass": ["top", "organizationalUnit"], "ou": ou_name},
    )
    if err is not None and not _is_already_exists(err):
        raise RuntimeError(f"ensure OU {ou_dn}: {err}")


async def _precreate_and_mint(
    client, name: str, otp: str, ou: str, may_create: bool = True
) -> str:
    dn = f"CN={name},{ou}"
    dns_host = f"{name.lower()}.{DOMAIN}"
    add_attrs = {
        "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
        "sAMAccountName": f"{name}$",
        "userAccountControl": UF_WORKSTATION_TRUST,
        "dNSHostName": dns_host,
        "servicePrincipalName": [f"HOST/{name}", f"HOST/{dns_host}"],
    }
    _, err = await client.add(dn, add_attrs)
    if err is not None and _is_no_such_object(err):
        if not may_create:
            # A configured OU is the operator's, named because they delegated
            # create-computer rights on it. Creating it here would both exceed
            # that intent and hide a typo in the config.
            raise RuntimeError(
                f"configured OU {ou} does not exist; not creating it (add {dn}: {err})"
            )
        logger.info("creating missing OU %s, then retrying %s", ou, name)
        await _ensure_ou(client, ou)
        _, err = await client.add(dn, add_attrs)
    if err is not None and not _is_already_exists(err):
        raise RuntimeError(f"add {dn}: {err}")
    if err is not None:
        # Idempotent reset (D8a): same object, fresh password below.
        logger.info("computer %s exists, resetting password", name)
    # unicodePwd -> msldap single_utf16le encodes the quoted str itself
    # (value is a plain str, NOT list-wrapped or pre-encoded bytes).
    _, err = await client.modify(dn, {"unicodePwd": [("replace", '"' + otp + '"')]})
    if err is not None:
        raise RuntimeError(f"unicodePwd {dn}: {err}")
    return ou


async def _pwd_last_set(client, name: str) -> int | None:
    """This node's computer object pwdLastSet, or None when AD holds no such
    object. Searched by sAMAccountName: a re-mint has to find the account
    wherever it was placed, before any OU is decided."""
    _query = f"(sAMAccountName={_escape_filter(value=name + '$')})"
    async for _entry, _err in client.pagedsearch(
        query=_query, attributes=["pwdLastSet"]
    ):
        if _err is not None:
            raise RuntimeError(
                f"read pwdLastSet for {name}: {type(_err).__name__}: {_err}"
            )
        _value = (_entry.get("attributes") or {}).get("pwdLastSet")
        if _value is None:
            raise RuntimeError(f"computer {name} reports no pwdLastSet")
        return _filetime(value=_value)
    return None


async def _remember_pwd_last_set(
    client, dc_fqdn, instance_id: str, name: str
) -> tuple:
    """Record what AD holds now, so a re-mint can tell a consumed credential
    from an unused one. Returns (client, dc_fqdn), binding one for a caller that
    has none. Never fails the mint it follows: the credential is already issued,
    and an unrecorded value only leaves the next re-mint unguarded.
    """
    try:
        if client is None:
            client, dc_fqdn = await _connect_client()
        _current = await _pwd_last_set(client=client, name=name)
        if _current is None:
            raise RuntimeError(f"computer {name} is absent right after its mint")
        _record_pwd_last_set(instance_id=instance_id, pwd_last_set=_current)
    except Exception:  # noqa: BLE001
        logger.warning(
            "recording pwdLastSet for %s failed; its next re-mint is unguarded",
            instance_id,
            exc_info=True,
        )
    return client, dc_fqdn


def _write_response(caller_id: str, name: str, otp: str, dc_fqdn: str, ou: str) -> None:
    now = int(time.time())
    _ddb.put_item(
        TableName=OTP_TABLE,
        Item={
            "caller_id": {"S": caller_id},
            "status": {"S": "ready"},
            "hostname": {"S": name},
            "otp": {"S": otp},
            "domain_controller": {"S": dc_fqdn},
            "ou": {"S": ou},
            "created": {"N": str(now)},
            "ttl": {"N": str(now + _otp_ttl())},
        },
    )


def _web_api_token() -> str:
    """Token for the dedicated web-tier ApiKeys principal (design 10.7)."""
    d = json.loads(_sm.get_secret_value(SecretId=WEB_API_TOKEN_SECRET_ARN)["SecretString"])
    return d.get("token") or d.get("password") or d.get("api_key")


def _web_api_listener_certificate_arn() -> str:
    """The certificate the load balancer's HTTPS listener serves right now."""
    _port = WEB_API_DEFAULT_PORT
    if WEB_API_ENDPOINT and ":" in WEB_API_ENDPOINT:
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


def _web_post(path: str, fields: dict) -> dict:
    """POST to a machine-facing web-tier route and return its message payload.

    The web tier is the cluster's management plane: it owns placement policy and
    the ODJ mint, so both of those live behind this call rather than in the
    function.
    """
    if not WEB_API_ENDPOINT or not WEB_API_TOKEN_SECRET_ARN:
        raise RuntimeError(
            f"{path} requested but EDH_WEB_API_ENDPOINT / "
            "EDH_WEB_API_TOKEN_SECRET_ARN unset"
        )
    token = _web_api_token()
    url = f"https://{WEB_API_ENDPOINT}{path}"
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "X-EDH-TOKEN": token,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    ctx = _web_api_context()
    with urllib.request.urlopen(req, timeout=WEB_API_TIMEOUT, context=ctx) as resp:
        payload = json.loads(resp.read().decode())
    if not payload.get("success"):
        raise RuntimeError(f"web tier {path} failed: {payload}")
    return payload.get("message") or {}


def _request_computer_ou(instance_id: str, node_class: str) -> str:
    """Where this node's computer object goes, decided by the controller.

    The function cannot decide it: an OU carries GPO, delegation and access, and
    the config splits that matter (hpc/alwayson versus hpc/ephemeral,
    vdi/windows versus vdi/linux) sit below the role boundary SenderId attests.
    The controller resolves them from its own records. An empty answer means no
    OU is configured for this node, which is DEFAULT_OU here.
    """
    message = _web_post(
        "/api/ad/computer_ou",
        {"instance_id": instance_id, "node_class": node_class},
    )
    return (message.get("ou") or "").strip()


def _request_odj_blob(name: str, instance_id: str, node_class: str) -> tuple[str, str]:
    """Mint an ODJ blob via the web tier over the internal LB.

    Returns (blob, ou): the djoin savefile base64 *text*, which the Windows node
    re-encodes to UTF-16LE+BOM before `djoin /requestODJ` (reply-encoding
    decision, 10.9), and the OU the web tier placed the account in. Placement is
    the web tier's decision on this path too, so no OU is sent.
    """
    message = _web_post(
        "/api/ad/offline_join",
        {
            "machine_name": name,
            "instance_id": instance_id,
            "node_class": node_class,
        },
    )
    blob = message.get("blob")
    if not blob:
        raise RuntimeError(f"web tier ODJ reply missing blob: {message}")
    return blob, (message.get("ou") or "").strip()


def _write_odj_response(caller_id: str, name: str, blob: str, ou: str) -> None:
    now = int(time.time())
    _ddb.put_item(
        TableName=OTP_TABLE,
        Item={
            "caller_id": {"S": caller_id},
            "status": {"S": "ready"},
            "hostname": {"S": name},
            "join_method": {"S": "odj"},
            "odj_blob": {"S": blob},
            "ou": {"S": ou},
            "created": {"N": str(now)},
            "ttl": {"N": str(now + _otp_ttl())},
        },
    )


def _attested_instance(record: dict) -> tuple[str, str, str]:
    """(caller_id, instance_id, role_id) from what SQS signed for.

    SenderId is "<RoleId>:<RoleSessionName>", stamped by SQS from the caller's
    SigV4 signature. The session name of an instance-role session is the
    instance id, and the role id identifies the node class, so both halves are
    attested -- neither is readable from the message body.
    """
    sender = record.get("attributes", {}).get("SenderId", "")
    role_id, _, inst = sender.partition(":")
    if not inst.startswith("i-"):
        raise ValueError(f"SenderId session-name is not an instance id: {sender!r}")
    return sender, inst, role_id


async def _handle(event) -> dict:
    failures = []
    # Bound on first use inside a per-record try, never at batch start: a
    # Secrets Manager throttle or a failed SRV lookup must fail one record with
    # a Failed datum, not the whole batch as a Lambda error the alarm cannot see.
    client = None
    dc_fqdn = None
    for rec in event.get("Records", []):
        mid = rec.get("messageId")
        started = time.monotonic()
        method = "unknown"
        stage = "attest"
        try:
            caller_id, instance_id, role_id = _attested_instance(rec)
            name = _edh_hostname(instance_id)
            # The node class comes from the role SQS signed for, never from the
            # body. An unmapped role is refused: placement depends on the class,
            # and the credential this mints is a domain-join primitive.
            node_class = _node_class(role_id)
            if not node_class:
                raise RuntimeError(
                    f"no node class is mapped to role {role_id!r}; refusing to mint"
                )
            # Non-security hint from the body: which join mechanism the node
            # will use, or that its join is done. The name is still derived from
            # the attested SenderId, so a forged value only yields an unusable
            # credential for that node.
            try:
                body = json.loads(rec.get("body") or "{}")
            except (TypeError, ValueError):
                body = {}
            if str(body.get("event") or "").lower() == JOIN_COMPLETE_EVENT:
                method = "join_complete"
                stage = "close"
                _closed = _close_mint(instance_id)
                stage = "ddb"
                _delete_response(caller_id)
                _metric("Closed", 1)
                logger.info(
                    "instance %s reported a verified join; ledger closed=%s",
                    instance_id,
                    _closed,
                )
                continue
            stage = "claim"
            claim = _claim_mint(instance_id)
            if not claim:
                # No response row: a repeat shares the node's caller_id and
                # would overwrite the row the bootstrap is polling for.
                _metric("Refused", 1, Reason="already_minted")
                logger.warning(
                    "instance %s already minted for this launch; refusing %s",
                    instance_id,
                    mid,
                )
                continue
            if claim == CLAIM_REMINT:
                # Before any reset, and on both paths: a read failure here
                # refuses rather than mints.
                stage = "pwd_check"
                if client is None:
                    stage = "connect"
                    client, dc_fqdn = await _connect_client()
                    stage = "pwd_check"
                _current_pwd = await _pwd_last_set(client=client, name=name)
                if _current_pwd is not None and not _match_pwd_last_set(
                    instance_id=instance_id, pwd_last_set=_current_pwd
                ):
                    _close_mint(instance_id)
                    _metric("Refused", 1, Reason="consumed")
                    logger.warning(
                        "instance %s has already used its credential; refusing %s",
                        instance_id,
                        mid,
                    )
                    continue
            if str(body.get("join_method") or "").lower() == "odj":
                # Windows: the web tier's `net offlinejoin` creates the account
                # and mints the blob, and decides placement while it is there.
                method = "odj"
                stage = "odj_blob"
                blob, ou = _request_odj_blob(
                    name=name, instance_id=instance_id, node_class=node_class
                )
                stage = "ddb"
                _write_odj_response(caller_id, name, blob, ou)
                client, dc_fqdn = await _remember_pwd_last_set(
                    client=client,
                    dc_fqdn=dc_fqdn,
                    instance_id=instance_id,
                    name=name,
                )
                _metric("Minted", 1, Method=method)
                _metric(
                    "MintLatency",
                    (time.monotonic() - started) * 1000,
                    "Milliseconds",
                    Method=method,
                )
                logger.info("minted ODJ blob for %s as %s in %s", instance_id, name, ou)
                continue
            method = "otp"
            # Placement first: the controller decides it, and a failure here must
            # not leave a half-made object in the wrong OU.
            stage = "ou"
            _configured_ou = _request_computer_ou(
                instance_id=instance_id, node_class=node_class
            )
            # A configured OU is never auto-created: the operator named an
            # existing OU they delegated create-computer rights on, and an absent
            # one is a configuration error rather than something to paper over.
            ou = _configured_ou or DEFAULT_OU
            may_create = not _configured_ou
            stage = "ldap"
            otp = _gen_otp()
            if client is None:
                stage = "connect"
                client, dc_fqdn = await _connect_client()
                stage = "ldap"
            ou = await _precreate_and_mint(client, name, otp, ou, may_create)
            client, dc_fqdn = await _remember_pwd_last_set(
                client=client, dc_fqdn=dc_fqdn, instance_id=instance_id, name=name
            )
            stage = "ddb"
            _write_response(caller_id, name, otp, dc_fqdn, ou)
            _metric("Minted", 1, Method=method)
            _metric(
                "MintLatency",
                (time.monotonic() - started) * 1000,
                "Milliseconds",
                Method=method,
            )
            logger.info("minted OTP for %s as %s in %s", instance_id, name, ou)
        except Exception as exc:  # noqa: BLE001 -- one bad record must not fail the batch
            _metric("Failed", 1, Stage=stage)
            logger.exception("OTP request failed for message %s: %s", mid, exc)
            # A transport fault leaves the shared client unusable, and the
            # reconnect guard below only fires on None, so every later OTP
            # record in this batch would reuse the broken connection.
            if client is not None:
                try:
                    await client.disconnect()
                except Exception:  # noqa: BLE001
                    pass
                client = None
            if mid:
                failures.append({"itemIdentifier": mid})
    if client is not None:
        try:
            await client.disconnect()
        except Exception:  # noqa: BLE001
            pass
    return {"batchItemFailures": failures}


def handler(event, _ctx):
    try:
        return asyncio.run(_handle(event))
    finally:
        _flush_metrics()
