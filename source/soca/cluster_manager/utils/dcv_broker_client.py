# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
DCV Session Manager Broker REST client.

Used by SOCA controller in DCV high-scale mode to register session+auth-token
mappings with the broker, so that the DCV server can validate connection
tokens against the broker (per
https://docs.aws.amazon.com/dcv/latest/sm-admin/configure-dcv-server.html ).

The flow is:
  1. SOCA launches a VDI via CFN; bootstrap renders DCV with create-session=false
     (no auto-created console session -- see dcv_server.sh.j2 + dcv_session_setup.ps.j2)
  2. SM Agent on the VDI registers with the broker; broker now sees the
     server in describeServers
  3. SOCA controller (via session_state_watcher) calls broker.create_session()
     with Name=<SOCA-UUID>, Owner=<user>, Type=<CONSOLE|VIRTUAL>, and
     Requirements targeting the specific EC2 instance
  4. Broker tells the agent "create this session"; agent runs `dcv create-session`
  5. Broker returns Session record including AuthenticationToken
  6. SOCA stores the broker-issued token in VirtualDesktopSessions.authentication_token
  7. /virtual_desktops uses this token in the connection_string
  8. User connects, DCV server validates via broker, broker confirms

The broker has enable-authorization=false (no inbound auth on its API surface)
and runs in private subnets reachable only from the controller and gateway, so
no bearer token or signing is required for these calls. TLS verification is
disabled because the broker presents a self-signed cert.
"""

import json
import logging
import os
import time
from typing import Optional

import urllib3

from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Self-signed broker cert; same posture as the screenshot poller Lambda.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_HTTP = urllib3.PoolManager(cert_reqs="CERT_NONE")
_HEADERS = {"Content-Type": "application/json"}

# Operational metrics for broker API health. Emitted best-effort from every
# call so a degrading broker (5xx / timeouts / latency creep) surfaces a
# CloudWatch signal + admin-page panel instead of only a WebUI log line.
_METRIC_NAMESPACE = "EDH/DCVBroker"

# Broker session states in which a record is on its way out and cannot be
# connected to.
TERMINAL_SESSION_STATES = frozenset({"DELETING", "DELETED"})


def _as_text(*, value) -> str:
    """A value from a broker body as text, empty when it cannot be cast."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.get("success") is not True:
        logger.warning("Unable to read a broker value as text: %s", value)
        return ""
    return _cast.get("message")


def broker_session_login(*, value) -> str:
    """A broker Owner value as a comparable login name, without a domain prefix."""
    return _as_text(value=value or "").strip().rsplit("\\", 1)[-1].casefold()


def broker_session_owner_matches(*, session: dict, owner: str) -> bool:
    """True when a broker session record belongs to `owner`. An empty owner on
    either side matches nothing."""
    _expected = broker_session_login(value=owner)
    if not _expected:
        return False
    return broker_session_login(value=(session or {}).get("Owner")) == _expected


def broker_session_instance_id(*, session: dict) -> str:
    """The EC2 instance id the broker reports for a session's DCV server. Read
    from both shapes the broker uses: Server.Host.Aws and Server.Aws."""
    _server = (session or {}).get("Server") or {}
    for _block in ((_server.get("Host") or {}).get("Aws"), _server.get("Aws")):
        _instance_id = (_block or {}).get("EC2InstanceId")
        if _instance_id:
            return _as_text(value=_instance_id)
    return ""


def broker_session_on_server(
    *, session: dict, server_id=None, instance_id=None
) -> bool:
    """True when a broker session record sits on one named DCV server. A record
    whose server cannot be read matches nothing."""
    _record_server_id = _as_text(
        value=((session or {}).get("Server") or {}).get("Id") or ""
    )
    if server_id and _record_server_id == _as_text(value=server_id):
        return True
    _record_instance_id = broker_session_instance_id(session=session)
    if instance_id and _record_instance_id == _as_text(value=instance_id):
        return True
    return False


def broker_server_ids_by_instance(*, describe_servers_body: dict) -> dict:
    """EC2 instance id -> the broker's opaque server Id, from a describeServers
    body. An instance id claimed by more than one server is left out."""
    _ids = {}
    _claimed = {}
    for _server in (describe_servers_body or {}).get("Servers") or []:
        _instance_id = ((_server.get("Host") or {}).get("Aws") or {}).get(
            "EC2InstanceId"
        )
        if _instance_id and _server.get("Id"):
            _key = _as_text(value=_instance_id)
            _claimed[_key] = _claimed.get(_key, 0) + 1
            _ids[_key] = _as_text(value=_server.get("Id"))
    for _key, _count in _claimed.items():
        if _count > 1:
            logger.warning("%d DCV servers claim instance %s; refusing all of them", _count, _key)
            _ids.pop(_key, None)
    return _ids


def _ec2_private_ips(instance_id: str) -> Optional[set]:
    """Private IPs EC2 reports for an instance, or None when EC2 cannot answer."""
    from utils.aws.ec2_helper import describe_instances_paginate

    _result = describe_instances_paginate(
        filters=[{"Name": "instance-id", "Values": [instance_id]}]
    )
    if _result.get("success") is not True or not _result.get("message"):
        return None
    _ips = set()
    for _instance in _result.get("message"):
        if _instance.get("PrivateIpAddress"):
            _ips.add(_instance["PrivateIpAddress"])
        for _eni in _instance.get("NetworkInterfaces") or []:
            for _address in _eni.get("PrivateIpAddresses") or []:
                if _address.get("PrivateIpAddress"):
                    _ips.add(_address["PrivateIpAddress"])
    return _ips


def broker_server_for_instance(*, servers: list, instance_id: str) -> Optional[dict]:
    """The one registered server whose claim on `instance_id` EC2 corroborates.

    None when no server or several claim it, or when the server's reported IP is
    not one EC2 gives that instance.
    """
    _claimants = [
        _server
        for _server in servers or []
        if ((_server.get("Host") or {}).get("Aws") or {}).get("EC2InstanceId") == instance_id
    ]
    if Validators.is_list_length_not_equal_of(value=_claimants, number=1):
        if Validators.is_list_not_empty(value=_claimants):
            logger.warning(
                "%d DCV servers claim instance %s; refusing all of them",
                len(_claimants),
                instance_id,
            )
        return None
    _server = _claimants[0]
    _reported_ip = _server.get("Ip")
    if not _reported_ip:
        logger.warning(
            "DCV server %s claims instance %s but reports no IP; refusing the claim",
            _server.get("Id"),
            instance_id,
        )
        return None
    _ips = _ec2_private_ips(instance_id=instance_id)
    if _ips is None or _as_text(value=_reported_ip) not in _ips:
        logger.warning(
            "DCV server %s claims instance %s but reports %s, which EC2 does not give it",
            _server.get("Id"),
            instance_id,
            _reported_ip,
        )
        return None
    return _server


def _emit_broker_metric(path: str, ok: bool, latency_ms: float) -> None:
    """Best-effort CloudWatch emit. Never raises -- broker interaction is the
    primary mission; observability must not mask or block it."""
    try:
        import boto3
        cluster_id = (
            SocaConfig(key="/configuration/ClusterId").get_value().get("message", "unknown")
        )
        dims = [
            {"Name": "ClusterId", "Value": cluster_id},
            {"Name": "Path", "Value": path},
        ]
        boto3.client("cloudwatch").put_metric_data(
            Namespace=_METRIC_NAMESPACE,
            MetricData=[
                {"MetricName": "BrokerApiErrors", "Dimensions": dims,
                 "Value": 0.0 if ok else 1.0, "Unit": "Count"},
                {"MetricName": "BrokerApiLatency", "Dimensions": dims,
                 "Value": latency_ms, "Unit": "Milliseconds"},
            ],
        )
    except Exception:
        pass


class DcvBrokerClient:
    """
    Thin REST client over the broker's client API (port 8443 by default).

    Resilient to broker startup races: each call retries a small number of
    times. Returns SocaResponse so callers can branch on .success without
    catching exceptions everywhere.
    """

    def __init__(self, endpoint: Optional[str] = None, port: Optional[int] = None):
        self._endpoint = endpoint or self._resolve_endpoint()
        self._port = port or self._resolve_client_port()
        self._base = f"https://{self._endpoint}:{self._port}"

    @staticmethod
    def _resolve_endpoint() -> str:
        _val = (
            SocaConfig(key="/dcv/backend_nlb_dns")
            .get_value()
            .get("message", "")
        )
        if not _val:
            raise RuntimeError(
                "DCV broker endpoint not available -- /dcv/backend_nlb_dns is unset. "
                "Is the cluster running in high-scale mode?"
            )
        return _val

    @staticmethod
    def _resolve_client_port() -> int:
        _val = (
            SocaConfig(key="/dcv/broker/client_port")
            .get_value()
            .get("message", "8443")
        )
        try:
            return int(_val)
        except (TypeError, ValueError):
            return 8443

    def _post(self, path: str, body, timeout: float = 30.0, retries: int = 3) -> SocaResponse:
        url = f"{self._base}{path}"
        last_err = None
        _t0 = time.monotonic()
        for attempt in range(retries):
            try:
                resp = _HTTP.request(
                    "POST",
                    url,
                    body=json.dumps(body).encode("utf-8"),
                    headers=_HEADERS,
                    timeout=timeout,
                )
                if 200 <= resp.status < 300:
                    _emit_broker_metric(path, True, (time.monotonic() - _t0) * 1000.0)
                    return SocaResponse(
                        success=True,
                        message=json.loads(resp.data.decode("utf-8")),
                    )
                last_err = (
                    f"broker {path} returned HTTP {resp.status}: "
                    f"{resp.data[:300].decode('utf-8', errors='replace')}"
                )
                logger.warning("DcvBrokerClient: %s (attempt %d/%d)", last_err, attempt + 1, retries)
            except Exception as e:
                last_err = f"broker POST {path} raised {type(e).__name__}: {e}"
                logger.warning(
                    "DcvBrokerClient: %s (attempt %d/%d)",
                    last_err,
                    attempt + 1,
                    retries,
                )
        _emit_broker_metric(path, False, (time.monotonic() - _t0) * 1000.0)
        return SocaResponse(success=False, message=last_err or "unknown error")

    def _put(self, path: str, body, timeout: float = 30.0, retries: int = 3) -> SocaResponse:
        url = f"{self._base}{path}"
        last_err = None
        _t0 = time.monotonic()
        for attempt in range(retries):
            try:
                resp = _HTTP.request(
                    "PUT",
                    url,
                    body=json.dumps(body).encode("utf-8"),
                    headers=_HEADERS,
                    timeout=timeout,
                )
                if 200 <= resp.status < 300:
                    _emit_broker_metric(path, True, (time.monotonic() - _t0) * 1000.0)
                    return SocaResponse(
                        success=True,
                        message=json.loads(resp.data.decode("utf-8")),
                    )
                last_err = (
                    f"broker {path} returned HTTP {resp.status}: "
                    f"{resp.data[:300].decode('utf-8', errors='replace')}"
                )
                logger.warning("DcvBrokerClient: %s (attempt %d/%d)", last_err, attempt + 1, retries)
            except Exception as e:
                last_err = f"broker PUT {path} raised {type(e).__name__}: {e}"
                logger.warning(
                    "DcvBrokerClient: %s (attempt %d/%d)", last_err, attempt + 1, retries
                )
        _emit_broker_metric(path, False, (time.monotonic() - _t0) * 1000.0)
        return SocaResponse(success=False, message=last_err or "unknown error")

    def _get(self, path: str, timeout: float = 30.0, retries: int = 3) -> SocaResponse:
        url = f"{self._base}{path}"
        last_err = None
        _t0 = time.monotonic()
        for attempt in range(retries):
            try:
                resp = _HTTP.request("GET", url, headers=_HEADERS, timeout=timeout)
                if 200 <= resp.status < 300:
                    _emit_broker_metric(path, True, (time.monotonic() - _t0) * 1000.0)
                    return SocaResponse(
                        success=True,
                        message=json.loads(resp.data.decode("utf-8")),
                    )
                last_err = (
                    f"broker {path} returned HTTP {resp.status}: "
                    f"{resp.data[:300].decode('utf-8', errors='replace')}"
                )
                logger.warning(
                    "DcvBrokerClient: %s (attempt %d/%d)", last_err, attempt + 1, retries
                )
            except Exception as e:
                last_err = f"broker GET {path} raised {type(e).__name__}: {e}"
                logger.warning(
                    "DcvBrokerClient: %s (attempt %d/%d)",
                    last_err,
                    attempt + 1,
                    retries,
                )
        _emit_broker_metric(path, False, (time.monotonic() - _t0) * 1000.0)
        return SocaResponse(success=False, message=last_err or "unknown error")

    # --- public API ----------------------------------------------------------

    def describe_servers(self, timeout: float = 30.0, retries: int = 3) -> SocaResponse:
        """List DCV servers currently registered with the broker.

        timeout/retries are passthrough to _post so latency-sensitive callers
        (e.g. the synchronous admin overview page) can fast-fail instead of
        blocking on a degrading/cycling broker. Defaults preserve prior behavior.
        """
        return self._post("/describeServers", {}, timeout=timeout, retries=retries)

    def describe_sessions(self, timeout: float = 30.0, retries: int = 3) -> SocaResponse:
        """List sessions currently known to the broker. timeout/retries
        passthrough -- see describe_servers."""
        return self._post("/describeSessions", {}, timeout=timeout, retries=retries)

    def create_session(
        self,
        *,
        name: str,
        owner: str,
        session_type: str,
        instance_id: Optional[str] = None,
        requirements: Optional[str] = None,
        storage_root: Optional[str] = None,
        max_concurrent_clients: Optional[int] = None,
        permissions_file: Optional[str] = None,
    ) -> SocaResponse:
        """
        Register a new session with the broker.

        Broker createSessions is asynchronous: the response returns a
        Session record with State=CREATING and Substate=SESSION_PLACING.
        The broker then places the session on the targeted DCV server,
        which transitions State -> READY over a few seconds. The
        AuthenticationToken used to connect is *not* returned here -- it
        is fetched per-attempt via `get_session_connection_data` once the
        session reaches READY (each call returns a fresh ~1h JWT scoped
        to the (sessionId, user) pair).

        On success returns a SocaResponse with `message` =
            {"Id": "<broker-session-uuid>", "Name": "<session-name>",
             "Owner": "...", "Type": "...", "State": "CREATING",
             "Substate": "SESSION_PLACING"}
        Callers should persist the `Id` field; that is the handle used for
        subsequent `get_session_connection_data` and `delete_session`.

        On failure returns success=False with the broker's FailureReason.

        Either `instance_id` (preferred -- emits the canonical Requirements
        expression) or `requirements` (free-form expression for advanced
        targeting) should be provided. If neither is set the broker
        auto-selects an available server.
        """
        if session_type not in ("CONSOLE", "VIRTUAL"):
            return SocaResponse(
                success=False,
                message=f"invalid session_type {session_type!r}, expected CONSOLE or VIRTUAL",
            )

        request_data = {
            "Name": name,
            "Owner": owner,
            "Type": session_type,
        }
        if instance_id and not requirements:
            # Tags and Host.Aws.EC2InstanceId are NOT exposed as queryable
            # properties in the broker's requirements expression parser
            # (Property server:Tag.instance / server:Host.Aws.EC2InstanceId
            # both rejected at runtime). Pre-resolve to the broker's opaque
            # server Id via describeServers, then target with `server:Id`.
            server_id = self.find_server_id_by_instance(instance_id=instance_id)
            if not server_id:
                return SocaResponse(
                    success=False,
                    message=(
                        f"DCV server for {instance_id} is not yet registered "
                        "with the broker; will retry"
                    ),
                )
            requirements = f"server:Id = '{server_id}'"
        if requirements:
            request_data["Requirements"] = requirements
        if storage_root:
            request_data["StorageRoot"] = storage_root
        if max_concurrent_clients is not None:
            request_data["MaxConcurrentClients"] = int(max_concurrent_clients)
        if permissions_file:
            request_data["PermissionsFile"] = permissions_file

        result = self._post("/createSessions", [request_data])
        if not result.success:
            return result

        body = result.message or {}
        successful = body.get("SuccessfulList") or []
        unsuccessful = body.get("UnsuccessfulList") or []
        if successful:
            entry = successful[0]
            session = entry.get("Session") or entry
            return SocaResponse(success=True, message=session)
        reason = "no successful list entry"
        if unsuccessful:
            reason = (unsuccessful[0].get("FailureReason") or reason).strip()
        return SocaResponse(success=False, message=f"createSessions failed: {reason}")

    def delete_session(self, *, session_id: str, owner: str) -> SocaResponse:
        """Delete a session previously registered with the broker."""
        result = self._post(
            "/deleteSessions",
            [{"SessionId": session_id, "Owner": owner}],
        )
        if not result.success:
            return result
        body = result.message or {}
        if body.get("SuccessfulList"):
            return SocaResponse(success=True, message=body["SuccessfulList"][0])
        unsuccessful = body.get("UnsuccessfulList") or []
        reason = "no successful list entry"
        if unsuccessful:
            reason = (unsuccessful[0].get("FailureReason") or reason).strip()
        return SocaResponse(success=False, message=f"deleteSessions failed: {reason}")

    def get_session_connection_data(
        self, *, session_id: str, user: str
    ) -> SocaResponse:
        """
        Fetch a one-shot connection token for a specific (session, user)
        pair. The broker returns a fresh ECDSA-signed JWT (`ConnectionToken`)
        scoped to that pair -- a new one is issued on each call (~1h ttl).

        Endpoint: GET /sessionConnectionData/{sessionId}/{user}

        On success returns a SocaResponse with `message` =
            {"Session": {...full broker session record...},
             "ConnectionToken": "<jwt>"}
        On failure returns success=False with the broker error.

        Path-encode-safe inputs only: session_id should be a UUID and user
        should be a plain login (no slashes/spaces). The broker returns 400
        on malformed input.
        """
        from urllib.parse import quote

        path = f"/sessionConnectionData/{quote(session_id, safe='')}/{quote(user, safe='')}"
        return self._get(path)

    def update_session_permissions(
        self, *, session_id: str, owner: str, permissions_content: str
    ) -> SocaResponse:
        """
        Push an updated .perm file to a live session via the broker.

        The broker forwards the permission file to the DCV server's agent,
        which hot-applies it without disconnecting existing users. Permission
        changes take effect immediately for new actions (e.g. input blocked
        if removed from the guest's allow set).

        Args:
            session_id: Broker session ID.
            owner: Session owner (AD username).
            permissions_content: Plain-text .perm file content (NOT base64).
                Example: "[permissions]\\n%owner% allow builtin\\nguest allow display pointer"

        Returns SocaResponse with success=True if the broker accepted the update.
        """
        import base64

        perm_b64 = base64.b64encode(permissions_content.encode()).decode()
        result = self._put(
            "/sessionPermissions",
            [{"SessionId": session_id, "Owner": owner, "PermissionsFile": perm_b64}],
        )
        if not result.success:
            return result
        body = result.message or {}
        if body.get("SuccessfulList"):
            return SocaResponse(success=True, message=body["SuccessfulList"][0])
        unsuccessful = body.get("UnsuccessfulList") or []
        reason = "no successful list entry"
        if unsuccessful:
            reason = (unsuccessful[0].get("FailureReason") or reason).strip()
        return SocaResponse(success=False, message=f"updateSessionPermissions failed: {reason}")

    # --- helpers -------------------------------------------------------------

    def find_session_for_desktop(
        self,
        *,
        name: str,
        owner: str,
        instance_id: str,
        server_id: Optional[str] = None,
    ) -> Optional[dict]:
        """
        The broker session that belongs to ONE desktop, or None.

        `name` matches either key the broker holds a session under: the Name,
        which is the SOCA session uuid for a session createSessions registered,
        or the Id, which is the broker-assigned id for those and the SOCA uuid
        for one created locally on the host by socadcv.service at boot. The
        record must also sit on the DCV server registered for `instance_id` and
        carry `owner`. A session Id is chosen by whoever creates the session and
        describeSessions spans every registered server, so a record matched on
        the key alone can be one another host published under this uuid.

        Makes a create idempotent across watcher cycles: a session a previous
        cycle registered is recovered rather than duplicated, which the broker
        would refuse with "no dcv server found for placement" once the server is
        SERVER_FULL with the existing session.

        None when the key, owner or instance is unknown, when the desktop's
        server is not registered with the broker, or when no record satisfies
        both conditions. A caller that gets None registers its own session
        rather than adopting one.

        A live record wins over a terminal one carrying the same key, which the
        broker can report together for a few seconds after a teardown.
        """
        _name = _as_text(value=name or "").strip()
        _owner = _as_text(value=owner or "").strip()
        _instance_id = _as_text(value=instance_id or "").strip()
        if not _name or not _owner or not _instance_id:
            return None

        _server_id = server_id or self.find_server_id_by_instance(
            instance_id=_instance_id
        )
        if not _server_id:
            return None

        result = self.describe_sessions()
        if not result.success:
            return None

        _terminal_match = None
        for session in (result.message or {}).get("Sessions", []):
            if session.get("Name") != _name and session.get("Id") != _name:
                continue
            if not broker_session_owner_matches(session=session, owner=_owner):
                logger.warning(
                    "DcvBrokerClient: broker session %r carries owner %r, not %r; "
                    "not adopting it onto %s",
                    _name,
                    session.get("Owner"),
                    _owner,
                    _instance_id,
                )
                continue
            if not broker_session_on_server(
                session=session, server_id=_server_id, instance_id=_instance_id
            ):
                logger.warning(
                    "DcvBrokerClient: broker session %r sits on server %r, not on "
                    "%r (%s); not adopting it",
                    _name,
                    (session.get("Server") or {}).get("Id"),
                    _server_id,
                    _instance_id,
                )
                continue
            if (session.get("State") or "").upper() not in TERMINAL_SESSION_STATES:
                return session
            if _terminal_match is None:
                _terminal_match = session
        return _terminal_match

    def find_server_id_by_instance(self, instance_id: str) -> Optional[str]:
        """
        Look up a registered DCV server by its EC2 instance id, matched on the
        broker-native Host.Aws.EC2InstanceId (which the DCV server reports from
        IMDS at registration -- always live). Returns the broker's opaque server
        Id, or None if no match.

        We deliberately do NOT match the SM Agent `instance` tag: it is written
        to a file (conf/tags/instance) that a specialized (Save) AMI bakes, so it
        is stale on every resumed/recycled server and can even collide across
        servers (two live servers advertising the same origin id) -> routing a
        session to the wrong / dead server. Host.Aws.EC2InstanceId cannot go
        stale. IMDS is the source of truth, never a baked file.
        """
        result = self.describe_servers()
        if not result.success:
            return None
        server = broker_server_for_instance(
            servers=(result.message or {}).get("Servers", []), instance_id=instance_id
        )
        return server.get("Id") if server else None

    def is_server_ready(self, instance_id: str) -> bool:
        """True if a DCV server matching this instance (by live
        Host.Aws.EC2InstanceId, never the stale SM Agent `instance` tag) is
        registered + Available."""
        result = self.describe_servers()
        if not result.success:
            return False
        server = broker_server_for_instance(
            servers=(result.message or {}).get("Servers", []), instance_id=instance_id
        )
        return bool(server) and server.get("Availability") == "AVAILABLE"
