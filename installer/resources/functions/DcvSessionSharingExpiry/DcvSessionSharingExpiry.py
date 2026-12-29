# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
SharingExpiry Lambda -- revokes expired session-sharing grants.

Fires every 15 min via EventBridge. Queries the grants table for
ACTIVE grants past their expires_at, calls the DCV broker to revoke
permissions, and marks the grant EXPIRED.
"""

import json
import logging
import os
import time
import urllib3
import uuid
from base64 import b64encode
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

http = urllib3.PoolManager(cert_reqs="CERT_NONE")
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

GRANTS_TABLE = os.environ["GRANTS_TABLE"]
BROKER_ENDPOINT_PARAM = os.environ["BROKER_ENDPOINT"]
BROKER_PORT_PARAM = os.environ["BROKER_PORT"]

dynamodb = boto3.resource("dynamodb")
ssm = boto3.client("ssm")

# Per-session lease on the .perm rebuild. Key, condition and attribute names
# are mirrored in cluster_manager/utils/dcv_session_sharing_grant_service.py,
# which is the other writer; the lease is what serializes the two.
PERM_LOCK_PK_PREFIX = "PERMLOCK#"
PERM_LOCK_SK = "LOCK"
# Wait bounded well inside the function timeout: a session another writer
# holds is deferred to the next run rather than spending the invocation on it.
PERM_LOCK_WAIT_SECONDS = 5
PERM_LOCK_POLL_SECONDS = 0.05
PERM_LEASE_SECONDS = 120
PERM_LOCK_RETENTION_SECONDS = 604800
MAX_TERMINATED_GRANTS_TRACKED = 25


def _perm_lock_key(session_id):
    return {"pk": f"{PERM_LOCK_PK_PREFIX}{session_id}", "sk": PERM_LOCK_SK}


def _acquire_perm_lease(table, session_id, holder):
    """Take the session lease. Returns the tracked terminated grant ids, or
    None when another writer holds it for the whole wait."""
    deadline = time.monotonic() + PERM_LOCK_WAIT_SECONDS
    while True:
        now = int(time.time())
        try:
            resp = table.update_item(
                Key=_perm_lock_key(session_id),
                UpdateExpression=(
                    "SET lease_holder = :holder, lease_until = :until, "
                    "ttl_expire = :ttl"
                ),
                ConditionExpression=(
                    "attribute_not_exists(lease_until) OR lease_until <= :now "
                    "OR lease_holder = :holder"
                ),
                ExpressionAttributeValues={
                    ":holder": holder,
                    ":until": now + PERM_LEASE_SECONDS,
                    ":now": now,
                    ":ttl": now + PERM_LOCK_RETENTION_SECONDS,
                },
                ReturnValues="ALL_NEW",
            )
            tracked = (resp.get("Attributes") or {}).get("terminated_grants") or []
            return [str(g) for g in tracked]
        except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
            if time.monotonic() >= deadline:
                return None
            time.sleep(PERM_LOCK_POLL_SECONDS)


def _release_perm_lease(table, session_id, holder):
    try:
        table.update_item(
            Key=_perm_lock_key(session_id),
            UpdateExpression="SET lease_until = :zero",
            ConditionExpression="lease_holder = :holder",
            ExpressionAttributeValues={":zero": 0, ":holder": holder},
        )
    except Exception as err:
        logger.warning(f"Lease release failed for session {session_id}: {err}")


def _record_terminated_grants(table, session_id, grant_ids, terminated):
    """Remember grants whose status flip may not have reached session-index."""
    ids = [g for g in terminated if g not in set(grant_ids)] + list(grant_ids)
    ids = ids[-MAX_TERMINATED_GRANTS_TRACKED:]
    try:
        table.update_item(
            Key=_perm_lock_key(session_id),
            UpdateExpression="SET terminated_grants = :ids",
            ExpressionAttributeValues={":ids": ids},
        )
    except Exception as err:
        logger.warning(
            f"Could not record terminated grants for session {session_id}: {err}"
        )


def _query_all(table, **kwargs):
    """Paginate a DynamoDB query, following LastEvaluatedKey, so a >1MB result
    page (many sessions/grants expiring on the same boundary) is fully read
    instead of silently truncated."""
    items = []
    while True:
        resp = table.query(**kwargs)
        items.extend(resp.get("Items", []))
        if "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    return items


def _get_broker_url():
    """Resolve broker URL from SSM parameters."""
    resp = ssm.get_parameters(Names=[BROKER_ENDPOINT_PARAM, BROKER_PORT_PARAM])
    params = {p["Name"]: p["Value"] for p in resp["Parameters"]}
    host = params.get(BROKER_ENDPOINT_PARAM, "")
    port = params.get(BROKER_PORT_PARAM, "8443")
    return f"https://{host}:{port}"


def _build_session_perm(table, session_id, owner, exclude_grant_ids=None):
    """Build a .perm from all currently-ACTIVE grants on the session (owner +
    guests). exclude_grant_ids drops grants whose terminal status may not have
    reached session-index yet, which is eventually consistent."""
    items = _query_all(
        table,
        IndexName="session-index",
        KeyConditionExpression="session_id = :sid",
        FilterExpression="#s = :active",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":sid": session_id, ":active": "ACTIVE"},
    )
    excluded = set(exclude_grant_ids or [])
    lines = ["[permissions]", "%owner% allow builtin"]
    for g in items:
        if g.get("pk") in excluded:
            continue
        perms = g.get("permissions", [])
        flags = " ".join(perms)
        if g.get("unsupervised") and "unsupervised-access" not in perms:
            flags += " unsupervised-access"
        if flags:
            lines.append(f"{g['guest_username']} allow {flags}")
        # Supervised guests need an explicit deny to arm DCV's supervised
        # auto-disconnect (requires [security] supervision-control=enforced on
        # the host). Keep this rebuild byte-identical to the controller's.
        if not g.get("unsupervised"):
            lines.append(f"{g['guest_username']} deny unsupervised-access")
    return "\n".join(lines) + "\n"


# Broker refusal reasons that mean the session is no longer listed.
_SESSION_GONE_REASONS = ("SESSION_NOT_FOUND", "UNKNOWN_SESSION", "NO_SUCH_SESSION")


class _SessionGone(RuntimeError):
    """The broker no longer lists this session, so it has no .perm to update."""


def _reason_is_session_gone(reason):
    _reason = (reason or "").strip().upper().replace(" ", "_").replace("-", "_")
    return any(_token in _reason for _token in _SESSION_GONE_REASONS)


def _push_perm(broker_url, session_id, owner, perm_content):
    """Push a rebuilt .perm to the session via the broker."""
    payload = json.dumps([{
        "SessionId": session_id,
        "Owner": owner,
        "PermissionsFile": b64encode(perm_content.encode()).decode(),
    }]).encode()
    resp = http.request(
        "PUT",
        f"{broker_url}/sessionPermissions",
        body=payload,
        headers={"Content-Type": "application/json"},
    )
    if resp.status >= 400:
        _body = resp.data.decode(errors="replace")
        if resp.status == 404 or _reason_is_session_gone(_body):
            raise _SessionGone(f"{resp.status} {_body}")
        raise RuntimeError(
            f"Broker updateSessionPermissions failed: {resp.status} {_body}"
        )

    # The broker reports a per-session refusal as HTTP 200 with an
    # UnsuccessfulList, so the body decides, not the status.
    try:
        body = json.loads(resp.data.decode() or "{}")
    except ValueError as err:
        raise RuntimeError(
            f"Broker updateSessionPermissions returned an unreadable body: {err}"
        )

    if not isinstance(body, dict) or not body.get("SuccessfulList"):
        reason = "no successful list entry"
        unsuccessful = []
        if isinstance(body, dict):
            unsuccessful = body.get("UnsuccessfulList") or []
        if unsuccessful:
            reason = (unsuccessful[0].get("FailureReason") or reason).strip()
        if _reason_is_session_gone(reason):
            raise _SessionGone(reason)
        raise RuntimeError(f"Broker updateSessionPermissions failed: {reason}")

    return resp.status


def _flip_expired(table, item, now):
    """Mark one grant EXPIRED: expired, already_terminal or error."""
    grant_id = item["pk"]
    try:
        # Condition on status still being ACTIVE so we don't clobber a grant
        # that was concurrently REVOKED between the query and this write
        # (which would lose the revoked_by/revoked_at audit and the human
        # intent). If the condition fails, the grant is already terminal --
        # skip it, the revoke path owns it.
        table.update_item(
            Key={"pk": grant_id, "sk": item.get("sk", "GRANT")},
            UpdateExpression="SET #s = :expired, expired_at = :now",
            ConditionExpression="#s = :active",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":expired": "EXPIRED",
                ":active": "ACTIVE",
                ":now": now,
            },
        )
        return "expired"
    except dynamodb.meta.client.exceptions.ConditionalCheckFailedException:
        logger.info(
            f"Grant {grant_id} no longer ACTIVE at expiry time; "
            f"skipping EXPIRED flip (likely concurrently revoked)"
        )
        return "already_terminal"
    except Exception as err:
        logger.error(f"Failed to mark grant {grant_id} EXPIRED: {err}")
        return "error"


def handler(event, context):
    """Lambda entry point."""
    table = dynamodb.Table(GRANTS_TABLE)
    now = datetime.now(timezone.utc).isoformat()

    # Query expiry-index: status=ACTIVE, expires_at <= now (paginated)
    items = _query_all(
        table,
        IndexName="expiry-index",
        KeyConditionExpression="#s = :active AND expires_at <= :now",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":active": "ACTIVE", ":now": now},
    )

    logger.info(f"Found {len(items)} expired grants to revoke")

    sessions = {}
    orphans = []
    for item in items:
        session_id = item.get("session_id", "")
        if not session_id:
            orphans.append(item)
            continue
        entry = sessions.setdefault(
            session_id, {"owner": item.get("owner_username", ""), "items": []}
        )
        entry["items"].append(item)

    broker_url = None
    flipped = 0
    rebuilt = 0
    errors = 0
    skipped = 0
    for session_id, entry in sessions.items():
        holder = str(uuid.uuid4())
        try:
            terminated = _acquire_perm_lease(table, session_id, holder)
        except Exception as err:
            errors += 1
            logger.error(f"Failed to lease session {session_id}: {err}")
            continue
        if terminated is None:
            # Another writer holds the session. Leave the grants ACTIVE so the
            # next run expires them instead of pushing an unserialized rebuild.
            skipped += len(entry["items"])
            logger.warning(
                f"Session {session_id} lease unavailable; deferring "
                f"{len(entry['items'])} expiry to the next run"
            )
            continue
        try:
            grant_ids = [i["pk"] for i in entry["items"]]
            if broker_url is None:
                broker_url = _get_broker_url()
            # The push comes first: a grant left ACTIVE after a failed push is
            # re-expired by the next run, while a grant flipped before one is
            # never retried and keeps its guest in the live file.
            perm = _build_session_perm(
                table,
                session_id,
                entry["owner"],
                exclude_grant_ids=set(grant_ids) | set(terminated),
            )
            try:
                _push_perm(broker_url, session_id, entry["owner"], perm)
            except _SessionGone as err:
                # A session the broker no longer lists has no permission file
                # to update, and the flip below is the whole cleanup. Without
                # this the push fails on every run, the grants stay ACTIVE and
                # come back in the expiry query forever.
                logger.info(
                    f"Session {session_id} is no longer listed by the broker "
                    f"({err}); expiring its grants without a .perm push"
                )
            else:
                _record_terminated_grants(table, session_id, grant_ids, terminated)
                rebuilt += 1
                logger.info(f"Rebuilt .perm for session {session_id} after expiry")
            for item in entry["items"]:
                outcome = _flip_expired(table, item, now)
                if outcome == "expired":
                    flipped += 1
                elif outcome == "error":
                    errors += 1
        except Exception as err:
            errors += 1
            logger.error(f"Failed to rebuild .perm for session {session_id}: {err}")
        finally:
            _release_perm_lease(table, session_id, holder)

    for item in orphans:
        outcome = _flip_expired(table, item, now)
        if outcome == "expired":
            flipped += 1
        elif outcome == "error":
            errors += 1

    logger.info(
        f"Expiry run complete: {flipped} expired, {rebuilt} sessions rebuilt, "
        f"{skipped} deferred, {errors} errors"
    )
    return {
        "expired": flipped,
        "sessions_rebuilt": rebuilt,
        "deferred": skipped,
        "errors": errors,
    }
