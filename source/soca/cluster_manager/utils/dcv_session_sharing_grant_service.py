# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
DcvSessionSharingGrantService -- create, revoke, list session-sharing grants.

A grant represents: "guest_username has permission_profile access to session_id,
expiring at expires_at, created by actor (owner or admin)."

On create: writes DDB + calls broker UpdateSessionPermissions.
On revoke: calls broker UpdateSessionPermissions (remove guest) + updates DDB.
"""

import contextlib
import logging
import re
import time
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

import uuid as _uuid_mod

from utils.cast import SocaCastEngine
from utils.validators import Validators
from utils.response import SocaResponse
from utils.error import SocaError
from utils.datamodels.soca_session_sharing import SocaSessionSharingGrant

# Mirrors web_interface Config.USER_REGEX_PATTERN, which utils/ cannot import.
_PERM_USERNAME = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}\Z")
_PERM_FLAG = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")


def _perm_token_ok(value, pattern) -> bool:
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return _cast.success and bool(pattern.fullmatch(_cast.message))


def _perm_username_ok(value) -> bool:
    return bool(value) and _perm_token_ok(value=value, pattern=_PERM_USERNAME)


def _perm_flags_ok(values) -> bool:
    if not Validators.is_list_not_empty(value=values):
        return False
    return all(
        _perm_token_ok(value=_f, pattern=_PERM_FLAG) for _f in (values or [])
    )


def _new_id() -> str:
    """Opaque unique id for grants/profiles. uuid4 (sortability not required;
    ordering uses created_at + GSIs). Avoids ulid-package API drift."""
    return str(_uuid_mod.uuid4())


def _jsonsafe(obj):
    """Recursively convert DynamoDB Decimal (e.g. connect_count) to int/float
    so flask jsonify does not raise 'Object of type Decimal is not JSON
    serializable'. boto3 returns every Number attribute as Decimal."""
    if isinstance(obj, list):
        return [_jsonsafe(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _jsonsafe(v) for k, v in obj.items()}
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    return obj

logger = logging.getLogger("soca_logger")

# Rate limits (bound .perm file size and blast radius)
MAX_ACTIVE_GRANTS_PER_SESSION = 10
MAX_ACTIVE_GRANTS_PER_GUEST = 20

# Lease item in the grants table: the one primitive the controller and the
# expiry Lambda both reach. Key, condition and attribute names are mirrored in
# installer/resources/functions/DcvSessionSharingExpiry.
_PERM_LOCK_PK_PREFIX = "PERMLOCK#"
_PERM_LOCK_SK = "LOCK"
_PERM_LOCK_WAIT_SECONDS = 15
_PERM_LOCK_POLL_SECONDS = 0.05
_PERM_LEASE_SECONDS = 300
_PERM_LOCK_RETENTION_SECONDS = 604800
MAX_TERMINATED_GRANTS_TRACKED = 25


def _perm_lock_key(*, session_id: str) -> dict:
    return {"pk": f"{_PERM_LOCK_PK_PREFIX}{session_id}", "sk": _PERM_LOCK_SK}


def _perm_lease_terminated(attributes) -> list:
    if not Validators.is_dict(value=attributes):
        return []
    _ids = attributes.get("terminated_grants")
    if not Validators.is_list(value=_ids):
        return []
    return [str(_g) for _g in _ids]


def _acquire_perm_lease(*, grants_table, session_id: str, holder: str) -> tuple:
    """One attempt at the session lease: (held, terminated grant ids, busy).

    busy is True only when another writer holds the lease, which is the one
    case worth retrying; any other write failure fails closed at once.
    """
    _now = int(time.time())
    try:
        _resp = grants_table.update_item(
            Key=_perm_lock_key(session_id=session_id),
            UpdateExpression=(
                "SET lease_holder = :holder, lease_until = :until, ttl_expire = :ttl"
            ),
            ConditionExpression=(
                "attribute_not_exists(lease_until) OR lease_until <= :now "
                "OR lease_holder = :holder"
            ),
            ExpressionAttributeValues={
                ":holder": holder,
                ":until": _now + _PERM_LEASE_SECONDS,
                ":now": _now,
                ":ttl": _now + _PERM_LOCK_RETENTION_SECONDS,
            },
            ReturnValues="ALL_NEW",
        )
    except Exception as _err:
        if "ConditionalCheckFailed" in str(_err):
            return False, [], True
        logger.warning(
            "session permission lease unusable for %s: %s", session_id, _err
        )
        return False, [], False
    return (
        True,
        _perm_lease_terminated(
            attributes=_resp.get("Attributes")
            if Validators.is_dict(value=_resp)
            else None
        ),
        False,
    )


def _release_perm_lease(*, grants_table, session_id: str, holder: str) -> None:
    try:
        grants_table.update_item(
            Key=_perm_lock_key(session_id=session_id),
            UpdateExpression="SET lease_until = :zero",
            ConditionExpression="lease_holder = :holder",
            ExpressionAttributeValues={":zero": 0, ":holder": holder},
        )
    except Exception as _err:
        logger.warning(
            "session permission lease release failed for %s: %s", session_id, _err
        )


def _record_terminated_grant(
    *, grants_table, session_id: str, grant_id: str, terminated: list
) -> list:
    """Remember a grant whose status flip may not have reached session-index."""
    _ids = [_g for _g in terminated if _g != grant_id] + [grant_id]
    _ids = _ids[-MAX_TERMINATED_GRANTS_TRACKED:]
    try:
        grants_table.update_item(
            Key=_perm_lock_key(session_id=session_id),
            UpdateExpression="SET terminated_grants = :ids",
            ExpressionAttributeValues={":ids": _ids},
        )
    except Exception as _err:
        logger.warning(
            "could not record terminated grant %s for %s: %s",
            grant_id,
            session_id,
            _err,
        )
    return _ids


class _SessionPermLease:
    def __init__(self, *, held: bool, terminated: list):
        self.held = held
        self.terminated = terminated


@contextlib.contextmanager
def _session_perm_lock(*, grants_table, session_id: str):
    """Serialize one session's rebuild-and-push of its permission file.

    A lease that cannot be taken yields held=False; the caller refuses rather
    than pushing a rebuild no other writer is serialized against.
    """
    _holder = _new_id()
    _held = False
    _terminated = []
    _deadline = time.monotonic() + _PERM_LOCK_WAIT_SECONDS
    while True:
        _held, _terminated, _busy = _acquire_perm_lease(
            grants_table=grants_table, session_id=session_id, holder=_holder
        )
        if _held or not _busy or time.monotonic() >= _deadline:
            break
        time.sleep(_PERM_LOCK_POLL_SECONDS)
    if not _held:
        logger.warning("session permission lease unavailable for %s", session_id)
    try:
        yield _SessionPermLease(held=_held, terminated=_terminated)
    finally:
        if _held:
            _release_perm_lease(
                grants_table=grants_table, session_id=session_id, holder=_holder
            )


class DcvSessionSharingGrantService:
    """Grant lifecycle operations."""

    def __init__(self, grants_table, profiles_table, broker_client, get_config_key=None):
        """
        Args:
            grants_table: boto3 DDB Table for dcv-session-sharing-grants.
            profiles_table: boto3 DDB Table for dcv-session-sharing-profiles.
            broker_client: DcvBrokerClient instance.
            get_config_key: Config resolver for scope/mode validation.
        """
        self._grants = grants_table
        self._profiles = profiles_table
        self._broker = broker_client
        self._get_config_key = get_config_key

    def create_grant(
        self,
        *,
        session_id: str,
        owner_username: str,
        guest_username: str,
        profile_id: str,
        expires_at: str,
        created_by: str,
        actor_role: str = "owner",
        unsupervised: bool = False,
        share_scope: str = "cluster",
        owner_projects: Optional[list[str]] = None,
        guest_projects: Optional[list[str]] = None,
    ) -> SocaResponse:
        """
        Create a sharing grant: validate scope, apply permissions via broker,
        write DDB.

        Args:
            session_id: Broker session ID.
            owner_username: Session owner AD username.
            guest_username: Guest AD username.
            profile_id: Permission profile ID to apply.
            expires_at: ISO-8601 expiry (quarter-hour boundary).
            created_by: Username of the actor creating the grant.
            actor_role: "owner" or "admin".
            unsupervised: If True, guest can connect without owner present.
            share_scope: "none", "project", or "cluster" from VDI Profile.
            owner_projects: Project IDs the owner belongs to.
            guest_projects: Project IDs the guest belongs to.

        Returns: SocaResponse(success=True, message=<grant dict>)
                 on success; SocaError on validation/profile/scope failure or a
                 broker failure.
        """
        if not _perm_username_ok(value=guest_username) or not _perm_username_ok(
            value=owner_username
        ):
            return SocaError.GENERIC_ERROR(
                helper="guest_username and owner_username must be alphanumeric plus _ . - and 32 chars max",
                status_code=400,
            )

        # A session cannot be shared with its own owner.
        if guest_username.lower() == owner_username.lower():
            return SocaError.GENERIC_ERROR(
                helper="Cannot share a session with its owner", status_code=400
            )

        # Scope validation (admin bypasses)
        if actor_role != "admin":
            _scope = self._validate_scope(
                share_scope, owner_projects, guest_projects, guest_username
            )
            if not _scope.success:
                return _scope

        # Validate sharing mode at cluster level
        _mode = self._validate_cluster_mode()
        if not _mode.success:
            return _mode

        # Cluster policy: if unsupervised (owner-less) access is disabled
        # cluster-wide, force every grant to supervised regardless of the
        # requested per-share toggle OR the profile. The .perm build then writes
        # an explicit `deny unsupervised-access`, which overrides even Full
        # Control's `builtin`.
        if unsupervised and not self._cluster_allows_unsupervised():
            logger.info(
                "unsupervised requested but disabled cluster-wide; forcing "
                f"supervised (guest={guest_username} session={session_id})"
            )
            unsupervised = False

        # A concurrent create, revoke or expiry would rebuild this session's
        # permission file from the same snapshot and the last push would win.
        with _session_perm_lock(
            grants_table=self._grants, session_id=session_id
        ) as _lease:
            if not _lease.held:
                return SocaError.GENERIC_ERROR(
                    helper="This session's permissions are being updated; retry the share",
                    status_code=503,
                )

            # session-index and guest-index are eventually consistent, so a grant
            # revoked under this lease can still read ACTIVE. Drop the lease's
            # terminated ids here as _rebuild_session_perm already does, or a
            # legitimate re-share is refused by a stale row.
            _terminated = set(_lease.terminated or [])
            _session_grants = [
                _g
                for _g in self.list_grants_for_session(session_id=session_id)
                if _g.get("pk") not in _terminated
            ]
            _guest_grants = [
                _g
                for _g in self.list_grants_for_guest(guest_username=guest_username)
                if _g.get("pk") not in _terminated
            ]

            # Rate limits
            if Validators.is_list_length_greater_equal_than(
                value=_session_grants, number=MAX_ACTIVE_GRANTS_PER_SESSION
            ):
                return SocaError.GENERIC_ERROR(
                    helper=f"Session has reached the maximum of {MAX_ACTIVE_GRANTS_PER_SESSION} active shares",
                    status_code=400,
                )
            if Validators.is_list_length_greater_equal_than(
                value=_guest_grants, number=MAX_ACTIVE_GRANTS_PER_GUEST
            ):
                return SocaError.GENERIC_ERROR(
                    helper=f"{guest_username} has reached the maximum of {MAX_ACTIVE_GRANTS_PER_GUEST} active shares",
                    status_code=400,
                )

            # One active grant per (session, guest). A duplicate would emit a second
            # .perm line for the same guest -- redundant at best, and with mixed
            # supervision the explicit `deny unsupervised-access` silently wins,
            # producing confusing DCV behavior and ambiguous revoke semantics.
            # Reject; the owner/admin must revoke the existing share to change it.
            if any(
                g.get("guest_username", "").lower() == guest_username.lower()
                for g in _session_grants
            ):
                return SocaError.GENERIC_ERROR(
                    helper=f"{guest_username} already has an active share on this session "
                    "-- revoke it first to change the permissions",
                    status_code=409,
                )

            # Resolve profile
            profile = self._profiles.get_item(
                Key={"pk": profile_id, "sk": "PROFILE"}
            ).get("Item")
            if not profile:
                return SocaError.GENERIC_ERROR(
                    helper=f"Profile {profile_id} not found", status_code=404
                )
            # A disabled profile must not be usable even if a stale dropdown still
            # offers it. Profiles created before the `enabled` field default to on.
            if not profile.get("enabled", True):
                return SocaError.GENERIC_ERROR(
                    helper=f"Profile '{profile.get('profile_name', profile_id)}' is disabled",
                    status_code=400,
                )
            if not _perm_flags_ok(values=profile.get("permissions")):
                return SocaError.GENERIC_ERROR(
                    helper=f"Profile '{profile.get('profile_name', profile_id)}' has an unusable permission value",
                    status_code=400,
                )

            # Build .perm file content: existing active guests + the new guest,
            # so adding a 2nd+ guest never drops earlier ones.
            perm_content = self._rebuild_session_perm(
                session_id=session_id,
                owner=owner_username,
                exclude_grant_ids=_lease.terminated,
            )
            new_flags = " ".join(profile["permissions"])
            if unsupervised and "unsupervised-access" not in profile["permissions"]:
                new_flags += " unsupervised-access"
            perm_content = perm_content.rstrip("\n") + f"\n{guest_username} allow {new_flags}\n"
            # Arm supervised auto-disconnect for this new guest (see _rebuild_session_perm):
            # an explicit deny is required; omission does not arm it.
            if not unsupervised:
                perm_content += f"{guest_username} deny unsupervised-access\n"

            # Apply permissions via broker (synchronous)
            result = self._broker.update_session_permissions(
                session_id=session_id,
                owner=owner_username,
                permissions_content=perm_content,
            )
            if not result.success:
                return SocaError.GENERIC_ERROR(
                    helper=f"Broker permission update failed: {result.message}",
                    status_code=502,
                )

            # Write grant to DDB (shape defined by the SocaSessionSharingGrant model)
            now = datetime.now(timezone.utc).isoformat()
            grant_id = _new_id()
            grant = SocaSessionSharingGrant(
                pk=grant_id,
                session_id=session_id,
                owner_username=owner_username,
                guest_username=guest_username,
                profile_id=profile_id,
                profile_name=profile["profile_name"],
                permissions=profile["permissions"],
                status="ACTIVE",
                expires_at=expires_at,
                created_at=now,
                created_by=created_by,
                actor_role=actor_role,
                unsupervised=unsupervised,
            )
            item = grant.model_dump()
            self._grants.put_item(Item=item)

            logger.info(
                f"Grant created: {grant_id} guest={guest_username} "
                f"session={session_id} profile={profile['profile_name']} "
                f"expires={expires_at} actor={created_by}({actor_role})"
            )

            return SocaResponse(
                success=True,
                message=item,
                status_code=201,
            )

    def revoke_grant(self, grant_id: str, revoked_by: str) -> SocaResponse:
        """
        Revoke an active grant: rebuild the session .perm from the REMAINING
        active grants (so other guests keep their access), update DDB.

        Returns SocaResponse(success=True, message=<updated grant>), or
        SocaError if the grant is not found / already revoked.
        """
        resp = self._grants.get_item(Key={"pk": grant_id, "sk": "GRANT"})
        grant = _jsonsafe(resp.get("Item"))
        if not grant or grant.get("status") != "ACTIVE":
            return SocaError.GENERIC_ERROR(
                helper="Grant not found or already revoked", status_code=404
            )

        now = datetime.now(timezone.utc).isoformat()
        with _session_perm_lock(
            grants_table=self._grants, session_id=grant["session_id"]
        ) as _lease:
            if not _lease.held:
                return SocaError.GENERIC_ERROR(
                    helper="This session's permissions are being updated; retry the revoke",
                    status_code=503,
                )

            # The push comes first: a grant flipped ahead of a refused push is
            # recorded as revoked while its guest keeps live access, and nothing
            # retries it. It stays ACTIVE instead, so a retry still removes it.
            perm_content = self._rebuild_session_perm(
                session_id=grant["session_id"],
                owner=grant["owner_username"],
                exclude_grant_ids=list(_lease.terminated) + [grant_id],
            )
            _perm_result = self._broker.update_session_permissions(
                session_id=grant["session_id"],
                owner=grant["owner_username"],
                permissions_content=perm_content,
            )
            if not (_perm_result and _perm_result.success):
                _perm_reason = getattr(_perm_result, "message", "no response")
                if self._session_is_live(session_id=grant["session_id"]):
                    logger.error(
                        "Broker permission removal failed during revoke of grant "
                        "%s (session=%s): %s",
                        grant_id,
                        grant["session_id"],
                        _perm_reason,
                    )
                    return SocaError.GENERIC_ERROR(
                        helper=f"Unable to remove {grant.get('guest_username')} from "
                        f"the live session: {_perm_reason}. The share is still "
                        f"active, retry the revoke.",
                        status_code=502,
                    )
                # A session the broker no longer lists has no permission file to
                # update, and revoke must stay idempotent for it.
                logger.warning(
                    "Broker permission removal failed during revoke of grant %s "
                    "and session %s is no longer known to the broker, revoking "
                    "the record: %s",
                    grant_id,
                    grant["session_id"],
                    _perm_reason,
                )

            _record_terminated_grant(
                grants_table=self._grants,
                session_id=grant["session_id"],
                grant_id=grant_id,
                terminated=_lease.terminated,
            )
            try:
                self._grants.update_item(
                    Key={"pk": grant_id, "sk": "GRANT"},
                    UpdateExpression="SET #s = :revoked, revoked_at = :now, revoked_by = :by",
                    ConditionExpression="#s = :active",
                    ExpressionAttributeNames={"#s": "status"},
                    ExpressionAttributeValues={
                        ":revoked": "REVOKED",
                        ":now": now,
                        ":by": revoked_by,
                        ":active": "ACTIVE",
                    },
                )
            except Exception as _err:
                # The conditional write picks one winner between two revokes.
                if "ConditionalCheckFailed" in str(_err):
                    return SocaError.GENERIC_ERROR(
                        helper="Grant not found or already revoked", status_code=404
                    )
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to revoke grant {grant_id} because of {_err}",
                    status_code=500,
                )

        logger.info(f"Grant revoked: {grant_id} by {revoked_by}")
        return SocaResponse(
            success=True,
            message={**grant, "status": "REVOKED", "revoked_at": now, "revoked_by": revoked_by},
        )

    def _session_is_live(self, *, session_id: str) -> bool:
        """Whether the broker still lists this session.

        A broker that cannot answer counts as live: a refused permission push
        must not be recorded as a completed revoke on a session that may still
        be running.
        """
        _sessions = self._broker.describe_sessions(timeout=10.0, retries=1)
        if not (_sessions and _sessions.success):
            logger.warning(
                "unable to confirm session %s with the broker, treating it as "
                "live: %s",
                session_id,
                getattr(_sessions, "message", "no response"),
            )
            return True
        for _session in (_sessions.message or {}).get("Sessions", []):
            if session_id in (_session.get("Id"), _session.get("Name")):
                return True
        return False

    def rebuild_all_active_session_perms(self, force_supervised: bool = False) -> SocaResponse:
        """Push a freshly built .perm to every session that has an active grant.

        force_supervised also clears the stored unsupervised flag, so every later
        rebuild, including the expiry Lambda's, keeps the grant supervised.
        """
        _owners = {}
        _failed = []
        for _grant in self.list_all_active_grants():
            if force_supervised and _grant.get("unsupervised"):
                try:
                    self._grants.update_item(
                        Key={"pk": _grant["pk"], "sk": "GRANT"},
                        UpdateExpression="SET unsupervised = :f",
                        ExpressionAttributeValues={":f": False},
                    )
                except Exception as _err:
                    _failed.append({"grant_id": _grant.get("pk"), "error": str(_err)})
            if _grant.get("session_id") and _grant.get("owner_username"):
                _owners.setdefault(_grant["session_id"], _grant["owner_username"])
        _rebuilt = 0
        for _session_id, _owner in sorted(_owners.items()):
            with _session_perm_lock(grants_table=self._grants, session_id=_session_id) as _lease:
                if not _lease.held:
                    _failed.append({"session_id": _session_id, "error": "lease held"})
                    continue
                _pushed = self._broker.update_session_permissions(
                    session_id=_session_id,
                    owner=_owner,
                    permissions_content=self._rebuild_session_perm(
                        session_id=_session_id,
                        owner=_owner,
                        exclude_grant_ids=list(_lease.terminated),
                    ),
                )
                if not (_pushed and _pushed.success):
                    _failed.append(
                        {"session_id": _session_id, "error": getattr(_pushed, "message", "no response")}
                    )
                    continue
                _rebuilt += 1
        return SocaResponse(
            success=not _failed,
            message={"rebuilt": _rebuilt, "failed": _failed},
        )

    def _rebuild_session_perm(
        self, *, session_id: str, owner: str, exclude_grant_ids: Optional[list] = None
    ) -> str:
        """
        Build a complete .perm file for a session from its currently-active
        grants. Always includes the owner with full control. Each remaining
        active guest is added with their stored permission flags.

        exclude_grant_ids drops grants whose terminal status may not have
        reached session-index yet, which is eventually consistent.
        """
        active = self.list_grants_for_session(session_id=session_id, status="ACTIVE")
        _excluded = set(exclude_grant_ids or [])
        _unsupervised_allowed = self._cluster_allows_unsupervised()
        lines = ["[permissions]", "%owner% allow builtin"]
        for g in active:
            if g["pk"] in _excluded:
                continue
            if not _perm_username_ok(
                value=g.get("guest_username")
            ) or not _perm_flags_ok(values=g.get("permissions")):
                logger.error(
                    "Dropping grant %s from the session permissions file: "
                    "guest name or permission value is not usable",
                    g.get("pk"),
                )
                continue
            _unsupervised = bool(g.get("unsupervised")) and _unsupervised_allowed
            flags = " ".join(g.get("permissions", []))
            if _unsupervised and "unsupervised-access" not in g.get("permissions", []):
                flags += " unsupervised-access"
            if flags:
                lines.append(f"{g['guest_username']} allow {flags}")
            # Supervised guests MUST be EXPLICITLY denied unsupervised-access to
            # arm DCV's supervised auto-disconnect: a user explicitly denied
            # unsupervised-access cannot connect while the owner is absent and is
            # dropped when no connected user holds it (the owner holds it via
            # 'builtin'). This REQUIRES the DCV host to run with
            # [security] supervision-control=enforced; with the default
            # ('disabled') DCV ignores unsupervised-access entirely.
            if not _unsupervised:
                lines.append(f"{g['guest_username']} deny unsupervised-access")
        return "\n".join(lines) + "\n"

    def list_grants_for_session(self, session_id: str, status: str = "ACTIVE") -> list[dict]:
        """List grants for a specific session."""
        resp = self._grants.query(
            IndexName="session-index",
            KeyConditionExpression="session_id = :sid",
            FilterExpression="#s = :status",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":sid": session_id, ":status": status},
        )
        return _jsonsafe(resp.get("Items", []))

    def list_grants_for_guest(self, guest_username: str, status: str = "ACTIVE") -> list[dict]:
        """List grants shared TO a specific user (for 'shared to me' tiles)."""
        resp = self._grants.query(
            IndexName="guest-index",
            KeyConditionExpression="guest_username = :user",
            FilterExpression="#s = :status",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":user": guest_username, ":status": status},
        )
        return _jsonsafe(resp.get("Items", []))

    def get_grant(self, grant_id: str) -> Optional[dict]:
        """Get a single grant by ID."""
        resp = self._grants.get_item(Key={"pk": grant_id, "sk": "GRANT"})
        return _jsonsafe(resp.get("Item"))

    def count_active_grants_for_session(self, session_id: str) -> int:
        """Count active grants on a session (drives the 'Shared (N)' tile badge)."""
        return len(self.list_grants_for_session(session_id=session_id, status="ACTIVE"))

    def list_all_active_grants(self) -> list[dict]:
        """Scan all ACTIVE grants cluster-wide (admin Active Shares view)."""
        items, kwargs = [], {
            "FilterExpression": "#s = :active AND #sk = :grant",
            "ExpressionAttributeNames": {"#s": "status", "#sk": "sk"},
            "ExpressionAttributeValues": {":active": "ACTIVE", ":grant": "GRANT"},
        }
        while True:
            resp = self._grants.scan(**kwargs)
            items.extend(resp.get("Items", []))
            lek = resp.get("LastEvaluatedKey")
            if not lek:
                break
            kwargs["ExclusiveStartKey"] = lek
        return _jsonsafe(items)

    def list_all_grants(self, status: Optional[str] = None) -> list[dict]:
        """Scan ALL grants cluster-wide (admin history/audit view). When
        `status` is given (e.g. REVOKED, EXPIRED, ACTIVE) filter to it;
        otherwise return every grant regardless of status."""
        items = []
        # The sk filter keeps the per-session lease rows out of the view.
        kwargs = {
            "FilterExpression": "#sk = :grant",
            "ExpressionAttributeNames": {"#sk": "sk"},
            "ExpressionAttributeValues": {":grant": "GRANT"},
        }
        if status:
            kwargs = {
                "FilterExpression": "#s = :st AND #sk = :grant",
                "ExpressionAttributeNames": {"#s": "status", "#sk": "sk"},
                "ExpressionAttributeValues": {":st": status, ":grant": "GRANT"},
            }
        while True:
            resp = self._grants.scan(**kwargs)
            items.extend(resp.get("Items", []))
            lek = resp.get("LastEvaluatedKey")
            if not lek:
                break
            kwargs["ExclusiveStartKey"] = lek
        return _jsonsafe(items)

    def record_connection(self, grant_id: str, connected_by: str) -> None:
        """Audit: stamp a successful (identity-verified) nonce consume on the
        grant -- when the guest actually connected, who, and a running count.
        Best-effort; never raises into the connect flow."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            self._grants.update_item(
                Key={"pk": grant_id, "sk": "GRANT"},
                UpdateExpression=(
                    "SET last_connected_at = :now, last_connected_by = :who "
                    "ADD connect_count :one"
                ),
                ExpressionAttributeValues={":now": now, ":who": connected_by, ":one": 1},
            )
        except Exception as err:
            logger.warning(f"record_connection failed for grant {grant_id}: {err}")

    def revoke_all_for_session(self, session_id: str, revoked_by: str) -> int:
        """
        Revoke every active grant on a session. Called when a session is
        terminated (user delete, pool recycle, admin kill) so guest access
        does not outlive the session. Returns count revoked.

        No broker .perm rewrite is attempted -- the session is going away, so
        there is nothing to update. DDB records are flipped to REVOKED for the
        audit trail and to keep 'shared to me' tiles accurate.
        """
        active = self.list_grants_for_session(session_id=session_id, status="ACTIVE")
        now = datetime.now(timezone.utc).isoformat()
        for g in active:
            self._grants.update_item(
                Key={"pk": g["pk"], "sk": "GRANT"},
                UpdateExpression="SET #s = :revoked, revoked_at = :now, revoked_by = :by",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":revoked": "REVOKED",
                    ":now": now,
                    ":by": revoked_by,
                },
            )
        if active:
            logger.info(
                f"Revoked {len(active)} active grant(s) on terminated session {session_id}"
            )
        return len(active)

    def is_profile_in_use(self, profile_id: str) -> bool:
        """True if any ACTIVE grant references this profile (blocks hard-delete)."""
        # Paginate: a FilterExpression scan with Limit caps items EVALUATED, not
        # matched -- Limit=1 could miss an active grant on a later page and let a
        # still-in-use profile be deleted. Walk all pages until a match or EOF.
        _kwargs = {
            "FilterExpression": "profile_id = :pid AND #s = :active",
            "ExpressionAttributeNames": {"#s": "status"},
            "ExpressionAttributeValues": {":pid": profile_id, ":active": "ACTIVE"},
            "ProjectionExpression": "pk",
        }
        while True:
            resp = self._grants.scan(**_kwargs)
            if resp.get("Items"):
                return True
            if "LastEvaluatedKey" not in resp:
                return False
            _kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    @staticmethod
    def _validate_scope(
        share_scope: str,
        owner_projects: Optional[list],
        guest_projects: Optional[list],
        guest_username: str,
    ) -> SocaResponse:
        """Enforce share_scope from the session's VDI Profile."""
        if share_scope == "none":
            return SocaError.GENERIC_ERROR(
                helper="Sharing is disabled for this session's VDI profile",
                status_code=403,
            )
        if share_scope == "project":
            if not owner_projects or not guest_projects:
                return SocaError.GENERIC_ERROR(
                    helper=f"Cannot share to {guest_username}: project membership unknown",
                    status_code=403,
                )
            if not set(owner_projects) & set(guest_projects):
                return SocaError.GENERIC_ERROR(
                    helper=f"Cannot share to {guest_username}: not in a shared project "
                    "(scope=project requires overlapping project membership)",
                    status_code=403,
                )
        return SocaResponse(success=True, message="scope ok")

    def _validate_cluster_mode(self) -> SocaResponse:
        """Check cluster-level allowed_sharing_modes includes a non-none mode."""
        if not self._get_config_key:
            return SocaResponse(success=True, message="no config resolver")
        allowed = self._get_config_key(
            key_name="Config.dcv.session_sharing.allowed_sharing_modes",
            expected_type=list,
            default=["none", "secure"],
            required=False,
        )
        active_modes = [m for m in allowed if m != "none"]
        if not active_modes:
            return SocaError.GENERIC_ERROR(
                helper="Session sharing is disabled cluster-wide (allowed_sharing_modes=[none])",
                status_code=403,
            )
        return SocaResponse(success=True, message="mode ok")

    def _cluster_allows_unsupervised(self) -> bool:
        """Cluster-wide policy: may a share grant owner-less (unsupervised)
        access at all? Default True (preserves per-share/per-profile control).
        When False, all grants are forced supervised regardless of request."""
        if not self._get_config_key:
            return True
        return bool(self._get_config_key(
            key_name="Config.dcv.session_sharing.allow_unsupervised_access",
            expected_type=bool,
            default=True,
            required=False,
        ))
