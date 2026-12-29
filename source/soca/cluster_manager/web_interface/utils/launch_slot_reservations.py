# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Per-user launch slot reservations.

A per-user concurrency cap read with a plain count and acted on seconds later
(bootstrap upload, quota check, RunInstances dry run, CreateStack) admits every
parallel request from one user, because none of them has written its session row
yet. A reservation row makes those in-flight launches visible to the next count,
and a per-user lock makes the count and the reservation a single step.

Scope of the lock: it is taken immediately before one COUNT, one DELETE of
expired rows and one INSERT, all against this table, and released by the commit
that ends them. No AWS call, no HTTP call and no other table is touched while it
is held, and it is keyed on (owner, resource), so two users never wait on each
other.

The table is created by db.create_all on web app boot, like every other table
here. EDH has no column-migration mechanism, so this is a new table rather than
a column on an existing one.
"""

import hashlib
import logging
from datetime import datetime, timezone

from sqlalchemy import UniqueConstraint, text
from sqlalchemy.exc import IntegrityError

from extensions import db
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# A reservation is released when the request ends, so this only bounds a worker
# that died mid-launch.
RESERVATION_TTL_SECONDS = 600


class LaunchSlotReservations(db.Model):
    """One in-flight launch holding a slot against a per-user cap."""

    __tablename__ = "launch_slot_reservations"
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    owner = db.Column(db.String(255), nullable=False, index=True)
    resource = db.Column(db.String(64), nullable=False)
    slot = db.Column(db.Integer, nullable=False)
    session_uuid = db.Column(db.String(64), nullable=False, index=True)
    created_epoch = db.Column(db.Integer, nullable=False)
    __table_args__ = (
        UniqueConstraint("owner", "resource", "slot", name="uq_launch_slot"),
    )


def _now_epoch() -> int:
    _cast = SocaCastEngine(data=datetime.now(timezone.utc).timestamp()).cast_as(
        expected_type=int
    )
    if _cast.get("success") is not True:
        logger.error("could not read the current epoch as an integer")
        return 0
    return _cast.get("message")


def _lock_key(owner: str, resource: str) -> int:
    _digest = hashlib.blake2b(
        f"{owner}|{resource}".encode("utf-8"), digest_size=8
    ).digest()
    return int.from_bytes(_digest, "big", signed=True)


def _take_user_lock(owner: str, resource: str) -> None:
    """Serialize one user's count-and-reserve.

    Postgres gets a transaction-scoped advisory lock, released by the commit
    below. On SQLite, the legacy local-file provider, there is no advisory lock
    and the unique slot constraint is the arbiter instead.
    """
    try:
        if db.session.get_bind().dialect.name != "postgresql":
            return
        db.session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": _lock_key(owner=owner, resource=resource)},
        )
    except Exception as err:
        logger.warning(
            "launch slot lock for %s/%s unavailable: %s", owner, resource, err
        )


def reserve_launch_slot(
    owner: str, resource: str, limit: int, session_uuid: str, count_active
) -> SocaResponse:
    """Hold one slot of `limit` for a launch that has not written its row yet.

    count_active is called inside the lock and returns the committed active
    session count for this owner and resource. Returns success=False when the
    cap is reached, with a user-facing message. A store failure returns
    success=True so the caller's own count check stays the gate rather than the
    launch being refused.
    """
    if not owner or not session_uuid:
        return SocaError.GENERIC_ERROR(
            helper="owner and session_uuid are required to reserve a launch slot"
        )
    _limit_cast = SocaCastEngine(data=limit).cast_as(expected_type=int)
    if _limit_cast.get("success") is not True:
        # Fail open, as a store failure does below: an unreadable limit is a
        # configuration problem and must not refuse every launch.
        logger.warning("launch slot limit %s is not an integer", limit)
        return SocaResponse(success=True, message=None)
    _limit = _limit_cast.get("message")
    if not Validators.is_int_greater_than(value=_limit, other=0):
        return SocaResponse(success=True, message=None)

    try:
        _take_user_lock(owner=owner, resource=resource)
        LaunchSlotReservations.query.filter(
            LaunchSlotReservations.owner == owner,
            LaunchSlotReservations.resource == resource,
            LaunchSlotReservations.created_epoch < _now_epoch() - RESERVATION_TTL_SECONDS,
        ).delete(synchronize_session=False)
        db.session.flush()

        _rows = LaunchSlotReservations.query.filter(
            LaunchSlotReservations.owner == owner,
            LaunchSlotReservations.resource == resource,
        ).all()
        _taken = {_row.slot for _row in _rows}
        _in_flight = sum(1 for _row in _rows)
        _active = count_active()

        if Validators.is_int_greater_or_equal(
            value=_active + _in_flight, other=_limit
        ):
            db.session.commit()
            return SocaResponse(
                success=False,
                message=f"{_active + _in_flight} of {_limit} allowed sessions are already in use or starting.",
            )

        # Slots start above the committed active count so the slot space stands
        # for total capacity, not just in-flight capacity. Without that offset
        # the unique constraint only stops two requests taking the SAME slot,
        # and wherever the advisory lock is a no-op (SQLite) two requests that
        # both read active=1, in_flight=0 against a cap of 2 each take a
        # different free slot and admit a third session.
        for _slot in range(_active, _limit):
            if _slot in _taken:
                continue
            db.session.add(
                LaunchSlotReservations(
                    owner=owner,
                    resource=resource,
                    slot=_slot,
                    session_uuid=session_uuid,
                    created_epoch=_now_epoch(),
                )
            )
            try:
                db.session.commit()
            except IntegrityError:
                # Another request took this slot first; the next free one, if
                # any, is still within the cap.
                db.session.rollback()
                _taken.add(_slot)
                continue
            return SocaResponse(success=True, message=_slot)

        db.session.commit()
        return SocaResponse(
            success=False,
            message=f"{_limit} of {_limit} allowed sessions are already in use or starting.",
        )
    except Exception as err:
        db.session.rollback()
        logger.warning(
            "launch slot reservation for %s/%s unavailable, falling back to the "
            "plain count check: %s",
            owner,
            resource,
            err,
        )
        return SocaResponse(success=True, message=None)


def release_launch_slot(session_uuid: str) -> SocaResponse:
    """Free a reservation once the launch has its session row, or has failed."""
    if not session_uuid:
        return SocaResponse(success=True, message=0)
    try:
        _released = LaunchSlotReservations.query.filter(
            LaunchSlotReservations.session_uuid == session_uuid
        ).delete(synchronize_session=False)
        db.session.commit()
        return SocaResponse(success=True, message=_released)
    except Exception as err:
        db.session.rollback()
        logger.warning(
            "launch slot release for %s failed, the TTL will expire it: %s",
            session_uuid,
            err,
        )
        return SocaError.DB_ERROR(
            query="launch_slot_reservations",
            helper=f"Unable to release launch slot for {session_uuid} due to {err}",
        )
