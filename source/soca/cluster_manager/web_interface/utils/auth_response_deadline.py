# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Answer every authentication FAILURE at a fixed deadline, so the time a reply
takes carries no information about whether the account exists.

A directory bind costs measurably more for an account that exists, and EDH
cannot make the bind constant-time, so it controls the one thing it owns: when
it answers. A failure is held until `auth_response_deadline_ms` after the
request started, whatever the backend did. A SUCCESS is released immediately --
timing a login whose password the caller already has reveals nothing.

The hold is applied by one decorator, placed outermost on every route that
accepts a password, so a branch returning before the password check is held
too. A response is released early only where a view explicitly calls
release_without_hold().

The BIND must be bounded below the deadline, or a slow bind is answered late
and its duration becomes observable. bind_timeout_seconds() is that bound, and
the authentication endpoint applies it to its directory connection.

Only the bind. Work that happens after a successful bind -- a second lookup, a
group check -- needs valid credentials for the account, so its duration reveals
nothing and it runs on the ordinary budget. Bounding it to the deadline instead
would answer a slow but valid login as a bad password.

A hold occupies a worker slot for the whole deadline, so the number in flight
is capped per worker. Over the cap a request is refused immediately WITHOUT
contacting the directory. That refusal reads a counter, never the username, so
it is identical for an account that exists and one that does not.
"""

import logging
import math
import threading
import time
from functools import wraps

from cachetools import TTLCache, cached
from flask import g

from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")

DEADLINE_CONFIG_KEY = "/configuration/WebInterface/auth_response_deadline_ms"
MAX_HOLDS_CONFIG_KEY = (
    "/configuration/WebInterface/auth_response_max_concurrent_holds"
)

# Every failed authentication answers at this many milliseconds. It has to
# clear the slowest supported directory, because a bind that overruns it is
# answered late; an on-premises or VPN-reached domain controller is the case
# that sets it, not an in-VPC one. 0 disables the hold entirely.
DEFAULT_DEADLINE_MS = 2500

# Holds in flight per worker before a request is refused without a bind.
# 5 workers x 512 greenlets is 2560 slots, which edhwebui.sh sizes for ~1000
# concurrent event-stream connections, so holds may claim a quarter of one
# worker's slots and no more.
DEFAULT_MAX_CONCURRENT_HOLDS = 128

# Headroom between the bind timeout and the deadline, covering the hop from the
# endpoint that binds back to the route that answers.
BIND_TIMEOUT_MARGIN_MS = 250

# Used when the hold is disabled: the connection is left unbounded, which is
# how it behaved before the hold existed.
DISABLED_BIND_TIMEOUT_SECONDS = None

# The config values are read through a short TTL. Without it every failed login
# pays a parameter-store round trip, and that read would sit inside the window
# being measured.
CONFIG_TTL_SECONDS = 60

_RELEASE_ATTRIBUTE = "edh_auth_release_without_hold"

_holds_lock = threading.Lock()
_holds_in_flight = 0


def _read_int_config(key: str, default: int, minimum: int) -> int:
    """
    An integer config value, or the shipped default. Same-file helper.

    Never raises: a config read that fails must not break a login, and
    returning 0 on a transient failure would disable the hold silently, so the
    default is used instead.
    """
    try:
        _raw = SocaConfig(key=key).get_value(
            return_as=str, default=None, allow_unknown_key=True
        )
        # An absent key returns success=False with an explanatory sentence in
        # `message`, not None. Casting that sentence yields a failure, so the
        # success flag is what decides.
        if _raw is None or not getattr(_raw, "success", False):
            return default
        _value = getattr(_raw, "message", None)
        if _value in (None, "", "None"):
            return default
        _cast = SocaCastEngine(data=_value).cast_as(expected_type=int)
        if _cast is None or not _cast.success or _cast.message < minimum:
            logger.warning(
                "Invalid %s value %r; using the default %d",
                key,
                _value,
                default,
            )
            return default
        return _cast.message
    except Exception as err:
        logger.debug("Could not read %s: %s", key, err)
        return default


@cached(TTLCache(maxsize=1, ttl=CONFIG_TTL_SECONDS), lock=threading.Lock())
def _deadline_ms() -> int:
    """The configured deadline, or the shipped default. Same-file helper."""
    return _read_int_config(
        key=DEADLINE_CONFIG_KEY, default=DEFAULT_DEADLINE_MS, minimum=0
    )


@cached(TTLCache(maxsize=1, ttl=CONFIG_TTL_SECONDS), lock=threading.Lock())
def _max_concurrent_holds() -> int:
    """The configured hold budget, or the shipped default. Same-file helper."""
    return _read_int_config(
        key=MAX_HOLDS_CONFIG_KEY,
        default=DEFAULT_MAX_CONCURRENT_HOLDS,
        minimum=1,
    )


def _acquire_hold_slot(budget: int) -> bool:
    """Claim a hold slot, or report the budget is full. Same-file helper."""
    global _holds_in_flight
    with _holds_lock:
        if _holds_in_flight >= budget:
            return False
        _holds_in_flight += 1
        return True


def _release_hold_slot() -> None:
    """Give a hold slot back. Same-file helper."""
    global _holds_in_flight
    with _holds_lock:
        if _holds_in_flight > 0:
            _holds_in_flight -= 1


def _hold_until_deadline(
    started_ns: int, deadline_ms: int, endpoint: str
) -> dict:
    """
    Sleep until deadline_ms after started_ns. Same-file helper.

    Returns {"elapsed_ms", "deadline_ms", "slept_ms", "overran"}.
    """
    _elapsed_ms = (time.perf_counter_ns() - started_ns) / 1e6
    _remaining_ms = deadline_ms - _elapsed_ms

    if _remaining_ms > 0:
        time.sleep(_remaining_ms / 1000.0)
        return {
            "elapsed_ms": _elapsed_ms,
            "deadline_ms": deadline_ms,
            "slept_ms": _remaining_ms,
            "overran": False,
        }

    # Logged, never published as a metric. An inline CloudWatch call costs tens
    # of milliseconds and would fire only on this branch, which correlates with
    # the slower real-account bind, so publishing here would reintroduce the
    # differential the deadline closes. An overrun means the backend timeout is
    # not holding below the deadline and this response was observable.
    logger.warning(
        "Authentication failure at %s took %.1fms, past the %dms deadline, so "
        "it was answered late and its duration was observable. Raise %s above "
        "the directory's worst case.",
        endpoint,
        _elapsed_ms,
        deadline_ms,
        DEADLINE_CONFIG_KEY,
    )
    return {
        "elapsed_ms": _elapsed_ms,
        "deadline_ms": deadline_ms,
        "slept_ms": 0.0,
        "overran": True,
    }


def constant_time_auth_response(endpoint: str, shed_response, exempt_request=None):
    """
    Hold this view's failure responses to the configured deadline.

    Place it OUTERMOST on any route that accepts a password, above the feature
    flag gate, so a branch that returns before the password is ever checked is
    held as well.

    Holding is the default and releasing is the exception: a view that returns
    without calling release_without_hold() is held. A new early return
    therefore joins the invariant instead of escaping it.

    `shed_response` is a no-argument callable returning what this surface
    answers when the hold budget is full -- a redirect for a browser route, a
    JSON body for an API one. It must not contact the directory.

    `exempt_request` is a no-argument callable for a route that can also be
    reached by a caller holding a service credential. True means this request
    will not bind, so it claims no hold slot and is not held: a flood of failed
    logins must not shed a trusted service call that has no bind to time. Use
    it ONLY where the credential is checked before any directory lookup; a
    predicate that can be true for an unauthenticated caller reopens the
    oracle on that route.
    """

    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            _started_ns = time.perf_counter_ns()
            _deadline = _deadline_ms()

            if _deadline <= 0:
                return f(*args, **kwargs)

            if exempt_request is not None and exempt_request():
                return f(*args, **kwargs)

            if not _acquire_hold_slot(budget=_max_concurrent_holds()):
                logger.warning(
                    "Authentication at %s refused without a directory bind: "
                    "%d holds already in flight on this worker. Raise %s, or "
                    "rate-limit the callers.",
                    endpoint,
                    _max_concurrent_holds(),
                    MAX_HOLDS_CONFIG_KEY,
                )
                return shed_response()

            try:
                setattr(g, _RELEASE_ATTRIBUTE, False)
                try:
                    _response = f(*args, **kwargs)
                except Exception:
                    # An unhandled failure is held too. Whether a code path
                    # raises can itself depend on the account, so releasing it
                    # early would reopen the timing channel.
                    _hold_until_deadline(
                        started_ns=_started_ns,
                        deadline_ms=_deadline,
                        endpoint=endpoint,
                    )
                    raise
                if not getattr(g, _RELEASE_ATTRIBUTE, False):
                    _hold_until_deadline(
                        started_ns=_started_ns,
                        deadline_ms=_deadline,
                        endpoint=endpoint,
                    )
                return _response
            finally:
                _release_hold_slot()

        return wrapped

    return decorator


SHED_STATUS_CODE = 503
SHED_MESSAGE = "Authentication is temporarily unavailable. Try again shortly."


def shed_retry_after_header() -> SocaResponse:
    """Retry-After for a shed reply: one deadline, when a hold slot frees."""
    _seconds = max(1, math.ceil(_deadline_ms() / 1000.0))
    return SocaResponse(success=True, message={"Retry-After": f"{_seconds}"})


def release_without_hold() -> SocaResponse:
    """
    Release this response immediately instead of holding it to the deadline.

    For a success, and for a failure that can only be reached with valid
    credentials for the account -- group policy, people-OU misconfiguration, a
    user absent from the controller. Neither says anything about which
    usernames exist, and holding them would make a blocked user wait the full
    deadline for a message that is already specific to them.
    """
    try:
        setattr(g, _RELEASE_ATTRIBUTE, True)
        return SocaResponse(success=True, message=True)
    except Exception as err:
        logger.debug("Could not mark the response as released: %s", err)
        return SocaResponse(success=True, message=False)


def bind_timeout_seconds() -> SocaResponse:
    """
    The cap the authentication endpoint puts on its directory connection.

    The deadline can only be met if a failed bind is known before it, so this
    sits one margin below the deadline: a bind that times out is still reported
    as a failure, held, and answered on time rather than late.

    None means no cap, which is what a disabled hold wants.
    """
    _deadline = _deadline_ms()
    if _deadline <= 0:
        return SocaResponse(success=True, message=DISABLED_BIND_TIMEOUT_SECONDS)
    _budget_ms = max(1, _deadline - BIND_TIMEOUT_MARGIN_MS)
    return SocaResponse(success=True, message=_budget_ms / 1000.0)


def holds_in_flight() -> SocaResponse:
    """How many holds this worker currently has open."""
    with _holds_lock:
        return SocaResponse(success=True, message=_holds_in_flight)
