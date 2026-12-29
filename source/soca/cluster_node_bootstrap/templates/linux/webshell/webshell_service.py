#!/usr/bin/env python3
######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#  SPDX-License-Identifier: Apache-2.0                                                                                #
######################################################################################################################
"""
EDH Webshell Service
====================

Runs on Login Nodes. Accepts WebSocket connections from the SOCA WebUI, validates
the caller's identity against the controller using the existing X-EDH-USER /
X-EDH-TOKEN headers, then attaches the caller to a per-user tmux session via a
PTY. tmux gives the user suspend/resume semantics: closing the browser tab does
not kill the shell, and reconnecting reattaches to the same session.

Design notes
------------
* Auth is transitive: this service does NOT implement authentication itself. It
  propagates the user-supplied X-EDH-USER / X-EDH-TOKEN to the controller's
  /api/user/webshell/validate endpoint and only proceeds if the controller
  confirms the credential may open a shell and names the same user.
* The process runs as root (required for setuid to the target user) but drops
  privileges immediately after forking the PTY, so the user's shell runs under
  their own uid/gid.
* tmux session name is `edh_<user>` so re-attach is automatic.
* The service listens on 0.0.0.0:918 by default, a privileged port so no local
  user on this multi-tenant node can bind it; the ALB health check and
  ingress rules are configured to route /web_terminal/endpoint/* to this port.

Environment variables
---------------------
EDH_WEBSHELL_LISTEN_HOST          default 0.0.0.0 (ALB target group reaches us directly)
EDH_WEBSHELL_LISTEN_PORT          default 918
EDH_WEBSHELL_CONTROLLER_URL       required, e.g. https://controller.internal:8443
EDH_WEBSHELL_LOG_LEVEL            default INFO
EDH_WEBSHELL_IDLE_SECONDS         default 1800  (30m) - close after no I/O for this long
EDH_WEBSHELL_MAX_SESSION_SECONDS  default 0     (disabled) - hard wall-clock cap on session lifetime
EDH_WEBSHELL_IDLE_TIMEOUT         deprecated -- previously used as wall-clock cap (misnamed); honoured
                                  as MAX_SESSION_SECONDS for backwards compatibility when set.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import pty
import pwd
import re
import signal
import struct
import subprocess
import sys
import termios
import time
from typing import Optional

try:
    import websockets
except ImportError:
    # Don't hard-fail at import time - let the module be importable for
    # unit tests that exercise pure logic like _extract_credentials. The
    # real check is in _main() below, which is only reached at service startup.
    websockets = None  # type: ignore[assignment]

# Connection type handed to _handle_connection by websockets.serve(). Since
# websockets 14 that is the new asyncio ServerConnection; before it, the
# legacy WebSocketServerProtocol. Used for annotations only: the runtime
# differences are confined to _ws_request_path() / _ws_request_headers().
try:
    from websockets.asyncio.server import ServerConnection as WebSocketServerProtocol
except ImportError:
    try:
        from websockets.server import WebSocketServerProtocol  # websockets < 14
    except ImportError:
        WebSocketServerProtocol = None  # type: ignore[assignment,misc]

try:
    import requests
except ImportError:
    requests = None  # type: ignore[assignment]

# Both controller callbacks below pass verify=False against the controller's
# self-signed certificate, and the health endpoint polls on a fixed interval,
# so the warning repeated ~11.5k times a day per login node. Suppressing it
# changes no TLS behaviour; it only restates the nosec comments at the call
# sites. Same posture as utils/dcv_broker_client.py. Verifying for real needs
# the controller cert distributed to login nodes, which is tracked separately.
try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:  # pragma: no cover - urllib3 ships with requests
    pass

# boto3 is used only for CloudWatch metric emission. Import failure is
# non-fatal: metrics just won't be sent. The service and auth still work.
try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    boto3 = None  # type: ignore[assignment]
    BotoCoreError = ClientError = Exception  # type: ignore[assignment,misc]

# utmp/wtmp registration so `who`/`w`/`last` see webshell sessions. Module
# is import-safe on non-Linux (returns False from add/remove). See module
# docstring for the rationale.
try:
    from . import webshell_utmp  # type: ignore[import-not-found]
except ImportError:
    try:
        import webshell_utmp  # type: ignore[no-redef]
    except ImportError:
        webshell_utmp = None  # type: ignore[assignment]


LISTEN_HOST = os.environ.get("EDH_WEBSHELL_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("EDH_WEBSHELL_LISTEN_PORT", "918"))
# Health check is served on a separate HTTP-only port so the ALB can reach
# it with a plain GET /healthz. The main WebSocket port does not speak HTTP
# (the websockets library answers every non-upgrade request with 426).
# Set EDH_WEBSHELL_HEALTH_PORT=0 to disable the health port entirely.
HEALTH_PORT = int(os.environ.get("EDH_WEBSHELL_HEALTH_PORT", "919"))
# Port the SSH daemon should be listening on, checked by /healthz/sshd.
SSHD_PORT = int(os.environ.get("EDH_WEBSHELL_SSHD_PORT", "22"))
CONTROLLER_URL = os.environ.get("EDH_WEBSHELL_CONTROLLER_URL", "").rstrip("/")
# Controller route that decides whether a credential may open a shell.
_VALIDATE_PATH = "/api/user/webshell/validate"
# Idle timeout: close a connection after this many seconds of NO I/O on
# either pump (ws->pty or pty->ws). Active terminals never trip this.
# Default: 30 minutes - long enough to step away for coffee, short enough
# that abandoned tabs don't pin sidecar resources forever. The underlying
# tmux session is unaffected (re-attach reconnects).
IDLE_SECONDS = int(os.environ.get("EDH_WEBSHELL_IDLE_SECONDS", "1800"))
# Hard wall-clock cap on a single WebSocket connection regardless of
# activity. 0 disables the cap. Note this does NOT kill the tmux server -
# the user can immediately reconnect to the same session. The legacy
# EDH_WEBSHELL_IDLE_TIMEOUT env var was misnamed (it was actually a
# wall-clock cap, never an idle detector); we honour it as
# MAX_SESSION_SECONDS for backwards compatibility when explicitly set.
_legacy_max = os.environ.get("EDH_WEBSHELL_IDLE_TIMEOUT")
MAX_SESSION_SECONDS = int(
    os.environ.get("EDH_WEBSHELL_MAX_SESSION_SECONDS", _legacy_max or "0")
)
LOG_LEVEL = os.environ.get("EDH_WEBSHELL_LOG_LEVEL", "INFO").upper()

# Control-plane endpoints (list/kill tmux sessions) are NOT served by this
# sidecar. The controller invokes them via SSM Run Command against the
# login-node fleet (see installer/resources/src/helpers/webshell.py and
# source/soca/cluster_manager/web_interface/views/ssh.py). This sidecar
# now only serves the WebSocket terminal and the /healthz endpoint.
#
# Rationale: any IAM permission granted to the login-node EC2 instance
# role is also granted to every shell user via IMDSv2, and any local
# port the sidecar listens on is reachable by every local process. So
# the login node cannot be the trust source for cross-user operations
# like "list/kill another user's tmux session". The controller is the
# only admin-trusted host; it issues SSM Run Command (which AWS-SSM-agent
# executes as root, isolated from user processes) using the controller's
# own IAM identity. A malicious shell user on a login node has no path
# to impersonate the controller because they cannot themselves invoke
# ssm:SendCommand without IAM permission.

# CloudWatch metric emission. Off unless the operator explicitly sets a
# cluster id - we don't want unscoped "EDH/Webshell" metrics polluting
# account-level CloudWatch in shared accounts.
#
# Dimensions emitted:
#   - ClusterId    (e.g. "edh-prod1")
#   - InstanceId   (the login node emitting the metric, from IMDS)
CLUSTER_ID = os.environ.get("EDH_CLUSTER_ID", "")
CW_NAMESPACE = os.environ.get("EDH_WEBSHELL_CW_NAMESPACE", "EDH/Webshell")
METRICS_ENABLED = bool(CLUSTER_ID) and boto3 is not None
_cloudwatch_client = None  # Lazily initialised on first emit
_instance_id_cache: Optional[str] = None

# Username validation: POSIX-compliant, matches what the installer allows
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# Session name validation: matches the client-supplied session label that's
# concatenated into the tmux session name. Allow alnum + _ - and cap length
# so we never produce a tmux session string that trips tmux's own parsing.
# Example client values: "main", "popout-1", "popout-2".
_SESSION_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")

# EC2 instance id, as sent by the client in ?instance= when it is resuming a
# session it discovered on a specific login node. Only ever compared for
# equality against our own IMDS-derived id -- never shelled out -- but we
# validate the shape anyway so a junk value is ignored rather than compared.
_INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,32}$")

# WebSocket close codes this service originates. 4400-4499 mirror HTTP 4xx
# semantics; the client (static/js/webshell_tabs.js) branches on them:
#
#   4400  invalid session label            - client bug, do not retry
#   4401  authentication failed            - re-prime the auth cookie
#   4403  cross-origin upgrade rejected     - client bug, do not retry
#   4404  user not found on this host       - do not retry
#   4408  idle or max-duration timeout      - tmux SURVIVES, resume on demand
#   4409  wrong login node                  - retry so the ALB picks another
#   4410  session not on this node          - the session is gone, offer a new one
#   4500  failed to spawn shell             - node-level fault
_CLOSE_ORIGIN_REJECTED = 4403
_CLOSE_WRONG_NODE = 4409
_CLOSE_SESSION_GONE = 4410

# Used when SC_OPEN_MAX is unavailable or reports no limit.
_FD_LIMIT_FALLBACK = 65536

# PTY I/O is event-driven on the loop, so a session holds no thread.
_PTY_READ_BYTES = 4096

# `su` forwards SIGHUP and runs the PAM session close before it exits, so the
# wait below polls rather than expecting the child to be gone immediately.
_CHILD_REAP_SECONDS = 5.0
_CHILD_KILL_SECONDS = 2.0
_CHILD_REAP_POLL_SECONDS = 0.05

# Children a session's own wait could not collect. Swept on SIGCHLD. Only these
# pids are ever waited on: the tmux probes go through subprocess, which reaps
# its own child, and a wait on -1 here would steal it.
_unreaped_children: set = set()

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s [webshell] %(message)s",
)
logger = logging.getLogger("edh_webshell")


# ---------------------------------------------------------------------------
# CloudWatch metrics
# ---------------------------------------------------------------------------
#
# Metric emission is best-effort: any failure (boto3 not installed, no IAM
# permission, network error, throttling) is logged at DEBUG and ignored.
# The service's correctness must not depend on metrics landing.
#
# Metric names:
#   AuthSuccess        (Count) - controller accepted credentials
#   AuthFailure        (Count) - controller rejected credentials
#   AuthError          (Count) - network/transport error talking to controller
#   ConnectionOpened   (Count) - a browser successfully attached a PTY
#   ConnectionClosed   (Count) - a PTY was torn down (for any reason)
#   ActiveSessions     (Count) - gauge of currently-attached browsers


def _get_instance_id() -> Optional[str]:
    """Best-effort IMDSv2 lookup of our instance id. Cached after first call
    so we don't hit IMDS for every metric."""
    global _instance_id_cache
    if _instance_id_cache is not None:
        return _instance_id_cache or None
    if requests is None:
        _instance_id_cache = ""
        return None
    try:
        token_resp = requests.put(
            "http://169.254.169.254/latest/api/token",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
            timeout=1,
        )
        token_resp.raise_for_status()
        iid_resp = requests.get(
            "http://169.254.169.254/latest/meta-data/instance-id",
            headers={"X-aws-ec2-metadata-token": token_resp.text},
            timeout=1,
        )
        iid_resp.raise_for_status()
        _instance_id_cache = iid_resp.text.strip()
        return _instance_id_cache
    except Exception as exc:
        logger.debug("IMDS lookup for instance id failed: %s", exc)
        _instance_id_cache = ""
        return None


def _emit_metric(metric_name: str, value: float = 1.0, unit: str = "Count") -> None:
    """Send a single CloudWatch metric data point.

    Best-effort - any failure is swallowed with a DEBUG log. Called from
    sync contexts (it's a quick call) but guarded so it never blocks auth
    or connection handling for more than a few milliseconds.
    """
    if not METRICS_ENABLED:
        return

    global _cloudwatch_client
    if _cloudwatch_client is None:
        try:
            _cloudwatch_client = boto3.client("cloudwatch")
        except (BotoCoreError, ClientError, Exception) as exc:
            logger.debug("failed to initialise CloudWatch client: %s", exc)
            return

    dimensions = [{"Name": "ClusterId", "Value": CLUSTER_ID}]
    iid = _get_instance_id()
    if iid:
        dimensions.append({"Name": "InstanceId", "Value": iid})

    try:
        _cloudwatch_client.put_metric_data(
            Namespace=CW_NAMESPACE,
            MetricData=[
                {
                    "MetricName": metric_name,
                    "Value": value,
                    "Unit": unit,
                    "Dimensions": dimensions,
                }
            ],
        )
    except (BotoCoreError, ClientError) as exc:
        logger.debug("put_metric_data(%s) failed: %s", metric_name, exc)


# In-process session counter. Driven by _handle_connection; emits an
# ActiveSessions gauge periodically via _session_gauge_task.
_active_sessions = 0


class AuthError(Exception):
    """Raised when the caller's EDH credentials cannot be validated."""


class ActivityTracker:
    """Mutable container for the last I/O timestamp on a session.

    Both pump tasks call .bump() on every byte they push or pull, and the
    idle watchdog reads .last_ts to decide whether the session has been
    quiet long enough to close. Using a tiny class (rather than a list or
    closure-cell) keeps the call sites self-documenting.
    """

    __slots__ = ("last_ts",)

    def __init__(self) -> None:
        # asyncio.get_event_loop().time() is monotonic, so we don't have to
        # worry about wall-clock jumps invalidating idle measurements.
        self.last_ts = asyncio.get_event_loop().time()

    def bump(self) -> None:
        self.last_ts = asyncio.get_event_loop().time()


async def _idle_watchdog(
    activity: "ActivityTracker",
    ws: WebSocketServerProtocol,
    *,
    idle_seconds: int,
    max_session_seconds: int,
) -> None:
    """Close `ws` once it has been idle for `idle_seconds`, OR once
    `max_session_seconds` of wall-clock time has elapsed (when set).

    Polls every `min(idle_seconds, 30)` seconds so the worst-case overshoot
    is bounded. A zero/negative idle_seconds disables idle detection (we
    only enforce the wall-clock cap, if any).
    """
    if idle_seconds <= 0 and max_session_seconds <= 0:
        # Nothing to enforce - sleep forever.
        await asyncio.Future()
        return

    loop = asyncio.get_event_loop()
    started_at = loop.time()
    poll_interval = max(1, min(idle_seconds if idle_seconds > 0 else 30, 30))

    while True:
        await asyncio.sleep(poll_interval)
        now = loop.time()
        if idle_seconds > 0 and (now - activity.last_ts) >= idle_seconds:
            logger.info(
                "closing idle session (no I/O for %ds, threshold=%ds)",
                int(now - activity.last_ts),
                idle_seconds,
            )
            try:
                await ws.close(code=4408, reason="idle timeout")
            finally:
                return
        if max_session_seconds > 0 and (now - started_at) >= max_session_seconds:
            logger.info(
                "closing session at wall-clock cap (%ds elapsed, cap=%ds)",
                int(now - started_at),
                max_session_seconds,
            )
            try:
                await ws.close(code=4408, reason="max session duration")
            finally:
                return


def _validate_username(user: str) -> bool:
    """Defensive check: usernames must be POSIX-safe. The controller also
    validates this, but we never want to shell out with user-controlled strings
    without pre-validation."""
    return bool(user and _USERNAME_RE.match(user))


def _authenticate(user: str, token: str) -> None:
    """Call back to the controller to verify the (user, token) pair against the
    dedicated webshell validation endpoint.

    Any failure here raises AuthError. We never log the token.
    """
    if not CONTROLLER_URL:
        raise AuthError(
            "webshell service misconfigured: EDH_WEBSHELL_CONTROLLER_URL not set"
        )

    if not _validate_username(user):
        raise AuthError(f"invalid username format")

    if not token or len(token) < 16:
        raise AuthError("missing or malformed token")

    try:
        response = requests.get(
            f"{CONTROLLER_URL}{_VALIDATE_PATH}",
            headers={"X-EDH-USER": user, "X-EDH-TOKEN": token},
            timeout=5,
            verify=False,  # nosec - internal VPC traffic, controller uses self-signed cert
        )
    except requests.RequestException as exc:
        logger.error("controller callback failed for user=%s: %s", user, exc)
        _emit_metric(metric_name="AuthError")
        raise AuthError("controller is unreachable")

    if response.status_code != 200:
        _emit_metric(metric_name="AuthFailure")
        raise AuthError(
            f"controller rejected credentials (HTTP {response.status_code})"
        )

    try:
        payload = response.json()
    except ValueError:
        _emit_metric(metric_name="AuthError")
        raise AuthError("controller returned non-JSON response")

    # Strict validation: the payload must be a dict and 'success' must be
    # exactly True (not "False", not 1, not any truthy value). This guards
    # against a bugged or compromised controller returning a non-boolean
    # truthy value like {"success": "false"} that would otherwise pass.
    if not isinstance(payload, dict):
        _emit_metric(metric_name="AuthError")
        raise AuthError("controller returned non-object JSON response")

    if payload.get("success") is not True:
        _emit_metric(metric_name="AuthFailure")
        raise AuthError("controller denied credentials")

    # The controller must confirm the same user the shell is about to open as.
    message = payload.get("message")
    if not isinstance(message, dict):
        _emit_metric(metric_name="AuthError")
        raise AuthError("controller returned no canonical user")

    canonical = message.get("user")
    if not canonical or not isinstance(canonical, str):
        _emit_metric(metric_name="AuthError")
        raise AuthError("controller returned no canonical user")

    if canonical.lower() != user.lower():
        _emit_metric(metric_name="AuthFailure")
        raise AuthError("controller confirmed a different user")

    _emit_metric(metric_name="AuthSuccess")


def _resolve_user(user: str) -> pwd.struct_passwd:
    """Look up the target user. Raises AuthError if the user does not exist on
    this host (e.g. LDAP lookup failed, user not yet provisioned)."""
    try:
        return pwd.getpwnam(user)
    except KeyError:
        raise AuthError(f"user {user!r} not found on this host")


def _build_tmux_command(
    session_name: str, attach_only: bool, conf_path: Optional[str] = None
) -> str:
    """Build the tmux command line run inside the target user's login shell.

    Pure function - no I/O beyond the caller-supplied conf path - so the
    attach-vs-create decision can be unit-tested without forking a PTY.

    `attach_only=True` yields `attach-session -t`, which FAILS when the
    session does not exist. `attach_only=False` yields `new-session -A`,
    which attaches or creates. See _spawn_tmux_pty for why that difference
    matters on a multi-login-node cluster.

    The session name is safe to interpolate by construction: _SESSION_NAME_RE
    restricts the label to [A-Za-z0-9_-]{1,32} and the username is
    POSIX-validated upstream, so the result contains only characters safe for
    a shell word (no spaces, quotes, $, backticks, or globs).
    """
    _conf_flag = f"-f {conf_path} " if conf_path else ""
    if attach_only:
        _verb = f"attach-session -t {session_name}"
    else:
        _verb = f"new-session -A -s {session_name}"
    return f"exec tmux {_conf_flag}{_verb}"


def _tmux_session_exists(pw_entry: pwd.struct_passwd, session_name: str) -> bool:
    """Return True if `session_name` exists on this host's tmux server for the
    target user.

    tmux servers are per-user (socket under /tmp/tmux-<uid>), so this has to
    run AS the user rather than as root. We use `su <user> -c` without the
    login dash: we only need the uid switch, not a full PAM login session,
    and skipping the login shell keeps this off the utmp/wtmp record and
    out of the user's profile scripts.

    A non-zero exit, a missing tmux server, or a timeout all mean "not
    usable as an attach target", so they all return False. The caller
    turns that into an explicit close code rather than silently creating
    a new session.
    """
    try:
        completed = subprocess.run(
            ["su", pw_entry.pw_name, "-c", f"tmux has-session -t {session_name}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning(
            "tmux has-session check failed for %s: %s", session_name, exc
        )
        return False
    return completed.returncode == 0


def _close_inherited_fds(keep_below: int = 3) -> None:
    """Close every descriptor at or above `keep_below` in the calling process.

    Runs in the forked child before exec so no descriptor the root daemon holds
    (other sessions' PTY masters, listening and accepted sockets, log files)
    reaches a user's login shell.
    """
    try:
        _limit = os.sysconf("SC_OPEN_MAX")
    except (AttributeError, ValueError, OSError):
        _limit = _FD_LIMIT_FALLBACK
    if not _limit or _limit < keep_below:
        _limit = _FD_LIMIT_FALLBACK
    os.closerange(keep_below, _limit)


def _spawn_tmux_pty(
    pw_entry: pwd.struct_passwd,
    session_label: str = "main",
    attach_only: bool = False,
) -> tuple[int, int]:
    """Fork a new PTY-attached process running tmux as the target user.
    Returns (pid, master_fd).

    `attach_only` selects between the two intents a client can have:

      * False (default, a NEW terminal tab) -> `tmux new-session -A -s <name>`.
        The `-A` flag attaches to an existing session with that name if one
        exists, or creates it otherwise.
      * True (RESUMING a session the client already knows about) ->
        `tmux attach-session -t <name>`, which fails rather than creating.

    That distinction is load-bearing on a multi-login-node cluster. The ALB
    spreads /web_terminal/endpoint across the whole login node ASG with no
    stickiness, so a resume can land on a node that does not hold the
    session. Under `new-session -A` that node silently creates a SECOND
    empty session with the same name and the user gets a fresh shell
    instead of their work, with duplicates now on two nodes. Under
    attach-only the wrong node fails cleanly and the caller closes the
    WebSocket with a code that tells the client to retry.

    `session_label` lets a single user have multiple independent tmux sessions
    (e.g. the inline terminal uses "main", pop-out windows use "popout-1",
    "popout-2", etc.). Caller MUST validate the label with _SESSION_NAME_RE
    before passing it in - we use it directly in the tmux session name.

    We intentionally exec `su - <user> -c 'exec tmux ...'`
    rather than dropping privileges ourselves and exec'ing tmux directly.
    `su -` opens a full PAM session (pam_unix + pam_loginuid + pam_systemd +
    pam_limits etc.), which:
      * creates a utmp/wtmp entry, so `w`, `who`, and `last` see the user
      * runs the user's login scripts (/etc/profile, ~/.bash_profile, ...)
      * applies PAM resource limits
      * sets HOME/SHELL/USER/LOGNAME the same way sshd does
    This matches the behaviour users expect from `ssh user@login-node`.

    Environment scrubbing is now PAM's job (pam_env clears the environment
    for a login shell), but TERM is one var PAM won't restore -- we inject
    it via `env` on the command line so xterm escape sequences render.
    """
    session_name = f"edh_{pw_entry.pw_name}_{session_label}"

    # -f webshell.tmux.conf enables mouse-on (wheel scrolls pane scrollback, not shell history); guard so a missing conf never blocks startup
    _conf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webshell.tmux.conf")
    tmux_cmd = _build_tmux_command(
        session_name, attach_only, _conf if os.path.exists(_conf) else None
    )

    pid, master_fd = pty.fork()
    if pid == 0:
        _close_inherited_fds()
        # Child process: still root. `su -` performs the privilege drop
        # and PAM session setup. Prefix with `env TERM=xterm-256color`
        # because pam_env does not set TERM on a login shell.
        argv = [
            "env",
            "TERM=xterm-256color",
            "su",
            "-",
            pw_entry.pw_name,
            "-c",
            tmux_cmd,
        ]
        # Strip any inherited variables that could leak info across users.
        # `su -` will reset most of these anyway, but not all shells strip
        # unknown SUDO_* / EDH_* on login. Be explicit.
        for var in (
            "SUDO_USER",
            "SUDO_UID",
            "SUDO_GID",
            "SUDO_COMMAND",
            "EDH_WEBSHELL_CONTROLLER_URL",
            "EDH_WEBSHELL_LOG_LEVEL",
        ):
            os.environ.pop(var, None)

        try:
            os.execvp(argv[0], argv)
        except OSError as exc:
            os.write(2, f"webshell child: failed to exec su: {exc}\n".encode())
        os._exit(1)  # unreachable unless exec fails

    # Keep this master out of the fd table of every later spawn.
    os.set_inheritable(master_fd, False)
    # Non-blocking so the pumps can run on the event loop instead of parking a
    # thread of the shared default executor for the life of the session.
    os.set_blocking(master_fd, False)
    return pid, master_fd


def _sweep_unreaped_children() -> None:
    """Collect children a session's own wait gave up on."""
    for _pid in sorted(_unreaped_children):
        try:
            _reaped, _ = os.waitpid(_pid, os.WNOHANG)
        except ChildProcessError:
            _unreaped_children.discard(_pid)
            continue
        except OSError:
            continue
        if _reaped == _pid:
            _unreaped_children.discard(_pid)


async def _reap_child(pid: int) -> None:
    """Wait out one session's `su` child so it does not linger as a zombie.

    A single non-blocking wait returns before `su` has forwarded SIGHUP and
    closed its PAM session, so the child is polled to a deadline, then killed,
    then polled again. A child still there after that is handed to the SIGCHLD
    sweep rather than waited on here.
    """
    _deadline = time.monotonic() + _CHILD_REAP_SECONDS
    _killed = False
    while True:
        try:
            _reaped, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return
        except OSError:
            return
        if _reaped == pid:
            return
        if time.monotonic() >= _deadline:
            if _killed:
                logger.warning("child %d has not exited; left to the sweep", pid)
                _unreaped_children.add(pid)
                return
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                _killed = True
            except OSError:
                _unreaped_children.add(pid)
                return
            else:
                _killed = True
            _deadline = time.monotonic() + _CHILD_KILL_SECONDS
        await asyncio.sleep(_CHILD_REAP_POLL_SECONDS)


def _set_pty_size(fd: int, rows: int, cols: int) -> None:
    """Tell the PTY that its terminal is `rows` x `cols`. Needed so apps
    like vim/less render correctly after browser resize."""
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass


async def _pump_pty_to_ws(
    master_fd: int,
    ws: WebSocketServerProtocol,
    activity: "ActivityTracker",
) -> None:
    """Read bytes from the PTY master and forward them to the browser.

    Bumps `activity.last_ts` on every successful read so the watchdog can
    distinguish active from idle sessions.

    Driven by `loop.add_reader`, not by a blocking read in the default
    executor: that executor has min(32, cpu_count + 4) workers and also serves
    the controller auth call for every new connection, so a session parked in a
    blocking read is a worker no other tenant on this node can use.
    """
    loop = asyncio.get_event_loop()
    _readable = asyncio.Event()
    loop.add_reader(master_fd, _readable.set)
    try:
        while True:
            await _readable.wait()
            _readable.clear()
            while True:
                try:
                    data = os.read(master_fd, _PTY_READ_BYTES)
                except BlockingIOError:
                    break
                except OSError:
                    # EIO on a master whose child has exited.
                    return
                if not data:
                    return
                activity.bump()
                try:
                    await ws.send(data)
                except websockets.exceptions.ConnectionClosed:
                    return
    finally:
        try:
            loop.remove_reader(master_fd)
        except (OSError, ValueError):
            pass


async def _write_pty(loop, master_fd: int, payload: bytes) -> bool:
    """Write every byte to the PTY master. False once the master is unusable.

    The master is non-blocking, so a full secondary-side buffer returns
    BlockingIOError here instead of parking a thread; the loop reports
    writability and the remainder goes out then.
    """
    _pending = memoryview(payload)
    while _pending:
        try:
            _written = os.write(master_fd, _pending)
        except BlockingIOError:
            _writable = asyncio.Event()
            try:
                loop.add_writer(master_fd, _writable.set)
            except (OSError, ValueError):
                return False
            try:
                await _writable.wait()
            finally:
                try:
                    loop.remove_writer(master_fd)
                except (OSError, ValueError):
                    pass
            continue
        except OSError:
            return False
        _pending = _pending[_written:]
    return True


async def _pump_ws_to_pty(
    master_fd: int,
    ws: WebSocketServerProtocol,
    activity: "ActivityTracker",
) -> None:
    """Read messages from the browser. Binary payloads are forwarded verbatim as
    keystrokes. JSON text messages are treated as control messages (resize).

    Keystrokes go out through _write_pty, which waits on loop writability
    rather than on a worker of the shared default executor.
    """
    loop = asyncio.get_event_loop()
    async for message in ws:
        if isinstance(message, bytes):
            if not await _write_pty(
                loop=loop, master_fd=master_fd, payload=message
            ):
                break
            activity.bump()
            continue

        # Text frame. Must be a JSON control envelope. Ignore anything else so a
        # malicious client can't smuggle control bytes.
        try:
            envelope = json.loads(message)
        except (ValueError, TypeError):
            logger.debug("ignoring non-JSON text frame")
            continue
        if not isinstance(envelope, dict):
            # JSON allows scalars and arrays as top-level values; only an
            # object can carry a control "type" so anything else is junk.
            logger.debug("ignoring non-object control frame")
            continue

        msg_type = envelope.get("type")
        if msg_type == "resize":
            # Defensive parsing - a malicious or buggy client may send
            # "rows": "abc" or {"rows": [1, 2, 3]}. Bare int() on those
            # raises ValueError / TypeError and would cancel the WS pump
            # task, killing the user's terminal silently.
            def _parse_dim(value, default):
                try:
                    return int(value)
                except (TypeError, ValueError):
                    return default

            rows = _parse_dim(envelope.get("rows"), 24)
            cols = _parse_dim(envelope.get("cols"), 80)
            # Clamp to sane bounds; terminals larger than this are a red flag
            rows = max(1, min(rows, 500))
            cols = max(1, min(cols, 500))
            _set_pty_size(master_fd, rows, cols)
            activity.bump()
        elif msg_type == "ping":
            # Lightweight keepalive - no-op, just proves the session is active
            activity.bump()
            continue
        else:
            logger.debug("unknown control message type: %r", msg_type)


def _normalize_origin_host(value: str, scheme: str) -> str:
    """Lower-case host[:port] with the scheme's default port removed."""
    host = value.strip().lower()
    default_port = ":443" if scheme == "https" else ":80"
    if host.endswith(default_port):
        host = host[: -len(default_port)]
    return host


def _single_header(headers: "CollectionLike", name: str) -> Optional[str]:
    """One header value, "" when absent, None when the header is repeated.

    websockets raises MultipleValuesError from .get() on a repeated header, so
    reading it directly kills the handler with close code 1011 before the
    origin check can refuse the request.
    """
    get_all = getattr(headers, "get_all", None)
    if get_all is not None:
        try:
            values = list(get_all(name))
        except Exception:
            return None
        if len(values) > 1:
            return None
        return values[0] if values else ""
    try:
        return headers.get(name, "") or ""
    except Exception:
        return None


def _origin_allowed(headers: "CollectionLike") -> bool:
    """Same-origin check: the Origin host must equal Host. An absent Origin is
    allowed; a repeated Origin or Host is not, the pair being ambiguous."""
    origin = _single_header(headers=headers, name="Origin")
    if origin is None:
        return False
    if not origin:
        return True

    host_header = _single_header(headers=headers, name="Host")
    if not host_header:
        return False

    from urllib.parse import urlparse

    try:
        parsed = urlparse(origin)
    except ValueError:
        return False

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False

    return _normalize_origin_host(
        value=parsed.netloc, scheme=parsed.scheme
    ) == _normalize_origin_host(value=host_header, scheme=parsed.scheme)


def _extract_credentials(
    headers: "CollectionLike", ws_path: str
) -> tuple[str, str, str]:
    """Extract (user, token, source) from a WebSocket upgrade request.

    Pure function - no I/O. Factored out of _handle_connection so it can be
    unit-tested in isolation.

    Credentials can arrive three ways, in preference order:

        1. Cookie `edh_webshell_auth` - the primary path for browser clients.
           The WebUI sets a short-lived HttpOnly Secure SameSite=Strict
           cookie via /web_terminal/terminal_auth just before the WebSocket opens.
           The ALB forwards cookies on WebSocket upgrades, and cookies do
           NOT appear in URLs or standard ALB access logs.

        2. Request headers X-EDH-USER / X-EDH-TOKEN - for curl tests and
           non-browser clients that can set arbitrary headers.

        3. Query string ?user=...&token=... - last-resort fallback for
           clients that cannot set headers and do not carry the cookie.
           DO NOT use this path in production browsers: query strings may
           be captured by ALB access logs or intermediate proxies.

    Arguments
    ---------
    headers   : dict-like with .get(name, default) - see _ws_request_headers()
    ws_path   : str - the path portion of the upgrade request, e.g.
                "/web_terminal/endpoint?user=foo&token=bar"

    Returns
    -------
    (user, token, source) where source is one of:
        - "cookie"
        - "header"
        - "query"
        - "none"     - no credentials found

    The caller is responsible for authenticating (user, token) against the
    controller; this function only extracts them.
    """
    # Path 1: cookie
    cookie_header = headers.get("Cookie", "") or ""
    if cookie_header:
        try:
            from http.cookies import SimpleCookie

            jar = SimpleCookie()
            jar.load(cookie_header)
            if "edh_webshell_auth" in jar:
                raw = jar["edh_webshell_auth"].value
                # Format: "user|token". Split on first '|' only so tokens
                # that happen to contain '|' are preserved.
                if "|" in raw:
                    user, token = raw.split("|", 1)
                    if user and token:
                        return user, token, "cookie"
        except Exception:
            # Malformed cookie - fall through to next auth path
            pass

    # Path 2: headers
    user = headers.get("X-EDH-USER", "") or ""
    token = headers.get("X-EDH-TOKEN", "") or ""
    if user and token:
        return user, token, "header"

    # Path 3: query string (last resort - discouraged in production)
    try:
        from urllib.parse import urlparse, parse_qs

        parsed = urlparse(ws_path)
        qs = parse_qs(parsed.query)
        user = (qs.get("user", [""])[0]) or ""
        token = (qs.get("token", [""])[0]) or ""
        if user and token:
            return user, token, "query"
    except Exception:
        pass

    return "", "", "none"


class InvalidSessionLabel(ValueError):
    """Raised by _parse_connection_params for a label we will not shell out with."""


def _parse_connection_params(ws_path: str) -> tuple[str, bool, str]:
    """Extract (session_label, attach_only, want_instance) from a WebSocket
    upgrade path.

    Pure function - no I/O. Factored out of _handle_connection so it can be
    unit-tested in isolation, same as _extract_credentials.

    Recognised query params:

        session=<label>   tmux session label. Defaults to "main". Must match
                          _SESSION_NAME_RE; anything else raises
                          InvalidSessionLabel because the value ends up in a
                          tmux session name we build by string concatenation.
        mode=attach       The client is RESUMING a session it already knows
                          about, so this node must not create one. Any other
                          value (or absent) means "create if needed".
        instance=i-xxxx   The instance the client believes holds the session.
                          Returned only when it is a well-formed instance id;
                          a malformed value is dropped rather than compared.

    A malformed query string yields the defaults rather than an error - the
    terminal should still come up for a client that sends junk it does not
    need.
    """
    session_label = "main"
    attach_only = False
    want_instance = ""

    try:
        from urllib.parse import urlparse, parse_qs

        qs = parse_qs(urlparse(ws_path).query)
    except Exception as exc:
        logger.debug("failed to parse WS query string: %s", exc)
        return session_label, attach_only, want_instance

    raw = (qs.get("session", [""])[0] or "").strip()
    if raw:
        if not _SESSION_NAME_RE.match(raw):
            raise InvalidSessionLabel(raw)
        session_label = raw

    attach_only = (qs.get("mode", [""])[0] or "").strip().lower() == "attach"

    raw_instance = (qs.get("instance", [""])[0] or "").strip()
    if raw_instance and _INSTANCE_ID_RE.match(raw_instance):
        want_instance = raw_instance

    return session_label, attach_only, want_instance


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------
#
# The websockets library accepts an optional `process_request` callable that
# runs for every incoming HTTP request BEFORE the WebSocket upgrade. If the
# callable returns an (HTTPStatus, headers, body) tuple, websockets sends
# that as a plain HTTP response and closes the connection. If it returns
# None, the upgrade proceeds normally.
#
# We use this to expose a /healthz endpoint for ALB health checks. The check
# does a lightweight synchronous HTTP GET to the controller to prove the
# auth path is reachable - not just "am I listening?".
#
# Cache the result for a few seconds so a flapping controller doesn't
# DoS itself via health checks, and so the fast path is fast.

_health_cache: dict = {"status": 503, "body": b"starting", "checked_at": 0.0}
_HEALTH_CACHE_TTL_S = 10

# Cached tmux-ok signal. True once `tmux -V` has succeeded at least once.
# We cache positive results (tmux is stable once installed) but re-check on
# every cycle while still False, so recovery is noticed promptly.
# If tmux is removed at runtime from a healthy node, users will see failed
# connections and journalctl will show the real error, but /healthz will
# still report ok. That's accepted: removing tmux from a running host is
# extremely unusual, and users can always fall back to external SSH.
# To force a re-check: `systemctl restart edh-webshell`.
_tmux_ok_cache: bool = False


def _tmux_binary_ok() -> bool:
    """Return True if `tmux -V` runs and exits 0. See cache comment above."""
    global _tmux_ok_cache
    if _tmux_ok_cache:
        return True
    import subprocess

    try:
        # 1s timeout is generous; tmux -V returns instantly on healthy systems.
        completed = subprocess.run(
            ["tmux", "-V"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1,
            check=False,
        )
        if completed.returncode == 0:
            _tmux_ok_cache = True
            return True
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("tmux binary check failed: %s", exc)
    return False


def _check_service_health() -> tuple[int, bytes]:
    """Return (http_status, body) describing whether the service is capable
    of handling a new terminal connection. Called from _process_request
    behind a short TTL cache.

    Checks two things that can break independently:

    1. **tmux is on PATH and runnable.** Without tmux, `_spawn_tmux_pty`
       fails at exec() time for every user. If the install.sh tmux step
       failed during bootstrap, OR if a package update removes tmux at
       runtime, this check catches it and the ALB marks the node
       unhealthy.

    2. **The controller is reachable.** If the controller is down or the
       URL is misconfigured, every auth fails. A 503 keeps user traffic
       off this node until the upstream recovers.
    """
    # Check 1: tmux binary is available. Runs first because if tmux is
    # missing we can't serve any user, and we'd rather surface that
    # specifically than mask it behind an upstream error.
    if not _tmux_binary_ok():
        return 503, b"tmux not available - install tmux or restart the service"

    # Check 2: controller reachability.
    if not CONTROLLER_URL:
        return 503, b"CONTROLLER_URL not set"
    if requests is None:
        return 503, b"requests not installed"
    try:
        # Hit /ping which every SOCA controller exposes, not /api/user/api_key
        # which would require auth. If /ping doesn't exist on older
        # controllers, we still accept any <500 as proof that something is
        # listening (auth-level rejection is fine - it proves the service
        # is up).
        r = requests.get(
            f"{CONTROLLER_URL}/ping",
            timeout=2,
            verify=False,  # nosec - internal VPC traffic
        )
        if r.status_code < 500:
            return 200, b"ok"
        return 503, f"controller HTTP {r.status_code}".encode()
    except requests.RequestException as exc:
        return 503, f"controller unreachable: {exc.__class__.__name__}".encode()


# ---------------------------------------------------------------------------
# HTTP health server (secondary port, HTTP-only)
# ---------------------------------------------------------------------------
#
# The main WebSocket port (918) cannot serve plain HTTP - the websockets
# library answers every non-upgrade request with 426 Upgrade Required,
# which the ALB target group misreads as unhealthy. We run a tiny stdlib
# http.server in a daemon thread on a separate port (919 default) that
# answers GET /healthz with the same _check_service_health() result used
# elsewhere. State (tmux cache, health cache) is shared in-process.
#
# The health port is HTTP-only, no TLS - the ALB terminates TLS at its
# listener and forwards cleartext to this port inside the VPC.

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time as _time

# -----------------------------------------------------------------------------
# Removed: _constant_time_equal, _SESSION_PREFIX, _TMUX_LIST_FMT,
# _list_user_sessions, _kill_user_session, _is_valid_user.
#
# These helpers backed the now-deleted /sessions and /kill control-plane
# HTTP endpoints. The controller invokes the equivalent operations via SSM
# Run Command, which is executed by AWS-SSM-agent (root-isolated, not
# user-attackable) under the controller's IAM identity. The actual tmux
# enumeration/kill logic lives in the SSM document body shipped from CDK
# (see installer/resources/src/helpers/webshell.py).
# -----------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# sshd liveness, for an SSH target group pointed at this port
# ---------------------------------------------------------------------------
#
# Do not replace this with a TCP connect to the SSH port. Any connect that
# closes without negotiating makes sshd log two records, which is what this
# endpoint exists to avoid -- roughly 51.8k records per login node per day.
# Connecting from localhost logs the same pair with 127.0.0.1 as the source.
#
# The socket-table read proves less than a connect: a bound LISTEN socket, not
# a working accept path. Accepted, since a TCP connect to port 22 proves only
# that something accepts there either way.

_PROC_TCP_PATHS = ("/proc/net/tcp", "/proc/net/tcp6")
# TCP_LISTEN in the /proc/net/tcp* "st" column, hex and fixed-width.
_TCP_LISTEN_STATE = "0A"


def _sshd_listener_state(
    port: int = SSHD_PORT, paths: tuple = _PROC_TCP_PATHS
) -> tuple[bool, str]:
    """Return (listening, detail) for a LISTEN socket bound to `port`.

    A listener in either the IPv4 or IPv6 table is enough. `detail`
    distinguishes "nothing is listening" from "could not tell", since an
    unreadable /proc is an environment fault, not a dead sshd.
    """
    want = f"{port:04X}"
    unreadable = []
    for path in paths:
        try:
            with open(path, "r", encoding="ascii") as handle:
                # First line is the column header.
                next(handle, None)
                for line in handle:
                    fields = line.split()
                    # fields[1] = <hex addr>:<hex port>, fields[3] = state
                    if len(fields) < 4 or fields[3] != _TCP_LISTEN_STATE:
                        continue
                    _, _, local_port = fields[1].rpartition(":")
                    if local_port.upper() == want:
                        return True, f"sshd listening on {port} ({path})"
        except OSError as exc:
            unreadable.append(f"{path}: {exc.__class__.__name__}")

    if len(unreadable) == len(paths):
        return False, "cannot determine sshd state: " + ", ".join(unreadable)
    return False, f"no LISTEN socket bound to port {port}"


def _check_sshd_health() -> tuple[int, bytes]:
    """Return (http_status, body) for the /healthz/sshd endpoint.

    Checks ONE thing, and must stay that way. Folding it into
    _check_service_health would let a controller outage pull the node out of
    SSH rotation, and an sshd failure pull the web terminal out of rotation
    even though the web terminal never speaks SSH.
    """
    listening, detail = _sshd_listener_state()
    if listening:
        return 200, b"ok"
    return 503, detail.encode("utf-8")


class _HealthHandler(BaseHTTPRequestHandler):
    """Serve /healthz and /healthz/sshd. Everything else returns 404.

    Historical note: this handler used to also serve /sessions and /kill
    (control-plane operations) gated by a shared HMAC secret read from an
    env file. That design was removed because the login node is multi-
    tenant ground -- any user with shell access could read the env file
    or the SSM secret it was sourced from, then call the health port with
    the right header to enumerate or kill any other user's tmux sessions.
    The control plane now lives on the controller and reaches login nodes
    via SSM Run Command (see views/ssh.py and helpers/webshell.py).
    """

    # Silence the default per-request access log (journalctl is enough).
    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        logger.debug("healthz %s", format % args)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._serve_health()
            return
        if path == "/healthz/sshd":
            self._serve_sshd_health()
            return
        self._not_found()

    def do_POST(self):
        # No POST endpoints on this server. Control-plane operations
        # (was: POST /kill) moved to controller-side SSM Run Command.
        self._not_found()

    # ---------------------------------------------------------------
    # Handlers
    # ---------------------------------------------------------------
    def _serve_health(self):
        # 10-second cache in front of _check_service_health so a flapping
        # ALB health-check schedule doesn't hammer the controller or
        # subprocess-exec tmux per-check.
        now = _time.monotonic()
        if now - _health_cache["checked_at"] > _HEALTH_CACHE_TTL_S:
            status, body = _check_service_health()
            _health_cache.update(status=status, body=body, checked_at=now)

        self.send_response(_health_cache["status"])
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        body = _health_cache["body"]
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.wfile.write(body + b"\n")

    def _serve_sshd_health(self):
        # No TTL cache: the cache on _serve_health avoids a subprocess exec
        # and a network round trip, and neither applies to two /proc reads.
        status, body = _check_sshd_health()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.wfile.write(body + b"\n")

    def _not_found(self):
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"not found\n")


def _start_health_server() -> None:
    """Start the health HTTP server on a daemon thread. Non-fatal on
    bind error - the main WS server still starts, but health checks
    won't work and the ALB will mark the target unhealthy. Log loudly
    so an operator notices."""
    if HEALTH_PORT <= 0:
        logger.info("health port disabled (EDH_WEBSHELL_HEALTH_PORT=0)")
        return
    try:
        srv = ThreadingHTTPServer((LISTEN_HOST, HEALTH_PORT), _HealthHandler)
    except OSError as exc:
        logger.error(
            "failed to bind health server on %s:%d: %s - /healthz will not "
            "respond and ALB target group will report unhealthy",
            LISTEN_HOST,
            HEALTH_PORT,
            exc,
        )
        return
    t = threading.Thread(
        target=srv.serve_forever,
        name="edh-health",
        daemon=True,
    )
    t.start()
    logger.info("health server listening on %s:%d/healthz", LISTEN_HOST, HEALTH_PORT)


def _ws_request_path(ws: WebSocketServerProtocol) -> str:
    """Path + query string of the upgrade request.

    websockets >= 14 (the asyncio ServerConnection that websockets.serve()
    now returns) exposes it as ws.request.path; the legacy protocol, as
    ws.path. Reading ws.path on the new connection raised AttributeError on
    every connection once the pin moved past 13.x, so the handler died
    before auth and the browser saw close code 1011 in a reconnect loop.
    """
    request = getattr(ws, "request", None)
    if request is not None:
        return request.path
    return ws.path


def _ws_request_headers(ws: WebSocketServerProtocol):
    """Headers of the upgrade request: ws.request.headers on websockets >= 14,
    ws.request_headers on the legacy protocol. Both are case-insensitive
    mappings with .get(), which is all _extract_credentials needs."""
    request = getattr(ws, "request", None)
    if request is not None:
        return request.headers
    return ws.request_headers


async def _handle_connection(ws: WebSocketServerProtocol) -> None:
    peer = ws.remote_address
    ws_path = _ws_request_path(ws)
    logger.info("new connection from %s (path=%s)", peer, ws_path)

    headers = _ws_request_headers(ws=ws)

    # Same-origin rather than origins=: this node cannot know the portal hostname.
    if not _origin_allowed(headers=headers):
        logger.warning("rejected cross-origin upgrade from %s", peer)
        await ws.close(code=_CLOSE_ORIGIN_REJECTED, reason="origin not allowed")
        return

    user, token, auth_source = _extract_credentials(headers=headers, ws_path=ws_path)

    if auth_source == "query":
        logger.warning(
            "auth via query string from %s - prefer cookie or header auth", peer
        )
    elif auth_source == "none":
        logger.warning("no credentials supplied by %s", peer)

    try:
        # _authenticate uses synchronous `requests.get` (the sidecar runs
        # in its own venv and cannot import SocaHttpClient). A stalled
        # controller would otherwise block this asyncio task and starve
        # every other connected session on this sidecar. Push the call
        # to the default executor so other sessions keep flowing.
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, _authenticate, user, token)
    except AuthError as exc:
        logger.warning("auth rejected for %s: %s", peer, exc)
        await ws.close(code=4401, reason="authentication failed")
        return

    try:
        pw_entry = _resolve_user(user)
    except AuthError as exc:
        logger.warning("user lookup failed for %s: %s", user, exc)
        await ws.close(code=4404, reason=str(exc))
        return

    # Parse the client's intent out of the WS URL query string. See
    # _parse_connection_params for the recognised params; the two beyond
    # `session` exist because the ALB fans /web_terminal/endpoint across the
    # whole login node ASG with no stickiness, so a resume is not guaranteed
    # to reach the node holding the tmux session.
    try:
        session_label, attach_only, want_instance = _parse_connection_params(ws_path)
    except InvalidSessionLabel as exc:
        logger.warning("rejected invalid session label %r from %s", str(exc), peer)
        await ws.close(code=4400, reason="invalid session label")
        return

    # Node check. Only enforced when the client named an instance AND we can
    # determine our own id; if IMDS is unavailable we fail OPEN rather than
    # locking the user out. That is safe because it is `attach_only` -- not
    # this check -- that prevents a wrong node from creating a duplicate
    # session; this check only makes the client's retry converge quickly.
    if want_instance:
        _own_instance = _get_instance_id()
        if _own_instance and want_instance != _own_instance:
            logger.info(
                "session %s for user=%s belongs to %s, not us (%s); "
                "closing so the client retries",
                session_label,
                user,
                want_instance,
                _own_instance,
            )
            await ws.close(code=_CLOSE_WRONG_NODE, reason="wrong login node")
            return

    # Resume intent: the session must already exist here. If it does not,
    # say so explicitly instead of handing back a new empty shell that
    # looks like the user's session but has none of their work in it.
    if attach_only:
        # Derive the name from pw_entry.pw_name, NOT from the raw `user`
        # credential string, so this probe and _spawn_tmux_pty always agree.
        # pwd.getpwnam() can normalise case or resolve an alias, and if the
        # two names diverged the probe would test a session that is not the
        # one attach-session would open, reporting a live session as gone.
        _session_name = f"edh_{pw_entry.pw_name}_{session_label}"
        if not await asyncio.get_event_loop().run_in_executor(
            None, _tmux_session_exists, pw_entry, _session_name
        ):
            logger.info(
                "attach requested for %s but no such session on this node",
                _session_name,
            )
            await ws.close(code=_CLOSE_SESSION_GONE, reason="session not on this node")
            return

    logger.info(
        "auth ok for user=%s session=%s mode=%s, spawning tmux pty",
        user,
        session_label,
        "attach" if attach_only else "create",
    )

    try:
        pid, master_fd = _spawn_tmux_pty(pw_entry, session_label, attach_only)
    except OSError as exc:
        logger.exception("failed to spawn pty for user=%s: %s", user, exc)
        await ws.close(code=4500, reason="failed to spawn shell")
        return

    # Register the session in /var/run/utmp so `who`, `w`, and `last`
    # show the webshell user the same way they show ssh users. Each
    # browser tab gets its own pts -> its own utmp slot. Failure here
    # is non-fatal (warning logged); the shell still works.
    pts_path = webshell_utmp.pts_name(master_fd) if webshell_utmp else None
    utmp_registered = False
    if pts_path:
        utmp_registered = webshell_utmp.add_login_entry(pts_path, user, pid)

    # Initial size - the frontend will send a proper resize shortly.
    _set_pty_size(master_fd, 24, 80)

    # Metrics: count this as an opened session and bump the active gauge.
    global _active_sessions
    _active_sessions += 1
    _emit_metric("ConnectionOpened")
    _emit_metric("ActiveSessions", float(_active_sessions), unit="Count")

    activity = ActivityTracker()
    ws_to_pty = asyncio.create_task(_pump_ws_to_pty(master_fd, ws, activity))
    pty_to_ws = asyncio.create_task(_pump_pty_to_ws(master_fd, ws, activity))
    watchdog = asyncio.create_task(
        _idle_watchdog(
            activity,
            ws,
            idle_seconds=IDLE_SECONDS,
            max_session_seconds=MAX_SESSION_SECONDS,
        )
    )

    try:
        # Either pump finishing means the connection is dead. The watchdog
        # finishing means we proactively closed for idle / max-duration; in
        # that case the pumps will then see ConnectionClosed and exit.
        await asyncio.wait(
            {ws_to_pty, pty_to_ws, watchdog},
            return_when=asyncio.FIRST_COMPLETED,
        )
    finally:
        for _t in (ws_to_pty, pty_to_ws, watchdog):
            _t.cancel()
        # Cancellation is cooperative, so the pumps' finally blocks -- which
        # hold remove_reader/remove_writer -- only run once control returns to
        # the loop. Awaiting them first keeps the selector from watching a
        # closed descriptor, and a later session from inheriting that fd
        # number with a stale callback still armed.
        await asyncio.gather(
            ws_to_pty, pty_to_ws, watchdog, return_exceptions=True
        )
        try:
            os.close(master_fd)
        except OSError:
            pass
        # The user's shell is backed by a tmux session which survives this
        # process; we only need to reap the tmux client that attached to it.
        try:
            os.kill(pid, signal.SIGHUP)
        except ProcessLookupError:
            pass
        await _reap_child(pid=pid)
        # Drop the utmp/wtmp entry for this pts. We do this AFTER reaping
        # the child so `who` and `w` don't briefly show the session as
        # already-dead while the tmux client is still tearing down.
        if utmp_registered and pts_path:
            webshell_utmp.remove_login_entry(pts_path, user, pid)
        _active_sessions = max(0, _active_sessions - 1)
        _emit_metric("ConnectionClosed")
        _emit_metric("ActiveSessions", float(_active_sessions), unit="Count")
        logger.info("connection closed for user=%s", user)


async def _main() -> None:
    # Hard-fail here instead of at import time so unit tests can still import
    # the module to exercise pure functions like _extract_credentials.
    if websockets is None:
        sys.stderr.write(
            "FATAL: websockets package is not installed. "
            "Install with: pip install websockets\n"
        )
        sys.exit(1)
    if requests is None:
        sys.stderr.write(
            "FATAL: requests package is not installed. "
            "Install with: pip install requests\n"
        )
        sys.exit(1)

    if os.geteuid() != 0:
        logger.warning(
            "running as uid=%d; setuid() to target users will fail unless this "
            "process has CAP_SETUID. Intended to run as root via systemd.",
            os.geteuid(),
        )

    if not CONTROLLER_URL:
        logger.error("EDH_WEBSHELL_CONTROLLER_URL is not set; refusing to start")
        sys.exit(2)

    logger.info(
        "starting webshell service on %s:%d, controller=%s, idle=%ds, max_session=%ds",
        LISTEN_HOST,
        LISTEN_PORT,
        CONTROLLER_URL,
        IDLE_SECONDS,
        MAX_SESSION_SECONDS,
    )

    # Backstop for a child the per-session wait gave up on. It waits only on
    # pids that wait recorded, so it cannot steal a session's own wait or the
    # child of a subprocess call.
    try:
        asyncio.get_event_loop().add_signal_handler(
            signal.SIGCHLD, _sweep_unreaped_children
        )
    except (NotImplementedError, RuntimeError, ValueError) as exc:
        logger.warning("SIGCHLD sweep unavailable: %s", exc)

    # Start the HTTP health server BEFORE the WS server so the ALB target
    # can go healthy as soon as the WS port is accepting connections.
    _start_health_server()

    async with websockets.serve(
        _handle_connection,
        LISTEN_HOST,
        LISTEN_PORT,
        # /healthz is served on a separate HTTP-only port (see
        # _start_health_server). We can't intercept plain HTTP on this
        # port - the websockets library always responds 426 to non-upgrade
        # requests, which the ALB misreads as unhealthy.
        #
        # No TLS here - the ALB terminates TLS and forwards to us in-VPC.
        ping_interval=30,
        ping_timeout=60,
        max_size=10 * 1024 * 1024,  # 10 MiB max frame, plenty for paste
    ):
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        logger.info("shutting down")
