# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Object-level authorization for owned session rows (virtual desktops, target
nodes).

can_access_session() answers "may this caller read this row" as owner or
cluster admin. Session-sharing grants are NOT consulted here: the sharing-aware
reads (virtual_desktop_screenshot) carry their own grant gate.

Fail closed. A missing caller, a missing owner, an unavailable group resolver or
a failed lookup are all "no access", and nothing raises out of this module --
these sit on poll paths where an exception would turn one denied row into a 500
for the caller's whole batch.
"""

import logging

logger = logging.getLogger("soca_logger")


def request_actor() -> str:
    """The verified principal for this request.

    private_api and admin_api set g.authenticated_user on every path they
    accept: the root API key, an X-EDH-USER plus X-EDH-TOKEN pair, and the
    browser session cookie. The session user is the fallback for a view that
    runs outside those decorators.

    Never read X-EDH-USER here. The root key path accepts whatever that header
    says, so a header-derived actor is one the caller chooses.

    Returns an empty string when no principal is established, which every
    caller treats as no access.
    """
    try:
        from flask import g, session

        _actor = (getattr(g, "authenticated_user", "") or "").strip()
        if _actor:
            return _actor
        return (session.get("user") or "").strip()
    except Exception as err:
        logger.warning(f"session_authz: could not resolve the request actor: {err!r}")
        return ""


def is_session_admin(user: str) -> bool:
    """Whether user may act on session rows they do not own: cluster sudoers,
    via utils.group_resolver.is_sudoer (the same source of truth @admin_api
    uses). A delegated virtual desktop admin role belongs in this function.

    The resolver is imported inside the function because it reads cluster
    configuration at call time. Import and call are both guarded, SystemExit
    included, which its config chain can raise.
    """
    if not user:
        return False

    try:
        from utils.group_resolver import is_sudoer
    except ImportError as err:
        logger.warning(
            f"session_authz: no sudoer resolver available ({err}); denying the "
            f"admin override for {user} (fail-closed). Owners are unaffected."
        )
        return False
    except (Exception, SystemExit) as err:
        logger.warning(
            f"session_authz: sudoer resolver could not be loaded ({err!r}); "
            f"denying the admin override for {user} (fail-closed)"
        )
        return False

    try:
        return is_sudoer(login=user) is True
    except (Exception, SystemExit) as err:
        logger.warning(
            f"session_authz: sudoer lookup failed for {user}: {err!r}; denying "
            "the admin override (fail-closed)"
        )
        return False


def can_access_session(user: str, session_owner: str) -> bool:
    """Whether user may read or act on a session row owned by session_owner.

    The owner comparison short-circuits, so the state polls resolve with no
    group lookup. Only a non-owner pays for the admin check, which
    utils.group_resolver caches.
    """
    if not user or not session_owner:
        return False

    if user == session_owner:
        return True

    return is_session_admin(user=user)
