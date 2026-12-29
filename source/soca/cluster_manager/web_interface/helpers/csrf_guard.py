# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
CSRF guard for /api/* requests authenticated by the browser session cookie.

@private_api / @admin_api accept the session cookie on its own, and the Flask-RESTful resources
are exempt from CSRFProtect's automatic check (most API callers use X-EDH-USER / X-EDH-TOKEN
headers and carry no CSRF token). app.py uses these two decisions in a before_request hook:

  - needs_cookie_csrf_check(): is this a state-changing /api/* call whose only credential is the
    session cookie?
  - is_cross_site(): do the browser's fetch metadata / Origin headers say it came from another site?

Requests carrying X-EDH-TOKEN are not checked: a browser cannot add a custom header to a
cross-site request without a CORS preflight, and EDH does not allow cross-origin requests
(no CORS configuration). Allowing them would bypass this guard.
"""

import logging
from typing import Optional
from urllib.parse import urlparse

from flask_wtf.csrf import CSRFError

logger = logging.getLogger("soca_logger")

_REJECTED = "CSRF_REJECTED"

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
SAME_SITE_FETCH_VALUES = frozenset({"same-origin", "none"})


def needs_cookie_csrf_check(method: str, path: str, has_token_header: bool, session_user: Optional[str]) -> bool:
    """True for a state-changing /api/* request whose only credential is the session cookie."""
    if method.upper() in SAFE_METHODS or not path.startswith("/api/"):
        return False
    if has_token_header:
        return False
    # No session user: no cookie credential, the API decorators reject the request themselves.
    return bool(session_user)


def is_cross_site(fetch_site: Optional[str], origin: Optional[str], host: str) -> bool:
    """
    True when the request demonstrably comes from another site.

    Sec-Fetch-Site is sent by every current browser and is authoritative when present. Origin is
    the fallback. A request with neither is not from a browser: it is not refused here, and
    still has to present a valid CSRF token.
    """
    if fetch_site is not None:
        return fetch_site not in SAME_SITE_FETCH_VALUES
    if origin:
        return urlparse(origin).netloc != host
    return False


def check_request(csrf, request, session):
    """
    before_request body for app.py. Returns None to let the request through, or a JSON 403
    (dict, status) to refuse it. For a cookie-authenticated /api/* mutation:
      1. fetch metadata / Origin must show the request comes from this site;
      2. a valid CSRF token is required (X-CSRFToken header or csrf_token form field). Flask-WTF
         also checks the Referer matches this host over HTTPS (WTF_CSRF_SSL_STRICT).
    CSRFError is answered here: Flask-RESTful would otherwise turn it into its own 400 on /api/*.
    """
    if not needs_cookie_csrf_check(
        method=request.method,
        path=request.path,
        has_token_header=bool(request.headers.get("X-EDH-TOKEN")),
        session_user=session.get("user"),
    ):
        return None

    _fetch_site = request.headers.get("Sec-Fetch-Site")
    _origin = request.headers.get("Origin")
    if is_cross_site(fetch_site=_fetch_site, origin=_origin, host=request.host):
        logger.warning(
            "Rejected cross-site %s %s (Sec-Fetch-Site=%s, Origin=%s, user=%s)",
            request.method,
            request.path,
            _fetch_site,
            _origin,
            session.get("user"),
        )
        return {"success": False, "message": "Cross-site request rejected", "code": _REJECTED}, 403

    try:
        csrf.protect()
    except CSRFError as err:
        logger.warning(
            "Rejected %s %s without a valid CSRF token (user=%s): %s",
            request.method,
            request.path,
            session.get("user"),
            err.description,
        )
        return {"success": False, "message": err.description, "code": _REJECTED}, 403
    return None
