######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################
import logging
import config
from decorators import login_required
from helpers.csrf_guard import is_cross_site
from flask import (
    render_template,
    request,
    redirect,
    session,
    flash,
    Blueprint,
    current_app,
    send_from_directory,
)
from utils.http_client import SocaHttpClient
from utils.identity_provider_client import (
    BIND_FAILED_MESSAGE,
    POST_BIND_FAILURE_STATUS_CODE,
)
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.validators import Validators
from utils import auth_response_deadline
from flask_babel import gettext as _
from urllib.parse import urlparse, urljoin
import re

logger = logging.getLogger("soca_logger")


def validate_safe_redirect(url: str | None) -> str | None:
    """
    Validate that a redirect URL is a safe, same-origin relative path.
    Returns the URL if safe, None otherwise.
    """
    logger.info(f"Received fwd url {url}")
    if not url:
        return None
    _parsed = urlparse(url)
    if _parsed.scheme or _parsed.netloc:
        return None
    if url.startswith(("//", "/\\")) or _parsed.path.startswith(("//", "/\\")):
        return None
    
    # Only allow a clean path with safe characters
    if not re.match(r"^/[a-zA-Z0-9_\-./~?&=%#@]*$", url):
        return None
    
    if "/.." in url:
        return None
    return url

index = Blueprint("index", __name__, template_folder="templates")


@index.route("/ping", methods=["GET"])
def ping():
    session.clear()
    return "Alive", 200


@index.route("/api/api.json", methods=["GET"])
def api_json():
    return send_from_directory("api/v1", "api.json")


@index.route("/api/doc", methods=["GET"])
@login_required
def api_docs():
    _default_api_doc_provider = "rapidoc"
    api_doc_provider = request.args.get("ui", _default_api_doc_provider)
    if api_doc_provider not in ["rapidoc", "swagger"]:
        api_doc_provider = _default_api_doc_provider

    return render_template("api_doc.html", api_doc_provider=api_doc_provider)


@index.route("/", methods=["GET"])
@login_required
def home():
    # Honor the user's default landing-page preference: redirect away from the
    # dashboard if they chose a specific page. "home" (default) falls through
    # and renders the dashboard, so there is no redirect loop. Best-effort: any
    # preference-store error leaves the user on the dashboard.
    try:
        from utils import user_pref_store as _user_prefs

        _landing_resp = _user_prefs.resolve_pref(
            session["user"], "default_landing_page"
        )
        _landing = (
            _landing_resp.message.get("value") if _landing_resp.success else None
        )
        _landing_routes = {
            "virtual_desktops": "/virtual_desktops",
            "file_browser": "/file_explorer",
            "jobs": "/submit_job",
            "my_account": "/my_account",
        }
        if _landing in _landing_routes:
            return redirect(_landing_routes[_landing])
    except Exception as _landing_err:
        logger.warning(f"default_landing_page resolve failed: {_landing_err}")

    sudoers = session["sudoers"]
    _custom_links = config.Config.INDEX_PAGE_CUSTOM_LINKS
    _valid_links = []
    if Validators.is_list(value=_custom_links):
        for link in _custom_links:
            if "url" not in link or "text" not in link:
                logger.warning(
                    "One of your custom links is missing required keys 'url' or 'text', ignoring ... "
                )
                continue

            _parsed_url = urlparse(link.get("url"))
            if _parsed_url.scheme.lower() not in ["http", "https"]:
                logger.warning(
                    f"{link.get('url')} is not an HTTP or HTTPS url, ignoring ... "
                )
                continue

            if not _parsed_url.netloc:
                logger.warning(
                    f"{link.get('url')} does not seems to have any netloc, ignoring ... "
                )
                continue

            _valid_links.append(link)
    else:
        _custom_links = []
        logger.warning(
            "config.Config.INDEX_PAGE_CUSTOM_LINKS is not a valid list ignoring ... "
        )

    return render_template("index.html", sudoers=sudoers, custom_links=_valid_links)


@index.route("/login", methods=["GET"])
def login():
    redirect_url = validate_safe_redirect(request.args.get("fwd", None))

    from utils.oidc_provider import password_login_allowed

    if password_login_allowed().get("message") is not True:
        import oidc_auth

        _redirect = oidc_auth.authorization_redirect(next_path=redirect_url or "/")
        if _redirect.get("success") is not True:
            logger.error(
                "SSO start failed: %s", _redirect.get("message")
            )
            flash(_("Single sign-on is unavailable."), "error")
            return (
                render_template(
                    "login.html",
                    custom_links=[],
                    redirect=False,
                    show_password_form=False,
                ),
                503,
            )
        return redirect(_redirect.get("message"))

    _custom_links = config.Config.LOGIN_PAGE_CUSTOM_LINKS
    _valid_links = []
    if Validators.is_list(value=_custom_links):
        for link in _custom_links:
            if "url" not in link or "text" not in link:
                logger.warning(
                    "One of your custom links is missing required keys 'url' or 'text', ignoring ... "
                )
                continue

            _parsed_url = urlparse(link.get("url"))
            if _parsed_url.scheme.lower() not in ["http", "https"]:
                logger.warning(
                    f"{link.get('url')} is not an HTTP or HTTPS url, ignoring ... "
                )
                continue

            if not _parsed_url.netloc:
                logger.warning(
                    f"{link.get('url')} does not seems to have any netloc, ignoring ... "
                )
                continue

            _valid_links.append(link)
    else:
        _custom_links = []
        logger.warning(
            "config.Config.LOGIN_PAGE_CUSTOM_LINKS is not a valid list ignoring ... "
        )

    if redirect_url is None:
        return render_template("login.html", custom_links=_valid_links, redirect=False)
    else:
        return render_template("login.html", custom_links=_valid_links, redirect=redirect_url)


@index.route("/logout", methods=["POST"])
@login_required
def logout():
    _user = session.get("user", "unknown-user")
    logger.info(f"User {_user} logged out")

    from utils.oidc_provider import sso_enabled

    _provider_logout = None
    if sso_enabled().get("message") is True:
        import oidc_auth

        _end_session = oidc_auth.logout_redirect()
        if _end_session.get("success") is True:
            _provider_logout = _end_session.get("message")
        else:
            logger.warning(
                "Provider session not ended: %s", _end_session.get("message"),
            )

    from utils.token_service import revoke_session_token_record

    revoke_session_token_record(flask_session=session)
    session.clear()
    if _provider_logout:
        return redirect(_provider_logout)
    return redirect("/")


@index.route("/robots.txt", methods=["GET"])
def robots():
    # in case SOCA is accidentally set to wide open, this prevents the website from being indexed on Search Engines
    session.clear()
    return "Disallow: /"


# Answered when a post-bind failure's own message cannot be rendered. It must
# not be BIND_FAILED_MESSAGE: that would tell a user blocked by group policy
# their password was wrong, which is the thing the post-bind branch exists to
# avoid.
POST_BIND_FALLBACK_MESSAGE = (
    "Your account could not be used to sign in. Contact your administrator."
)

# A reply at or above this status code came from the service, not from the
# credentials. SocaHttpClient reports None for a transport failure.
SERVER_ERROR_STATUS_FLOOR = 500

# Answered when authentication could not be attempted at all. Distinct from
# BIND_FAILED_MESSAGE on purpose: an outage is not username-dependent, so
# saying so leaks nothing and sends the user somewhere useful.
SERVICE_UNAVAILABLE_MESSAGE = (
    "Authentication is temporarily unavailable. Try again shortly."
)
SERVICE_UNAVAILABLE_STATUS_CODE = 503


def _post_bind_message(raw) -> str:
    """
    The directory's explanation for a post-bind failure, as a string.

    A value that will not cast is replaced rather than rendered:
    SocaError.CAST_ERROR carries the raw object in its helper, so returning
    the failed cast's own message would put that object in the reply.
    """
    _cast = SocaCastEngine(data=raw).cast_as(expected_type=str)
    if not _cast.success:
        logger.warning(
            "A post-bind failure message of type %s could not be cast to str; "
            "answering with the generic form instead.",
            type(raw).__name__,
        )
        return POST_BIND_FALLBACK_MESSAGE
    return _cast.message


def _client_wants_json() -> bool:
    """True when the caller asked for JSON rather than the HTML login flow."""
    return (
        request.accept_mimetypes.best == "application/json"
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
    )


def _shed_authentication():
    """
    Refuse an authentication without touching the directory.

    Answered when the hold budget is full. It reads no username, so it is the
    same response for an account that exists and one that does not.
    """
    if _client_wants_json():
        return (
            {"success": False, "message": SERVICE_UNAVAILABLE_MESSAGE},
            auth_response_deadline.SHED_STATUS_CODE,
            auth_response_deadline.shed_retry_after_header().message,
        )
    flash(_("Authentication is temporarily unavailable. Try again shortly."))
    return redirect("/login")


@index.route("/auth", methods=["POST"])
@auth_response_deadline.constant_time_auth_response(
    endpoint="/auth", shed_response=_shed_authentication
)
def authenticate():
    """Authenticate a user and establish a Flask session.

    Content-negotiated response shape:
      - Browser callers (default Accept) get the original UX: 302 redirect
        to "/" or `redirect_path` on success, 302 to "/login" with a flash
        on failure. Status codes are 302 in both cases for backwards
        compatibility with the HTML login page.
      - JSON callers (Accept: application/json or X-Requested-With:
        XMLHttpRequest) get real HTTP status codes:
            200 {"success": True, "user": ..., "redirect": ...}     on success
            401 {"success": False, "message": "Invalid credentials"} on bad creds
            400 {"success": False, "message": "user/password required"} on missing fields

    Both paths use the same backend LDAP authentication call, so the only
    difference is the response shape.
    """
    # SameSite does not stop a cross-site POST from setting a session cookie.
    _fetch_site = request.headers.get("Sec-Fetch-Site")
    _origin = request.headers.get("Origin")
    if is_cross_site(fetch_site=_fetch_site, origin=_origin, host=request.host):
        auth_response_deadline.release_without_hold()
        logger.warning(
            "Rejected cross-site login POST (Sec-Fetch-Site=%s, Origin=%s)",
            _fetch_site,
            _origin,
        )
        if _client_wants_json():
            return SocaError.CROSS_SITE_REQUEST().as_flask()
        flash(_("Cross-site login refused. Open the login page directly."))
        return redirect("/login")

    from utils.oidc_provider import password_login_allowed

    if password_login_allowed().get("message") is not True:
        auth_response_deadline.release_without_hold()
        if _client_wants_json():
            return SocaError.SSO_REQUIRED().as_flask()
        flash(_("This cluster requires single sign-on."), "error")
        return redirect("/login")

    user = request.form.get("user")
    password = request.form.get("password")
    redirect_path = validate_safe_redirect(request.form.get("redirect"))

    _wants_json = _client_wants_json()

    logger.info(f"Received login request for: {user} (json_client={_wants_json})")

    if user is None or password is None:
        if _wants_json:
            return (
                {"success": False, "message": "user and password are required"},
                400,
            )
        return redirect("/login")

    # Not bounded to the deadline. The endpoint also does post-bind work on the
    # success path, which needs valid credentials and can legitimately take
    # seconds; capping the whole call here would answer a slow but valid login
    # as a bad password. The BIND is bounded inside the endpoint instead.
    check_auth = SocaHttpClient(
        endpoint="/api/ldap/authenticate",
        headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
    ).post(data={"user": user, "password": password})
    logger.info(f"Check Auth for {user} response: {check_auth}")

    if not check_auth.success:
        # A failure AFTER a successful bind is surfaced as itself: reaching one
        # requires already holding valid credentials for the account, so
        # neither its message nor its timing says anything about which
        # usernames exist. Masking it would tell a user blocked by group
        # policy, or an admin hitting an OU misconfiguration, that their
        # password is wrong.
        if check_auth.status_code == POST_BIND_FAILURE_STATUS_CODE:
            auth_response_deadline.release_without_hold()
            # i18n: a dynamic directory response -- translated at the API
            # layer, surfaced verbatim here. Cast once, used by both shapes.
            _directory_message = _post_bind_message(raw=check_auth.message)
            if _wants_json:
                return (
                    {"success": False, "message": _directory_message},
                    POST_BIND_FAILURE_STATUS_CODE,
                )
            flash(_directory_message)
            return redirect("/login")

        # A transport or server failure is not a credential failure. The
        # endpoint being down says nothing about which usernames exist, so
        # calling it a bad password would be both wrong and unhelpful: the
        # real cause is lost and the user retries a password that works.
        # SocaHttpClient reports status_code=None for Timeout, ConnectionError
        # and any other exception, so None is part of this test.
        if (
            check_auth.status_code is None
            or check_auth.status_code >= SERVER_ERROR_STATUS_FLOOR
        ):
            logger.error(
                "Authentication could not be completed for %s: %s",
                user,
                check_auth.message,
            )
            # Not released. An outage is not username-dependent, so holding
            # this costs nothing and keeps the invariant free of an exception
            # that would have to be reasoned about.
            if _wants_json:
                return (
                    {"success": False, "message": SERVICE_UNAVAILABLE_MESSAGE},
                    SERVICE_UNAVAILABLE_STATUS_CODE,
                )
            flash(_("Authentication is temporarily unavailable. Try again shortly."))
            return redirect("/login")

        # Constant message, independent of what the directory said. Echoing
        # the auth API's own message here is what carried the enumeration
        # oracle to the browser, and it would carry any future upstream
        # divergence too. The decorator holds this reply to the deadline.
        if _wants_json:
            return (
                {"success": False, "message": BIND_FAILED_MESSAGE},
                401,
            )
        flash(_("Invalid username or password."))
        return redirect("/login")

    # Success path - populate the session. Released immediately: timing a
    # login whose password the caller already holds reveals nothing.
    auth_response_deadline.release_without_hold()
    current_app.session_interface.regenerate(session)
    # The session carries the name the DIRECTORY uses, which
    # /api/ldap/authenticate resolved for us. It differs from what was posted
    # whenever the user typed a userPrincipalName whose prefix is not their
    # account name, and the posted form is unusable downstream: no LDAP filter,
    # no pwd.getpwnam() and no home directory path matches it.
    _auth_message = check_auth.message
    if Validators.is_dict(value=_auth_message) and _auth_message.get("user"):
        session["user"] = _auth_message["user"]
    else:
        # Older/other callers of this endpoint may still answer with a plain
        # message. Falling back to the posted name keeps them working.
        logger.warning(
            "Authenticate did not return a resolved user name; falling back to the posted login"
        )
        session["user"] = user.lower()
    logger.info("User authenticated, checking sudo permissions")
    check_sudo_permission = SocaHttpClient(
        endpoint="/api/ldap/sudo",
        headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
    ).get(params={"user": session["user"]})
    session["sudoers"] = bool(check_sudo_permission.success)

    _target = redirect_path if redirect_path is not None else "/"

    if _wants_json:
        return (
            {
                "success": True,
                "user": session["user"],
                "sudoers": session["sudoers"],
                "redirect": _target,
            },
            200,
        )

    return redirect(_target)


@index.route("/oauth", methods=["GET"])
def oauth():
    import oidc_auth

    _completed = oidc_auth.complete_authorization(
        code=request.args.get("code"), state=request.args.get("state")
    )
    if _completed.get("success") is not True:
        logger.error("SSO callback rejected: %s", _completed.get("message"))
        # Terminal page, never a redirect to /login: that route sends the
        # browser back to the provider, whose live session re-issues a code.
        _signout = oidc_auth.logout_redirect()
        session.clear()
        flash(_("Not authorized on this cluster."), "error")
        return (
            render_template(
                "login.html",
                custom_links=[],
                redirect=False,
                show_password_form=False,
                sso_signout_url=(
                    _signout.get("message")
                    if _signout.get("success") is True
                    else None
                ),
            ),
            403,
        )

    check_sudo_permission = SocaHttpClient(
        endpoint="/api/ldap/sudo",
        headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
    ).get(params={"user": session["user"]})
    session["sudoers"] = bool(check_sudo_permission.success)

    _target = validate_safe_redirect(url=_completed.get("message").get("next")) or "/"
    return redirect(_target)
