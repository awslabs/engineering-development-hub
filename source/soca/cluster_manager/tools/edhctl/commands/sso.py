# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import urllib.request

from utils.cast import SocaCastEngine

import click

from commands.common import is_controller_instance, print_output
from commands.config import set as config_set
from utils.aws.boto3_wrapper import get_boto
from utils.aws.secretsmanager_client import SocaSecret
from utils.config import get_optional_config
from utils.response import SocaResponse
from utils.validators import Validators

SSO_PREFIX = "/configuration/WebInterface/Sso"

# Prefix of the value _value returns when a config read fails, so a caller that
# builds real configuration can tell it from a legitimate value.
_UNREADABLE = "unreadable ("

_HTTP_TIMEOUT = 15

# username_claim_domains value meaning "accept any domain". SSM refuses an
# empty parameter value, so the key carries this instead of being left stale.
# Read by web_interface/utils/oidc_provider.py _claim_domains().
NO_CLAIM_DOMAINS = "none"

SCOPES = "openid email profile"
SIGNING_ALGORITHMS = "RS256, ES256"

PROVIDERS = ("generic", "cognito", "keycloak", "entra", "okta", "auth0")

# Per-provider console vocabulary for the same four OIDC fields, plus the
# conditions that have produced a silent failure on that provider.
PROVIDER_TERMS = {
    "cognito": {
        "name": "Amazon Cognito",
        "client": "app client, with a client secret",
        "redirect": "allowed callback URLs",
        "logout": "allowed sign-out URLs",
        "claim": "email, or cognito:username",
        "notes": (
            "issuer is https://cognito-idp.<region>.amazonaws.com/<pool id>,"
            " not the hosted UI domain",
            "the token endpoint accepts POST only; a GET returns HTTP 400",
            "sign-out requires client_id and logout_uri;"
            " post_logout_redirect_uri is ignored",
        ),
    },
    "keycloak": {
        "name": "Keycloak",
        "client": "client in the realm, confidential, standard flow only",
        "redirect": "valid redirect URIs",
        "logout": "valid post logout redirect URIs",
        "claim": "preferred_username",
        "notes": (
            "issuer is https://<host>/realms/<realm>",
            "KC_HOSTNAME must be the public HTTPS name,"
            " or discovery advertises localhost",
            "preferred_username carries the bare account name when the realm"
            " federates a directory, so no domain stripping is needed",
        ),
    },
    "entra": {
        "name": "Microsoft Entra ID",
        "client": "app registration, Web platform, with a client secret",
        "redirect": "redirect URI, Web platform",
        "logout": "front-channel logout URL",
        "claim": "preferred_username",
        "notes": (
            "issuer is https://login.microsoftonline.com/<tenant>/v2.0;"
            " the v1.0 endpoint reports a different issuer",
            "discovery omits code_challenge_methods_supported although S256"
            " is supported",
            "preferred_username is the user principal name,"
            " so domain stripping is required",
            "a guest account's name is <name>_<domain>#EXT#@<tenant>"
            " and cannot be stripped to a directory account",
            "group claims are object identifiers unless the groups are"
            " synchronized from an on-premises directory",
        ),
    },
    "okta": {
        "name": "Okta",
        "client": "OIDC web application, client secret",
        "redirect": "sign-in redirect URIs",
        "logout": "sign-out redirect URIs",
        "claim": "preferred_username",
        "notes": ("issuer is https://<org>.okta.com or a custom auth server path",),
    },
    "auth0": {
        "name": "Auth0",
        "client": "regular web application",
        "redirect": "allowed callback URLs",
        "logout": "allowed logout URLs",
        "claim": "preferred_username, or nickname",
        "notes": ("issuer is https://<tenant>.auth0.com/, with the trailing slash",),
    },
    "generic": {
        "name": "OpenID Connect provider",
        "client": "confidential client",
        "redirect": "redirect URI",
        "logout": "post logout redirect URI",
        "claim": "the claim carrying the directory account name",
        "notes": (),
    },
}


def _value(key: str, default=None):
    """Value of key, or default when unset. A read failure stays visible."""
    _read = get_optional_config(key=key)
    if _read.get("success") is not True:
        return f"{_UNREADABLE}{_read.get('message')})"
    _found = _read.get("message")
    return default if _found is None else _found


def _text(value) -> str:
    """value as a string for comparison or display."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return _cast.message if _cast.success else ""


def _usable(value) -> bool:
    """Whether a value from _value is a real value rather than a read failure.

    The sentinel is a non-empty string, so is_string_not_empty accepts it. Any
    caller building real configuration, naming an AWS region, or writing a
    document for another team must filter it out first.
    """
    if not Validators.is_string_not_empty(value=value):
        return False
    return not _text(value=value).startswith(_UNREADABLE)


def _portal_base() -> SocaResponse:
    """The portal's base URL, or failure when the load balancer is unknown."""
    _dns = _value(key="/configuration/LoadBalancerDNSName")
    if not _usable(value=_dns):
        return SocaResponse(
            success=False,
            message="/configuration/LoadBalancerDNSName is unset or unreadable",
        )
    return SocaResponse(success=True, message=f"https://{_dns}")


def _portal_base_for_display() -> str:
    """The portal base URL for a printed document, placeholder when unknown."""
    _base = _portal_base()
    return _base.message if _base.success else "https://<portal>"


def _egress_addresses() -> SocaResponse:
    """The public addresses the controller reaches the provider from."""
    _vpc = _value(key="/configuration/VpcId")
    if not _usable(value=_vpc):
        return SocaResponse(
            success=False, message="/configuration/VpcId is unset or unreadable"
        )

    # Bound before the branches: the API can succeed and return no gateways,
    # which leaves the try block without returning and without raising.
    _reason = "no NAT gateway in this VPC"
    _region = _value(key="/configuration/Region")
    _client = get_boto(
        service_name="ec2", region_name=_region if _usable(value=_region) else None
    )
    if _client.get("success") is not False:
        try:
            _response = _client.get("message").describe_nat_gateways(
                Filters=[
                    {"Name": "vpc-id", "Values": [_vpc]},
                    {"Name": "state", "Values": ["available"]},
                ]
            )
            _addresses = []
            for _gateway in _response.get("NatGateways", []):
                for _address in _gateway.get("NatGatewayAddresses", []):
                    _public = _address.get("PublicIp")
                    if Validators.is_string_not_empty(value=_public):
                        _addresses.append(f"{_public}/32")
            if _addresses:
                return SocaResponse(success=True, message=sorted(set(_addresses)))
        except Exception as _err:
            # The controller role may not carry ec2:DescribeNatGateways. Keep the
            # code only; the full message carries an account id and a console URL
            # that do not belong in a document handed to another team.
            _code = getattr(_err, "response", {}).get("Error", {}).get("Code", "")
            _reason = _code or type(_err).__name__
    else:
        _reason = "no EC2 client"

    return _observed_egress(reason=_reason)


def _observed_egress(reason: str) -> SocaResponse:
    """This host's own egress address, when the VPC cannot be queried."""

    try:
        with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=10) as _r:
            _address = _r.read().decode().strip()
    except Exception:
        return SocaResponse(success=False, message=f"{reason}, and checkip failed")

    if not Validators.is_string_not_empty(value=_address):
        return SocaResponse(success=False, message=reason)
    return SocaResponse(
        success=True,
        message=[f"{_address}/32 (this host only; {reason} for the full list)"],
    )


def _table(rows: list) -> list:
    """Label and value pairs, aligned to the longest label in the block."""
    _width = max((len(_label) for _label, _ in rows), default=0)
    return [f"  {_label.ljust(_width)}  {_value}" for _label, _value in rows]


@click.group()
def sso():
    """Configure and verify single sign-on against an OIDC provider."""
    pass


@sso.command()
@click.option(
    "--provider",
    type=click.Choice(PROVIDERS),
    default="generic",
    help="Name the provider to use its own console terms.",
)
def instructions(provider):
    """Print what an identity provider administrator must create."""
    _terms = PROVIDER_TERMS[provider]
    _portal = _portal_base_for_display()
    _egress = _egress_addresses()
    _claim = _value(key=f"{SSO_PREFIX}/username_claim")
    _strip = _value(key=f"{SSO_PREFIX}/username_claim_strip_domain")

    _lines = [f"CLUSTER {_value(key='/configuration/ClusterId', default='unknown')}", ""]

    _lines.append(f"CREATE IN {_terms['name'].upper()}")
    _lines += _table(
        rows=[
            ("object", _terms["client"]),
            ("protocol", "OpenID Connect, authorization code"),
            ("pkce", "S256, required"),
            ("response type", "code"),
            ("token endpoint auth", "client_secret_basic"),
            ("id token signing", SIGNING_ALGORITHMS),
            ("scopes", SCOPES),
            (_terms["redirect"], f"{_portal}/oauth"),
            (_terms["logout"], f"{_portal}/login"),
            ("end session endpoint", "required"),
        ]
    )

    _lines += ["", "RETURN TO THE CLUSTER ADMINISTRATOR"]
    _lines += _table(
        rows=[
            ("issuer", "must equal the discovery document issuer exactly"),
            ("client id", ""),
            ("client secret", "send out of band"),
            ("login claim", _terms["claim"]),
            ("claim contains domain", "yes or no"),
        ]
    )

    _lines += ["", "NETWORK"]
    _lines += _table(
        rows=[
            ("cluster egress", ", ".join(_egress.message) if _egress.success else f"unresolved: {_egress.message}"),
            ("tls", "publicly trusted certificate, no private CA"),
            ("must be reachable", "<issuer>/.well-known/openid-configuration"),
        ]
    )

    _lines += ["", "CLUSTER BEHAVIOR"]
    _lines += _table(
        rows=[
            ("claim use", "resolved against the directory, never trusted as a name"),
            ("authorization", "directory group membership"),
            ("account requirement", "POSIX identity must resolve on the cluster"),
            ("second factor", "enforced by the provider; the cluster never sees it"),
        ]
    )

    if _usable(value=_claim):
        _lines += ["", "CONFIGURED ON THIS CLUSTER"]
        _lines += _table(
            rows=[
                ("login claim", _claim),
                (
                    "claim contains domain",
                    "yes" if _text(value=_strip).lower() == "true" else "no",
                ),
            ]
        )

    if _terms["notes"]:
        _lines += ["", f"{_terms['name'].upper()} NOTES"]
        _lines += [f"  - {_note}" for _note in _terms["notes"]]

    print_output(message="\n".join(_lines))


def _store_client_secret(secret: str) -> SocaResponse:
    """Put the client secret where the controller role can already read it."""
    _cluster = _value(key="/configuration/ClusterId")
    if not _usable(value=_cluster):
        return SocaResponse(
            success=False,
            message="/configuration/ClusterId is unset or unreadable",
        )
    return SocaSecret(
        secret_id="SsoClientSecret",
        secret_id_prefix=f"/edh/{_cluster}/",
    ).create_or_update_secret(
        secret_value={"client_secret": secret},
        description="OIDC client secret for the web interface",
    )


def _fetch_json(url: str) -> SocaResponse:
    """A JSON document read from this host."""

    try:
        with urllib.request.urlopen(url, timeout=_HTTP_TIMEOUT) as _response:
            _body = _response.read().decode()
    except Exception as _err:
        return SocaResponse(success=False, message=f"{url}: {_err}")

    _cast = SocaCastEngine(data=_body).as_json()
    if _cast.get("success") is False:
        return SocaResponse(success=False, message=f"{url} did not answer JSON")
    return SocaResponse(success=True, message=_cast.get("message"))


def _discovery(issuer: str) -> SocaResponse:
    """The provider's discovery document, read from this host."""
    return _fetch_json(url=f"{issuer.rstrip('/')}/.well-known/openid-configuration")


@sso.command()
@click.option("--issuer", required=True, help="Provider issuer URL.")
@click.option("--client-id", required=True, help="Client identifier at the provider.")
@click.option(
    "--client-secret",
    prompt=True,
    hide_input=True,
    help="Client secret. Prompted when omitted.",
)
@click.option(
    "--username-claim",
    default="preferred_username",
    show_default=True,
    help="ID token claim carrying the directory account name.",
)
@click.option(
    "--strip-domain/--no-strip-domain",
    default=False,
    show_default=True,
    help="Remove everything from the first @ in the claim.",
)
@click.option(
    "--claim-domains",
    default="",
    help=(
        "Comma-separated domains the claim may carry, checked before the "
        "domain is stripped. Required with --strip-domain."
    ),
)
@click.option("--scopes", default=SCOPES, show_default=True, help="Requested scopes.")
@click.option(
    "--allow-password-fallback/--no-allow-password-fallback",
    default=False,
    show_default=True,
    help="Keep the password form on the login page.",
)
@click.pass_context
def configure(
    ctx,
    issuer,
    client_id,
    client_secret,
    username_claim,
    strip_domain,
    claim_domains,
    scopes,
    allow_password_fallback,
):
    """Point this cluster at an OIDC provider."""
    if not is_controller_instance():
        print_output(message="This command runs on the controller only.", error=True)

    if not _text(value=issuer).startswith("https://"):
        print_output(message=f"issuer is not https: {issuer}", error=True)

    # Stripping with no allowlist maps any domain the provider asserts onto a
    # directory account by local part, and the login path refuses every claim
    # that carries a domain while the key is empty.
    if strip_domain and not Validators.is_string_not_empty(value=claim_domains):
        print_output(message="--strip-domain requires --claim-domains", error=True)

    # The redirect URI is written as real configuration and must match the
    # provider registration, so a placeholder or unreadable portal name is a
    # refusal rather than a value to persist.
    _portal = _portal_base()
    if _portal.success is not True:
        print_output(message=f"portal URL unresolved: {_portal.message}", error=True)
    _resolved_portal = _portal.message

    _found = _discovery(issuer=issuer)
    if _found.success is not True:
        print_output(message=f"discovery unreachable: {_found.message}", error=True)

    _metadata = _found.message
    _advertised = _text(value=_metadata.get("issuer", "")).rstrip("/")
    if _advertised != _text(value=issuer).rstrip("/"):
        print_output(
            message=f"issuer mismatch: provider says {_advertised}, given {issuer}", error=True
        )
    for _required in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not Validators.is_string_not_empty(value=_metadata.get(_required)):
            print_output(message=f"discovery has no {_required}", error=True)

    _stored = _store_client_secret(secret=client_secret)
    if _stored.success is not True:
        print_output(message=f"secret not written: {_stored.message}", error=True)
    _arn = _stored.message

    _settings = {
        "issuer": _text(value=issuer).rstrip("/"),
        "client_id": client_id,
        "client_secret_secret_arn": _arn,
        "redirect_uri": f"{_resolved_portal}/oauth",
        "scopes": scopes,
        "username_claim": username_claim,
        # Written on every run, so a previously-configured allowlist stops
        # filtering once the admin reconfigures without --claim-domains. SSM
        # refuses an empty value, so NO_CLAIM_DOMAINS carries "unrestricted".
        # Written before the strip flag, so the flag never turns on against an
        # empty allowlist.
        "username_claim_domains": (
            claim_domains
            if Validators.is_string_not_empty(value=claim_domains)
            else NO_CLAIM_DOMAINS
        ),
        "username_claim_strip_domain": "true" if strip_domain else "false",
        "allow_password_fallback": "true" if allow_password_fallback else "false",
        "enabled": "true",
    }
    # config set treats an unchanged value as a failure and exits, so a key
    # already holding the target value is skipped rather than rewritten.
    _rows = []
    for _key, _setting in _settings.items():
        _full = f"{SSO_PREFIX}/{_key}"
        _wanted = _text(value=_setting)
        if _text(value=_value(key=_full)) == _wanted:
            _rows.append((_key, f"{_wanted} (unchanged)"))
            continue
        ctx.invoke(config_set, key=_full, value=_wanted)
        _rows.append((_key, _wanted))

    _rows.append(("end session endpoint", _metadata.get("end_session_endpoint", "none")))
    print_output(message="\n".join(_table(rows=_rows)))
    print_output(
        message="\nRun 'edhctl sso verify', then cycle the web tier with edhwebui.sh "
        "stop, status, start."
    )


@sso.command()
@click.option(
    "--allow-password-fallback/--no-allow-password-fallback",
    default=True,
    show_default=True,
    help="Restore the password form so the cluster stays reachable.",
)
@click.pass_context
def disable(ctx, allow_password_fallback):
    """Turn single sign-on off."""
    if not is_controller_instance():
        print_output(message="This command runs on the controller only.", error=True)

    _wanted = {
        "enabled": "false",
        "allow_password_fallback": "true" if allow_password_fallback else "false",
    }
    _rows = []
    for _key, _setting in _wanted.items():
        _full = f"{SSO_PREFIX}/{_key}"
        if _text(value=_value(key=_full)) == _setting:
            _rows.append((_key, f"{_setting} (unchanged)"))
            continue
        ctx.invoke(config_set, key=_full, value=_setting)
        _rows.append((_key, _setting))
    if not allow_password_fallback:
        _rows.append(("warning", "no login path remains on this cluster"))
    print_output(message="\n".join(_table(rows=_rows)))
    print_output(
        message="\nCycle the web tier with edhwebui.sh stop, status, start."
    )


@sso.command()
def status():
    """Print the current single sign-on configuration."""
    _enabled = (
        _text(value=_value(key=f"{SSO_PREFIX}/enabled", default="false")).lower() == "true"
    )
    _fallback = (
        _text(
            value=_value(key=f"{SSO_PREFIX}/allow_password_fallback", default="false")
        ).lower()
        == "true"
    )
    _arn = _value(key=f"{SSO_PREFIX}/client_secret_secret_arn")
    _strip = (
        _text(value=_value(key=f"{SSO_PREFIX}/username_claim_strip_domain")).lower()
        == "true"
    )
    _claim_domains = _value(key=f"{SSO_PREFIX}/username_claim_domains")
    if _text(value=_claim_domains).strip().lower() == NO_CLAIM_DOMAINS:
        _claim_domains = None

    _rows = [
        ("enabled", "yes" if _enabled else "no"),
        ("password fallback", "yes" if _fallback else "no"),
        ("issuer", _value(key=f"{SSO_PREFIX}/issuer", default="unset")),
        ("client id", _value(key=f"{SSO_PREFIX}/client_id", default="unset")),
        ("client secret", "set" if _usable(value=_arn) else "unset"),
        ("redirect uri", _value(key=f"{SSO_PREFIX}/redirect_uri", default="unset")),
        ("scopes", _value(key=f"{SSO_PREFIX}/scopes", default="unset")),
        ("login claim", _value(key=f"{SSO_PREFIX}/username_claim", default="unset")),
        ("claim contains domain", "yes" if _strip else "no"),
        (
            "claim domains",
            _claim_domains if _usable(value=_claim_domains) else "unset",
        ),
        (
            "authorized groups",
            _value(key="/configuration/UserDirectory/ad_authentication_groups", default="[]"),
        ),
    ]
    if not _enabled and not _fallback:
        _rows.append(("warning", "sso off and password fallback off"))
    if _strip and not _usable(value=_claim_domains):
        _rows.append(
            (
                "warning",
                "claim domain stripping on with no claim domains; sso logins are refused",
            )
        )
    print_output(message="\n".join(_table(rows=_rows)))


def _check(label: str, ok: bool, detail: str = "") -> tuple:
    return (f"  {'PASS' if ok else 'FAIL'}  {label}{(': ' + detail) if detail else ''}", ok)


@sso.command()
def verify():
    """Check the configured provider and exit non-zero on failure."""

    _results = []

    _enabled = (
        _text(value=_value(key=f"{SSO_PREFIX}/enabled", default="false")).lower() == "true"
    )
    _results.append(_check(label="sso enabled", ok=_enabled))

    _issuer = _value(key=f"{SSO_PREFIX}/issuer")
    _results.append(_check(label="issuer configured", ok=_usable(value=_issuer)))
    _results.append(
        _check(
            label="issuer is https",
            ok=_usable(value=_issuer) and _text(value=_issuer).startswith("https://"),
            detail=_text(value=_issuer) if _issuer else "",
        )
    )

    _client_id = _value(key=f"{SSO_PREFIX}/client_id")
    _results.append(_check(label="client id configured", ok=_usable(value=_client_id)))

    _arn = _value(key=f"{SSO_PREFIX}/client_secret_secret_arn")
    if _usable(value=_arn):
        _secret = SocaSecret(secret_id=_arn, secret_id_prefix="").get_secret()
        _has = (
            _secret.success
            and Validators.is_dict(value=_secret.message)
            and Validators.is_string_not_empty(value=_secret.message.get("client_secret"))
        )
        _results.append(
            _check(
                label="client secret readable",
                ok=_has,
                detail="" if _has else "no client_secret key in the secret",
            )
        )
    else:
        _results.append(
            _check(
                label="client secret readable",
                ok=False,
                detail=_text(value=_arn) if _arn else "no ARN configured",
            )
        )

    _metadata = None
    if _usable(value=_issuer):
        _found = _discovery(issuer=_text(value=_issuer))
        if _found.success is True:
            _metadata = _found.message
            _results.append(
                _check(
                    label="discovery reachable",
                    ok=True,
                    detail=f"{_text(value=_issuer).rstrip('/')}/.well-known/openid-configuration",
                )
            )
        else:
            _results.append(
                _check(
                    label="discovery reachable",
                    ok=False,
                    detail=_text(value=_found.message),
                )
            )

    if _metadata:
        _advertised = _text(value=_metadata.get("issuer", "")).rstrip("/")
        _match = _advertised == _text(value=_issuer).rstrip("/")
        _results.append(
            _check(
                label="issuer matches discovery",
                ok=_match,
                detail="" if _match else f"provider says {_advertised}",
            )
        )
        for _required in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            _results.append(
                _check(
                    label=f"discovery has {_required}",
                    ok=Validators.is_string_not_empty(value=_metadata.get(_required)),
                )
            )
        _results.append(
            _check(
                label="end session endpoint",
                ok=Validators.is_string_not_empty(value=_metadata.get("end_session_endpoint")),
                detail="" if _metadata.get("end_session_endpoint") else "logout will not end the provider session",
            )
        )
        _jwks = _metadata.get("jwks_uri")
        if Validators.is_string_not_empty(value=_jwks):
            _key_set = _fetch_json(url=_text(value=_jwks))
            if _key_set.success is not True:
                _results.append(
                    _check(
                        label="jwks has keys",
                        ok=False,
                        detail=_text(value=_key_set.message),
                    )
                )
            else:
                _results.append(
                    _check(
                        label="jwks has keys",
                        ok=Validators.is_list_not_empty(
                            value=_key_set.message.get("keys")
                        ),
                    )
                )

    _redirect = _value(key=f"{SSO_PREFIX}/redirect_uri")
    _expected = f"{_portal_base_for_display()}/oauth"
    _results.append(
        _check(
            label="redirect uri matches this cluster",
            ok=_redirect == _expected,
            detail="" if _redirect == _expected else f"configured {_redirect}, expected {_expected}",
        )
    )

    _claim = _value(key=f"{SSO_PREFIX}/username_claim")
    _results.append(
        _check(
            label="login claim configured",
            ok=_usable(value=_claim),
            detail=_text(value=_claim) if _claim else "",
        )
    )

    print_output(message="\n".join(_line for _line, _ in _results))
    _failed = [_line for _line, _ok in _results if not _ok]
    if _failed:
        print_output(message=f"\n{len(_failed)} of {len(_results)} checks failed", error=True)
    print_output(message=f"\n{len(_results)} checks passed")
