# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


import re
import textwrap

from enum import Enum

from typing import Annotated, Optional, Any, List, Union
from botocore.exceptions import BotoCoreError, ClientError
from helpers.boto3_wrapper import get_shared_session
from helpers.installer.helpers import list_acm_certificates, normalize_cidr_input
from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    HttpUrl,
    IPvAnyNetwork,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)


class BaseOS(str, Enum):
    AL2023 = "amazonlinux2023"
    AL2027 = "amazonlinux2027"
    RHEL8 = "rhel8"
    RHEL9 = "rhel9"
    RHEL10 = "rhel10"
    ROCKY8 = "rocky8"
    ROCKY9 = "rocky9"
    ROCKY10 = "rocky10"
    UBUNTU2204 = "ubuntu2204"
    UBUNTU2404 = "ubuntu2404"
    UBUNTU2604 = "ubuntu2604"


# Human-readable labels for the base OS values, used to build the installer's
# questionary prompt. The enum VALUE remains the only thing the rest of the installer
# consumes (and the only thing --base-os accepts); these are display strings only.
#
# Deliberately NOT wrapped in _(): these are product names, i.e. proper nouns that are
# the same in every locale. The PREVIEW warning appended alongside them IS translated,
# at its use site in install_soca.py where gettext can extract it.
# Base OS values that are preview / pre-GA releases. These are selectable so they can be
# evaluated, but the installer flags them in the prompt so nobody picks one for a
# production cluster by accident. The flag is unconditional: it is shown whenever the OS
# is offered, and no CLI option suppresses it.
#
# The legacy installer expressed this with a per-OS {"visible": bool} map
# (install_soca_legacy.py). The questionary prompt replaced that with a plain list
# derived from this enum, which left no way to say "selectable but not recommended" --
# this set restores that distinction.
BASE_OS_PREVIEW: frozenset = frozenset(
    {
        "amazonlinux2027",  # public preview, SUPPORT_END 2026-12-31
    }
)


class NodeRole(str, Enum):
    """
    The roles an EDH node can serve.

    These are not invented here: the values are exactly what EDH already writes to
    /job/NodeType and what the bootstrap templates already branch on. They divide into
    two groups, which matters for how a base OS is chosen:

      INSTALL-TIME roles are built by CDK from the single base OS chosen at install.
      RUNTIME roles pick their own base OS per request -- a job says `base_os=`, a VDI
      desktop carries one on its software stack.
    """

    # Install-time (CDK, from user_specified_variables.base_os)
    CONTROLLER = "controller"
    LOGIN_NODE = "login_node"
    DCV_BROKER = "dcv_broker"
    DCV_GATEWAY = "dcv_gateway"
    # Runtime (per job / per desktop / per target node)
    COMPUTE_NODE = "compute_node"
    DCV_NODE = "dcv_node"
    TARGET_NODE = "target_node"


# Roles built by CDK at install time from the single chosen base OS. An OS that cannot
# serve one of these, and has no substitute for it, cannot be an install target at all.
INSTALL_TIME_ROLES: frozenset = frozenset(
    {
        NodeRole.CONTROLLER,
        NodeRole.LOGIN_NODE,
        NodeRole.DCV_BROKER,
        NodeRole.DCV_GATEWAY,
    }
)

# Roles a base OS CANNOT serve, and what to use in its place.
#
# Read as exceptions, not as an allowlist: an OS absent from this map serves every role.
# A positive OS-by-role matrix would be len(BaseOS) * len(NodeRole) cells to keep
# correct, which is the drift shape that left rhel10 registered in all 37 region maps
# and selectable nowhere.
#
#   "<base_os>": { NodeRole.X: "<substitute base_os>"  -> that role runs on the substitute
#                  NodeRole.Y: None }                  -> that role is impossible here
#
# A None on any INSTALL_TIME_ROLES entry makes the OS non-installable, so it is hidden
# from the installer prompt and rejected by --base-os. It can still be used by the
# runtime roles it does support.
BASE_OS_ROLE_FALLBACK: dict[str, dict[str, Optional[str]]] = {
    # Amazon DCV publishes no al2027 package family, so every DCV role runs on AL2023.
    # The controller and login nodes are unaffected, so AL2027 remains installable.
    "amazonlinux2027": {
        NodeRole.DCV_BROKER: "amazonlinux2023",
        NodeRole.DCV_GATEWAY: "amazonlinux2023",
        NodeRole.DCV_NODE: "amazonlinux2023",
    },
    # rhel10, rocky10 and ubuntu2604 are absent on purpose: Amazon DCV 2026.0 ships
    # el10 and ubuntu2604 packages, so they serve every DCV role natively.
    #
    # Shape a DCV-only OS would take once macOS is registered in BaseOS. Not enabled
    # here: macOS also needs the arm64_mac / x86_64_mac architectures threaded through,
    # which is its own change. Registering it WITHOUT this entry would offer macOS as a
    # cluster base OS in the prompt.
    # "macos15": {
    #     NodeRole.CONTROLLER: None,
    #     NodeRole.LOGIN_NODE: None,
    #     NodeRole.DCV_BROKER: None,
    #     NodeRole.DCV_GATEWAY: None,
    #     NodeRole.COMPUTE_NODE: None,
    #     NodeRole.TARGET_NODE: None,
    #     # DCV_NODE absent -> macOS serves it natively, which is the whole point.
    # },
}


def role_name(role) -> str:
    """
    The wire name of a role, for display and log messages.

    Needed because NodeRole is a (str, Enum) rather than enum.StrEnum, and from Python
    3.12 onward f"{NodeRole.DCV_BROKER}" renders "NodeRole.DCV_BROKER" instead of
    "dcv_broker". Equality and dict lookup against a plain string still work, so
    resolution is unaffected -- this is purely about not showing an operator an enum
    repr. Accepts a plain string too, so a hand-written registry key still formats.
    """
    return str(getattr(role, "value", role))


def base_os_role_target(base_os: str, role: str) -> Optional[str]:
    """
    Which base OS actually serves `role` when the cluster's base OS is `base_os`.

    Returns `base_os` itself normally, a substitute where one is registered, or None when
    the role cannot be served at all. Callers building a node MUST use the return value
    rather than the cluster base OS, or the host gets one OS's AMI with another OS's
    user_data.
    """
    return BASE_OS_ROLE_FALLBACK.get(base_os, {}).get(role, base_os)


def base_os_substituted_roles(base_os: str) -> dict:
    """Roles that run on a DIFFERENT OS than the one selected, as {role: substitute}."""
    return {
        _role: _target
        for _role, _target in BASE_OS_ROLE_FALLBACK.get(base_os, {}).items()
        if _target is not None and _target != base_os
    }


def base_os_unserviceable_roles(base_os: str) -> frozenset:
    """Roles this OS cannot serve at all, with no substitute."""
    return frozenset(
        _role
        for _role, _target in BASE_OS_ROLE_FALLBACK.get(base_os, {}).items()
        if _target is None
    )


def base_os_is_installable(base_os: str) -> bool:
    """
    Can a cluster be installed on this base OS?

    False when any install-time role is unserviceable with no substitute -- a DCV-only
    OS such as macOS cannot host a controller, so offering it as a cluster base OS would
    be a trap. Such an OS stays registered for the runtime roles it does support.
    """
    return not (base_os_unserviceable_roles(base_os) & INSTALL_TIME_ROLES)


def installable_base_os_values() -> list:
    """The base OS values a cluster can actually be installed on, in enum order."""
    return [e.value for e in BaseOS if base_os_is_installable(e.value)]


BASE_OS_LABELS: dict[str, str] = {
    "amazonlinux2023": "Amazon Linux 2023",
    "amazonlinux2027": "Amazon Linux 2027",
    "rhel8": "Red Hat Enterprise Linux 8",
    "rhel9": "Red Hat Enterprise Linux 9",
    "rhel10": "Red Hat Enterprise Linux 10",
    "rocky8": "Rocky Linux 8",
    "rocky9": "Rocky Linux 9",
    "rocky10": "Rocky Linux 10",
    "ubuntu2204": "Ubuntu 22.04 LTS",
    "ubuntu2404": "Ubuntu 24.04 LTS",
    "ubuntu2604": "Ubuntu 26.04 LTS",
}


# questionary renders a Choice description as "  Description: <text>" in a single
# prompt_toolkit token and does no wrapping of its own (2.1.1 contains no textwrap,
# get_terminal_size or width handling anywhere), so anything past the terminal edge is
# cut mid-word with no ellipsis. The prefix is 15 characters and lands on the FIRST line
# only, which is why the first line has to be narrower than its continuations.
_QUESTIONARY_DESCRIPTION_PREFIX = "  Description: "


def wrap_choice_description(
    text: str,
    width: int,
    prefix_len: int = len(_QUESTIONARY_DESCRIPTION_PREFIX),
) -> str:
    """
    Hard-wrap a Choice description so questionary cannot truncate it.

    Wraps as though the renderer's prefix were part of the text, then removes it again,
    which is what makes the first line reserve room for a prefix it never contains.
    Continuations are indented to prefix_len so they align under the text rather than
    under "Description:". Long tokens are never split, matching _wrap_prompt(): a broken
    identifier is worse than a slightly over-long line.

    Takes width rather than reading the terminal so it stays testable without a TTY.
    """
    if not text:
        return text
    _pad = " " * prefix_len
    _lines = textwrap.wrap(
        _pad + text,
        width=max(width, prefix_len + 20),
        subsequent_indent=_pad,
        break_long_words=False,
        break_on_hyphens=False,
    )
    if not _lines:
        return text
    # Drop the padding we prepended; the renderer supplies the real prefix.
    _lines[0] = _lines[0][prefix_len:]
    return "\n".join(_lines)


def base_os_choice_rows(
    preview_tag: str = "PREVIEW",
    preview_help: str = "Preview release. Not for production use.",
    substitution_help: str = "Unsupported roles run on another OS: {substitutions}.",
    include_preview: bool = False,
    width: Optional[int] = None,
) -> list:
    """
    Build the (title, value, description) rows for the base OS selection prompt.

    Only INSTALLABLE base OSes are returned: an OS that cannot host a controller is not
    a cluster base OS and must not be offered, even though it stays registered for the
    runtime roles it supports.

    Preview releases are omitted unless include_preview is set (--preview), so the
    default list stays short and nobody is offered a pre-GA OS they did not ask for.
    This does NOT gate --base-os, which accepts a preview value either way: hiding a
    row is about what the prompt offers, not about what the installer supports. When a
    preview row IS shown it always carries the preview tag and warning.

    Lives here rather than inline in the prompt so that it is testable without a TTY,
    and so the label map cannot silently drift out of step with the BaseOS enum. The
    caller supplies the translatable strings, because gettext is installed in the
    installer entrypoint rather than in this module. `value` is always the bare base_os
    token: it is what the rest of the installer consumes, what --base-os accepts, and
    what `qsub -l base_os=` takes, so it is also kept visible in the title.

    width, when given, hard-wraps each description to that many columns. The caller
    supplies it for the same reason it supplies the strings: terminal size belongs to the
    entrypoint. Left as None the descriptions come back unwrapped, which is what the
    tests assert against.
    """
    _rows: list = []
    for _member in BaseOS:
        _value = _member.value
        if not base_os_is_installable(_value):
            continue
        _is_preview = _value in BASE_OS_PREVIEW
        if _is_preview and not include_preview:
            continue
        _label = BASE_OS_LABELS.get(_value, _value)
        _title = f"{_label} ({_value})" + (f"  [{preview_tag}]" if _is_preview else "")

        # Description composes: a preview OS that also substitutes roles says both.
        _notes: list = []
        if _is_preview:
            _notes.append(preview_help)
        _subs = base_os_substituted_roles(_value)
        if _subs:
            # Group by target so a shared substitute is named once rather than per role:
            # "dcv_broker, dcv_gateway, dcv_node on amazonlinux2023", not three clauses.
            _by_target: dict = {}
            for _role, _target in _subs.items():
                _by_target.setdefault(_target, []).append(role_name(_role))
            _notes.append(
                substitution_help.format(
                    substitutions="; ".join(
                        f"{', '.join(sorted(_roles))} on {_target}"
                        for _target, _roles in sorted(_by_target.items())
                    )
                )
            )

        _description = " ".join(_notes) if _notes else None
        if _description is not None and width:
            _description = wrap_choice_description(_description, width)
        _rows.append((_title, _value, _description))
    return _rows


class FilesystemProvider(str, Enum):
    EFS = "efs"
    FSX_LUSTRE = "fsx_lustre"
    FSX_ONTAP = "fsx_ontap"
    FSX_OPENZFS = "fsx_openzfs"


class DcvCertProvider(str, Enum):
    """
    Where the DCV connection gateway's TLS certificate comes from.

    This does NOT toggle TLS: the gateway always serves TLS. It selects the source of
    the KEY MATERIAL, which is why the gateway cannot simply share the ALB's
    configuration. An ALB consumes an ACM ARN and never sees a private key; the gateway
    needs the key on the host. The two certs are therefore configured separately, and
    one certificate can serve both only when it is exportable (see
    acm_cert_dcv_blockers).
    """

    SELF_SIGNED = "self_signed"
    ACM = "acm"
    # ACM's managed ACME endpoint. Same WebPKI trust as any ACM public
    # certificate, but the private key is generated on the gateway and never
    # leaves it, so EDH needs no export grant. Gateway only: an ACME-issued
    # certificate cannot bind to an ALB listener.
    ACM_ACME = "acm_acme"
    BYO = "byo"
    LETSENCRYPT = "letsencrypt"


class AcmeMode(str, Enum):
    """
    How many certificates the ACME path issues across the targets that use it,
    and which names each one carries.

    This is a security choice before it is a convenience one. DISCRETE gives
    every target its own certificate, so the private key found on one host
    authenticates that host and nothing else. SHARED puts one key everywhere it
    is served. WILDCARD additionally covers names outside the cluster, so a
    leaked key reaches further than the cluster does.

    It is not purely about the ALB: a single-target cluster still needs it,
    because without it the ACME path can only ever request the literal hostname
    and a wildcard certificate is unreachable.
    """

    DISCRETE = "discrete"
    SHARED = "shared"
    WILDCARD = "wildcard"


# Prompt-only value meaning "reuse the certificate the web UI ALB uses". It is not a
# provider: it resolves to provider=acm plus the ALB's ARN. Also accepted by
# --dcv-acm-certificate-arn so an unattended install can express reuse without
# repeating the ARN.
DCV_CERT_REUSE_WEBUI = "same"

# ACM returns key material only for certificates it ISSUED with export enabled.
# ExportCertificate's documented scope is private-CA certificates and public
# certificates, with "ACM public certificates created prior to June 17, 2025 cannot be
# exported". An IMPORTED certificate is not in that scope, which is why EDH's own
# default self-signed cert (imported by create_self_signed_certificate_and_upload_to_acm)
# can never be the gateway cert. Export is fixed at issuance and cannot be turned on
# afterwards, so an ineligible cert needs a NEW cert, not a settings change.
ACM_TYPE_IMPORTED = "IMPORTED"
ACM_EXPORT_ENABLED = "ENABLED"
EDH_DEFAULT_CERT_DOMAIN = "EDH.DEFAULT.CREATE.YOUR.OWN.CERTIFICATE"

# Suffixes no public CA will issue for, so a cert covering them cannot exist. The raw
# NLB name is the tempting wrong answer here: it is the address the gateway is actually
# reachable at before DNS is set up.
_UNISSUABLE_HOSTNAME_SUFFIXES: tuple = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".api.aws",
    ".on.aws",
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def san_covers_hostname(sans: Optional[List[str]], hostname: str) -> bool:
    """
    Does any SAN cover hostname, allowing a single leftmost-label wildcard.

    This MIRRORS san_covers() in dcv/dcv_gateway/02_setup.sh.j2, which is the check
    that actually decides whether the gateway accepts a cert at boot. The two must
    agree: a cert this function accepts and the gateway rejects produces a deploy that
    looks fine and then falls back to self-signed on the host.

    Deliberately NOT more forgiving than the shell. In particular a trailing dot is not
    stripped, because the shell does not strip one either -- normalizing here would let
    the installer accept a hostname the gateway then refuses. validate_stream_hostname()
    rejects the trailing-dot form outright instead.

    "*.example.com" covers "dcv.example.com" but NOT "a.dcv.example.com" or
    "example.com", matching both the shell and RFC 6125.
    """
    _h = (hostname or "").strip().lower()
    if not _h:
        return False
    for _san in sans or []:
        _s = (_san or "").strip().lower()
        if not _s:
            continue
        if _s == _h:
            return True
        if _s.startswith("*.") and "." in _h:
            if _h.split(".", 1)[1] == _s[2:]:
                return True
    return False


def validate_stream_hostname(hostname: Any) -> str:
    """
    Validate the browser-facing DCV hostname. Returns the normalized (lowercased) name.

    Raises ValueError with an operator-facing message, so this doubles as the
    inline prompt validator and the unattended-path guard.
    """
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("A DCV streaming hostname is required for this certificate provider")
    _h = hostname.strip().lower()
    if _h.endswith("."):
        raise ValueError(
            f"Remove the trailing dot: use {_h.rstrip('.')!r}. The gateway compares the "
            "certificate SAN against this value literally."
        )
    if _h.startswith("*."):
        raise ValueError(
            "Enter the hostname browsers will connect to, not a wildcard. A wildcard "
            "certificate still covers it."
        )
    if "://" in _h or "/" in _h or ":" in _h:
        raise ValueError("Enter a bare hostname, with no scheme, port or path")
    if len(_h) > 253:
        raise ValueError(f"Hostname is {len(_h)} characters; the DNS limit is 253")
    _labels = _h.split(".")
    if len(_labels) < 2:
        raise ValueError(
            f"{_h!r} is not a fully qualified name. Use something like "
            "dcv.mycluster.example.com."
        )
    for _label in _labels:
        if not _HOSTNAME_LABEL_RE.match(_label):
            raise ValueError(
                f"{_label!r} is not a valid DNS label in {_h!r} (letters, digits and "
                "hyphens only, 1-63 characters, not starting or ending with a hyphen)"
            )
    for _suffix in _UNISSUABLE_HOSTNAME_SUFFIXES:
        if _h.endswith(_suffix):
            raise ValueError(
                f"No public CA will issue a certificate for {_suffix}, so {_h!r} cannot "
                "be used. Use a name in a domain you control and point it at the DCV "
                "frontend NLB."
            )
    return _h


def acme_requested_names(mode: Any, hostnames: List[str]) -> List[List[str]]:
    """
    Turn the ACME mode plus the configured target hostnames into the exact names
    to request, as one inner list per certificate.

    This exists because the name a certificate is REQUESTED for and the name a
    target VALIDATES against are not always the same string. In wildcard mode
    lego is asked for "*.example.com" while the gateway still checks its own
    "dcv.example.com" against the SAN -- and the wildcard-aware matchers accept
    it. Deriving the requested names from the mode, rather than letting an
    operator type a second name, is what keeps those two in agreement: a
    free-form second name could be set to a domain that covers nothing.

    The first name in each inner list is the certificate's primary name.

    Raises ValueError with an operator-facing message when the mode cannot be
    satisfied by the given hostnames.
    """
    _names = [str(_h).strip().lower() for _h in hostnames if str(_h).strip()]
    if not _names:
        return []

    # Strip BEFORE defaulting: a whitespace-only value is truthy, so defaulting
    # first would carry "   " through to the validation below and reject a config
    # that merely has blank space where the mode goes.
    _mode = str(mode or "").strip().lower() or AcmeMode.DISCRETE.value
    _known = {_m.value for _m in AcmeMode}
    if _mode not in _known:
        raise ValueError(
            f"tls_certs.acme.mode must be one of {sorted(_known)}, not {_mode!r}"
        )

    if _mode == AcmeMode.DISCRETE.value:
        # Deduplicated: two targets pointed at the same name are one cert, not
        # two issuances of the same thing against the weekly duplicate limit.
        _seen = []
        for _n in _names:
            if _n not in _seen:
                _seen.append(_n)
        return [[_n] for _n in _seen]

    if _mode == AcmeMode.SHARED.value:
        _seen = []
        for _n in _names:
            if _n not in _seen:
                _seen.append(_n)
        return [_seen]

    # wildcard: every hostname has to sit directly under one common parent, or a
    # single "*.parent" cannot cover them. "*.example.com" matches
    # "dcv.example.com" but NOT "a.dcv.example.com" -- one label only.
    _parents = {_n.split(".", 1)[1] if "." in _n else "" for _n in _names}
    if len(_parents) != 1 or "" in _parents:
        raise ValueError(
            "tls_certs.acme.mode is 'wildcard' but the target hostnames do not "
            f"share one parent domain ({sorted(_parents)}). A single wildcard "
            "covers one level of one domain, so use 'shared' instead, or give the "
            "targets names under the same domain."
        )
    _parent = _parents.pop()
    if "." not in _parent:
        raise ValueError(
            f"tls_certs.acme.mode is 'wildcard' but the only wildcard that would "
            f"cover these names is '*.{_parent}', which is a public suffix. Use "
            "'shared' instead, or move the targets under a domain you control."
        )
    return [[f"*.{_parent}"]]


def acm_cert_dcv_blockers(
    cert: Optional[dict], hostname: Optional[str] = None
) -> List[str]:
    """
    Why this ACM certificate cannot serve the DCV gateway. Empty list means it can.

    Each entry is operator-facing and names the remedy, because every one of these is
    fixed at issuance: none can be toggled on an existing certificate.

    hostname is optional so the hostname-independent tests can run before the hostname
    has been collected, which is what decides whether the "same as the web UI" row is
    offered at all.
    """
    if not cert:
        return ["no certificate selected"]

    _blockers: List[str] = []
    _type = str(cert.get("type") or "").upper()
    _export = str(cert.get("export_option") or "").upper()

    if _type == ACM_TYPE_IMPORTED:
        _blockers.append(
            "it was imported into ACM, and ACM does not export an imported "
            "certificate's private key"
        )
    if _export != ACM_EXPORT_ENABLED:
        _blockers.append(
            "export is not enabled on it (fixed at issuance -- request a new "
            "certificate with export enabled)"
        )
    if hostname:
        _sans = cert.get("sans") or []
        if not san_covers_hostname(_sans, hostname):
            _blockers.append(
                f"its SAN does not cover {hostname} (covers: "
                f"{', '.join(_sans) if _sans else 'nothing listed'})"
            )
    return _blockers


def dcv_cert_choice_rows(
    webui_cert: Optional[dict] = None,
    self_signed_help: str = "",
    reuse_help: str = "",
    acm_help: str = "",
    acm_acme_help: str = "",
    letsencrypt_help: str = "",
    reuse_blocked_help: str = "Cannot be reused: {reasons}",
    width: Optional[int] = None,
) -> list:
    """
    Build the (title, value, description, disabled) rows for the DCV certificate prompt.

    The reuse row is always PRESENT when a web UI certificate was selected, and carries
    a disabled reason when that certificate is not exportable. Hiding it would be worse:
    "my certificate is right there and the installer will not use it" is the confusing
    case, so the row states which test the certificate failed.

    Returned as rows rather than questionary Choices so the offer logic is unit-tested
    without a TTY, matching base_os_choice_rows().
    """
    _rows: list = []

    def _add(title: str, value: str, description: str, disabled: Optional[str] = None):
        _desc = description or None
        if _desc is not None and width:
            _desc = wrap_choice_description(_desc, width)
        _rows.append((title, value, _desc, disabled))

    _add(
        "(Recommended) Self-signed (no DNS or certificate needed; browsers show a warning)",
        DcvCertProvider.SELF_SIGNED.value,
        self_signed_help,
    )

    if webui_cert and webui_cert.get("domain_name") != EDH_DEFAULT_CERT_DOMAIN:
        # Hostname is unknown at this point, so only the hostname-independent tests
        # run here. SAN coverage is enforced by the hostname prompt that follows.
        _blockers = acm_cert_dcv_blockers(webui_cert, hostname=None)
        _domain = webui_cert.get("domain_name") or webui_cert.get("certificate_arn", "")
        _add(
            f"Same certificate as the EDH web UI ({_domain})",
            DCV_CERT_REUSE_WEBUI,
            reuse_help,
            disabled=(
                reuse_blocked_help.format(reasons="; ".join(_blockers))
                if _blockers
                else None
            ),
        )

    _add(
        "An exportable ACM certificate",
        DcvCertProvider.ACM.value,
        acm_help,
    )
    _add(
        "AWS-issued through ACM (ACME, key stays on the gateway)",
        DcvCertProvider.ACM_ACME.value,
        acm_acme_help,
    )
    _add(
        "Let's Encrypt (the controller renews it automatically)",
        DcvCertProvider.LETSENCRYPT.value,
        letsencrypt_help,
    )
    return _rows


def resolve_dcv_cert_selection(
    provider_cli: Optional[str] = None,
    hostname_cli: Optional[str] = None,
    acm_arn_cli: Optional[str] = None,
    config: Optional[dict] = None,
) -> dict:
    """
    Decide the DCV certificate provider, hostname and ARN from the CLI and the config
    file, before any prompt runs.

    Precedence, matching the email prompt in install_soca.py:
      CLI flag > config file > interactive prompt.

    A config file still carrying the shipped self_signed default counts as NOT
    configured and asks: that keeps the prompt reachable without the operator
    deleting keys from default_config.yml. An explicit --dcv-cert-provider
    self_signed skips the prompt, which is how an unattended install opts out.

    Returns a dict with provider, hostname, acm_certificate_arn, reuse_webui, source,
    needs_prompt and error. Errors are RETURNED rather than exiting so the whole
    decision is unit-testable without a TTY or AWS; the caller reports and exits.
    """
    _config = config or {}
    _provider_cli = (provider_cli or "").strip().lower()
    _arn_cli = (acm_arn_cli or "").strip()
    _reuse = _arn_cli.lower() == DCV_CERT_REUSE_WEBUI

    _result: dict = {
        "provider": "",
        "hostname": str(
            hostname_cli or _config.get("hostname") or ""
        ).strip().lower(),
        "acm_certificate_arn": "" if _reuse else _arn_cli,
        "reuse_webui": _reuse,
        "source": "the prompt",
        "needs_prompt": False,
        "error": None,
    }

    # An ARN only means anything to the acm provider, so infer it rather than making
    # the operator pass two flags that cannot disagree.
    if _arn_cli and not _provider_cli:
        _provider_cli = DcvCertProvider.ACM.value
    if _arn_cli and _provider_cli != DcvCertProvider.ACM.value:
        _result["error"] = (
            "--dcv-acm-certificate-arn is only read by --dcv-cert-provider "
            f"{DcvCertProvider.ACM.value} (got {_provider_cli!r})."
        )
        return _result

    _provider_config = str(_config.get("provider") or "").strip().lower()

    if _provider_cli:
        _result["provider"] = _provider_cli
        _result["source"] = "--dcv-cert-provider"
    elif _provider_config and _provider_config != DcvCertProvider.SELF_SIGNED.value:
        _result["provider"] = _provider_config
        _result["source"] = "the config file"
    else:
        _result["needs_prompt"] = True

    _valid = {_e.value for _e in DcvCertProvider}
    if _result["provider"] and _result["provider"] not in _valid:
        _result["error"] = (
            f"DCV certificate provider {_result['provider']!r} (from "
            f"{_result['source']}) is not one of {', '.join(sorted(_valid))}."
        )
        return _result

    # A deferred ARN in the config file is a legitimate acm configuration.
    if (
        _result["provider"] == DcvCertProvider.ACM.value
        and not _result["acm_certificate_arn"]
        and not _reuse
    ):
        _result["acm_certificate_arn"] = str(
            _config.get("acm_certificate_arn") or ""
        ).strip()

    return _result


class WebUiCertProvider(str, Enum):
    """
    What EDH MANAGES for the web UI ALB after the install.

    Deliberately not the same set as DcvCertProvider. There is no 'acm' because
    the ALB consumes an ACM ARN directly at deploy time, and no 'self_signed'
    because that is what the install-time default already is. An ALB references
    a certificate and never sees a private key, so nothing here needs an
    exportable one -- the constraint that shapes the gateway's options simply
    does not apply.

    Note the asymmetry with the PROMPT: the prompt asks one question covering
    both the install-time default and ongoing management, because to an operator
    that is one decision. web_ui_choice_to_config() splits the answer.
    """

    EXISTING = "existing"
    BYO = "byo"
    LETSENCRYPT = "letsencrypt"


# The prompt's own values. 'create' and 'existing' decide only what the listener
# is given at stack creation and leave EDH managing nothing afterwards;
# 'letsencrypt' and 'byo' additionally configure the web_ui target. Kept separate
# from WebUiCertProvider because 'create' is not a provider -- a listener cannot
# be created without a certificate, so every answer resolves one.
WEB_UI_CHOICE_CREATE = "create"
WEB_UI_CHOICE_EXISTING = "existing"
WEB_UI_CHOICE_LETSENCRYPT = "letsencrypt"
WEB_UI_CHOICE_BYO = "byo"


def web_ui_cert_choice_rows(
    create_help: str = "",
    existing_help: str = "",
    letsencrypt_help: str = "",
) -> list:
    """
    (title, value, description, disabled) rows for the single web UI certificate
    question.

    Ordered least to most commitment: do nothing, use what you have, let EDH
    obtain one. Built here rather than in install_soca.py
    for the same reason the base OS and DCV rows are -- the prompt's content is
    then testable without a TTY.
    """
    return [
        (
            "(Recommended) ACM: create a new self-signed certificate",
            WEB_UI_CHOICE_CREATE,
            create_help,
            None,
        ),
        (
            "ACM: use an existing certificate",
            WEB_UI_CHOICE_EXISTING,
            existing_help,
            None,
        ),
        (
            "Let's Encrypt (renewed automatically)",
            WEB_UI_CHOICE_LETSENCRYPT,
            letsencrypt_help,
            None,
        ),
    ]


def web_ui_choice_to_config(choice: Any) -> dict:
    """
    Split one prompt answer into the two things it decides.

    listener_default
        How the HTTPS listener gets a certificate at stack creation. 'existing'
        picks an ACM ARN the operator already has; 'create' makes the EDH
        self-signed one. A listener cannot be created without a certificate, so
        the managed answers still resolve one here -- the real certificate is
        attached afterwards, once the controller can reach the CA.

    provider
        What EDH manages from then on, or 'existing' for nothing.

    needs_hostname
        Only the managed answers need a name, because only they have to match a
        certificate's SAN to a name a browser uses.
    """
    _c = str(choice or "").strip().lower()
    _managed = {WEB_UI_CHOICE_LETSENCRYPT, WEB_UI_CHOICE_BYO}
    if _c not in _managed | {WEB_UI_CHOICE_CREATE, WEB_UI_CHOICE_EXISTING}:
        raise ValueError(f"unknown web UI certificate choice {_c!r}")
    return {
        "listener_default": (
            WEB_UI_CHOICE_EXISTING
            if _c == WEB_UI_CHOICE_EXISTING
            else WEB_UI_CHOICE_CREATE
        ),
        "provider": _c if _c in _managed else WebUiCertProvider.EXISTING.value,
        "needs_hostname": _c in _managed,
    }


def acme_mode_choice_rows(
    acme_target_count: int = 1,
    discrete_help: str = "",
    shared_help: str = "",
    wildcard_help: str = "",
    shared_needs_two: str = "",
) -> list:
    """
    (title, value, description, disabled) rows for the ACME mode question.

    'shared' is disabled with exactly one ACME target, because one certificate
    naming one host is what 'discrete' already produces -- offering it would be
    a choice with no effect. 'wildcard' stays available either way: asking for
    "*.example.com" instead of the literal name is a real decision even for a
    single endpoint, and it is the only way to reach a wildcard at all.
    """
    return [
        (
            "One certificate per endpoint",
            AcmeMode.DISCRETE.value,
            discrete_help,
            None,
        ),
        (
            "One certificate naming every endpoint",
            AcmeMode.SHARED.value,
            shared_help,
            None if acme_target_count > 1 else (shared_needs_two or "needs two"),
        ),
        (
            "One wildcard certificate",
            AcmeMode.WILDCARD.value,
            wildcard_help,
            None,
        ),
    ]


def resolve_web_ui_cert_selection(
    provider_cli: Optional[str] = None,
    hostname_cli: Optional[str] = None,
    config: Optional[dict] = None,
) -> dict:
    """
    Decide the web UI certificate provider and hostname before any prompt runs.

    Same precedence as every other prompt: CLI > config file > prompt. And the
    same treatment of the shipped default: a config still carrying 'existing'
    counts as NOT configured and asks, so the question stays reachable without
    deleting keys from default_config.yml, while an explicit 'existing' from the
    CLI skips it. The CLI parameter has no flag wired yet; it is here so adding
    one does not move the precedence rule.

    Errors are RETURNED, not raised, so the decision is unit-testable without a
    TTY; the caller reports and exits.
    """
    _config = config or {}
    _provider_cli = (provider_cli or "").strip().lower()
    _known = {_p.value for _p in WebUiCertProvider}

    _result: dict = {
        "provider": "",
        "hostname": str(hostname_cli or _config.get("hostname") or "").strip().lower(),
        "source": "",
        "needs_prompt": False,
        "error": None,
    }

    if _provider_cli:
        if _provider_cli not in _known:
            _result["error"] = (
                f"web UI certificate provider must be one of {sorted(_known)}, "
                f"not {_provider_cli!r}"
            )
            return _result
        _result["provider"] = _provider_cli
        _result["source"] = "cli"
    else:
        _configured = str(_config.get("provider") or "").strip().lower()
        if _configured and _configured not in _known:
            _result["error"] = (
                f"Config.tls_certs.web_ui.provider must be one of {sorted(_known)}, "
                f"not {_configured!r}"
            )
            return _result
        if _configured and _configured != WebUiCertProvider.EXISTING.value:
            _result["provider"] = _configured
            _result["source"] = "config"
        else:
            _result["provider"] = WebUiCertProvider.EXISTING.value
            _result["source"] = "prompt"
            _result["needs_prompt"] = True

    if (
        not _result["needs_prompt"]
        and _result["provider"] != WebUiCertProvider.EXISTING.value
        and not _result["hostname"]
    ):
        _result["error"] = (
            f"web UI certificate provider is '{_result['provider']}' "
            f"(from {_result['source']}) but no hostname was given. Set "
            "Config.tls_certs.web_ui.hostname to the name browsers use to reach "
            "the web UI."
        )
    return _result


def dcv_hostname_prompt_validator(reuse_cert: Optional[dict] = None):
    """
    Build the questionary validator for the DCV streaming hostname prompt.

    Returns True or an operator-facing message, which is the questionary contract and
    matches inline_validate_with().

    When the operator chose to reuse the web UI certificate, SAN coverage is part of
    VALIDITY rather than a later warning: the gateway refuses a certificate whose SAN
    does not cover this hostname, so accepting the name here would defer a failure we
    can already measure to the gateway's first boot.
    """

    def _validate(value: Any) -> Union[bool, str]:
        try:
            _host = validate_stream_hostname(value)
        except ValueError as exc:
            return str(exc)
        if reuse_cert is not None:
            _blockers = acm_cert_dcv_blockers(reuse_cert, hostname=_host)
            if _blockers:
                return "; ".join(_blockers)
        return True

    return _validate


class InstallParameters(BaseModel):
    # Validates only the user-facing install inputs, not the full default_config.yml.

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    create_es_service_role: bool  # Whether to create the OpenSearch service-linked role. Ignored if SLR already exists.
    partition: str  # AWS partition (aws, aws-us-gov, aws-cn) derived from STS at startup
    region: str  # AWS region to install EDH in
    base_os: BaseOS  # Base OS for the controller and compute nodes
    cluster_name: Annotated[
        str, StringConstraints(min_length=5, max_length=15)
    ]  # Unique EDH cluster name (5-15 characters). Used as the CloudFormation stack name.
    email_address: List[EmailStr]  # Admin email address(es) for cluster notifications
    bucket: Annotated[
        str, StringConstraints(min_length=1)
    ]  # S3 bucket for EDH artifacts and configuration
    ssh_keypair: str  # EC2 SSH key pair name for instance access
    vpc_cidr: Optional[
        List[IPvAnyNetwork]
    ]  # VPC CIDR(s) to create. Mutually exclusive with vpc_id.
    vpc_id: Optional[
        str
    ]  # Existing VPC ID to deploy into. Mutually exclusive with vpc_cidr.
    client_ip: List[
        IPvAnyNetwork
    ]  # IP/CIDR range(s) allowed to access EDH via ALB (443/80) and NLB (22). More IPs can be added post-deployment.
    client_ipv6: Optional[
        List[IPvAnyNetwork]
    ] = None  # IPv6 CIDR range(s) allowed to access EDH when dual-stack (EnableIPv6) is enabled.
    fs_apps_provider: FilesystemProvider  # Filesystem provider for /apps
    fs_data_provider: FilesystemProvider  # Filesystem provider for /data
    public_subnet_ids: Optional[
        List[str]
    ]  # Public subnet IDs when using an existing VPC. Requires vpc_id.
    private_subnet_ids: Optional[
        List[str]
    ]  # Private subnet IDs when using an existing VPC. Requires vpc_id.

    os_domain: Optional[HttpUrl]  # Existing OpenSearch domain endpoint
    tls_certificate: Optional[str]  # ACM certificate ARN for the load balancer

    # Field validators & functions provide inline feedback in the TUI as the user types (via validate_with()).
    # Model validators run later, when the full InstallParameters object is constructed.
    @field_validator("email_address", mode="before")
    @classmethod
    def _validate_email_addresses(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = [v]
        if isinstance(v, list):
            for addr in v:
                if not isinstance(addr, str):
                    continue
                try:
                    EmailStr._validate(addr)
                except (ValueError, ValidationError):
                    raise ValueError(f"{addr!r} is not a valid email address")
        return v

    @field_validator("cluster_name", mode="before")
    @classmethod
    def _validate_cluster_name(cls, v: Any) -> Any:
        if isinstance(v, str):
            if not v.startswith("edh-"):
                raise ValueError("Cluster name must start with 'edh-'")
            if not (5 <= len(v) <= 15):
                raise ValueError(
                    "Cluster name must be between 5 and 15 characters, including the 'edh-' prefix"
                )
            if not v.removeprefix("edh-").isalnum():
                raise ValueError(
                    "Cluster name must only contain alphanumeric characters"
                )
        return v

    @field_validator("vpc_cidr", mode="before")
    @classmethod
    def _validate_cidr(cls, v: Any) -> Any:
        # No splitting: vpc_cidr is a single CIDR everywhere downstream.
        return cls._check_cidr_items(v)

    @field_validator("client_ip", "client_ipv6", mode="before")
    @classmethod
    def _validate_client_cidr(cls, v: Any) -> Any:
        # One "before" validator per field: inline_validate_with() applies them
        # in declaration order, not pydantic's.
        if v is None:
            return v
        _normalized = normalize_cidr_input(v)
        if not _normalized:
            # List[...] would accept the empty list a blank answer produces.
            raise ValueError(
                "at least one CIDR is required (e.g. 203.0.113.4/32, or several separated by a comma)"
            )
        return cls._check_cidr_items(_normalized)

    @classmethod
    def _check_cidr_items(cls, v: Any) -> Any:
        if v is None:
            return v
        # convert as list since vpc_cidr is a single str but client_ip is a list of CIDR
        items = v if isinstance(v, list) else [v]
        for item in items:

            # early catch if not string
            if not isinstance(item, str):
                raise ValueError(f"{item!r} is not a valid CIDR")

            if "/" not in item:
                raise ValueError(
                    f"{item!r} is not a valid CIDR, netmask notation required (e.g. 10.0.0.0/16 or fd00::/8)"
                )
            try:
                IPvAnyNetwork(item)
            except ValueError:
                raise ValueError(
                    f"{item!r} is not a valid CIDR (e.g. 10.0.0.0/16 or fd00::/8)"
                )
        return v if isinstance(v, list) else [v]

    @model_validator(mode="after")
    def validate_aws_resources(self) -> "InstallParameters":
        self._validate_region(region=self.region, partition=self.partition)
        self._validate_s3_bucket(self.bucket)
        self._validate_ssh_keypair(self.ssh_keypair, self.region)
        self._validate_cluster_name_unique(self.cluster_name, self.region)
        if self.tls_certificate:
            self._validate_acm_certificate_exists(self.tls_certificate, self.region)

        if not self.vpc_id and not self.vpc_cidr:
            raise ValueError(
                "Either vpc_id or vpc_cidr must be set: set vpc_id to reuse an "
                "existing VPC, or vpc_cidr to create a new one."
            )

        if self.vpc_id and self.vpc_cidr:
            raise ValueError(
                "vpc_id and vpc_cidr are mutually exclusive: set vpc_id to "
                "reuse an existing VPC, or vpc_cidr to create a new one."
            )

        subnet_ids = (self.public_subnet_ids or []) + (self.private_subnet_ids or [])
        if subnet_ids and not self.vpc_id:
            raise ValueError(
                "public_subnet_ids/private_subnet_ids require vpc_id to be set."
            )

        if self.vpc_id:
            ec2 = get_shared_session().client("ec2", region_name=self.region)
            self._validate_vpc_exists(ec2, self.vpc_id)
            if subnet_ids:
                self._validate_subnets_in_vpc(ec2, self.vpc_id, subnet_ids)

        return self

    @staticmethod
    def _validate_region(region: str, partition: str) -> None:
        # note: this does not check if your AWS account has opt-in for the region
        # This is verified when you do an interactive installer, but silent installer will just validate if the region specified in default_config.yml is valid
        _session = get_shared_session()
        try:
            # bundled endpoint data lags new regions, so ask EC2 before falling back to it
            _available_regions = [
                _region.get("RegionName")
                for _region in _session.client(
                    "ec2", region_name=region
                ).describe_regions(AllRegions=True).get("Regions", [])
            ]
        except (BotoCoreError, ClientError):
            _available_regions = _session.get_available_regions(
                "ec2", partition_name=partition
            )

        if region not in _available_regions:
            raise ValueError(f"{region!r} is not a valid AWS region in the {partition!r} partition.")

    @staticmethod
    def _validate_s3_bucket(bucket: str) -> None:
        s3 = get_shared_session().client("s3")
        try:
            s3.head_bucket(Bucket=bucket)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ("404", "NoSuchBucket"):
                raise ValueError(f"S3 bucket {bucket!r} does not exist.") from e
            if code in ("403", "AccessDenied", "Forbidden"):
                raise ValueError(
                    f"Access denied to S3 bucket {bucket!r}; check IAM permissions."
                ) from e
            raise ValueError(f"Unable to access S3 bucket {bucket!r}: {e}") from e

    @staticmethod
    def _validate_cluster_name_unique(cluster_name: str, region: str) -> None:
        cfn = get_shared_session().client("cloudformation", region_name=region)
        try:
            cfn.describe_stacks(StackName=cluster_name)
        except ClientError as e:
            if "does not exist" in str(e):
                return
            raise ValueError(
                f"Unable to check CloudFormation stack {cluster_name!r}: {e}"
            ) from e
        raise ValueError(
            f"A CloudFormation stack named {cluster_name!r} already exists in {region}."
        )

    @staticmethod
    def list_taken_stack_names(region: str) -> set:
        """Stack names already in use in the region, for inline prompt feedback.

        describe_stacks reports a DELETE_COMPLETE stack as absent, so its name is
        free again; every other state holds the name. Read once so the prompt
        validator costs no API call per keystroke.

        An unreadable region returns an empty set: the prompt then accepts the
        name and _validate_cluster_name_unique still refuses it at model
        construction.
        """
        cfn = get_shared_session().client("cloudformation", region_name=region)
        names: set = set()
        try:
            paginator = cfn.get_paginator("list_stacks")
            for page in paginator.paginate():
                for s in page.get("StackSummaries", []):
                    if s.get("StackStatus") == "DELETE_COMPLETE":
                        continue
                    if s.get("StackName"):
                        names.add(s["StackName"])
        except (ClientError, BotoCoreError):
            return set()
        return names

    @staticmethod
    def list_existing_cluster_stacks(region: str) -> List[str]:
        """Return active bare edh-<suffix> cluster stack names in the region (collision guidance)."""
        cfn = get_shared_session().client("cloudformation", region_name=region)
        active = [
            "CREATE_COMPLETE",
            "UPDATE_COMPLETE",
            "UPDATE_ROLLBACK_COMPLETE",
            "ROLLBACK_COMPLETE",
            "CREATE_IN_PROGRESS",
            "UPDATE_IN_PROGRESS",
        ]
        # Match only bare cluster stacks (edh-<suffix>), not job/session/nested
        # stacks like edh-x-job-1-..., edh-x-edhadmin-<uuid>, edh-x-LambdaFleetStack...
        cluster_re = re.compile(r"^edh-[a-z0-9]+$")
        names = []
        try:
            paginator = cfn.get_paginator("list_stacks")
            for page in paginator.paginate(StackStatusFilter=active):
                for s in page.get("StackSummaries", []):
                    name = s.get("StackName", "")
                    if cluster_re.match(name):
                        names.append(name)
        except ClientError:
            pass
        return sorted(set(names))

    @staticmethod
    def _list_ssh_keypairs(region: str) -> List[dict[str, str]]:
        """Return a list of dicts: {name, type, created}.

        Sorted by a natural-key of the key name so 'my-key-2' comes before
        'my-key-10', and human-named groups ('prod-*', 'dev-*') cluster.
        """
        ec2 = get_shared_session().client("ec2", region_name=region)
        try:
            resp = ec2.describe_key_pairs()
        except ClientError as e:
            raise ValueError(f"Unable to list SSH key pairs: {e}") from e

        pairs = []
        for kp in resp.get("KeyPairs", []):
            created_dt = kp.get("CreateTime")
            created = created_dt.strftime("%Y-%m-%d") if created_dt else ""
            pairs.append(
                {
                    "name": kp["KeyName"],
                    "type": kp.get("KeyType", ""),
                    "created": created,
                }
            )

        # Natural-sort by key name (so user-named prefixes stay grouped
        # and numeric suffixes sort correctly).
        def _natural_key(text: str) -> list:
            return [
                int(part) if part.isdigit() else part.lower()
                for part in re.split(r"(\d+)", text)
            ]

        return sorted(pairs, key=lambda p: _natural_key(p["name"]))

    @staticmethod
    def _validate_ssh_keypair(keypair: str, region: str) -> None:
        ec2 = get_shared_session().client("ec2", region_name=region)
        try:
            ec2.describe_key_pairs(KeyNames=[keypair])
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "InvalidKeyPair.NotFound":
                raise ValueError(
                    f"SSH key pair {keypair!r} does not exist in {region}."
                ) from e
            raise ValueError(f"Unable to verify SSH key pair {keypair!r}: {e}") from e

    @staticmethod
    def _list_vpcs(
        region: str, count_ipv6_subnets: bool = False
    ) -> List[dict[str, str]]:
        ec2 = get_shared_session().client("ec2", region_name=region)
        try:
            resp = ec2.describe_vpcs()
        except ClientError as e:
            raise ValueError(f"Unable to list VPCs: {e}") from e

        # Subnets carry the IPv6 CIDRs a cluster actually runs in: a VPC can
        # hold an IPv6 CIDR while none of its subnets does. Counting them costs
        # a region-wide call, so it is only made when a caller needs the count;
        # ipv6_subnets is absent otherwise rather than a zero that reads as
        # measured.
        _ipv6_subnets_by_vpc: dict = {}
        if count_ipv6_subnets:
            try:
                for page in ec2.get_paginator("describe_subnets").paginate():
                    for s in page.get("Subnets", []):
                        if not any(
                            a.get("Ipv6CidrBlockState", {}).get("State", "").lower()
                            == "associated"
                            for a in s.get("Ipv6CidrBlockAssociationSet", [])
                        ):
                            continue
                        _vpc = s.get("VpcId", "")
                        _ipv6_subnets_by_vpc[_vpc] = (
                            _ipv6_subnets_by_vpc.get(_vpc, 0) + 1
                        )
            except ClientError as e:
                raise ValueError(f"Unable to list subnets: {e}") from e

        vpcs = []
        for v in resp.get("Vpcs", []):
            vpc_id = v["VpcId"]
            cidr = v.get("CidrBlock", "")
            name = ""
            for tag in v.get("Tags", []):
                if tag.get("Key") == "Name":
                    name = tag.get("Value", "")
                    break
            _row: dict = {
                "vpc_id": vpc_id,
                "cidr": cidr,
                "name": name,
                "ipv6_cidrs": [
                    a.get("Ipv6CidrBlock", "")
                    for a in v.get("Ipv6CidrBlockAssociationSet", [])
                    if a.get("Ipv6CidrBlockState", {}).get("State", "").lower()
                    == "associated"
                    and a.get("Ipv6CidrBlock", "")
                ],
            }
            if count_ipv6_subnets:
                _row["ipv6_subnets"] = _ipv6_subnets_by_vpc.get(vpc_id, 0)
            vpcs.append(_row)

        # Sort so similarly-named VPCs cluster together in the picker
        # (e.g. all "prod-*" before "dev-*"). Zero-dep natural-sort idiom:
        # split on digit runs so "vpc-10" sorts after "vpc-2". Falls back
        # to VPC ID when no Name tag is set.
        def _natural_key(text: str) -> list:
            return [
                int(part) if part.isdigit() else part.lower()
                for part in re.split(r"(\d+)", text)
            ]

        return sorted(
            vpcs,
            key=lambda v: (
                _natural_key(v["name"] or v["vpc_id"]),
                v["vpc_id"],
            ),
        )

    @staticmethod
    def _list_subnets(region: str, vpc_id: str) -> List[dict[str, str]]:
        ec2 = get_shared_session().client("ec2", region_name=region)
        try:
            resp = ec2.describe_subnets(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            )
        except ClientError as e:
            raise ValueError(f"Unable to list subnets for VPC {vpc_id}: {e}") from e
        subnets = []
        for s in resp.get("Subnets", []):
            name = ""
            for tag in s.get("Tags", []):
                if tag.get("Key") == "Name":
                    name = tag.get("Value", "")
                    break
            subnets.append(
                {
                    "subnet_id": s["SubnetId"],
                    "cidr": s.get("CidrBlock", ""),
                    "az": s.get("AvailabilityZone", ""),
                    "name": name,
                    "ipv6_cidrs": [
                        a.get("Ipv6CidrBlock", "")
                        for a in s.get("Ipv6CidrBlockAssociationSet", [])
                        if a.get("Ipv6CidrBlockState", {}).get("State", "").lower()
                        == "associated"
                        and a.get("Ipv6CidrBlock", "")
                    ],
                }
            )

        # Sort so the questionary picker groups similarly-named subnets
        # together (e.g. all "private-*" before all "public-*") rather
        # than interleaving them by AZ. Sort keys, in priority order:
        #
        #   1. Numeric-aware (natural) lowercased Name tag -- keeps
        #      related names adjacent and orders numeric suffixes
        #      correctly (private-1, private-2, private-10 instead of
        #      the lexicographic private-1, private-10, private-2).
        #      Falls back to SubnetId when a Name tag is absent.
        #   2. Availability Zone -- within a Name-group, line up by
        #      AZ (us-east-2a, -2b, -2c) for predictable multi-AZ
        #      selection.
        #   3. SubnetId -- final tie-breaker for stable ordering.
        #
        # Zero-dep natsort idiom: split on digit runs, cast digit
        # substrings to int so "10" sorts after "2".
        def _natural_key(text: str) -> list:
            return [
                int(part) if part.isdigit() else part.lower()
                for part in re.split(r"(\d+)", text)
            ]

        return sorted(
            subnets,
            key=lambda s: (
                _natural_key(s["name"] or s["subnet_id"]),
                s["az"],
                s["subnet_id"],
            ),
        )

    @staticmethod
    def _validate_vpc_exists(ec2: Any, vpc_id: str) -> None:
        try:
            resp = ec2.describe_vpcs(VpcIds=[vpc_id])
        except ClientError as e:
            raise ValueError(f"Unable to describe VPC {vpc_id}: {e}") from e
        if not resp.get("Vpcs"):
            raise ValueError(f"VPC {vpc_id} not found in the target region.")

    @staticmethod
    def _validate_subnets_in_vpc(ec2: Any, vpc_id: str, subnet_ids: List[str]) -> None:
        # Entries may be "subnet-xxx" or "subnet-xxx,az-name" (when using existing vpc), extract just the ID
        clean_ids = [s.split(",")[0].strip() for s in subnet_ids]
        try:
            resp = ec2.describe_subnets(SubnetIds=clean_ids)
        except ClientError as e:
            raise ValueError(f"Unable to describe subnets {clean_ids}: {e}") from e
        mismatched = [
            s["SubnetId"] for s in resp.get("Subnets", []) if s.get("VpcId") != vpc_id
        ]
        if mismatched:
            raise ValueError(f"Subnets {mismatched} do not belong to VPC {vpc_id}.")

    @staticmethod
    def _validate_acm_certificate_exists(certificate_arn: str, region: str) -> None:
        if not certificate_arn.startswith("arn:"):
            raise ValueError(
                f"ACM certificate ARN {certificate_arn!r} is not a valid ARN."
            )
        acm = get_shared_session().client("acm", region_name=region)
        result = list_acm_certificates(acm_client=acm, certificate_arn=certificate_arn)
        if not result:
            raise ValueError(
                f"ACM certificate {certificate_arn!r} was not found or is not in "
                f"ISSUED status in {region}."
            )
