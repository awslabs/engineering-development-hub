#!/bin/bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# edh-dcv-le-renew.sh -- on-controller Let's Encrypt (ACME) auto-renewer for the
# DCV gateway TLS cert. External-CA FALLBACK path: use only where ACM exportable
# is unavailable (e.g. Amazon-managed accounts) or an operator prefers an external
# CA. The AWS-native default is ACM exportable, which auto-renews via the
# ACM Certificate Available EventBridge event + renewal Lambda (no ACME needed).
#
# The cert secret is the ONLY source of truth. This script reads the current cert
# from Secrets Manager, decides locally whether renewal is due, and only then runs
# lego in a throwaway scratch directory. Nothing is persisted on disk, so the
# controller keeps no state: a replaced controller reads the secret, sees a cert
# that is not due, and exits without any ACME traffic.
#
# Why not let lego decide: `lego run` branches on its own private on-disk resource
# JSON (storage ReadResource). With no local state it always obtains a NEW cert,
# which burns one of the 5-per-week Let's Encrypt duplicate-certificate issuances
# on every controller replacement. Forging that JSON is worse: lego compares it to
# the CLI flags (hasChanged) and re-issues unconditionally on any mismatch.
#
# The bootstrap's aws_cli, log_info and secretsmanager_get are Jinja includes
# rendered into bootstrap user_data. This file is installed verbatim to
# /usr/local/sbin and run by a systemd timer long after the bootstrap has
# finished, so it defines its own aws_cli with the same throttling retry. It lives under
# cluster_node_bootstrap because that is what installs it, not because it runs
# there. The curl calls below are ACME Renewal Info API requests, not downloads.
set -uo pipefail

log() { logger -t edh-dcv-le-renew "$*" 2>/dev/null || true; echo "[edh-dcv-le-renew] $*"; }

# ---- Arguments -------------------------------------------------------------
# --force re-issues every enabled target regardless of the due checks below.
#
# It exists because the due checks cannot see every reason an operator wants a
# new certificate. They read the SANs and the expiry, so a certificate that is
# simply WRONG -- issued by the staging CA after the directory URL was corrected,
# or superseded for any reason the CA did not tell us about -- reads as current
# and is left alone until the renew_days window opens, potentially a month later.
#
# Reached through `edhctl cert renew --force`. systemd passes no arguments, so
# the timer keeps its due-checked behavior.
FORCE="no"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --force) FORCE="yes"; shift ;;
        --) shift; break ;;
        *)
            log "ERROR: unknown argument '$1' (accepted: --force)"
            exit 2
            ;;
    esac
done

if [[ -r /etc/environment ]]; then set -a; . /etc/environment; set +a; fi
REGION="${AWS_DEFAULT_REGION:-${AWS_REGION:-}}"
CID="${EDH_CLUSTER_ID:-}"
if [[ -z "${REGION}" || -z "${CID}" ]]; then
    log "ERROR: AWS_DEFAULT_REGION/EDH_CLUSTER_ID not set in /etc/environment"
    exit 2
fi

# stdout passes through; stderr is held so a throttled call can be retried.
aws_cli() {
    local _try _rc _err
    for _try in 1 2 3 4 5; do
        { _err="$(aws --region "${REGION}" "$@" 2>&1 1>&3 3>&-)"; _rc=$?; } 3>&1
        [[ ${_rc} -eq 0 ]] && return 0
        case "${_err}" in
            *Throttl*|*RequestLimitExceeded*|*"Rate exceeded"*|*TooManyRequests*) sleep "${_try}" ;;
            *) printf '%s\n' "${_err}" >&2; return "${_rc}" ;;
        esac
    done
    printf '%s\n' "${_err}" >&2
    return "${_rc}"
}

_ssm() { aws_cli ssm get-parameter --name "$1" --query 'Parameter.Value' --output text 2>/dev/null || echo ""; }

# ---- Shared ACME settings -------------------------------------------------
EMAIL="$(_ssm "/edh/${CID}/tls_certs/acme/email")"
ZONE_ID="$(_ssm "/edh/${CID}/tls_certs/acme/hosted_zone_id")"
RENEW_DAYS="$(_ssm "/edh/${CID}/tls_certs/acme/renew_days")"
[[ "${RENEW_DAYS}" =~ ^[0-9]+$ ]] || RENEW_DAYS=30
DIRECTORY_URL="$(_ssm "/edh/${CID}/tls_certs/acme/directory_url")"
[[ -n "${DIRECTORY_URL}" ]] || DIRECTORY_URL="https://acme-v02.api.letsencrypt.org/directory"
# ACM's ACME endpoint issues 45-day certs, so it renews on its own threshold.
AWS_RENEW_DAYS="$(_ssm "/edh/${CID}/tls_certs/acme/aws_renew_days")"
[[ "${AWS_RENEW_DAYS}" =~ ^[0-9]+$ ]] || AWS_RENEW_DAYS=10
MODE="$(_ssm "/edh/${CID}/tls_certs/acme/mode" | tr '[:upper:]' '[:lower:]')"
# Public resolvers are unreachable from an egress-restricted VPC.
DNS_RESOLVERS="$(_ssm "/edh/${CID}/tls_certs/acme/dns_resolvers" | tr -d ' ')"
_RESOLVER_ARGS=()
IFS=',' read -r -a _resolvers <<< "${DNS_RESOLVERS}"
for _r in "${_resolvers[@]-}"; do
    [[ -n "${_r}" ]] && _RESOLVER_ARGS+=(--dns.resolvers "${_r}")
done
[[ -n "${_RESOLVER_ARGS[*]-}" ]] || _RESOLVER_ARGS=(--dns.resolvers 8.8.8.8:53 --dns.resolvers 1.1.1.1:53)
[[ -n "${MODE}" ]] || MODE="discrete"
# ACM ACME rejects ec256 from 2027-01-06, renewals included. lego defaults to it.
KEY_TYPE="$(_ssm "/edh/${CID}/tls_certs/acme/key_type" | tr '[:upper:]' '[:lower:]')"
case "${KEY_TYPE}" in
    ec256 | ec384 | rsa2048) ;;
    *) KEY_TYPE="ec384" ;;
esac

# ---- Which targets want ACME ----------------------------------------------
# ssm name | kind | edhctl --target name
#
# The kind decides how this script READS the certificate a target is currently
# serving, which is the only per-target difference that matters here: a host
# target keeps its key material in a secret, so the PEM is available locally and
# the ARI check below can run against it. An acm_listener target's certificate
# lives in ACM and the body is not retrievable the same way, so its freshness is
# taken from edhctl, which already knows how to read each kind.
_KNOWN_TARGETS=(
    "dcv_gateway|host|dcv-gateway"
    "web_ui|acm_listener|web-ui"
)

_ENABLED=()
_ENABLED_N=0
_EMAIL_MISSING=0
for _kt in "${_KNOWN_TARGETS[@]}"; do
    IFS='|' read -r _tn _tk _tc <<< "${_kt}"
    # The provider is read on every run, so a change made with
    # `edhctl config set` takes effect on the next run.
    _tca="$(_ssm "/edh/${CID}/tls_certs/${_tn}/provider" | tr '[:upper:]' '[:lower:]')"
    case "${_tca}" in
        letsencrypt | acm_acme) ;;
        *) continue ;;
    esac
    if [[ "${_tk}" == "acm_listener" && "${_tca}" == "acm_acme" ]]; then
        log "WARNING: target ${_tn} uses acm_acme, which cannot bind to a load balancer listener; skipping it"
        continue
    fi
    _th="$(_ssm "/edh/${CID}/tls_certs/${_tn}/hostname" | tr '[:upper:]' '[:lower:]')"
    if [[ -z "${_th}" ]]; then
        log "WARNING: target ${_tn} uses ${_tca} but no hostname is published; skipping it"
        continue
    fi
    # Let's Encrypt registers the account against a real address. ACM's endpoint
    # is created with Contact NOT_REQUIRED, so acm_acme needs no email.
    if [[ "${_tca}" == "letsencrypt" && -z "${EMAIL}" ]]; then
        log "ERROR: target ${_tn} skipped: tls_certs.acme.email must be set (it falls back to Config.email[0])"
        _EMAIL_MISSING=1
        continue
    fi
    _ENABLED+=("${_tn}|${_tk}|${_tc}|${_th}|${_tca}")
    _ENABLED_N=$((_ENABLED_N + 1))
done

# Counted rather than measured with the array-length form. This file is included
# into the controller bootstrap template by Jinja, and the two characters that
# open a bash array length are also what opens a Jinja comment -- Jinja then
# reads to the end of the file looking for a terminator and fails the whole
# render, leaving the controller with no setup script at all. Nothing in bash
# requires the short form, so it is not used anywhere in this file.
#
# For the same reason this file must not contain a Jinja block or expression
# delimiter even inside a shell comment: Jinja parses the comment too.
if [[ -z "${_ENABLED[*]-}" ]]; then
    if (( _EMAIL_MISSING )); then
        exit 2
    fi
    log "no target has an ACME provider; nothing to do"
    exit 0
fi
_LEGO_EMAIL="${EMAIL}"
log "acme mode '${MODE}' over ${_ENABLED_N} target(s)"

if ! command -v lego >/dev/null 2>&1; then
    log "ERROR: lego not installed on this host"
    exit 3
fi

EDHCTL="/opt/edh/${CID}/cluster_manager/edhctl"
if [[ ! -x "${EDHCTL}" ]]; then
    log "ERROR: edhctl not found at ${EDHCTL}"
    exit 5
fi

# ---- Group the targets into certificates ----------------------------------
# One group becomes one lego run, applied to every target in it. discrete gives
# a group per hostname; shared gives one group carrying every hostname; wildcard
# gives one group asking for "*.<common parent>".
#
# This MIRRORS acme_requested_names() in helpers/installer/install_model.py.
# Both exist because the installer validates the mode at synth, where it can
# fail a deploy, and this script has to act on it nightly. A unit test runs the
# two against the same cases so they cannot drift -- the same arrangement the
# SAN matchers use.
#
# Output is one line per group: "<request names>\t<target specs>", both
# comma-separated.
_group_targets() {
    python3 - "${MODE}" "$@" <<'GROUP_EOF'
import sys

_mode = (sys.argv[1] or "discrete").strip().lower() or "discrete"
_rows = []
for _spec in sys.argv[2:]:
    _name, _kind, _cli, _host, _ca = _spec.split("|", 4)
    _rows.append((_name, _kind, _cli, _host.strip().lower(), _ca))


def _emit(names, members):
    print(",".join(names) + "\t" + ",".join("|".join(_m) for _m in members))


def _emit_by_mode(rows):
    if not rows:
        return
    if _mode == "discrete":
        # Grouped by hostname, not one group per target: two targets behind the
        # same name share a certificate rather than spending two issuances.
        _by_host = {}
        for _r in rows:
            _by_host.setdefault(_r[3], []).append(_r)
        for _host, _members in _by_host.items():
            _emit([_host], _members)
    elif _mode == "shared":
        _names = []
        for _r in rows:
            if _r[3] not in _names:
                _names.append(_r[3])
        _emit(_names, rows)
    elif _mode == "wildcard":
        _parents = {_r[3].split(".", 1)[1] for _r in rows if "." in _r[3]}
        if len(_parents) != 1:
            sys.stderr.write(
                "wildcard needs one common parent domain, got %s\n" % sorted(_parents)
            )
            raise SystemExit(3)
        _parent = _parents.pop()
        if "." not in _parent:
            sys.stderr.write("wildcard would be a public suffix (*.%s)\n" % _parent)
            raise SystemExit(3)
        _emit(["*." + _parent], rows)
    else:
        sys.stderr.write("unknown acme mode %r\n" % _mode)
        raise SystemExit(3)


# acme.mode groups the Let's Encrypt targets. An ACM ACME target is always its
# own certificate: its domain validation is pre-approved for one exact name, so
# there is no shared or wildcard form to group it into.
_emit_by_mode([_r for _r in _rows if _r[4] == "letsencrypt"])
for _r in _rows:
    if _r[4] == "acm_acme":
        _emit([_r[3]], [_r])
GROUP_EOF
}

_GROUPS="$(_group_targets "${_ENABLED[@]}")" || {
    log "ERROR: cannot group targets for acme mode '${MODE}'; nothing renewed"
    exit 2
}


# Disposable scratch. lego writes its account key and cert here; the directory is
# discarded on exit and the durable copy lives in the secret.
#
# Under a root-only base rather than world-writable /tmp: this runs as root from
# a systemd timer, so a name an unprivileged user can predict in /tmp is a name
# they can pre-create as a symlink for a root write to follow (CWE-377). /run is
# root-owned on every systemd distribution EDH supports. TMPDIR is deliberately
# ignored so an inherited environment cannot redirect the result, and mktemp gets
# a full path template rather than -t for the same reason.
#
# This mirrors edh_temp_dir in templates/linux/common/temp_files.sh.j2, which
# cannot be reused here: that helper is a Jinja include rendered into bootstrap
# user_data, and this script runs standalone from /usr/local/sbin long after the
# bootstrap has finished, so those functions do not exist in its shell.
_edh_scratch_dir() {
    local _base="/run/edh" _path
    # Both candidate parents are root-only, so a symlink here could only have
    # been placed by root -- but refuse rather than follow it.
    if [[ -L "${_base}" ]]; then
        log "ERROR: ${_base} is a symlink; refusing to use it for scratch"
        return 1
    fi
    # A tmpfiles.d entry from another package can create /run/edh owned by a
    # service user, who could then plant symlinks inside it.
    if [[ -e "${_base}" ]] && [[ "$(stat -c '%U' "${_base}" 2>/dev/null)" != "root" ]]; then
        log "ERROR: ${_base} exists and is not owned by root; refusing to use it for scratch"
        return 1
    fi
    if ! mkdir -p "${_base}" 2>/dev/null; then
        log "ERROR: unable to create ${_base}"
        return 1
    fi
    chmod 700 "${_base}" 2>/dev/null
    if ! _path=$(mktemp -d "${_base}/edh.XXXXXXXXXX"); then
        log "ERROR: mktemp -d failed under ${_base}"
        return 1
    fi
    chmod 700 "${_path}"
    echo "${_path}"
}

WORK="$(_edh_scratch_dir)" || exit 2
trap 'rm -rf "${WORK}"' EXIT

# ---- ARI: ask the CA whether it wants this cert renewed early ---------------
# RFC 9773. Returns 0 when the suggested window has opened, 1 otherwise or on
# any error (caller then relies on the renew_days window alone).
_ari_says_due() {
    local _cert="$1" _ri _aki _ser _cid _json _start _end _exp _verdict
    # RFC 9773 sec 4.3: never query ARI for an already-expired cert.
    openssl x509 -in "${_cert}" -noout -checkend 0 >/dev/null 2>&1 || return 1
    command -v curl >/dev/null 2>&1 || { log "ARI: curl unavailable; using renew_days only"; return 1; }
    _ri="$(curl -fsS -m 10 "${DIRECTORY_URL}" 2>/dev/null | jq -r '.renewalInfo // empty' 2>/dev/null)"
    if [[ -z "${_ri}" ]]; then
        log "ARI: server does not advertise renewalInfo; using renew_days only"
        return 1
    fi
    _aki="$(openssl x509 -in "${_cert}" -noout -ext authorityKeyIdentifier 2>/dev/null \
            | grep -oE '([0-9A-Fa-f]{2}:){3,}[0-9A-Fa-f]{2}' | head -1)"
    _ser="$(openssl x509 -in "${_cert}" -noout -serial 2>/dev/null | cut -d= -f2)"
    if [[ -z "${_aki}" || -z "${_ser}" ]]; then
        log "ARI: cannot derive certID (no AKI or serial); using renew_days only"
        return 1
    fi
    # certID = base64url(AKI keyIdentifier) "." base64url(DER serial), no padding.
    _cid="$(python3 - "${_aki}" "${_ser}" <<'ARI_CERTID_EOF'
import base64, binascii, sys
aki = sys.argv[1].replace(":", "")
ser = sys.argv[2].upper().lstrip("0") or "0"
if len(ser) % 2:
    ser = "0" + ser
if int(ser[:2], 16) >= 0x80:
    ser = "00" + ser  # DER INTEGER stays positive
b = lambda h: base64.urlsafe_b64encode(binascii.unhexlify(h)).decode().rstrip("=")
print(f"{b(aki)}.{b(ser)}")
ARI_CERTID_EOF
)"
    [[ -n "${_cid}" ]] || { log "ARI: certID computation failed; using renew_days only"; return 1; }
    _json="$(curl -fsS -m 10 -H 'Accept: application/json' "${_ri%/}/${_cid}" 2>/dev/null)"
    if [[ -z "${_json}" ]]; then
        log "ARI: renewalInfo request failed; using renew_days only"
        return 1
    fi
    _start="$(jq -r '.suggestedWindow.start // empty' <<<"${_json}" 2>/dev/null)"
    _end="$(jq -r '.suggestedWindow.end // empty' <<<"${_json}" 2>/dev/null)"
    _exp="$(jq -r '.explanationURL // empty' <<<"${_json}" 2>/dev/null)"
    if [[ -z "${_start}" || -z "${_end}" ]]; then
        log "ARI: malformed response; using renew_days only"
        return 1
    fi
    # Evaluated in python3 (already required for certID) rather than `date -d`,
    # which is GNU-only.
    _verdict="$(python3 - "${_start}" "${_end}" <<'ARI_WINDOW_EOF'
import re, sys
from datetime import datetime, timezone
def parse(v):
    v = v.strip().replace("Z", "+00:00")
    v = re.sub(r"\.\d+", "", v)  # drop fractional seconds for py3.9 fromisoformat
    d = datetime.fromisoformat(v)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
try:
    start, end = parse(sys.argv[1]), parse(sys.argv[2])
except Exception:
    print("BAD"); raise SystemExit(0)
# RFC 9773 sec 4.2: end <= start is invalid; treat as no response.
if end <= start:
    print("BAD")
elif datetime.now(timezone.utc) >= start:
    print("DUE")
else:
    print("WAIT")
ARI_WINDOW_EOF
)"
    case "${_verdict}" in
        DUE)
            [[ -n "${_exp}" ]] && log "ARI explanation from CA: ${_exp}"
            log "ARI: suggested window opened at ${_start}"
            return 0
            ;;
        WAIT)
            log "ARI: suggested window opens ${_start}; not due yet"
            return 1
            ;;
        *)
            log "ARI: unusable window (${_start} -> ${_end}); using renew_days only"
            return 1
            ;;
    esac
}

# ---- Does a certificate cover a target's hostname? -------------------------
# Exact string compare, not a regex: a SAN can contain "*", which is not a valid
# leading ERE atom and so matches nothing.
#
# Both sides are lower-cased, because DNS names are case-insensitive and a CA may
# return a SAN in mixed case. A raw compare would read a valid certificate as
# "does not cover" and re-issue on every daily run, against the duplicate-
# issuance limit noted in the header.
#
# `tr` rather than ${var,,} keeps this runnable under bash 3, so the unit suite
# executes these lines instead of skipping them.
#
# $1 hostname, $2 comma-separated SANs. Returns 0 when covered.
_covers_host() {
    local _host="$1" _sans_csv="$2" _dom _wild _n
    _dom="$(printf '%s' "${_host}" | tr '[:upper:]' '[:lower:]')"
    _wild="*.${_dom#*.}"
    while IFS= read -r _n; do
        [[ -z "${_n}" ]] && continue
        _n="$(printf '%s' "${_n}" | tr '[:upper:]' '[:lower:]')"
        if [[ "${_n}" == "${_dom}" || "${_n}" == "${_wild}" ]]; then
            return 0
        fi
    done <<< "$(tr ',' '\n' <<<"${_sans_csv}")"
    return 1
}

# ---- Is a target due for a new certificate? --------------------------------
# Sets _WHY and returns 0 when a new certificate is needed.
#
# Read from the authority for the target's KIND, never from local disk. A host
# target's certificate lives in its secret, so the PEM is available here and the
# ARI check can run against it. An acm_listener target's lives in ACM and its
# body is not retrievable the same way, so freshness comes from edhctl, which
# already knows how to read each kind -- reimplementing that here would be a
# second place for the two to disagree.
_target_due() {
    local _tn="$1" _tk="$2" _tc="$3" _th="$4" _tca="${5:-letsencrypt}"
    local _threshold="${RENEW_DAYS}"
    if [[ "${_tca}" == "acm_acme" ]]; then
        _threshold="${AWS_RENEW_DAYS}"
    fi
    _WHY="no usable certificate found"

    # Checked before reading any authority: --force means the operator has a
    # reason the checks below cannot observe, so there is nothing to read.
    if [[ "${FORCE}" == "yes" ]]; then
        _WHY="forced by --force"
        return 0
    fi

    if [[ "${_tk}" == "host" ]]; then
        local _sarn _cur _sj _sans
        _sarn="$(_ssm "/edh/${CID}/tls_certs/${_tn}/secret_arn")"
        if [[ -z "${_sarn}" ]]; then
            _WHY="no certificate secret published for ${_tn}"
            return 0
        fi
        _cur="${WORK}/${_tn}-current.pem"
        _sj="$(aws_cli secretsmanager get-secret-value \
                --secret-id "${_sarn}" --query 'SecretString' --output text 2>/dev/null || echo "")"
        if [[ -n "${_sj}" ]]; then
            printf '%s' "${_sj}" | jq -r '.cert_pem // empty' > "${_cur}" 2>/dev/null || true
        fi
        unset _sj
        if [[ ! -s "${_cur}" ]] || ! openssl x509 -in "${_cur}" -noout 2>/dev/null; then
            _WHY="no usable certificate in the secret for ${_tn}"
            return 0
        fi
        _sans="$(openssl x509 -in "${_cur}" -noout -ext subjectAltName 2>/dev/null \
                 | tr -d ' ' | tr '\n' ',' | sed 's/DNS://g')"
        if ! _covers_host "${_th}" "${_sans}"; then
            _WHY="current certificate does not cover ${_th} (names: ${_sans:-none})"
            return 0
        fi
        if ! openssl x509 -in "${_cur}" -noout -checkend $((_threshold * 86400)) >/dev/null 2>&1; then
            _WHY="certificate expires within ${_threshold} days"
            return 0
        fi
        # ARI (RFC 9773): the CA can ask for early renewal, e.g. ahead of a mass
        # revocation. Consulted ONLY when the renew_days window says "not due", so ARI
        # can pull renewal earlier but never push it later. Unauthenticated GET
        # (RFC 9773 sec 4.1 and sec 6), so no ACME account is required. Any
        # failure is non-fatal and falls back to the renew_days window.
        if [[ "${_tca}" != "acm_acme" ]] && _ari_says_due "${_cur}"; then
            _WHY="the CA's ACME Renewal Information window has opened"
            return 0
        fi
        _WHY="expires $(openssl x509 -in "${_cur}" -noout -enddate 2>/dev/null | cut -d= -f2)"
        return 1
    fi

    # acm_listener
    local _json _days _sans_csv
    _json="$("${EDHCTL}" cert show --target "${_tc}" --output json 2>/dev/null || echo "")"
    if [[ -z "${_json}" ]] || ! jq -e . >/dev/null 2>&1 <<<"${_json}"; then
        _WHY="no EDH-managed certificate on ${_tc} yet"
        return 0
    fi
    _days="$(jq -r '.days_left // empty' <<<"${_json}" 2>/dev/null)"
    _sans_csv="$(jq -r '(.sans // []) | join(",")' <<<"${_json}" 2>/dev/null)"
    if ! _covers_host "${_th}" "${_sans_csv}"; then
        _WHY="current certificate does not cover ${_th} (names: ${_sans_csv:-none})"
        return 0
    fi
    if [[ ! "${_days}" =~ ^-?[0-9]+$ ]]; then
        _WHY="cannot read the expiry of the certificate on ${_tc}"
        return 0
    fi
    if (( _days < _threshold )); then
        _WHY="certificate expires in ${_days} days (threshold ${_threshold})"
        return 0
    fi
    _WHY="expires in ${_days} days"
    return 1
}

# ---- Renew: one lego run per group, applied to every member ----------------
export AWS_REGION="${REGION}" AWS_DEFAULT_REGION="${REGION}"
# Pin the hosted zone to skip lego's public SOA auto-discovery (which can
# SERVFAIL on split-horizon / corp resolvers).
[[ -n "${ZONE_ID}" ]] && export AWS_HOSTED_ZONE_ID="${ZONE_ID}"

_FAILED=0
_RENEWED=0
_GROUP_N=0

# ACM's ACME endpoint is loaded only when a group needs it. The EAB secret also
# carries the registered lego account, so a renewal reuses one ACME account
# instead of registering a new one on every run.
_AWS_ENDPOINT_URL=""
_AWS_EAB_SECRET_ARN=""
_AWS_EAB_KID=""
_AWS_EAB_HMAC=""
_AWS_ACCT_JSON=""
_AWS_ACCT_KEY=""
_AWS_ACCT_LABEL=""
_AWS_SECRET_JSON=""
_aws_loaded="no"
_load_aws_acme() {
    if [[ "${_aws_loaded}" == "yes" ]]; then
        [[ -n "${_AWS_EAB_KID}" && -n "${_AWS_EAB_HMAC}" ]]
        return $?
    fi
    _aws_loaded="yes"
    _AWS_ENDPOINT_URL="$(_ssm "/edh/${CID}/tls_certs/acme/aws_endpoint_url")"
    _AWS_EAB_SECRET_ARN="$(_ssm "/edh/${CID}/tls_certs/acme/aws_eab_secret_arn")"
    if [[ -z "${_AWS_ENDPOINT_URL}" || -z "${_AWS_EAB_SECRET_ARN}" ]]; then
        log "ERROR: ACM ACME is not set up; run: edhctl cert acm-setup --target dcv-gateway"
        return 1
    fi
    local _ej
    _ej="$(aws_cli secretsmanager get-secret-value \
            --secret-id "${_AWS_EAB_SECRET_ARN}" --query 'SecretString' \
            --output text 2>/dev/null || echo "")"
    _AWS_SECRET_JSON="${_ej}"
    _AWS_EAB_KID="$(jq -r '.key_id // empty' <<<"${_ej}" 2>/dev/null)"
    _AWS_EAB_HMAC="$(jq -r '.mac_key // empty' <<<"${_ej}" 2>/dev/null)"
    _AWS_ACCT_JSON="$(jq -r '.account_json // empty' <<<"${_ej}" 2>/dev/null)"
    _AWS_ACCT_KEY="$(jq -r '.account_key // empty' <<<"${_ej}" 2>/dev/null)"
    _AWS_ACCT_LABEL="$(jq -r '.account_label // empty' <<<"${_ej}" 2>/dev/null)"
    if [[ -z "${_AWS_EAB_KID}" || -z "${_AWS_EAB_HMAC}" ]]; then
        log "ERROR: no EAB credentials in ${_AWS_EAB_SECRET_ARN}; run: edhctl cert acm-setup --target dcv-gateway"
        return 1
    fi
    # An account registered with a different endpoint is useless against this
    # one, and lego would fail trying to use it. Drop it and register afresh.
    if [[ -n "${_AWS_ACCT_JSON}" ]]; then
        _acct_server="$(jq -r '.server // empty' <<<"${_AWS_ACCT_JSON}" 2>/dev/null)"
        if [[ "${_acct_server}" != "${_AWS_ENDPOINT_URL}" ]]; then
            log "stored ACME account belongs to a different endpoint; registering a new one"
            _AWS_ACCT_JSON=""
            _AWS_ACCT_KEY=""
            _AWS_ACCT_LABEL=""
        fi
    fi
    return 0
}

while IFS=$'\t' read -r _names _members; do
    [[ -z "${_names}" || -z "${_members}" ]] && continue
    _GROUP_N=$((_GROUP_N + 1))

    # Due if ANY member is due. One certificate serves every member of a group,
    # so a single stale member means the group is reissued -- and conversely a
    # group is skipped only when every member is still current.
    _group_due="no"
    _group_why=""
    IFS=',' read -r -a _mlist <<< "${_members}"
    for _m in "${_mlist[@]}"; do
        IFS='|' read -r _tn _tk _tc _th _tca <<< "${_m}"
        if _target_due "${_tn}" "${_tk}" "${_tc}" "${_th}" "${_tca}"; then
            _group_due="yes"
            _group_why="${_tc}: ${_WHY}"
            break
        fi
        log "${_tc} is current (${_WHY})"
    done

    if [[ "${_group_due}" != "yes" ]]; then
        log "group [${_names}]: no renewal needed; lego not invoked"
        continue
    fi
    log "group [${_names}]: renewal due (${_group_why})"

    _LEGO_DOMAIN_ARGS=()
    while IFS= read -r _rn; do
        [[ -z "${_rn}" ]] && continue
        _LEGO_DOMAIN_ARGS+=(--domains "${_rn}")
    done <<< "$(tr ',' '\n' <<<"${_names}")"
    if [[ -z "${_LEGO_DOMAIN_ARGS[*]-}" ]]; then
        log "ERROR: group [${_names}] resolved no request names; skipping"
        _FAILED=1
        continue
    fi

    # Every member of a group shares a CA; an ACM ACME group has exactly one.
    IFS='|' read -r _tn _tk _tc _th _tca <<< "${_mlist[0]}"
    _ca="${_tca:-letsencrypt}"

    # A directory per group so two groups in one run cannot read each other's
    # output through the glob below.
    _gdir="${WORK}/lego-${_GROUP_N}"

    if [[ "${_ca}" == "acm_acme" ]]; then
        if ! _load_aws_acme; then
            _FAILED=1
            continue
        fi
        # Restore the registered account so a run does not register a new one.
        # The EAB is only consumed by the first registration. No contact is
        # passed: the endpoint does not require one, and ACM rejects a
        # contact it cannot parse (invalidContact), so lego's own default is
        # used and the directory it picks is read back from disk, not assumed.
        _srv_host="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).netloc)' "${_AWS_ENDPOINT_URL}" 2>/dev/null)"
        _had_account="no"
        if [[ -n "${_AWS_ACCT_JSON}" && -n "${_AWS_ACCT_KEY}" && -n "${_AWS_ACCT_LABEL}" ]]; then
            _acct_dir="${_gdir}/accounts/${_srv_host}/${_AWS_ACCT_LABEL}"
            mkdir -p "${_acct_dir}"
            printf '%s' "${_AWS_ACCT_JSON}" > "${_acct_dir}/account.json"
            printf '%s' "${_AWS_ACCT_KEY}" > "${_acct_dir}/${_AWS_ACCT_LABEL}.key"
            _had_account="yes"
        fi
        # PRE_APPROVED means no challenge is solved, but lego refuses to start
        # without a solver selected. Bind the HTTP solver to loopback so it can
        # never answer a public challenge.
        export LEGO_EAB=true LEGO_EAB_KID="${_AWS_EAB_KID}" LEGO_EAB_HMAC="${_AWS_EAB_HMAC}"
        _lego_ok="yes"
        lego run --accept-tos --server "${_AWS_ENDPOINT_URL}" --key-type "${KEY_TYPE}" \
            --cert.timeout 150 --http --http.address 127.0.0.1:0 \
            "${_LEGO_DOMAIN_ARGS[@]}" --path "${_gdir}" 2>&1 | tail -6 || _lego_ok="no"
        unset LEGO_EAB LEGO_EAB_KID LEGO_EAB_HMAC

        # Persist a newly registered account, whether or not the order then
        # succeeded: while domain validation is still pending every run fails,
        # and each would otherwise register another account. Written once, not
        # per run, so the secret does not gain a version for every renewal.
        if [[ "${_had_account}" == "no" ]]; then
            _new_dir=""
            for _d in "${_gdir}"/accounts/*/*/; do
                [[ -s "${_d}account.json" ]] || continue
                _new_dir="${_d%/}"
                break
            done
            if [[ -n "${_new_dir}" ]]; then
                _new_label="$(basename "${_new_dir}")"
                if [[ -s "${_new_dir}/${_new_label}.key" ]]; then
                    # Files, not argv: the account key must not appear in /proc/<pid>/cmdline.
                    _new_secret_file="${WORK}/new-eab-secret.json"
                    (umask 077 && jq \
                        --arg al "${_new_label}" \
                        --rawfile aj "${_new_dir}/account.json" \
                        --rawfile ak "${_new_dir}/${_new_label}.key" \
                        '.account_label = $al | .account_json = ($aj | rtrimstr("\n")) | .account_key = ($ak | rtrimstr("\n"))' \
                        <<<"${_AWS_SECRET_JSON}" > "${_new_secret_file}")
                    if [[ -s "${_new_secret_file}" ]] && aws_cli secretsmanager put-secret-value \
                        --secret-id "${_AWS_EAB_SECRET_ARN}" \
                        --secret-string "file://${_new_secret_file}" >/dev/null 2>&1; then
                        log "stored the ACME account registered with ACM"
                    else
                        log "WARNING: could not persist the ACME account; next run registers a new one"
                    fi
                fi
            fi
        fi

        if [[ "${_lego_ok}" != "yes" ]]; then
            log "ERROR: lego run failed for [${_names}]; other groups continue"
            _FAILED=1
            continue
        fi
    else
        # pipefail is set, so a lego failure is still seen through the tail.
        _lego_ok="yes"
        lego run --accept-tos --email "${_LEGO_EMAIL}" --server "${DIRECTORY_URL}" \
            --key-type "${KEY_TYPE}" \
            --dns route53 "${_RESOLVER_ARGS[@]}" \
            "${_LEGO_DOMAIN_ARGS[@]}" --path "${_gdir}" 2>&1 | tail -6 || _lego_ok="no"
        if [[ "${_lego_ok}" != "yes" ]]; then
            log "ERROR: lego run failed for [${_names}]; other groups continue"
            _FAILED=1
            continue
        fi
    fi

    # Find the output rather than construct its name. lego names the files after
    # the certificate's PRIMARY name and rewrites characters that are illegal in
    # a path, so a wildcard request lands in "_.example.com.crt" -- a name no
    # amount of deriving from the hostname would predict. Globbing is correct
    # under any of lego's naming rules.
    _crt=""
    for _c in "${_gdir}"/certificates/*.crt; do
        [[ "${_c}" == *".issuer.crt" ]] && continue
        [[ -s "${_c}" ]] || continue
        _crt="${_c}"
        break
    done
    _key="${_crt%.crt}.key"
    if [[ -z "${_crt}" || ! -s "${_crt}" || ! -s "${_key}" ]]; then
        log "ERROR: cert/key missing after lego under ${_gdir}/certificates"
        _FAILED=1
        continue
    fi
    log "lego wrote $(basename "${_crt}") for [${_names}]"

    # Apply to every member. edhctl knows how each kind is applied: a host target
    # gets the secret written and its hosts reloaded, an acm_listener target gets
    # the material imported into ACM and attached to its listener.
    #
    # lego's .crt is leaf + chain, so --cert-file alone carries the chain.
    for _m in "${_mlist[@]}"; do
        IFS='|' read -r _tn _tk _tc _th _tca <<< "${_m}"
        log "applying to ${_tc}"
        if "${EDHCTL}" cert set --target "${_tc}" --cert-file "${_crt}" \
            --key-file "${_key}" --now 2>&1 | tail -5; then
            _RENEWED=$((_RENEWED + 1))
            log "renewal applied for ${_tc} (${_th})"
        else
            # Keep going: one target failing to apply must not strand the others
            # on an expiring certificate.
            log "ERROR: applying to ${_tc} failed"
            _FAILED=1
        fi
    done
done <<< "${_GROUPS}"

log "done: ${_RENEWED} target(s) renewed across ${_GROUP_N} group(s)"
if (( _FAILED )); then
    exit 4
fi
if (( _EMAIL_MISSING )); then
    exit 2
fi
exit 0
