# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Validate a mesh peer row before it is allowed to influence host state.

Every mesh member holds DynamoDB PutItem/UpdateItem on the whole mesh partition:
overlay_iam.py records that IAM cannot condition on the sort-key value, so "own
row only" is enforced here, on read, not by IAM. A hostile or compromised member
can therefore publish a peer row carrying any prefix (::/0, 0.0.0.0/0, another
cluster's slot) or CR/LF in a string field. The overlay daemon renders peer rows
into WireGuard AllowedIPs and kernel routes as root, and the mesh sidecar
authenticates peers by prefix containment, so both must refuse a row that does
not match the mesh address plan before trusting it.

validate_peer_plan() returns SocaResponse(success=True) when the row's prefixes
are EXACTLY the slot the address plan assigns to its site_seq and its string
fields carry no out-of-allowlist characters, and SocaResponse(success=False,
message=<reason>) otherwise. Callers skip a row whose check is not success and
log message; they never render or authenticate from it. It fails closed: when
the mesh metadata is unavailable or site_seq is out of range the row is refused,
because a row that cannot be checked must not be trusted. SocaResponse rather
than SocaError on the refusal path on purpose: this runs once per peer per cycle
and legitimately refuses many rows, so SocaError.GENERIC_ERROR's per-call stack
trace and ERROR log line would flood the log exactly when a member is publishing
hostile rows.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional

from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators

from .bootstrap import BootstrapError, _slot_cgn, _slot_ula
from .models import MeshMeta, Peer

# CR and LF (and any other control or whitespace character) are what turn one
# WireGuard config line into several, or append an [Interface] section that drops
# every later peer, so they are rejected in every field.
#
# The pubkey allowlist is the EXACT WireGuard public-key shape, not a loose
# printable-ASCII filter. A WireGuard key is 32 bytes, which base64-encodes to 43
# base64 characters plus one '=' pad. This is tight on purpose: `wg syncconf`
# applies the rendered config as a unit, so a single peer row carrying a
# slot-correct prefix (passing every plan check below) but a non-base64 PublicKey
# makes wg reject the WHOLE file and fail the apply for every peer -- the same
# mesh-wide collapse the slot validation exists to prevent. Validating the key
# shape here drops that one row as its own peer before it can reach the config.
# The base64 alphabet contains no CR/LF, so this also subsumes the control-char
# rejection for this field. The id and endpoint allowlists stay tighter than
# printable-ASCII because those fields have a known narrow shape too: an id is a
# restricted token, an endpoint is host:port (v4, [v6] or a DNS name).
_PUBKEY_RE = re.compile(r"\A[A-Za-z0-9+/]{43}=\Z")
_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_ENDPOINT_RE = re.compile(r"\A[A-Za-z0-9.:_\[\]-]{1,256}\Z")


def _norm(prefix: Any, family) -> Optional[str]:
    """Normalized network string for a prefix, or None when it does not parse."""
    # The prefix comes off an attacker-controllable row (peer.ula_prefix /
    # peer.cgn_prefix), so its runtime type is not guaranteed to be the str the
    # annotation names. Run it through the cast engine rather than str() directly:
    # a value that cannot be taken as a string is refused here instead of being
    # coerced into a surprising repr that might then parse. str() on the returned
    # network is left as is, because that operand is an ipaddress object this
    # function just built, not external input.
    _cast = SocaCastEngine(data=prefix).cast_as(expected_type=str)
    if _cast.success is not True:
        return None
    _value = _cast.message
    # Reject surrounding whitespace rather than stripping it. The renderers parse
    # the row's RAW string (ipaddress.IPv6Network(peer.ula_prefix, ...)), and
    # ipaddress does not tolerate leading or trailing whitespace, so a row whose
    # prefix is the canonical slot but carries padding would pass a stripping
    # comparison here and then raise an uncaught ValueError inside render(),
    # aborting the whole tunnel -- the mesh-wide apply failure this validation
    # exists to prevent. Refusing it keeps the validator and the renderers in
    # agreement on exactly which strings are usable.
    if _value != _value.strip():
        return None
    try:
        return str(family(_value, strict=False))
    except ValueError:
        return None


def _matches(pattern, value: Any) -> bool:
    """
    True only when `value` is a str that the whole pattern matches.

    A non-str field is refused here rather than raising a TypeError out of
    re.match. A mesh member can write any field as a DynamoDB Number, which
    deserializes to an int/Decimal and reaches here unchanged (the Peer model is
    a dataclass and does not coerce), so calling .match on it raw would raise
    inside the un-guarded per-peer render loops and abort the whole render -- the
    mesh-wide apply failure this validation exists to prevent.
    """
    return Validators.is_string(value=value) and bool(pattern.match(value))


def validate_peer_plan(peer: Peer, meta: Optional[MeshMeta]) -> SocaResponse:
    """
    Whether this peer row may be rendered or authenticated.

    SocaResponse(success=True) when the row is usable, SocaResponse(success=False,
    message=<reason>) when it must be refused. See the module docstring. Fails
    closed on a missing mesh metadata row or an out-of-range site_seq.
    """
    # 1. String fields: reject non-strings, CR/LF, and anything outside the
    # per-field allowlist. The type guard is load-bearing: the field is matched
    # with re.match, which raises TypeError on a non-str, and that would escape
    # the un-guarded render loop and abort the whole render.
    if not _matches(pattern=_PUBKEY_RE, value=peer.pubkey):
        return SocaResponse(
            success=False,
            message=f"pubkey is empty, not a string, or not a WireGuard key: {peer.pubkey!r}",
        )
    if not _matches(pattern=_ID_RE, value=peer.cluster_id):
        return SocaResponse(
            success=False,
            message=f"cluster_id is not a string or has characters outside [A-Za-z0-9._-]: {peer.cluster_id!r}",
        )
    if peer.region and not _matches(pattern=_ID_RE, value=peer.region):
        return SocaResponse(
            success=False,
            message=f"region is not a string or has characters outside [A-Za-z0-9._-]: {peer.region!r}",
        )
    for _label, _value in (
        ("endpoint", peer.endpoint),
        ("endpoint_ipv6", peer.endpoint_ipv6),
    ):
        if _value and not _matches(pattern=_ENDPOINT_RE, value=_value):
            return SocaResponse(
                success=False,
                message=f"{_label} is not a string or has characters outside the host:port allowlist: {_value!r}",
            )

    # 2. Address plan: the prefixes must be EXACTLY the slot derived from the mesh
    # metadata and this row's site_seq, so a row cannot claim ::/0, 0.0.0.0/0 or
    # another cluster's slot. Re-derived on read here; the row's own string is
    # never trusted as the plan.
    if meta is None:
        return SocaResponse(
            success=False,
            message="mesh metadata is unavailable, so the address plan cannot be checked",
        )
    try:
        _want_ula = _slot_ula(mesh_prefix_48=meta.mesh_ula_prefix, site_seq=peer.site_seq)
        _want_cgn = _slot_cgn(mesh_prefix_16=meta.mesh_cgn_prefix, site_seq=peer.site_seq)
    except BootstrapError as err:
        return SocaResponse(
            success=False,
            message=f"site_seq {peer.site_seq} is not a valid slot: {err}",
        )

    if _norm(prefix=peer.ula_prefix, family=ipaddress.IPv6Network) != _norm(
        prefix=_want_ula, family=ipaddress.IPv6Network
    ):
        return SocaResponse(
            success=False,
            message=f"ula_prefix {peer.ula_prefix!r} is not the slot for site_seq "
            f"{peer.site_seq} ({_want_ula})",
        )
    if _norm(prefix=peer.cgn_prefix, family=ipaddress.IPv4Network) != _norm(
        prefix=_want_cgn, family=ipaddress.IPv4Network
    ):
        return SocaResponse(
            success=False,
            message=f"cgn_prefix {peer.cgn_prefix!r} is not the slot for site_seq "
            f"{peer.site_seq} ({_want_cgn})",
        )
    return SocaResponse(success=True, message="")
