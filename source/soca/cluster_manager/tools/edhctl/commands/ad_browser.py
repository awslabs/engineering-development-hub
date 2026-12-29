# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The full-screen AD browser, opened by `edhctl tui ad`."""

from __future__ import annotations

import os
import re
import sys
import tempfile
from collections import namedtuple
from typing import Callable, Optional

import click

from commands.ad_computers import (
    ALL_ATTRS,
    EDH_COMPUTER_NAME,
    OBJECT_CLASS_COMPUTER,
    OBJECT_CLASS_GROUP,
    OBJECT_CLASS_USER,
    _bind,
    _fetch,
    _fetch_groups,
    _fetch_users,
    _instance_index,
    computers,
    decode_attributes,
    describe_entries,
    directory_context,
    is_within,
)
from commands.common import print_output
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

import commands.ad_computers as _adc


def _as_text(value) -> str:
    """A directory value or a count as text, through the cast engine."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.success:
        return _cast.message
    return ""


def load_all_attributes(dn: str) -> SocaResponse:
    """Every attribute the directory holds on one object.

    A failure is returned, not exited: the caller reports it and leaves the
    row re-readable rather than caching an empty result.
    """
    _bound = _bind()
    if not _bound.success:
        return _bound
    _client = _bound.message
    _result = _client.search(
        base=dn,
        scope=_adc._SCOPE_BASE,
        filter="(objectClass=*)",
        attr_list=ALL_ATTRS,
    )
    if not _result.success:
        return _result
    for _returned_dn, _attrs in _result.message or []:
        if _returned_dn and Validators.is_dict(value=_attrs):
            return decode_attributes(attrs=_attrs)
    return SocaError.IDENTITY_PROVIDER_ERROR(
        helper=f"No object returned for {dn}."
    )


def matches_filter(row: dict, needle: str) -> SocaResponse:
    """Does this object match a search term?"""
    if not needle:
        return SocaResponse(success=True, message=True)
    _needle = needle.lower()
    for _key in (
        "name",
        "dn",
        "dns_host_name",
        "instance_id",
        "instance_name",
        "node_type",
        "user_principal_name",
        "display_name",
        "mail",
        "description",
    ):
        _value = row.get(_key)
        if _value and _needle in _as_text(value=_value).lower():
            return SocaResponse(success=True, message=True)
    for _spn in row.get("service_principal_names") or []:
        if _needle in _as_text(value=_spn).lower():
            return SocaResponse(success=True, message=True)
    for _group in row.get("member_of") or []:
        if _needle in _as_text(value=_group).lower():
            return SocaResponse(success=True, message=True)
    for _member in row.get("members") or []:
        if _needle in _as_text(value=_member).lower():
            return SocaResponse(success=True, message=True)
    return SocaResponse(success=True, message=False)


PANE_TREE = "tree"
PANE_OBJECTS = "objects"

_EXPORT_DIR: Optional[str] = None

_UNSAFE_IN_NAME = re.compile(r"[^A-Za-z0-9._-]")


def _export_dir() -> str:
    global _EXPORT_DIR
    if _EXPORT_DIR is None:
        _EXPORT_DIR = tempfile.mkdtemp(prefix="edhctl-ad-")
    return _EXPORT_DIR


def write_export(payload, label: str) -> SocaResponse:
    """Write payload as JSON to a new private file. Message is its path."""
    _safe = (
        _UNSAFE_IN_NAME.sub("_", _as_text(value=label))[:64].lstrip(".")
        or "export"
    )
    # Serialized before the file exists, so a value the engine cannot render
    # leaves no empty export behind.
    _json = SocaCastEngine(data=payload).serialize_json(indent=4)
    if not _json.success:
        return _json
    try:
        _fd, _path = tempfile.mkstemp(
            prefix=f"{_safe}-", suffix=".json", dir=_export_dir()
        )
        with os.fdopen(_fd, "w", encoding="utf-8") as _fh:
            _fh.write(_json.message)
            _fh.write("\n")
    except OSError as _err:
        return SocaError.GENERIC_ERROR(helper=f"Unable to write the export: {_err}")
    return SocaResponse(success=True, message=_path)

VIEW_OBJECTS = 1
VIEW_FINDINGS = 2
VIEW_INSTANCES = 3
# The digit that selects each view, so the keypress needs no cast.
_VIEW_KEYS = {"1": VIEW_OBJECTS, "2": VIEW_FINDINGS, "3": VIEW_INSTANCES}
_VIEW_NAMES = {
    VIEW_OBJECTS: "OBJECTS",
    VIEW_FINDINGS: "FINDINGS",
    VIEW_INSTANCES: "INSTANCES",
}

# Colors
ROLE_PLAIN = 0
ROLE_TITLE = 1
ROLE_SELECTED = 2
ROLE_LIVE = 3
ROLE_CRIT = 4
ROLE_FOREIGN = 5
ROLE_WARN = 6
ROLE_HEADER = 7

# Longer than one missed 30-day machine password rotation.
STALE_PASSWORD_DAYS = 35

SEV_CRIT = "CRIT"
SEV_WARN = "WARN"
SEV_INFO = "INFO"

# -- key map and column specs ------------------------------------------------
#
# Read by both renderers and by the Textual bindings.

KeySpec = namedtuple(
    "KeySpec", "key display action label section surfaces footer notes"
)
ColumnSpec = namedtuple("ColumnSpec", "key header width")

SURFACE_APP = "app"
SURFACE_ASCII = "ascii"


def _key(
    key, display, action, label, section, surfaces, footer="", notes=()
) -> KeySpec:
    """footer is the short label for the footer row; empty keeps it off."""
    return KeySpec(
        key=key,
        display=display,
        action=action,
        label=label,
        section=section,
        surfaces=tuple(surfaces.split()),
        footer=footer,
        notes=tuple(notes),
    )


KEYMAP = (
    _key(key="1", display="1", action="view('objects')",
         label="Objects    the OU tree and the objects in it",
         section="VIEWS", surfaces="app ascii"),
    _key(key="2", display="2", action="view('findings')",
         label="Findings   every provable defect, worst first",
         section="VIEWS", surfaces="app ascii"),
    _key(key="3", display="3", action="view('instances')",
         label="Unjoined   nodes with no object of their own",
         section="VIEWS", surfaces="app ascii"),
    _key(key="A", display="A", action="all_attrs",
         label="every attribute AD holds on this object",
         section="ZOOMING IN", surfaces="app", footer="All attrs",
         notes=("read on demand, real LDAP attribute names",)),
    _key(key="g", display="g", action="goto_related",
         label="jump to a group this object is in, or to a member of this group",
         section="ZOOMING IN", surfaces="app", footer="Related"),
    _key(key="slash", display="/", action="search",
         label="search, as in vi",
         section="NARROWING", surfaces="app ascii", footer="Search",
         notes=("matches name, dn, spn, upn, instance id, node type,",
                "and group membership",
                "live as you type; enter keeps it, esc drops it")),
    _key(key="escape", display="esc", action="clear_search",
         label="clear the search, leaving other filters",
         section="NARROWING", surfaces="app ascii",
         notes=('the status line counts matches as you type;',
                '"N of M" is N in this OU, M in the whole scope')),
    _key(key="o", display="o", action="toggle('o')",
         label="orphans only",
         section="NARROWING", surfaces="app ascii", footer="Orphans"),
    _key(key="p", display="p", action="toggle('p')",
         label="objects with a critical finding",
         section="NARROWING", surfaces="app ascii", footer="Problems"),
    _key(key="a", display="a", action="toggle('a')",
         label="clear every filter at once",
         section="NARROWING", surfaces="app ascii", footer="Clear"),
    _key(key="s", display="s", action="toggle('s')",
         label="sort by name / password age / state",
         section="NARROWING", surfaces="app ascii"),
    _key(key="r", display="r", action="reload",
         label="re-read AD and EC2",
         section="ACTING", surfaces="app ascii"),
    _key(key="e", display="e", action="export",
         label="export the snapshot to JSON",
         section="ACTING", surfaces="app ascii"),
    _key(key="x", display="x", action="delete",
         label="delete the selected orphan",
         section="ACTING", surfaces="app ascii"),
    _key(key="m", display="m", action="toggle_mouse",
         label="toggle mouse capture",
         section="COPYING", surfaces="app", footer="Mouse",
         notes=("ON: click an OU or a row, scroll wheel works,",
                "but the terminal cannot select anything",
                "OFF: drag to select and copy, clicks do nothing",
                "capture starts ON")),
    _key(key="c", display="c", action="copy_dn",
         label="try the clipboard with this row's DN",
         section="COPYING", surfaces="app", footer="Copy DN"),
    _key(key="C", display="C", action="copy_record",
         label="write this row's full attributes to a file",
         section="COPYING", surfaces="app",
         notes=("c uses OSC 52, which a browser terminal may ignore;",
                "the status line always echoes the value",
                "to copy everything including SPNs, quit and run",
                "`edhctl ad computers snapshot --output text --detail`")),
    _key(key="j", display="j", action="cursor_down",
         label="move down",
         section="MOVING", surfaces="app ascii"),
    _key(key="k", display="k", action="cursor_up",
         label="move up",
         section="MOVING", surfaces="app ascii"),
    _key(key="tab", display="tab", action=None,
         label="next pane or next view",
         section="MOVING", surfaces="ascii"),
    _key(key="g_first", display="g / G", action=None,
         label="first / last row",
         section="MOVING", surfaces="ascii"),
    _key(key="plus", display="+ / l", action=None,
         label="expand an OU",
         section="MOVING", surfaces="ascii"),
    _key(key="minus", display="-", action=None,
         label="collapse an OU",
         section="MOVING", surfaces="ascii"),
    _key(key="enter", display="enter", action=None,
         label="tree: toggle the OU.  findings: jump to the object",
         section="MOVING", surfaces="ascii"),
    _key(key="backspace", display="backspace", action="up",
         label="leave the object pane, or collapse and go to the parent",
         section="MOVING", surfaces="ascii"),
    _key(key="u", display="u", action="up",
         label="go to the parent OU",
         section="MOVING", surfaces="app ascii", footer="Up",
         notes=("at the top of the opened scope it widens to the parent",
                "and re-reads, so it keeps going up to the domain root",
                "the OU you came from stays selected")),
    _key(key="question_mark", display="?", action="help",
         label="this help",
         section="SESSION", surfaces="app ascii", footer="Help"),
    _key(key="q", display="q", action="request_quit",
         label="quit",
         section="SESSION", surfaces="app ascii", footer="Quit"),
)

KEY_SECTIONS = ("VIEWS", "ZOOMING IN", "NARROWING", "ACTING", "COPYING",
                "MOVING", "SESSION")


def keys_for(surface: str) -> SocaResponse:
    """Every key this surface offers, in section order."""
    return SocaResponse(
        success=True,
        message=[
            _k
            for _section in KEY_SECTIONS
            for _k in KEYMAP
            if surface in _k.surfaces and _k.section == _section
        ],
    )


def key_label(spec: KeySpec) -> SocaResponse:
    """The label to advertise, which for x depends on the kill switch."""
    if spec.key == "x" and not _adc.DELETE_ENABLED:
        return SocaResponse(
            success=True, message="deletion is disabled in this build"
        )
    return SocaResponse(success=True, message=spec.label)


_COLUMNS = {
    "flag": ColumnSpec(key="flag", header="", width=1),
    "name": ColumnSpec(key="name", header="NAME", width=20),
    "class": ColumnSpec(key="class", header="CLASS", width=9),
    "origin": ColumnSpec(key="origin", header="ORIGIN", width=8),
    "state": ColumnSpec(key="state", header="STATE", width=9),
    "node_type": ColumnSpec(key="node_type", header="NODE TYPE", width=17),
    "pwd": ColumnSpec(key="pwd", header="PWD", width=5),
    "instance": ColumnSpec(key="instance", header="INSTANCE", width=20),
    "dn": ColumnSpec(key="dn", header="DN", width=0),
}

# Two orders, one header and width per column.
OBJECT_TABLE_ORDER = ("flag", "name", "class", "origin", "state", "node_type", "pwd")
OBJECT_TEXT_ORDER = ("class", "name", "origin", "state", "node_type", "pwd",
                     "instance", "dn")

FINDING_TABLE_COLUMNS = (
    ColumnSpec(key="sev", header="SEV", width=5),
    ColumnSpec(key="object", header="OBJECT", width=16),
    ColumnSpec(key="code", header="CODE", width=23),
    ColumnSpec(key="attribute", header="ATTRIBUTE", width=22),
    ColumnSpec(key="node_type", header="NODE TYPE", width=17),
    ColumnSpec(key="instance", header="INSTANCE", width=20),
)

INSTANCE_TABLE_COLUMNS = (
    ColumnSpec(key="instance", header="INSTANCE", width=21),
    ColumnSpec(key="state", header="STATE", width=9),
    ColumnSpec(key="node_type", header="NODE TYPE", width=17),
    ColumnSpec(key="expected", header="EXPECTED NAME", width=16),
    ColumnSpec(key="ec2_name", header="EC2 NAME", width=30),
)


def object_columns(order: tuple) -> SocaResponse:
    return SocaResponse(
        success=True, message=[_COLUMNS[_k] for _k in order]
    )

_SEV_ORDER = {SEV_CRIT: 0, SEV_WARN: 1, SEV_INFO: 2}


def findings_for(row: dict, domain: str, expected_ou: Optional[str] = None) -> list:
    """Every finding for the object."""
    _out = []
    _name = row["name"]
    _fqdn_suffix = f".{domain}".lower() if domain else ""
    _dns = (row.get("dns_host_name") or "").lower()
    _spns = [
        _as_text(value=_s) for _s in (row.get("service_principal_names") or [])
    ]
    _uac_flags = set((row.get("user_account_control") or {}).get("flags") or [])

    # Only computers are judged; every code below is about machine auth.
    if row.get("object_class", OBJECT_CLASS_COMPUTER) != OBJECT_CLASS_COMPUTER:
        return []

    # Not EDH's object, so EDH's rules do not apply.
    if not row["edh_named"]:
        return []

    if row["orphan"]:
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "ORPHAN",
                "detail": "no EC2 instance in this cluster derives this name",
                "attribute": "sAMAccountName",
            }
        )

    if not _dns:
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "DNS_MISSING",
                "detail": "no dNSHostName; Kerberos user logon cannot resolve this host",
                "attribute": "dNSHostName",
            }
        )
    elif "." not in _dns:
        # The DC rejects user logons with STATUS_NO_TRUST_SAM_ACCOUNT.
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "DNS_UNQUALIFIED",
                "detail": (
                    f"dNSHostName '{_dns}' is a bare label with no domain; the "
                    f"machine password stays valid while user logon fails"
                ),
                "attribute": "dNSHostName",
            }
        )
    elif _fqdn_suffix and not _dns.endswith(_fqdn_suffix):
        # A self-joined node carries its EC2 FQDN and its SPN matches it.
        _out.append(
            {
                "severity": SEV_INFO,
                "code": "DNS_OUTSIDE_AD_DOMAIN",
                "detail": (
                    f"dNSHostName '{_dns}' is qualified but not under "
                    f"'{domain}'; normal for a self-joined node carrying its "
                    f"EC2 FQDN, wrong for an ODJ-provisioned one"
                ),
                "attribute": "dNSHostName",
            }
        )

    _host_spns = [
        _s for _s in _spns if _s.upper().startswith(("HOST/", "RESTRICTEDKRBHOST/"))
    ]
    if not _host_spns:
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "SPN_HOST_MISSING",
                "detail": "no HOST/ servicePrincipalName; Kerberos user logon fails",
                "attribute": "servicePrincipalName",
            }
        )
    elif not any("." in _s.split("/", 1)[-1] for _s in _host_spns):
        # Every HOST SPN is a bare label. Same failure as DNS_UNQUALIFIED.
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "SPN_HOST_UNQUALIFIED",
                "detail": (
                    f"every HOST SPN is a bare label with no domain "
                    f"({', '.join(_host_spns)}); user logon fails while the "
                    f"secure channel stays healthy"
                ),
                "attribute": "servicePrincipalName",
            }
        )
    elif _fqdn_suffix and not any(
        _s.lower().endswith(_fqdn_suffix) for _s in _host_spns
    ):
        _out.append(
            {
                "severity": SEV_INFO,
                "code": "SPN_OUTSIDE_AD_DOMAIN",
                "detail": (
                    f"HOST SPNs are qualified but none under '{domain}'; "
                    f"expected on a self-joined node, not on an ODJ one"
                ),
                "attribute": "servicePrincipalName",
            }
        )

    if "ACCOUNTDISABLE" in _uac_flags:
        _out.append(
            {
                "severity": SEV_CRIT,
                "code": "ACCOUNT_DISABLED",
                "detail": "userAccountControl has ACCOUNTDISABLE; the node cannot authenticate",
                "attribute": "userAccountControl",
            }
        )

    if not _uac_flags & {"WORKSTATION_TRUST_ACCOUNT", "SERVER_TRUST_ACCOUNT"}:
        _out.append(
            {
                "severity": SEV_WARN,
                "code": "NOT_TRUST_ACCOUNT",
                "detail": (
                    "userAccountControl names neither WORKSTATION_TRUST_ACCOUNT "
                    "nor SERVER_TRUST_ACCOUNT"
                ),
                "attribute": "userAccountControl",
            }
        )

    if expected_ou and not row["dn"].lower().endswith(expected_ou.lower()):
        _out.append(
            {
                "severity": SEV_WARN,
                "code": "OUTSIDE_EXPECTED_OU",
                "detail": f"EDH-named but not under '{expected_ou}'",
                "attribute": "distinguishedName",
            }
        )

    _age = row.get("password_age_days")
    if _age is None:
        _out.append(
            {
                "severity": SEV_WARN,
                "code": "PASSWORD_NEVER_SET",
                "detail": "pwdLastSet is never; the account was created and never joined",
                "attribute": "pwdLastSet",
            }
        )
    elif _age >= STALE_PASSWORD_DAYS:
        _out.append(
            {
                "severity": SEV_WARN,
                "code": "PASSWORD_STALE",
                "detail": (
                    f"machine password is {_age}d old, past the {STALE_PASSWORD_DAYS}d "
                    f"rotation window"
                ),
                "attribute": "pwdLastSet",
            }
        )

    if row.get("last_logon") is None and not row["orphan"]:
        _out.append(
            {
                "severity": SEV_INFO,
                "code": "NEVER_LOGGED_ON",
                "detail": "lastLogonTimestamp is never, though an instance claims this name",
                "attribute": "lastLogonTimestamp",
            }
        )

    _out.sort(key=lambda _f: _SEV_ORDER.get(_f["severity"], 9))
    for _finding in _out:
        _finding["name"] = _name
        _finding["dn"] = row["dn"]
    return _out


# Node types whose bootstrap performs an AD join, so a missing computer object
# is a real failure. dcv_broker and dcv_gateway never join.
JOINING_NODE_TYPES = frozenset(
    {
        "controller",
        "login_node",
        "compute_node",
        "pcs_node",
        "vdi",
        "vdi_node",
        "virtual_desktop",
        "alwayson",
        "target_node",
    }
)


class Snapshot:
    """One read of AD plus EC2, and the derived views over it."""

    def __init__(
        self,
        rows: list,
        ou_dns: list,
        instances: dict,
        domain: str,
        expected_ou: Optional[str],
    ):
        self.rows = rows
        self.ou_dns = ou_dns
        self.instances = instances
        self.domain = domain
        self.expected_ou = expected_ou
        self.findings = []
        for _row in rows:
            self.findings.extend(findings_for(row=_row, domain=domain, expected_ou=expected_ou))
        self.findings.sort(
            key=lambda _f: (_SEV_ORDER.get(_f["severity"], 9), _f["name"], _f["code"])
        )
        self.missing, self.non_joining = self._missing_objects()

    def _missing_objects(self):
        """Instances with no computer object: a join that never completed."""
        _have = {_r["name"].upper() for _r in self.rows}
        _missing, _non_joining = [], []
        _seen = set()
        for _expected_name, _record in self.instances.items():
            _instance_id = _record.get("instance_id")
            if _instance_id in _seen:
                continue
            if _record.get("instance_state") not in ("running", "stopped", "stopping"):
                continue
            # Missing only when neither the derived name nor the tag is in AD.
            _names = {_k.upper() for _k, _v in self.instances.items() if _v is _record}
            if _names & _have:
                _seen.add(_instance_id)
                continue
            _seen.add(_instance_id)
            _entry = {
                "instance_id": _instance_id,
                "instance_state": _record.get("instance_state"),
                "instance_name": _record.get("instance_name"),
                "node_type": _record.get("node_type"),
                "expected_name": sorted(_names)[0] if _names else _expected_name,
            }
            _type = (_record.get("node_type") or "").lower()
            if _type in JOINING_NODE_TYPES:
                _missing.append(_entry)
            else:
                _non_joining.append(_entry)
        _key = lambda _m: (_m["node_type"] or "", _m["instance_id"])  # noqa: E731
        return sorted(_missing, key=_key), sorted(_non_joining, key=_key)


class BrowserState:
    """Everything on screen, and every key that changes it."""

    SORTS = ("name", "age", "state")

    def __init__(
        self,
        base: str,
        snapshot: Snapshot,
        cluster_id: str,
        loader: Optional[Callable] = None,
        attr_loader: Optional[Callable] = None,
    ):
        self.root_base = base
        self.base = base
        self.cluster_id = cluster_id
        self.snap = snapshot
        self.loader = loader
        # On demand; the snapshot load stays curated.
        self.attr_loader = attr_loader
        self.view = VIEW_OBJECTS
        self.pane = PANE_TREE
        self.tree_index = 0
        self.object_index = 0
        self.finding_index = 0
        self.instance_index = 0
        self.expanded = {base.lower()}
        self.filter_text = ""
        self.show_all_attrs = False
        self.filter_active = False
        self.orphans_only = False
        self.problems_only = False
        self.sort = "name"
        self.show_help = False
        self.message = ""
        self.pending_delete = None
        self.quit = False
        self.deleted = []
        self._recompute()

    # -- derived views ----------------------------------------------------
    def _recompute(self) -> None:
        self.tree = self._tree_rows()
        self.tree_index = max(0, min(self.tree_index, max(0, len(self.tree) - 1)))
        self.objects = self._object_list()
        self.object_index = max(0, min(self.object_index, max(0, len(self.objects) - 1)))
        self.findings = self._finding_list()
        self.finding_index = max(
            0, min(self.finding_index, max(0, len(self.findings) - 1))
        )
        self.instance_index = max(
            0, min(self.instance_index, max(0, len(self.snap.missing) - 1))
        )

    def _depth(self, dn: str) -> int:
        _extra = dn.lower()[: max(0, len(dn) - len(self.root_base))]
        return _extra.count("ou=") + _extra.count("cn=")

    def _containers(self) -> dict:
        """Every OU and container at or below the opened scope, with counts."""
        _needle = self.root_base.lower()
        _all = {
            _dn
            for _dn in self.snap.ou_dns
            if _dn.lower().endswith(_needle)
        }
        _all.add(self.root_base)
        for _row in self.snap.rows:
            if "," in _row["dn"]:
                _parent = _row["dn"].split(",", 1)[1]
                if _parent.lower().endswith(_needle):
                    _all.add(_parent)
        _counts = {}
        for _dn in _all:
            _under = [
                _r for _r in self.snap.rows if _r["dn"].lower().endswith(_dn.lower())
            ]
            _direct = [
                _r
                for _r in self.snap.rows
                if "," in _r["dn"] and _r["dn"].split(",", 1)[1].lower() == _dn.lower()
            ]
            _counts[_dn] = {
                "dn": _dn,
                "depth": self._depth(dn=_dn),
                "direct": len(_direct),
                "subtree": len(_under),
                # Per class: AD's own CN=Users holds groups as well as users.
                "computers": sum(
                    1
                    for _r in _under
                    if _r.get("object_class", OBJECT_CLASS_COMPUTER)
                    == OBJECT_CLASS_COMPUTER
                ),
                "users": sum(
                    1
                    for _r in _under
                    if _r.get("object_class") == OBJECT_CLASS_USER
                ),
                "groups": sum(
                    1
                    for _r in _under
                    if _r.get("object_class") == OBJECT_CLASS_GROUP
                ),
                "edh": sum(1 for _r in _under if _r["edh_named"]),
                "other": sum(1 for _r in _under if not _r["edh_named"]),
                "orphans": sum(1 for _r in _under if _r["orphan"]),
                "problems": sum(
                    1
                    for _r in _under
                    if any(
                        _f["dn"] == _r["dn"] and _f["severity"] == SEV_CRIT
                        for _f in self.snap.findings
                    )
                ),
            }
        return _counts

    def _tree_rows(self) -> list:
        """The visible tree: a node shows when every ancestor is expanded."""
        _counts = self._containers()
        _ordered = sorted(_counts.values(), key=lambda _c: _c["dn"].lower()[::-1])
        _visible = []
        for _node in _ordered:
            _dn = _node["dn"]
            if _dn.lower() == self.root_base.lower():
                _visible.append(
                    dict(
                        _node,
                        has_children=self._has_children(dn=_dn, counts=_counts),
                    )
                )
                continue
            _parent = _dn.split(",", 1)[1] if "," in _dn else ""
            _shown = True
            _walk = _parent
            while _walk and _walk.lower().endswith(self.root_base.lower()):
                if _walk.lower() not in self.expanded:
                    _shown = False
                    break
                if _walk.lower() == self.root_base.lower():
                    break
                _walk = _walk.split(",", 1)[1] if "," in _walk else ""
            if _shown:
                _visible.append(
                    dict(_node, has_children=self._has_children(dn=_dn, counts=_counts))
                )
        return _visible

    @staticmethod
    def _has_children(dn: str, counts: dict) -> bool:
        _needle = "," + dn.lower()
        return any(_d.lower().endswith(_needle) for _d in counts if _d.lower() != dn.lower())

    def containers(self) -> list:
        _counts = self._containers()
        return [
            dict(_c, has_children=self._has_children(dn=_c["dn"], counts=_counts))
            for _c in sorted(_counts.values(), key=lambda _c: _c["dn"].lower()[::-1])
        ]

    def select_container(self, dn: str) -> bool:
        """Point the object list at dn, expanding whatever would hide it."""
        _counts = self._containers()
        if not any(_d.lower() == dn.lower() for _d in _counts):
            return False
        _walk = dn
        while "," in _walk and _walk.lower() != self.root_base.lower():
            _parent = _walk.split(",", 1)[1]
            if not _parent.lower().endswith(self.root_base.lower()):
                break
            self.expanded.add(_parent.lower())
            _walk = _parent
        self._recompute()
        for _i, _node in enumerate(self.tree):
            if _node["dn"].lower() == dn.lower():
                self.tree_index = _i
                break
        self.object_index = 0
        self._recompute()
        return True

    def selected_container(self) -> Optional[str]:
        if not self.tree:
            return None
        return self.tree[self.tree_index]["dn"]

    def _object_list(self) -> list:
        _scope = self.selected_container() or self.base
        _rows = [
            _r for _r in self.snap.rows if _r["dn"].lower().endswith(_scope.lower())
        ]
        if self.orphans_only:
            _rows = [_r for _r in _rows if _r["orphan"]]
        if self.problems_only:
            _crit = {
                _f["dn"] for _f in self.snap.findings if _f["severity"] == SEV_CRIT
            }
            _rows = [_r for _r in _rows if _r["dn"] in _crit]
        if self.filter_text:
            _rows = [
                _r
                for _r in _rows
                if matches_filter(row=_r, needle=self.filter_text).message
            ]
        if self.sort == "age":
            _rows = sorted(
                _rows,
                key=lambda _r: (
                    -1 if _r["password_age_days"] is None else -_r["password_age_days"],
                    _r["name"],
                ),
            )
        elif self.sort == "state":
            _rows = sorted(
                _rows,
                key=lambda _r: (
                    0 if _r["orphan"] else (1 if _r["edh_named"] else 2),
                    _r["name"],
                ),
            )
        else:
            _rows = sorted(_rows, key=lambda _r: _r["name"])
        return _rows

    def _finding_list(self) -> list:
        _out = self.snap.findings
        if self.filter_text:
            _needle = self.filter_text.lower()
            _out = [
                _f
                for _f in _out
                if _needle in _f["name"].lower() or _needle in _f["code"].lower()
            ]
        return _out

    def object_findings(self, row: Optional[dict]) -> list:
        if row is None:
            return []
        return [_f for _f in self.snap.findings if _f["dn"] == row["dn"]]

    def selected_object(self) -> Optional[dict]:
        # An unjoined instance has no computer object, and this view keeps its
        # own selection, so there is nothing here to act on.
        if self.view == VIEW_INSTANCES:
            return None
        if self.view == VIEW_FINDINGS:
            if not self.findings:
                return None
            _dn = self.findings[self.finding_index]["dn"]
            for _row in self.snap.rows:
                if _row["dn"] == _dn:
                    return _row
            return None
        if not self.objects:
            return None
        return self.objects[self.object_index]

    def toggle_all_attrs(self) -> Optional[dict]:
        """Flip the full-attribute view for the selected object."""
        # Tested before the flag moves, or a view with no object leaves the
        # pane in all-attributes mode for whatever is selected next.
        _row = self.selected_object()
        if _row is None:
            return None
        self.show_all_attrs = not self.show_all_attrs
        # Complete, not merely present: a curated search fills this too.
        if self.show_all_attrs and not _row.get("all_attrs_complete"):
            if self.attr_loader is None:
                self.message = "full attributes are not available in this mode"
                self.show_all_attrs = False
                return None
            try:
                _loaded = self.attr_loader(_row["dn"])
            except Exception as _err:  # noqa: BLE001 - reported, not raised
                self.message = f"could not read all attributes: {_err}"
                self.show_all_attrs = False
                return None
            # Caching a failed read would make the row permanently unreadable.
            if not _loaded.success or not _loaded.message:
                self.message = (
                    f"could not read attributes for {_row['name']}; "
                    f"press A to retry"
                )
                self.show_all_attrs = False
                return None
            _row["all_attributes"] = _loaded.message
            _row["all_attrs_complete"] = True
            self.message = (
                f"read {len(_row['all_attributes'])} attribute(s) for "
                f"{_row['name']}"
            )
        return _row.get("all_attributes") if self.show_all_attrs else None

    def goto_dn(self, dn: str) -> bool:
        """Select the object with this DN, wherever it is in scope."""
        _target = None
        for _row in self.snap.rows:
            if _row["dn"].lower() == _as_text(value=dn).lower():
                _target = _row
                break
        if _target is None:
            return False
        self.orphans_only = False
        self.problems_only = False
        self.filter_text = ""
        self.view = VIEW_OBJECTS
        self.pane = PANE_OBJECTS
        _parent = (
            _target["dn"].split(",", 1)[1] if "," in _target["dn"] else _target["dn"]
        )
        if not self.select_container(dn=_parent):
            # Its container was not enumerated; fall back to the root.
            self.select_container(dn=self.root_base)
        self._recompute()
        for _i, _obj in enumerate(self.objects):
            if _obj["dn"].lower() == _as_text(value=dn).lower():
                self.object_index = _i
                return True
        return False

    def related_dns(self, row: Optional[dict]) -> list:
        """The DNs worth jumping to from this object, labeled."""
        if row is None:
            return []
        _known = {_r["dn"].lower() for _r in self.snap.rows}
        _out = []
        for _relation, _key in (("member of", "member_of"), ("member", "members")):
            for _dn in row.get(_key) or []:
                _text = _as_text(value=_dn)
                _out.append(
                    {
                        "dn": _text,
                        "relation": _relation,
                        "in_scope": _text.lower() in _known,
                    }
                )
        return _out

    def counts(self) -> dict:
        _rows = [
            _r for _r in self.snap.rows if _r["dn"].lower().endswith(self.base.lower())
        ]
        return {
            "total": len(_rows),
            "computers": sum(
                1
                for _r in _rows
                if _r.get("object_class", OBJECT_CLASS_COMPUTER)
                == OBJECT_CLASS_COMPUTER
            ),
            "users": sum(
                1 for _r in _rows if _r.get("object_class") == OBJECT_CLASS_USER
            ),
            "groups": sum(
                1 for _r in _rows if _r.get("object_class") == OBJECT_CLASS_GROUP
            ),
            "edh": sum(1 for _r in _rows if _r["edh_named"]),
            # ForeignSecurityPrincipals is a real container in this domain.
            "other": sum(1 for _r in _rows if not _r["edh_named"]),
            "orphans": sum(1 for _r in _rows if _r["orphan"]),
            "crit": sum(1 for _f in self.snap.findings if _f["severity"] == SEV_CRIT),
            "warn": sum(1 for _f in self.snap.findings if _f["severity"] == SEV_WARN),
            "missing": len(self.snap.missing),
        }

    # -- key handling -----------------------------------------------------
    def _index_attr(self) -> str:
        if self.view == VIEW_FINDINGS:
            return "finding_index"
        if self.view == VIEW_INSTANCES:
            return "instance_index"
        return "object_index" if self.pane == PANE_OBJECTS else "tree_index"

    def _current_list(self) -> list:
        if self.view == VIEW_FINDINGS:
            return self.findings
        if self.view == VIEW_INSTANCES:
            return self.snap.missing
        return self.objects if self.pane == PANE_OBJECTS else self.tree

    def on_key(self, key: str) -> None:
        """Apply one keystroke. Returns nothing; read the state afterwards."""
        self.message = ""

        if self.pending_delete is not None:
            if key in ("y", "Y"):
                self._do_delete()
            else:
                self.message = "Delete canceled."
                self.pending_delete = None
            return

        if self.filter_active:
            if key in ("ENTER", "ESC"):
                self.filter_active = False
                if key == "ESC":
                    self.filter_text = ""
            elif key == "BACKSPACE":
                self.filter_text = self.filter_text[:-1]
            elif (
                Validators.is_string_length_equal_of(value=key, number=1)
                and key.isprintable()
            ):
                self.filter_text += key
            self._recompute()
            return

        if self.show_help:
            self.show_help = False
            return

        if key in ("q", "Q"):
            self.quit = True
        elif key == "?":
            self.show_help = True
        elif key in ("1", "2", "3"):
            self.view = _VIEW_KEYS[key]
            self.message = f"View: {_VIEW_NAMES[self.view]}"
        elif key == "TAB":
            if self.view == VIEW_OBJECTS:
                self.pane = PANE_OBJECTS if self.pane == PANE_TREE else PANE_TREE
            else:
                self.view = VIEW_OBJECTS if self.view == VIEW_INSTANCES else self.view + 1
                self.message = f"View: {_VIEW_NAMES[self.view]}"
        elif key in ("j", "DOWN"):
            self._move(delta=1)
        elif key in ("k", "UP"):
            self._move(delta=-1)
        elif key == "g":
            self._set_index(value=0)
        elif key == "G":
            self._set_index(value=10**9)
        elif key in ("+", "RIGHT", "l"):
            self._expand(open_it=True)
        elif key in ("-", "LEFT"):
            self._expand(open_it=False)
        elif key == "ENTER":
            self._enter()
        elif key in ("BACKSPACE", "u"):
            self._up()
        elif key == "/":
            self.filter_active = True
        elif key == "ESC":
            self.filter_text = ""
            self._recompute()
        elif key == "o":
            self.orphans_only = not self.orphans_only
            self._recompute()
            self.message = f"orphans-only {'on' if self.orphans_only else 'off'}"
        elif key == "p":
            self.problems_only = not self.problems_only
            self._recompute()
            self.message = f"problems-only {'on' if self.problems_only else 'off'}"
        elif key == "a":
            self.orphans_only = False
            self.problems_only = False
            self.filter_text = ""
            self._recompute()
            self.message = "filters cleared"
        elif key == "s":
            self.sort = self.SORTS[(self.SORTS.index(self.sort) + 1) % len(self.SORTS)]
            self._recompute()
            self.message = f"sort: {self.sort}"
        elif key == "r":
            self._reload()
        elif key == "e":
            self._export()
        elif key in ("x", "X"):
            self._request_delete()

    def _move(self, delta: int) -> None:
        _attr = self._index_attr()
        _length = len(self._current_list())
        setattr(
            self,
            _attr,
            max(0, min(getattr(self, _attr) + delta, max(0, _length - 1))),
        )
        if _attr == "tree_index":
            self.object_index = 0
            self._recompute()

    def _set_index(self, value: int) -> None:
        _attr = self._index_attr()
        _length = len(self._current_list())
        setattr(self, _attr, max(0, min(value, max(0, _length - 1))))
        if _attr == "tree_index":
            self.object_index = 0
            self._recompute()

    def _expand(self, open_it: bool) -> None:
        if self.view != VIEW_OBJECTS or self.pane != PANE_TREE:
            return
        _dn = self.selected_container()
        if _dn is None:
            return
        if open_it:
            self.expanded.add(_dn.lower())
        else:
            self.expanded.discard(_dn.lower())
        self._recompute()

    def _enter(self) -> None:
        if self.view == VIEW_FINDINGS:
            _row = self.selected_object()
            if _row is not None:
                self.view = VIEW_OBJECTS
                self.pane = PANE_OBJECTS
                self.problems_only = False
                self.orphans_only = False
                self.filter_text = ""
                # Point the tree at the container holding it.
                _parent = _row["dn"].split(",", 1)[1] if "," in _row["dn"] else _row["dn"]
                self.expanded.add(_parent.lower())
                self._recompute()
                for _i, _node in enumerate(self.tree):
                    if _node["dn"].lower() == _parent.lower():
                        self.tree_index = _i
                        break
                self._recompute()
                for _i, _obj in enumerate(self.objects):
                    if _obj["dn"] == _row["dn"]:
                        self.object_index = _i
                        break
                self.message = f"jumped to {_row['name']}"
            return
        if self.view == VIEW_INSTANCES:
            return
        if self.pane == PANE_TREE:
            _dn = self.selected_container()
            if (
                _dn
                and _dn.lower() in self.expanded
                and self._tree_node_has_children()
            ):
                self.expanded.discard(_dn.lower())
            elif _dn:
                self.expanded.add(_dn.lower())
            self._recompute()
        else:
            self.pane = PANE_TREE

    def _tree_node_has_children(self) -> bool:
        if not self.tree:
            return False
        return bool(self.tree[self.tree_index].get("has_children"))

    def _up(self) -> None:
        if self.view == VIEW_OBJECTS and self.pane == PANE_OBJECTS:
            self.pane = PANE_TREE
            return
        _dn = self.selected_container()
        if _dn and _dn.lower() != self.root_base.lower():
            self.expanded.discard(_dn.lower())
            _parent = _dn.split(",", 1)[1] if "," in _dn else _dn
            self._recompute()
            for _i, _node in enumerate(self.tree):
                if _node["dn"].lower() == _parent.lower():
                    self.tree_index = _i
                    break
            return
        self._widen()

    def _parent_base(self) -> Optional[str]:
        """The DN one level above the opened scope, or None at the domain root."""
        if "," not in self.root_base:
            return None
        _parent = self.root_base.split(",", 1)[1]
        if all(
            _rdn.strip().lower().startswith("dc=") for _rdn in self.root_base.split(",")
        ):
            return None
        return _parent

    def _widen(self) -> None:
        """Re-root one level up and re-read, keeping the old scope selected."""
        _parent = self._parent_base()
        if _parent is None:
            self.message = f"{self.root_base} is the domain root"
            return
        if self.loader is None:
            self.message = "widening needs a directory connection"
            return
        _came_from = self.root_base
        try:
            _loaded = self.loader(base=_parent)
        except Exception as err:  # noqa: BLE001 -- reported on the status line
            self.message = f"could not read {_parent}: {err}"
            return
        if not _loaded.success:
            self.message = f"could not read {_parent}: {_loaded.message}"
            return
        self.snap = _loaded.message
        self.root_base = _parent
        self.base = _parent
        # The tree is built relative to root_base, so both are stale now.
        self.expanded = {_parent.lower(), _came_from.lower()}
        self.tree_index = 0
        self.object_index = 0
        self._recompute()
        self.select_container(dn=_parent)
        _c = self.counts()
        self.message = (
            f"widened to {_parent}: {_c['total']} object(s), "
            f"{_c['crit']} critical finding(s)"
        )

    def _reload(self) -> None:
        if self.loader is None:
            self.message = "reload is not wired in this mode"
            return
        try:
            _loaded = self.loader(base=self.root_base)
        except Exception as err:  # noqa: BLE001
            self.message = f"reload failed: {err}"
            return
        if not _loaded.success:
            self.message = f"reload failed: {_loaded.message}"
            return
        self.snap = _loaded.message
        self._recompute()
        _c = self.counts()
        self.message = (
            f"reloaded: {_c['total']} object(s), {_c['crit']} critical finding(s)"
        )

    def _export(self) -> None:
        _written = write_export(
            payload={
                "cluster_id": self.cluster_id,
                "search_base": self.base,
                "domain": self.snap.domain,
                "counts": self.counts(),
                "computers": self.snap.rows,
                "findings": self.snap.findings,
                "instances_without_objects": self.snap.missing,
            },
            label=f"snapshot-{self.cluster_id}",
        )
        if not _written.success:
            self.message = f"export failed: {_written.message}"
            return
        self.message = f"wrote the whole snapshot to {_written.message} (0600)"

    def _request_delete(self) -> None:
        # Checked before any candidate is chosen, so nothing is ever armed.
        if not _adc.DELETE_ENABLED:
            self.message = (
                "deletion is disabled in this build; nothing was armed. "
                "use `edhctl ad computers prune` to see what would go."
            )
            return
        _obj = self.selected_object()
        if _obj is None:
            self.message = "nothing selected"
            return
        if _obj.get("object_class", OBJECT_CLASS_COMPUTER) != OBJECT_CLASS_COMPUTER:
            self.message = (
                f"{_obj['name']} is a {_obj.get('object_class')} account, not a "
                f"computer object; this tool never deletes one."
            )
            return
        if not _obj["edh_named"]:
            self.message = f"{_obj['name']} is not EDH-named; refusing to delete it."
            return
        # u can widen the scope above the cluster OU, where orphan status is
        # not a statement about this cluster's instances.
        if self.snap.expected_ou and not is_within(
            base=_obj["dn"], container=self.snap.expected_ou
        ).message:
            self.message = (
                f"{_obj['name']} sits outside {self.snap.expected_ou}; orphan "
                f"status is only derived for this cluster's OU."
            )
            return
        if not _obj["orphan"]:
            self.message = (
                f"{_obj['name']} maps to {_obj['instance_id']} "
                f"({_obj['instance_state']}); refusing to delete a live node."
            )
            return
        if not EDH_COMPUTER_NAME.match(_obj["name"].upper()):
            self.message = f"{_obj['name']} does not match the EDH name pattern."
            return
        self.pending_delete = _obj

    def _do_delete(self) -> None:
        _obj = self.pending_delete
        self.pending_delete = None
        # Re-checked at the write itself, not just where the delete was armed:
        # this is the last line before the directory is changed.
        if not _adc.DELETE_ENABLED:
            self.message = "deletion is disabled in this build; nothing was deleted."
            return
        if self.loader is None:
            self.message = "delete is not wired in this mode"
            return
        _bound = _bind()
        if not _bound.success:
            self.message = f"delete failed: {_bound.message}"
            return
        try:
            _result = _bound.message.delete(dn=_obj["dn"])
            if _result.success:
                self.deleted.append(_obj["name"])
                self.snap.rows = [
                    _r for _r in self.snap.rows if _r["dn"] != _obj["dn"]
                ]
                self.snap.findings = [
                    _f for _f in self.snap.findings if _f["dn"] != _obj["dn"]
                ]
                self._recompute()
                self.message = f"deleted {_obj['name']}"
            else:
                self.message = f"delete failed: {_result.message}"
        except Exception as err:  # noqa: BLE001
            self.message = f"delete failed: {err}"


def _pad(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if Validators.is_string_length_greater_than(value=text, number=width):
        return text[: max(0, width - 1)] + ">"
    return text + " " * (width - len(text))


def _ou_leaf(dn: str) -> str:
    _rdn = dn.split(",", 1)[0]
    return _rdn.split("=", 1)[1] if "=" in _rdn else _rdn


def _detail_lines(row: Optional[dict], findings: list, domain: str) -> list:
    if row is None:
        return ["", "  (nothing selected)"]
    _uac = row["user_account_control"]
    _flags = ", ".join(_uac.get("flags") or []) or "-"
    _lines = [
        f"  name      {row['name']}",
        f"  origin    {'EDH-named' if row['edh_named'] else 'not EDH-named'}",
        (
            f"  instance  {row['instance_id']} ({row['instance_state']})"
            if row["instance_id"]
            else f"  instance  {'NONE -- orphan' if row['edh_named'] else 'n/a'}"
        ),
        f"  node type {row['node_type'] or '-'}",
        "",
        f"  dns       {row['dns_host_name'] or '-'}",
        (
            f"  os        {row['operating_system'] or '-'} "
            f"{row['operating_system_version'] or ''}"
        ).rstrip(),
        f"  uac       {_uac.get('raw')} {_flags}",
        f"  pwd set   {row['password_last_set'] or 'never'}"
        + (f"  ({row['password_age_days']}d)" if row["password_age_days"] is not None else ""),
        f"  logon     {row['last_logon'] or 'never'}",
        "",
        "  spn",
    ]
    for _spn in row["service_principal_names"] or ["-"]:
        _lines.append(f"    {_spn}")
    _lines.append("")
    if findings:
        _lines.append(f"  FINDINGS ({len(findings)})")
        for _f in findings:
            _lines.append(f"    [{_f['severity']}] {_f['code']}")
            _lines.append(f"      {_f['detail']}")
    else:
        _lines.append("  FINDINGS  none -- this object looks correct")
    _lines.append("")
    _lines.append(f"  dn        {row['dn']}")
    return _lines


def _scroll_tag(index: int, total: int) -> str:
    if total == 0:
        return ""
    return f"[{index + 1}/{total}]"


def _help_lines() -> list:
    """The ASCII help, generated from KEYMAP so it cannot drift."""
    _lines = [
        "  PREVIEW  this command is in PREVIEW; views, columns, and output may",
        "           change between releases.  read-only: nothing writes to AD.",
    ]
    _section = None
    for _spec in keys_for(surface=SURFACE_ASCII).message:
        if _spec.section != _section:
            _section = _spec.section
            _lines.append(f"  {_section}")
        _lines.append(
            f"    {_spec.display:<10} {key_label(spec=_spec).message}"
        )
    _lines += [
        "  WHAT THE COLUMNS MEAN",
        "    ORIGIN     EDH / other   EDH-<10 hex>, or created elsewhere",
        "    STATE      running       an EC2 instance derives this name",
        "               ORPHAN        EDH-named, no instance claims it",
        "    !          at least one CRITICAL finding",
    ]
    return _lines


def _render_help(width: int, height: int) -> list:
    _lines = [
        "+" + _pad(text=" edhctl tui ad [PREVIEW] -- help ", width=width - 2, ) + "+",
        "+" + "-" * (width - 2) + "+",
    ]
    _rows = _help_lines()
    _room = max(0, height - 5)
    if Validators.is_list_length_greater_than(value=_rows, number=_room):
        # Say what was cut. Silent truncation is how the last two keys went
        # missing from this panel without any test noticing.
        _rows = _rows[: max(0, _room - 1)] + [
            f"  ... {len(_rows) - max(0, _room - 1)} more rows; "
            f"a taller terminal shows them"
        ]
    for _row in _rows:
        _lines.append("|" + _pad(text=_row, width=width - 2) + "|")
    while Validators.is_list_length_lower_than(
        value=_lines, number=height - 3
    ):
        _lines.append("|" + " " * (width - 2) + "|")
    _lines.append("+" + "-" * (width - 2) + "+")
    _lines.append("|" + _pad(text="  any key returns to the browser", width=width - 2) + "|")
    _lines.append("+" + "-" * (width - 2) + "+")
    return _lines[:height]


def render(state: BrowserState, width: int = 100, height: int = 30) -> list:
    """The exact characters on screen, as a list of rows."""
    _width = max(72, width)
    _height = max(18, height)
    if state.show_help:
        return _render_help(width=_width, height=_height)

    _counts = state.counts()
    _lines = []

    _tabs = "  ".join(
        (f"[{_n} {_VIEW_NAMES[_n]}]" if _n == state.view else f" {_n} {_VIEW_NAMES[_n]} ")
        for _n in (VIEW_OBJECTS, VIEW_FINDINGS, VIEW_INSTANCES)
    )
    _title = f" {state.cluster_id} "
    _summary = (
        f" {_counts['total']} obj / {_counts['crit']} crit"
        f" / {_counts['warn']} warn / {_counts['missing']} unjoined "
    )
    _fill = max(0, _width - 2 - len(_title) - len(_summary))
    _lines.append(("+" + _title + "-" * _fill + _summary + "+")[:_width])
    _lines.append("|" + _pad(text=" " + _tabs, width=_width - 2) + "|")
    _lines.append("|" + _pad(text=f" scope: {state.base}", width=_width - 2) + "|")
    _lines.append("+" + "-" * (_width - 2) + "+")

    _body_height = _height - 7
    if state.view == VIEW_OBJECTS:
        _lines.extend(_render_objects(state=state, width=_width, body_height=_body_height))
    elif state.view == VIEW_FINDINGS:
        _lines.extend(_render_findings(state=state, width=_width, body_height=_body_height))
    else:
        _lines.extend(_render_instances(state=state, width=_width, body_height=_body_height))

    _lines.append("+" + "-" * (_width - 2) + "+")
    if state.pending_delete is not None:
        _status = (
            f" DELETE {state.pending_delete['name']} from AD? "
            f"This cannot be undone.  y = yes, any other key = no"
        )
    elif state.filter_active:
        _status = f" filter: {state.filter_text}_   (enter applies, esc clears)"
    elif state.message:
        _status = f" {state.message}"
    else:
        _flags = []
        if state.orphans_only:
            _flags.append("orphans")
        if state.problems_only:
            _flags.append("problems")
        if state.filter_text:
            _flags.append(f"/{state.filter_text}")
        _flag_text = ("  [" + " ".join(_flags) + "]") if _flags else ""
        _status = (
            f" 1/2/3 view  j/k move  tab pane  +/- tree  / filter  o p a"
            f"  s sort={state.sort}  r e x  ? help  q quit{_flag_text}"
        )
    _lines.append("|" + _pad(text=_status, width=_width - 2) + "|")
    _lines.append("+" + "-" * (_width - 2) + "+")
    return _lines[:_height]


def _render_objects(state: BrowserState, width: int, body_height: int) -> list:
    # "|" + left + " | " + right + "|" spends left + right + 5 characters.
    _left = max(32, (width - 5) * 45 // 100)
    _right = width - _left - 5
    _tree_height = max(3, min(len(state.tree) + 1, body_height // 2))
    _list_height = body_height - _tree_height - 1

    _left_column = [
        (
            _pad(text=f" OU TREE ({len(state.tree)})", width=_left - 10)
            + ("<<" if state.pane == PANE_TREE else "  ")
            + _scroll_tag(index=state.tree_index, total=len(state.tree)),
            ROLE_HEADER,
        )
    ]
    _tree_offset = max(0, state.tree_index - _tree_height + 2)
    for _i in range(_tree_height - 1):
        _idx = _i + _tree_offset
        if not Validators.is_list_length_greater_than(
            value=state.tree, number=_idx
        ):
            _left_column.append(("", ROLE_PLAIN))
            continue
        _node = state.tree[_idx]
        _selected = _idx == state.tree_index and state.pane == PANE_TREE
        _marker = ">" if _idx == state.tree_index else " "
        _glyph = "-" if _node["dn"].lower() in state.expanded else "+"
        if not _node.get("has_children"):
            _glyph = " "
        _label = ("  " * _node["depth"]) + _glyph + " " + _ou_leaf(dn=_node["dn"])
        _tally = f"{_node['subtree']:>3}"
        if _node["problems"]:
            _tally += f" {_node['problems']}!"
        _left_column.append(
            (
                _marker + _pad(text=_label, width=max(0, _left - 2 - len(_tally))) + " " + _tally,
                (
                    ROLE_CRIT
                    if _node["problems"] and not _selected
                    else (ROLE_SELECTED if _selected else ROLE_PLAIN)
                ),
            )
        )

    _left_column.append(
        (
            _pad(text=f" OBJECTS ({len(state.objects)})", width=_left - 10)
            + ("<<" if state.pane == PANE_OBJECTS else "  ")
            + _scroll_tag(index=state.object_index, total=len(state.objects)),
            ROLE_HEADER,
        )
    )
    _obj_offset = max(0, state.object_index - _list_height + 2)
    for _i in range(_list_height):
        _idx = _i + _obj_offset
        if not Validators.is_list_length_greater_than(
            value=state.objects, number=_idx
        ):
            _left_column.append(("", ROLE_PLAIN))
            continue
        _row = state.objects[_idx]
        _selected = _idx == state.object_index and state.pane == PANE_OBJECTS
        _marker = ">" if _idx == state.object_index else " "
        _crit = any(
            _f["dn"] == _row["dn"] and _f["severity"] == SEV_CRIT
            for _f in state.snap.findings
        )
        _state_text = (
            "ORPHAN"
            if _row["orphan"]
            else (_row["instance_state"] or ("-" if _row["edh_named"] else "n/a"))
        )
        _age = "-" if _row["password_age_days"] is None else f"{_row['password_age_days']}d"
        _left_column.append(
            (
                _marker
                + ("!" if _crit else " ")
                + _pad(text=_row["name"], width=16)
                + _pad(text="EDH" if _row["edh_named"] else "frgn", width=6)
                + _pad(text=_state_text, width=9)
                + _age,
                ROLE_SELECTED
                if _selected
                else (
                    ROLE_CRIT
                    if _crit
                    else (ROLE_FOREIGN if not _row["edh_named"] else ROLE_LIVE)
                ),
            )
        )

    _row_obj = state.selected_object()
    _right_column = [" OBJECT"] + _detail_lines(
        row=_row_obj, findings=state.object_findings(row=_row_obj), domain=state.snap.domain
    )

    _out = []
    for _i in range(body_height):
        _left_text = (
            _left_column[_i][0]
            if Validators.is_list_length_greater_than(value=_left_column, number=_i)
            else ""
        )
        _right_text = (
            _right_column[_i]
            if Validators.is_list_length_greater_than(value=_right_column, number=_i)
            else ""
        )
        _out.append(
            "|"
            + _pad(text=_left_text, width=_left)
            + " | "
            + _pad(text=_right_text, width=_right)
            + "|"
        )
    return _out


def _render_findings(state: BrowserState, width: int, body_height: int) -> list:
    _left = max(40, (width - 5) * 55 // 100)
    _right = width - _left - 5
    _column = [
        (
            _pad(
                text=f" FINDINGS ({len(state.findings)})  SEV  OBJECT           CODE",
                width=_left - 9,
            )
            + _scroll_tag(index=state.finding_index, total=len(state.findings)),
            ROLE_HEADER,
        )
    ]
    _offset = max(0, state.finding_index - body_height + 3)
    for _i in range(body_height - 1):
        _idx = _i + _offset
        if not Validators.is_list_length_greater_than(
            value=state.findings, number=_idx
        ):
            _column.append(("", ROLE_PLAIN))
            continue
        _f = state.findings[_idx]
        _selected = _idx == state.finding_index
        _marker = ">" if _selected else " "
        _column.append(
            (
                _marker
                + _pad(text=_f["severity"], width=6)
                + _pad(text=_f["name"], width=17)
                + _f["code"],
                ROLE_SELECTED
                if _selected
                else (ROLE_CRIT if _f["severity"] == SEV_CRIT else ROLE_WARN),
            )
        )

    _detail = [" DETAIL"]
    if state.findings:
        _f = state.findings[state.finding_index]
        _detail.extend(
            [
                f"  severity  {_f['severity']}",
                f"  code      {_f['code']}",
                f"  object    {_f['name']}",
                f"  attribute {_f['attribute']}",
                "",
                "  what it means",
            ]
        )
        _text = _f["detail"]
        while _text:
            _detail.append("    " + _text[: _right - 6])
            _text = _text[_right - 6 :]
        _detail.extend(["", f"  dn        {_f['dn']}", "", "  enter jumps to this object"])
    else:
        _detail.extend(["", "  no findings -- every EDH object looks correct"])

    _out = []
    for _i in range(body_height):
        _left_text = (
            _column[_i][0]
            if Validators.is_list_length_greater_than(value=_column, number=_i)
            else ""
        )
        _right_text = (
            _detail[_i]
            if Validators.is_list_length_greater_than(value=_detail, number=_i)
            else ""
        )
        _out.append(
            "|"
            + _pad(text=_left_text, width=_left)
            + " | "
            + _pad(text=_right_text, width=_right)
            + "|"
        )
    return _out


def _render_instances(state: BrowserState, width: int, body_height: int) -> list:
    _missing = state.snap.missing
    _other = state.snap.non_joining
    _out = [
        "|"
        + _pad(
            text=f" INSTANCES WITH NO COMPUTER OBJECT ({len(_missing)})"
            f"   {_scroll_tag(index=state.instance_index, total=len(_missing))}",
            width=width - 2,
        )
        + "|",
        "|"
        + _pad(
            text="   a node whose bootstrap performs an AD join and whose object is "
            "absent: the join never completed",
            width=width - 2,
        )
        + "|",
        "|" + _pad(text="", width=width - 2) + "|",
        "|"
        + _pad(
            text="   INSTANCE              STATE      NODE TYPE      EXPECTED AD NAME   EC2 NAME",
            width=width - 2,
        )
        + "|",
    ]
    _rows_available = max(0, body_height - 4 - (3 if _other else 0))
    # Scrolls like the objects and findings views. Without an offset the
    # selection walks off the bottom and later instances cannot be reached.
    _offset = max(0, state.instance_index - _rows_available + 1)
    for _i in range(_rows_available):
        _idx = _i + _offset
        if not Validators.is_list_length_greater_than(
            value=_missing, number=_idx
        ):
            _out.append("|" + _pad(text="", width=width - 2) + "|")
            continue
        _m = _missing[_idx]
        _marker = ">" if _idx == state.instance_index else " "
        _out.append(
            "|"
            + _pad(
                text=_marker
                + " "
                + _pad(text=_m["instance_id"], width=22)
                + _pad(text=_m["instance_state"] or "-", width=11)
                + _pad(text=_m["node_type"] or "-", width=15)
                + _pad(text=_m["expected_name"], width=19)
                + (_m["instance_name"] or "-"),
                width=width - 2,
            )
            + "|"
        )
    if not _missing:
        _out[2] = (
            "|"
            + _pad(
                text="   none -- every node that joins AD in this cluster has its object",
                width=width - 2,
            )
            + "|"
        )
    if _other:
        _out.append("|" + _pad(text="", width=width - 2) + "|")
        _out.append(
            "|"
            + _pad(
                text=f"   NOT EXPECTED TO JOIN ({len(_other)}): "
                + ", ".join(
                    f"{_o['node_type'] or '?'} {_o['instance_id']}" for _o in _other
                ),
                width=width - 2,
            )
            + "|"
        )
        _out.append(
            "|"
            + _pad(
                text="   these node types run no AD join, so a missing object is correct",
                width=width - 2,
            )
            + "|"
        )
    while Validators.is_list_length_lower_than(
        value=_out, number=body_height
    ):
        _out.append("|" + _pad(text="", width=width - 2) + "|")
    return _out[:body_height]


def render_roles(state: BrowserState, width: int = 100, height: int = 30) -> list:
    """The color role for each rendered line, parallel to render()."""
    _roles = []
    for _line in render(state=state, width=width, height=height):
        if _line.startswith("+"):
            _roles.append(ROLE_PLAIN)
        elif _line.startswith("|>"):
            _roles.append(ROLE_SELECTED)
        elif "ORPHAN" in _line or "CRIT" in _line or "!" in _line[:4]:
            _roles.append(ROLE_CRIT)
        elif "WARN" in _line:
            _roles.append(ROLE_WARN)
        elif " frgn " in _line:
            _roles.append(ROLE_FOREIGN)
        elif (
            _line.startswith("| OU TREE")
            or _line.startswith("| OBJECTS")
            or _line.startswith("| FINDINGS")
        ):
            _roles.append(ROLE_HEADER)
        else:
            _roles.append(ROLE_PLAIN)
    return _roles


_KEY_NAMES = {
    "\n": "ENTER",
    "\r": "ENTER",
    "\t": "TAB",
    "\x1b": "ESC",
    "\x7f": "BACKSPACE",
    "\b": "BACKSPACE",
}


def _curses_key(stdscr) -> str:
    import curses

    _ch = stdscr.get_wch()
    if Validators.is_int(value=_ch):
        return {
            curses.KEY_DOWN: "DOWN",
            curses.KEY_UP: "UP",
            curses.KEY_LEFT: "LEFT",
            curses.KEY_RIGHT: "RIGHT",
            curses.KEY_ENTER: "ENTER",
            curses.KEY_BACKSPACE: "BACKSPACE",
            curses.KEY_HOME: "g",
            curses.KEY_END: "G",
            curses.KEY_NPAGE: "G",
            curses.KEY_PPAGE: "g",
            curses.KEY_RESIZE: "RESIZE",
        }.get(_ch, "")
    return _KEY_NAMES.get(_ch, _ch)


def _run_curses(state: BrowserState) -> None:
    import curses

    def _main(stdscr):
        curses.curs_set(0)
        stdscr.keypad(True)
        _attrs = {}
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            _spec = [
                (ROLE_TITLE, curses.COLOR_CYAN, -1, curses.A_BOLD),
                (ROLE_HEADER, curses.COLOR_CYAN, -1, curses.A_BOLD),
                (ROLE_SELECTED, curses.COLOR_BLACK, curses.COLOR_CYAN, 0),
                (ROLE_LIVE, curses.COLOR_GREEN, -1, 0),
                (ROLE_CRIT, curses.COLOR_RED, -1, curses.A_BOLD),
                (ROLE_WARN, curses.COLOR_YELLOW, -1, 0),
                (ROLE_FOREIGN, curses.COLOR_BLUE, -1, 0),
            ]
            for _pair, (_role, _fg, _bg, _extra) in enumerate(_spec, start=1):
                curses.init_pair(_pair, _fg, _bg)
                _attrs[_role] = curses.color_pair(_pair) | _extra
        while not state.quit:
            _height, _width = stdscr.getmaxyx()
            _lines = render(state=state, width=_width, height=_height)
            _roles = render_roles(state=state, width=_width, height=_height)
            stdscr.erase()
            for _i, _line in enumerate(_lines):
                if _i >= _height:
                    break
                try:
                    stdscr.addnstr(
                        _i, 0, _line, max(0, _width - 1), _attrs.get(_roles[_i], 0)
                    )
                except curses.error:
                    pass
            stdscr.refresh()
            _key = _curses_key(stdscr=stdscr)
            if _key == "RESIZE":
                continue
            if _key:
                state.on_key(key=_key)

    curses.wrapper(_main)


def _domain_name() -> str:
    # An absent key answers success=False with the SSM error text in message.
    _resp = SocaConfig(key="/configuration/UserDirectory/domain_name").get_value()
    if not _resp.get("success"):
        return ""
    return _resp.get("message") or ""


def load_snapshot(
    base: str, expected_ou: Optional[str] = None, all_attributes: bool = False
) -> SocaResponse:
    """One read of AD plus EC2. Message is the Snapshot.

    A failure is returned, not exited: this is the browser's reload and widen
    path, where exiting would tear the full-screen app down mid-session.
    """
    _context = directory_context()
    if not _context.success:
        return _context
    _index_result = _instance_index(
        cluster_id=_context.message["cluster_id"],
        region=_context.message["region"],
    )
    if not _index_result.success:
        return _index_result
    _index = _index_result.message
    _bound = _bind()
    if not _bound.success:
        return _bound
    _client = _bound.message
    _attrs_wanted = ALL_ATTRS if all_attributes else None
    _computers = _fetch(client=_client, base=base, attr_list=_attrs_wanted)
    if not _computers.success:
        return _computers
    _users = _fetch_users(client=_client, base=base, attr_list=_attrs_wanted)
    if not _users.success:
        return _users
    _groups = _fetch_groups(client=_client, base=base, attr_list=_attrs_wanted)
    if not _groups.success:
        return _groups
    _described = describe_entries(
        computers=_computers.message,
        users=_users.message,
        groups=_groups.message,
        instance_index=_index,
    )
    if not _described.success:
        return _described
    _rows = _described.message
    if all_attributes:
        for _row in _rows:
            _row["all_attrs_complete"] = True
    _ou_result = _client.search(
        base=base,
        scope=_adc._SCOPE_SUBTREE,
        filter="(|(objectClass=organizationalUnit)(objectClass=container))",
        attr_list=["distinguishedName"],
    )
    _ou_dns = []
    if _ou_result.success:
        _ou_dns = [_dn for _dn, _ in _ou_result.message if _dn]
    return SocaResponse(
        success=True,
        message=Snapshot(
            rows=_rows,
            ou_dns=_ou_dns,
            instances=_index,
            domain=_domain_name(),
            expected_ou=expected_ou,
        ),
    )


def _detail_block(row: dict) -> list:
    """One object's every attribute, one value per line."""
    _uac = row.get("user_account_control") or {}
    _lines = [
        "",
        f"{row.get('object_class') or 'computer'}  {row['name']}",
        f"  dn                      {row['dn']}",
    ]
    if row.get("object_class") == OBJECT_CLASS_USER:
        _lines += [
            f"  enabled                 {'yes' if row.get('enabled') else 'no'}",
            f"  displayName             {row.get('display_name') or '-'}",
            f"  userPrincipalName       {row.get('user_principal_name') or '-'}",
            f"  mail                    {row.get('mail') or '-'}",
        ]
    else:
        _lines += [
            f"  edh_named               {'yes' if row['edh_named'] else 'no'}",
            f"  orphan                  {'yes' if row['orphan'] else 'no'}",
            f"  instance_id             {row['instance_id'] or '-'}",
            f"  instance_state          {row['instance_state'] or '-'}",
            f"  instance_name           {row.get('instance_name') or '-'}",
            f"  node_type               {row['node_type'] or '-'}",
            f"  dNSHostName             {row['dns_host_name'] or '-'}",
            f"  operatingSystem         {row.get('operating_system') or '-'}",
            f"  operatingSystemVersion  {row.get('operating_system_version') or '-'}",
        ]
    _lines += [
        f"  userAccountControl      {_uac.get('raw')} "
        f"{','.join(_uac.get('flags') or ['-'])}",
        f"  pwdLastSet              {row.get('password_last_set') or 'never'}",
        f"  password_age_days       {row.get('password_age_days')}",
        f"  lastLogonTimestamp      {row.get('last_logon') or 'never'}",
        f"  whenCreated             {row.get('when_created') or '-'}",
        f"  whenChanged             {row.get('when_changed') or '-'}",
        f"  description             {row.get('description') or '-'}",
    ]
    _spns = [
        _as_text(value=_s) for _s in (row.get("service_principal_names") or [])
    ]
    _lines.append(f"  servicePrincipalName    ({len(_spns)})")
    for _spn in _spns or ["-"]:
        _lines.append(f"    {_spn}")
    _groups = [_as_text(value=_g) for _g in (row.get("member_of") or [])]
    _lines.append(f"  memberOf                ({len(_groups)})")
    for _group in _groups or ["-"]:
        _lines.append(f"    {_group}")
    if row.get("all_attrs_complete"):
        _attrs = row.get("all_attributes") or {}
        _lines.append(f"  every attribute AD holds ({len(_attrs)})")
        for _key in sorted(_attrs):
            _values = _attrs[_key] or ["-"]
            _lines.append(f"    {_key}  ({len(_values)})")
            for _value in _values:
                _lines.append(f"      {_value}")
    return _lines


def plain_rows(state: "BrowserState", detail: bool = False) -> str:
    """Every object in scope as a borderless table, DN last and in full."""
    _rows = [
        _r
        for _r in state.snap.rows
        if _r["dn"].lower().endswith(state.base.lower())
    ]
    if state.filter_text:
        _rows = [
            _r
            for _r in _rows
            if matches_filter(row=_r, needle=state.filter_text).message
        ]
    _rows.sort(key=lambda _r: (_r.get("object_class") or "", _r["name"].lower()))
    _headers = [
        _c.header for _c in object_columns(order=OBJECT_TEXT_ORDER).message
    ]
    _body = []
    for _r in _rows:
        _is_user = _r.get("object_class") == OBJECT_CLASS_USER
        if _r.get("object_class") == OBJECT_CLASS_GROUP:
            _state = f"{len(_r.get('members') or [])} members"
        elif _is_user:
            _state = "enabled" if _r.get("enabled") else "disabled"
        elif _r["orphan"]:
            _state = "ORPHAN"
        else:
            _state = _r["instance_state"] or ("-" if _r["edh_named"] else "n/a")
        _body.append(
            [
                _r.get("object_class") or "computer",
                _r["name"],
                "-"
                if _is_user or _r.get("object_class") == OBJECT_CLASS_GROUP
                else ("EDH" if _r["edh_named"] else "other"),
                _state,
                _r["node_type"] or "-",
                "-"
                if _r["password_age_days"] is None
                else f"{_r['password_age_days']}d",
                _r["instance_id"] or "-",
                _r["dn"],
            ]
        )
    _caps = {1: 34}
    _widths = [
        min(
            _caps.get(_i, 10**6),
            max(len(_h), *(len(_row[_i]) for _row in _body)) if _body else len(_h),
        )
        for _i, _h in enumerate(_headers)
    ]
    # Truncation applies to the capped column only.
    _body = [
        [
            _cell[: _widths[_i] - 1] + "+"
            if Validators.is_string_length_greater_than(
                value=_cell, number=_widths[_i]
            )
            else _cell
            for _i, _cell in enumerate(_row)
        ]
        for _row in _body
    ]
    _lines = [
        "  ".join(_h.ljust(_widths[_i]) for _i, _h in enumerate(_headers)).rstrip(),
        "  ".join("-" * _w for _w in _widths),
    ]
    for _row in _body:
        _lines.append(
            "  ".join(
                _cell.ljust(_widths[_i]) for _i, _cell in enumerate(_row)
            ).rstrip()
        )
    _counts = state.counts()
    _lines.append("")
    _lines.append(
        f"{_counts['computers']} computer(s), {_counts['users']} user(s), "
        f"{_counts['crit']} critical finding(s) under {state.base}"
    )
    # Scoped to what the table above shows.
    _shown = {_r["dn"] for _r in _rows}
    for _f in state.snap.findings:
        if _f["dn"] not in _shown:
            continue
        _lines.append(
            f"  {_f['severity']:4}  {_f['name']:20}  {_f['code']:24}  {_f['dn']}"
        )
    if detail:
        _lines.append("")
        _lines.append("-" * 72)
        _lines.append("FULL DETAIL")
        for _row in _rows:
            _lines.extend(_detail_block(row=_row))
    return "\n".join(_lines)


def _snap_as_dict(state: "BrowserState") -> dict:
    """The same scope as JSON, for piping into jq rather than reading."""
    return {
        "base": state.base,
        "cluster_id": state.cluster_id,
        "domain": state.snap.domain,
        "expected_ou": state.snap.expected_ou,
        "counts": state.counts(),
        "containers": [_c["dn"] for _c in state.containers()],
        "objects": [
            _r
            for _r in state.snap.rows
            if _r["dn"].lower().endswith(state.base.lower())
        ],
        "findings": state.snap.findings,
        "instances_with_no_object": state.snap.missing,
        "not_expected_to_join": state.snap.non_joining,
    }


def _browser_state(ou: Optional[str], name: Optional[str], all_attrs: bool):
    """The snapshot and the state that both entry points build from."""
    _context = directory_context()
    if not _context.success:
        print_output(message=_context.message, error=True)
    _cid = _context.message["cluster_id"]
    _cluster_ou = _context.message["search_base"]
    _base = ou or _cluster_ou
    _loaded = load_snapshot(
        base=_base, expected_ou=_cluster_ou, all_attributes=all_attrs
    )
    if not _loaded.success:
        print_output(message=_loaded.message, error=True)
    _state = BrowserState(
        base=_base,
        snapshot=_loaded.message,
        cluster_id=_cid,
        # Takes the base so `u` can widen the scope and re-read above the
        # one it opened at; expected_ou stays the cluster OU, which is what
        # marks an object sitting outside it.
        loader=lambda base: load_snapshot(
            base=base, expected_ou=_cluster_ou, all_attributes=all_attrs
        ),
        attr_loader=load_all_attributes,
    )
    if name:
        _state.filter_text = name
        _state._recompute()
    return _state, _base


# This tool's own options, handed to the tui registry row that opens it.
BROWSER_OPTIONS = (
    click.option(
        "--ou",
        default=None,
        help="Where to open. Defaults to the cluster OU. Pass a domain root "
        "to open the whole directory.",
    ),
    click.option(
        "--name",
        default=None,
        help="Open with the search already narrowed to this, "
        "case-insensitively.",
    ),
    click.option(
        "--all-attrs",
        "all_attrs",
        is_flag=True,
        default=False,
        help="Read every attribute the directory holds on each object "
        "instead of the curated set.",
    ),
)


def open_browser(
    ou: Optional[str] = None,
    name: Optional[str] = None,
    all_attrs: bool = False,
    mouse: Optional[bool] = None,
    force_ascii: bool = False,
    frames: Optional[str] = None,
    width: int = 120,
    height: int = 36,
    last_frame_only: bool = False,
    logger=None,
) -> SocaResponse:
    """Open the full-screen browser. The tui registry resolves to this."""
    _state, _base = _browser_state(ou=ou, name=name, all_attrs=all_attrs)
    if logger is not None:
        logger.info(f"Opening the AD browser at {_base}")

    _mouse_enabled = True if mouse is None else mouse

    _keys = (
        []
        if not frames or frames.strip().lower() == "start"
        else [_k for _k in (_t.strip() for _t in frames.split(",")) if _k]
    )

    # The ASCII renderer below is the fallback for a terminal without Unicode
    # and for an environment where textual is not installed.
    if not force_ascii:
        try:
            from commands.ad_browser_app import export_frames, run_app
        except ImportError as err:
            print_output(
                message=f"textual is not available in this environment ({err}); "
                f"falling back to the ASCII renderer. Install the pinned "
                f"requirements, or pass --ascii to silence this.",
            )
            force_ascii = True
        else:
            if frames:
                print_output(
                    message=export_frames(
                        state=_state, keys=_keys, width=width, height=height
                    ).message
                )
                return SocaResponse(success=True, message=_base)
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                print_output(
                    message="No TTY: this browser needs an interactive terminal, which "
                    "an SSM run-command session does not provide. Either open a "
                    "shell on the controller and run it there, or use --frames "
                    "to render the same screens non-interactively. "
                    "`edhctl ad computers list` and `explore` need no terminal.",
                    error=True,
                )
            run_app(state=_state, mouse=_mouse_enabled)
            return SocaResponse(success=True, message=_base)

    if frames:
        _out = [(0, "opening screen", render(state=_state, width=width, height=height))]
        for _i, _key in enumerate(_keys, start=1):
            _state.on_key(key=_key)
            _out.append((_i, f"after {_key}", render(state=_state, width=width, height=height)))
            if _state.quit:
                break
        if last_frame_only:
            _out = _out[-1:]
        _text = []
        for _n, _label, _lines in _out:
            _text.append(f"--- frame {_n}: {_label} ({width}x{height}) ---")
            _text.extend(_lines)
            _text.append("")
        print_output(message="\n".join(_text))
        return SocaResponse(success=True, message=_base)

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print_output(
            message="No TTY: use --frames to render the screens non-interactively.",
            error=True,
        )
    _run_curses(state=_state)
    return SocaResponse(success=True, message=_base)


@computers.command(name="snapshot")
@click.option(
    "--ou",
    default=None,
    help="OU to read. Defaults to the cluster OU. Pass a domain root to read "
    "the whole directory.",
)
@click.option(
    "--name",
    default=None,
    help="Narrow to objects whose name contains this, case-insensitively.",
)
@click.option(
    "--detail",
    is_flag=True,
    default=False,
    help="With text output, print every attribute of every object after the "
    "table, one value per line.",
)
@click.option(
    "--all-attrs",
    "all_attrs",
    is_flag=True,
    default=False,
    help="Read every attribute the directory holds on each object instead of "
    "the curated set.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json"]))
@click.pass_context
def snapshot(ctx, ou, name, detail, all_attrs, output):
    """
    Read computers, users and groups under one base and print them.

    The same read the full-screen browser opens with, with no terminal and no
    alternate screen, so it works over a pipe and in a run-command session.
    `edhctl tui ad` is the interactive view of it.
    """
    _state, _base = _browser_state(ou=ou, name=name, all_attrs=all_attrs)
    ctx.obj["logger"].info(f"Reading the directory snapshot at {_base}")
    print_output(
        message=(
            plain_rows(state=_state, detail=detail)
            if output == "text"
            else _snap_as_dict(state=_state)
        ),
        output=output,
    )
