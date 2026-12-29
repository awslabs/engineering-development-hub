# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The full-screen prefix list browser, opened by `edhctl tui prefix-lists`."""

from __future__ import annotations

import ipaddress
import sys
from typing import Optional

from commands import prefix_lists as _pl
from commands.common import get_cluster_id, print_output
from utils.cast import SocaCastEngine
from utils.datamodels.soca_tui import (
    SocaTuiBackend,
    SocaTuiColumnSpec,
    SocaTuiKeySpec,
)
from utils.response import SocaResponse
from utils.validators import Validators
from commands.prefix_lists_browser_options import (
    VIEW_CAPACITY,
    VIEW_LISTS,
    VIEW_REFS,
)

PANE_LISTS = "lists"
PANE_ENTRIES = "entries"
PANE_DETAIL = "detail"
# Tab follows the layout: the nav, then the facts above the entries below.
PANE_ORDER = (PANE_LISTS, PANE_DETAIL, PANE_ENTRIES)

# Inbound and outbound are separate quotas; a reference charges the whole
# MaxEntries to the side it sits on.
DEFAULT_RULES_QUOTA = 60

INGRESS = "ingress"
EGRESS = "egress"

SURFACE_APP = "app"
SURFACE_ASCII = "ascii"

def _key(key, display, action, label, section, surfaces,
         footer="") -> SocaTuiKeySpec:
    return SocaTuiKeySpec(
        key=key,
        display=display,
        action=action,
        label=label,
        section=section,
        surfaces=tuple(surfaces.split()),
        footer=footer,
    )


def _reason_of(response) -> SocaResponse:
    """A failed SocaResponse's message as a plain sentence."""
    _cast = SocaCastEngine(data=response.message).cast_as(expected_type=str)
    if not _cast.get("success"):
        return SocaResponse(
            success=True,
            message="The operation failed and its reason could not be rendered.",
        )
    return SocaResponse(success=True, message=_cast.get("message").strip())


def _first_refusal(*responses) -> str:
    """The first refusal reason among these checks, or "" when all pass."""
    for _response in responses:
        if not _response.success:
            return _reason_of(response=_response).message
    return ""


KEYMAP = (
    _key(key="1", display="1", action="view('lists')",
         label="Lists      the lists and their entries",
         section="VIEWS", surfaces="app ascii", footer="Lists"),
    _key(key="2", display="2", action="view('refs')",
         label="References every rule pointing at a list",
         section="VIEWS", surfaces="app ascii", footer="Refs"),
    _key(key="3", display="3", action="view('capacity')",
         label="Capacity   what those references cost each security group",
         section="VIEWS", surfaces="app ascii", footer="Capacity"),
    _key(key="tab", display="tab", action="switch_pane",
         label="move between the lists, the entries and the detail",
         section="MOVING", surfaces="app ascii", footer="Pane"),
    _key(key="up", display="up", action="move(-1)", label="previous row",
         section="MOVING", surfaces="app ascii"),
    _key(key="down", display="down", action="move(1)", label="next row",
         section="MOVING", surfaces="app ascii"),
    # app only: the ASCII surface renders one screen and has no input mode, so
    # advertising a search key there would promise what on_key cannot do.
    _key(key="slash", display="/", action="search", label="search, as in vi",
         section="NARROWING", surfaces="app", footer="Search"),
    _key(key="escape", display="esc", action="clear_search",
         label="clear the search",
         section="NARROWING", surfaces="app ascii"),

    _key(key="a", display="a", action="add",
         label="stage a CIDR to add to this list",
         section="ACTING", surfaces="app", footer="Add"),
    _key(key="x", display="x", action="delete",
         label="stage the selected entry for deletion",
         section="ACTING", surfaces="app", footer="Delete"),
    _key(key="e", display="e", action="edit_description",
         label="stage a new description for the selected entry",
         section="ACTING", surfaces="app", footer="Describe"),
    _key(key="u", display="u", action="unstage",
         label="drop the staged change on this row",
         section="ACTING", surfaces="app", footer="Unstage"),
    _key(key="c", display="c", action="commit",
         label="send every staged change as one EC2 call",
         section="ACTING", surfaces="app", footer="Commit"),
    _key(key="A", display="A", action="adopt",
         label="tag an external list so this cluster can edit it",
         section="ACTING", surfaces="app"),
    _key(key="m", display="m", action="toggle_mouse",
         label="toggle mouse capture; ON clicks and scrolls, OFF lets the "
         "terminal select text",
         section="COPYING", surfaces="app", footer="Mouse"),
    _key(key="r", display="r", action="reload", label="read the lists again",
         section="SESSION", surfaces="app ascii", footer="Re-read"),
    _key(key="question_mark", display="?", action="help", label="this help",
         section="SESSION", surfaces="app", footer="Help"),
    _key(key="q", display="q", action="quit", label="leave",
         section="SESSION", surfaces="app ascii", footer="Quit"),
)

KEY_SECTIONS = ("VIEWS", "MOVING", "NARROWING", "ACTING", "COPYING", "SESSION")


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


VIEW_LABELS = (
    (VIEW_LISTS, "Lists"),
    (VIEW_REFS, "References"),
    (VIEW_CAPACITY, "Capacity"),
)

PANE_TITLES = {
    PANE_LISTS: "PREFIX LISTS",
    PANE_ENTRIES: "ENTRIES",
    PANE_DETAIL: "SELECTED LIST",
}

_COLUMNS = {
    "name": SocaTuiColumnSpec(key="name", header="NAME", width=20),
    "family": SocaTuiColumnSpec(key="family", header="FAMILY", width=6),
    "entries": SocaTuiColumnSpec(key="entries", header="ENTRIES", width=7),
    "rules": SocaTuiColumnSpec(key="rules", header="RULES", width=5),
    "origin": SocaTuiColumnSpec(key="origin", header="ORIGIN", width=9),
    "edit": SocaTuiColumnSpec(key="edit", header="EDIT", width=4),
    "why": SocaTuiColumnSpec(key="why", header="", width=0, fallback=""),
}

LIST_TABLE_ORDER = ("name", "family", "entries", "rules", "origin", "edit", "why")

# The left nav carries only what identifies a list.
NAV_TABLE_ORDER = ("name", "family", "entries")

ENTRY_TABLE_COLUMNS = (
    SocaTuiColumnSpec(key="flag", header="", width=1, fallback=" "),
    SocaTuiColumnSpec(key="staged", header="STAGED", width=6, fallback=""),
    SocaTuiColumnSpec(key="cidr", header="CIDR", width=18),
    SocaTuiColumnSpec(key="overlaps", header="OVERLAPS", width=18, fallback=""),
    SocaTuiColumnSpec(key="description", header="DESCRIPTION", width=0),
)

STAGE_ADD = "add"
STAGE_DELETE = "delete"
STAGE_DESCRIBE = "note"

# A refusal a caller may override carries one of these. Match on the
# constant, never on the sentence.
NEEDS_ANY_SOURCE = "--allow-any-source"
NEEDS_EMPTY = "Confirm to proceed."

REFERENCE_TABLE_COLUMNS = (
    SocaTuiColumnSpec(key="group", header="SECURITY GROUP", width=22),
    SocaTuiColumnSpec(key="list", header="PREFIX LIST", width=18),
    SocaTuiColumnSpec(key="side", header="SIDE", width=7),
    SocaTuiColumnSpec(key="rules", header="RULES", width=5),
    SocaTuiColumnSpec(key="cost", header="QUOTA COST", width=10),
)

CAPACITY_TABLE_COLUMNS = (
    SocaTuiColumnSpec(key="group", header="SECURITY GROUP", width=22),
    SocaTuiColumnSpec(key="ingress", header="INGRESS", width=10),
    SocaTuiColumnSpec(key="egress", header="EGRESS", width=10),
    SocaTuiColumnSpec(key="worst", header="WORST", width=5),
)


def list_columns(order: tuple) -> SocaResponse:
    return SocaResponse(
        success=True, message=[_COLUMNS[_k] for _k in order]
    )


def overlapping_supernet(entries: list) -> dict:
    """{cidr: the wider cidr on this list that already admits it}.

    Compared within an address family: subnet_of raises across families.
    """
    _parsed = []
    for _entry in entries:
        _cidr = (
            _entry.get("cidr") if Validators.is_dict(value=_entry) else _entry
        )
        try:
            _parsed.append((_cidr, ipaddress.ip_network(_cidr, strict=False)))
        except ValueError:
            # An unparseable entry is reported elsewhere, not dropped.
            continue

    _out = {}
    for _cidr, _network in _parsed:
        for _other_cidr, _other in _parsed:
            if _other_cidr == _cidr or _other.version != _network.version:
                continue
            if _network.subnet_of(_other) and _network.prefixlen > _other.prefixlen:
                _out[_cidr] = _other_cidr
                break
    return _out


def reference_counts(security_groups: list) -> dict:
    """{group_name: {prefix_list_id: {"ingress": n, "egress": n}}}."""
    _out = {}
    for _group in security_groups or []:
        _name = _group.get("GroupName", "") or _group.get("GroupId", "")
        for _field, _side in (
            ("IpPermissions", INGRESS),
            ("IpPermissionsEgress", EGRESS),
        ):
            for _permission in _group.get(_field, []):
                for _listed in _permission.get("PrefixListIds", []):
                    _id = _listed.get("PrefixListId")
                    if not _id:
                        continue
                    _per_group = _out.setdefault(_name, {})
                    _per_list = _per_group.setdefault(
                        _id, {INGRESS: 0, EGRESS: 0}
                    )
                    _per_list[_side] += 1
    return _out


class BrowserState:
    """What the browser is showing, and every key that changes it.

    Both surfaces drive this one object through on_key.
    """

    def __init__(self, cluster_id: str, rows: list, security_groups: list,
                 backend: SocaTuiBackend = None, self_account: str = "",
                 view: str = VIEW_LISTS, select: Optional[str] = None,
                 search: Optional[str] = None):
        self.cluster_id = cluster_id
        self.rows = rows
        self.security_groups = security_groups
        self.backend = backend
        self.self_account = self_account
        self.view = view
        self.pane = PANE_LISTS
        self.list_index = 0
        self.entry_index = 0
        self.filter_text = ""
        self.message = ""
        self.quit = False
        self.show_help = False
        self._reference_counts = None
        self._overlaps = {}
        # Staged changes survive a reload, so a refused commit keeps its batch.
        self._staged = {}
        # select_list clears the filter, so the search is applied after it and
        # the selection re-pointed inside the narrowed view.
        _chosen = (
            self.selected_list() if select and self.select_list(selector=select)
            else None
        )
        self.filter_text = search or ""
        if _chosen is not None and not self._point_at(
            prefix_list_id=_chosen.get("prefix_list_id")
        ):
            self.message = (
                f"{_chosen.get('short_name')} is outside /{self.filter_text}."
            )
        self._recompute()

    def _point_at(self, prefix_list_id: str) -> bool:
        """Re-point the list pane at this list inside the visible view."""
        for _index, _row in enumerate(self.visible_lists()):
            if _row.get("prefix_list_id") == prefix_list_id:
                self.list_index = _index
                return True
        return False

    def _recompute(self) -> None:
        self.list_index = clamped_index(
            items=self.visible_lists(), index=self.list_index
        ).message
        _entries = self.visible_entries()
        self.entry_index = clamped_index(
            items=_entries, index=self.entry_index
        ).message
        if not Validators.is_list_not_empty(value=_entries):
            self.pane = PANE_LISTS

    def visible_lists(self) -> list:
        if not self.filter_text:
            return self.rows
        _needle = self.filter_text.lower()
        _hit = [
            _row
            for _row in self.rows
            if _needle in (_row.get("prefix_list_name") or "").lower()
            or _needle in (_row.get("short_name") or "").lower()
            or _needle in (_row.get("prefix_list_id") or "").lower()
            or any(
                _needle in (_entry.get("cidr") or "").lower()
                or _needle in (_entry.get("description") or "").lower()
                for _entry in _row.get("entries") or []
            )
        ]
        return _hit

    def selected_list(self) -> Optional[dict]:
        _lists = self.visible_lists()
        if not Validators.is_list_not_empty(value=_lists):
            return None
        return _lists[clamped_index(items=_lists, index=self.list_index).message]

    def select_list(self, selector: str) -> bool:
        """Point the list pane at a selector. False when nothing matches it."""
        _needle = (selector or "").lower()
        _prefixed = f"{self.cluster_id}-{selector}".lower()
        for _index, _row in enumerate(self.rows):
            if _needle in (
                (_row.get("prefix_list_id") or "").lower(),
                (_row.get("prefix_list_name") or "").lower(),
                (_row.get("short_name") or "").lower(),
            ) or _prefixed == (_row.get("prefix_list_name") or "").lower():
                self.filter_text = ""
                self.list_index = _index
                self.entry_index = 0
                return True
        self.message = f"No prefix list here matches {selector}"
        return False

    def overlaps(self) -> dict:
        """For the selected list, which entries a wider entry already covers."""
        _row = self.selected_list()
        if _row is None:
            return {}
        _id = _row.get("prefix_list_id")
        if _id not in self._overlaps:
            self._overlaps[_id] = overlapping_supernet(
                entries=_row.get("entries") or []
            )
        return self._overlaps[_id]

    def visible_entries(self) -> list:
        _row = self.selected_list()
        if _row is None:
            return []
        _overlaps = self.overlaps()
        _supernets = set(_overlaps.values())
        _staged = self.staged()
        _rows = list(_row.get("entries") or [])
        # A staged add has no row of its own yet; show it as one.
        _present = {_entry.get("cidr") for _entry in _rows}
        for _cidr, _change in _staged.items():
            if _change["action"] == STAGE_ADD and _cidr not in _present:
                _rows.append(
                    {"cidr": _cidr, "description": _change.get("description")}
                )
        _rows.sort(key=lambda _e: _sort_key_cidr(cidr=_e.get("cidr")))

        _entries = [
            dict(
                _entry,
                flag=_flag_for(
                    cidr=_entry.get("cidr"),
                    overlaps=_overlaps,
                    supernets=_supernets,
                ),
                overlaps=_overlaps.get(_entry.get("cidr"), ""),
                staged=_staged.get(_entry.get("cidr"), {}).get("action", ""),
                description=(
                    _staged[_entry.get("cidr")].get("description")
                    if _staged.get(_entry.get("cidr"), {}).get("action")
                    in (STAGE_ADD, STAGE_DESCRIBE)
                    else _entry.get("description")
                ),
            )
            for _entry in _rows
        ]
        if not self.filter_text:
            return _entries
        _needle = self.filter_text.lower()
        _hit = [
            _entry
            for _entry in _entries
            if _needle in (_entry.get("cidr") or "").lower()
            or _needle in (_entry.get("description") or "").lower()
        ]
        # A name match still shows that list's entries.
        return _hit or _entries

    def selected_entry(self) -> Optional[dict]:
        _entries = self.visible_entries()
        if not Validators.is_list_not_empty(value=_entries):
            return None
        return _entries[
            clamped_index(items=_entries, index=self.entry_index).message
        ]

    def edit_refusal(self) -> str:
        """Why the selected list may not be edited, or "" when it may."""
        _row = self.selected_list()
        if _row is None:
            return "No prefix list is selected."
        if _row.get("operator_editable"):
            return ""
        if _row.get("origin") == "subsystem":
            return (
                f"{_row.get('short_name')} is reconciled by "
                f"{_row.get('managed_by')}. Edits here are reverted on its "
                "next sync."
            )
        return (
            f"{_row.get('short_name')} carries no tag for this cluster. "
            + (_row.get("entries_unreadable_reason") or "")
        ).strip()

    def counts(self) -> dict:
        _rows = self.rows
        return {
            "lists": len(_rows),
            "editable": sum(1 for _r in _rows if _r.get("operator_editable")),
            "subsystem": sum(1 for _r in _rows if _r.get("origin") == "subsystem"),
            "external": sum(1 for _r in _rows if _r.get("origin") == "external"),
            "unreadable": sum(
                1 for _r in _rows if not _r.get("entries_readable")
            ),
            "overlapping": len(self.overlaps()),
            # commit sends the selected list; the total is what quitting loses.
            "staged": len(self.staged()),
            "staged_total": self.staged_count(),
        }

    def _counts_by_group(self) -> dict:
        """reference_counts, computed once per load."""
        if self._reference_counts is None:
            self._reference_counts = reference_counts(
                security_groups=self.security_groups
            )
        return self._reference_counts

    def _max_entries_by_id(self) -> dict:
        return {
            _row.get("prefix_list_id"): _row.get("max_entries") or 0
            for _row in self.rows
        }

    def _short_by_id(self) -> dict:
        return {
            _row.get("prefix_list_id"): _row.get("short_name")
            or _row.get("prefix_list_id")
            for _row in self.rows
        }

    def reference_rows(self) -> list:
        """One row per group, list and side that actually carries a reference."""
        _max = self._max_entries_by_id()
        _short = self._short_by_id()
        _out = []
        for _group, _lists in sorted(self._counts_by_group().items()):
            for _id, _sides in sorted(_lists.items()):
                for _side in (INGRESS, EGRESS):
                    if not _sides.get(_side):
                        continue
                    _out.append(
                        {
                            "group": _group,
                            "list": _short.get(_id, _id),
                            "side": _side,
                            "rules": _sides[_side],
                            "cost": _sides[_side] * _max.get(_id, 0),
                        }
                    )
        return _out

    def capacity_rows(self) -> list:
        """Per group, what the prefix list references cost each side's quota."""
        _max = self._max_entries_by_id()
        _out = []
        for _group, _lists in sorted(self._counts_by_group().items()):
            _cost = {INGRESS: 0, EGRESS: 0}
            for _id, _sides in _lists.items():
                for _side in (INGRESS, EGRESS):
                    _cost[_side] += _sides.get(_side, 0) * _max.get(_id, 0)
            _out.append(
                {
                    "group": _group,
                    "ingress": _cost[INGRESS],
                    "egress": _cost[EGRESS],
                    "worst": max(_cost[INGRESS], _cost[EGRESS]),
                    "quota": DEFAULT_RULES_QUOTA,
                }
            )
        return sorted(_out, key=lambda _r: -_r["worst"])

    def reload(self) -> str:
        self._reload_ok()
        return self.message

    def _reload_ok(self) -> bool:
        """Re-read the lists. False leaves self.rows as it was."""
        if self.backend is None:
            self.message = "No backend: nothing to re-read."
            return False
        _rows, _groups, _reason = self.backend.load()
        if _reason:
            self.message = _reason
            return False
        self.rows = _rows
        self.security_groups = _groups
        self._reference_counts = None
        self._overlaps = {}
        self._recompute()
        _c = self.counts()
        self.message = (
            f"{_c['lists']} lists, {_c['editable']} editable"
            + (f", {_c['unreadable']} unreadable" if _c["unreadable"] else "")
        )
        return True

    # -- staging -------------------------------------------------------------
    #
    # Nothing here reaches EC2. MaxEntries is checked against the net result of
    # one call, so a swap on a full list is only possible as a batch.

    def staged(self) -> dict:
        """{cidr: {"action": ..., "description": ...}} for the selected list."""
        _row = self.selected_list()
        if _row is None:
            return {}
        return self._staged.setdefault(_row.get("prefix_list_id"), {})

    def staged_count(self) -> int:
        return sum(len(_changes) for _changes in self._staged.values())

    def staged_summary(self) -> list:
        """Every staged change on the selected list, deletes last."""
        _order = {STAGE_ADD: 0, STAGE_DESCRIBE: 1, STAGE_DELETE: 2}
        return sorted(
            (
                {"action": _change["action"], "cidr": _cidr,
                 "description": _change.get("description") or ""}
                for _cidr, _change in self.staged().items()
            ),
            key=lambda _c: (_order[_c["action"]], _sort_key_cidr(cidr=_c["cidr"])),
        )

    def _live_entries(self) -> tuple:
        """The list's entries as EC2 reports them, plus whether the read worked."""
        _row = self.selected_list()
        if _row is None:
            return [], False
        return self.backend.read_entries(
            prefix_list_id=_row.get("prefix_list_id")
        )

    def net_entry_count(self, live: list) -> int:
        """How many entries the list would hold once the batch is applied."""
        _staged = self.staged()
        _live = {_entry.get("Cidr") for _entry in live}
        _added = {
            _cidr
            for _cidr, _change in _staged.items()
            if _change["action"] == STAGE_ADD and _cidr not in _live
        }
        _deleted = {
            _cidr
            for _cidr, _change in _staged.items()
            if _change["action"] == STAGE_DELETE and _cidr in _live
        }
        return len(_live | _added) - len(_deleted)

    def stage_add(self, cidr: str, description: str = "",
                  allow_any_source: bool = False) -> str:
        """Stage one CIDR for addition. Returns a message; never raises."""
        _row = self.selected_list()
        _refusal = self.edit_refusal()
        if _refusal:
            self.message = _refusal
            return _refusal

        _parsed = _pl.parse_cidr(value=cidr)
        if not _parsed.success:
            self.message = _reason_of(response=_parsed).message
            return self.message
        _cidr = _parsed.message.get("cidr")
        _family = _parsed.message.get("address_family")

        _prefix_list = _row.get("_api") or {}
        _refusal = _first_refusal(
            _pl.family_refusal(
                prefix_list=_prefix_list, cidr=_cidr, address_family=_family
            ),
            _pl.open_to_world_refusal(
                prefix_list_name=_row.get("short_name") or "",
                cidr=_cidr,
                override=allow_any_source,
            ),
        )
        if _refusal:
            self.message = _refusal
            return _refusal

        _live, _ok = self._live_entries()
        _refusal = _first_refusal(
            _pl.unreadable_entries_refusal(
                prefix_list_name=_row.get("short_name") or "",
                read_succeeded=_ok,
            )
        )
        if _refusal:
            self.message = _refusal
            return _refusal

        _staged = self.staged()
        _existing = next(
            (_e for _e in _live if _e.get("Cidr") == _cidr), None
        )
        if _existing is not None and _staged.get(_cidr, {}).get(
            "action"
        ) != STAGE_DELETE:
            self.message = (
                f"{_cidr} is already on {_row.get('short_name')} "
                f"({_existing.get('Description', '') or 'no description'})."
            )
            return self.message

        if not description:
            description = _pl.default_description(
                prefix_list=_prefix_list, cluster_id=self.cluster_id, cidr=_cidr
            ).message
        # Capped here, as the CLI caps it, so EC2 cannot refuse the batch for
        # a length the operator was never shown.
        description = description[:_pl._DESCRIPTION_MAX]
        _staged[_cidr] = {"action": STAGE_ADD, "description": description}

        # Run after recording, so a staged delete pays for this add.
        _max = _prefix_list.get("MaxEntries") or 0
        _net = self.net_entry_count(live=_live)
        if _max and _net > _max:
            del _staged[_cidr]
            self.message = (
                f"{_row.get('short_name')} would hold {_net} of {_max} "
                "entries. Stage a deletion first."
            )
            return self.message

        self.message = f"staged: add {_cidr}"
        return self.message

    def stage_describe(self, description: str) -> str:
        """Stage a new description for the selected entry.

        AddEntries with a Cidr already present replaces its description, so
        this never removes first and never costs a slot.
        """
        _refusal = self.edit_refusal()
        if _refusal:
            self.message = _refusal
            return _refusal
        _entry = self.selected_entry()
        if _entry is None:
            self.message = "No entry is selected."
            return self.message
        _cidr = _entry.get("cidr")
        _staged = self.staged()
        _action = _staged.get(_cidr, {}).get("action")
        # A deleted row stays on screen, so e can land on one.
        if _action == STAGE_DELETE:
            self.message = (
                f"{_cidr} is staged for deletion. Drop that with u first."
            )
            return self.message
        if _action == STAGE_ADD:
            _staged[_cidr]["description"] = description[:_pl._DESCRIPTION_MAX]
            self.message = f"staged: add {_cidr}"
            return self.message
        _staged[_cidr] = {
            "action": STAGE_DESCRIBE,
            "description": description[:_pl._DESCRIPTION_MAX],
        }
        self.message = f"staged: describe {_cidr}"
        return self.message

    def stage_delete(self, allow_empty: bool = False) -> str:
        _row = self.selected_list()
        _refusal = self.edit_refusal()
        if _refusal:
            self.message = _refusal
            return _refusal
        _entry = self.selected_entry()
        if _entry is None:
            self.message = "No entry is selected."
            return self.message

        _cidr = _entry.get("cidr")
        _staged = self.staged()
        if _staged.get(_cidr, {}).get("action") == STAGE_ADD:
            # Deleting a staged add is the same as never staging it.
            del _staged[_cidr]
            self.message = f"unstaged {_cidr}"
            return self.message

        _live, _ok = self._live_entries()
        _refusal = _first_refusal(
            _pl.unreadable_entries_refusal(
                prefix_list_name=_row.get("short_name") or "",
                read_succeeded=_ok,
            ),
            _pl.missing_entry_refusal(
                prefix_list_name=_row.get("short_name") or "",
                entries=_live,
                cidr=_cidr,
            ),
        )
        if _refusal:
            self.message = _refusal
            return _refusal

        _staged[_cidr] = {"action": STAGE_DELETE, "description": ""}
        if not allow_empty and self.net_entry_count(live=_live) == 0:
            del _staged[_cidr]
            self.message = (
                f"that empties {_row.get('short_name')}. An empty list "
                f"admits nobody. {NEEDS_EMPTY}"
            )
            return self.message
        self.message = f"staged: delete {_cidr}"
        return self.message

    def unstage(self) -> str:
        _entry = self.selected_entry()
        if _entry is None:
            self.message = "No entry is selected."
            return self.message
        _staged = self.staged()
        _cidr = _entry.get("cidr")
        if _cidr not in _staged:
            self.message = f"{_cidr} has no staged change."
            return self.message
        del _staged[_cidr]
        self.message = f"unstaged {_cidr}"
        return self.message

    def unstage_all(self) -> str:
        _count = len(self.staged())
        self.staged().clear()
        self.message = f"dropped {_count} staged"
        return self.message

    def commit(self) -> str:
        """Send every staged change on this list as ONE EC2 call."""
        _row = self.selected_list()
        if _row is None:
            self.message = "No prefix list is selected."
            return self.message
        _refusal = self.edit_refusal()
        if _refusal:
            self.message = _refusal
            return _refusal
        _staged = self.staged()
        if not _staged:
            self.message = "Nothing is staged."
            return self.message

        _add = [
            {"Cidr": _cidr, "Description": _change.get("description") or ""}
            for _cidr, _change in sorted(_staged.items())
            if _change["action"] in (STAGE_ADD, STAGE_DESCRIBE)
        ]
        _remove = [
            {"Cidr": _cidr}
            for _cidr, _change in sorted(_staged.items())
            if _change["action"] == STAGE_DELETE
        ]
        _changes = {}
        if _add:
            _changes["AddEntries"] = _add
        if _remove:
            _changes["RemoveEntries"] = _remove

        _done = ", ".join(
            _part
            for _part in (
                f"{len(_add)} added or described" if _add else "",
                f"{len(_remove)} deleted" if _remove else "",
            )
            if _part
        )
        # Clear the batch only once EC2 has taken it and the list has settled.
        if self._write(
            prefix_list=_row.get("_api") or {},
            done=f"{_done} on {_row.get('short_name')}",
            **_changes,
        ):
            _staged.clear()
        return self.message

    def _write(self, prefix_list: dict, done: str, **changes) -> bool:
        """Send one change. True only when EC2 took it and the list settled."""
        _reason = self.backend.write(prefix_list=prefix_list, **changes)
        if _reason:
            self.message = _reason
            return False
        _state, _version = self.backend.settle(
            prefix_list_id=prefix_list.get("PrefixListId")
        )
        _reread = self._reload_ok()
        # A settle timeout returns its last-seen state, so test for settled
        # rather than for failed.
        if _state not in _pl._SETTLED_STATES:
            self.message = (
                f"{prefix_list.get('PrefixListName')} is {_state} after the "
                "change. The batch is kept."
            )
            return False
        if not _reread:
            self.message = (
                f"{done}, now version {_version}. The panes are stale until "
                f"r re-reads: {self.message}"
            )
            return True
        self.message = f"{done}. Now version {_version}, state {_state}."
        return True

    def on_key(self, key: str) -> None:
        """Apply one key. Unknown keys are ignored rather than reported."""
        if key in ("q", "Q"):
            self.quit = True
            return
        if key == "?":
            self.show_help = not self.show_help
            return
        if key == "escape":
            if self.show_help:
                self.show_help = False
                return
            self.filter_text = ""
            self._recompute()
            return
        if key in ("1", "2", "3"):
            self.view = {"1": VIEW_LISTS, "2": VIEW_REFS, "3": VIEW_CAPACITY}[key]
            return
        if key == "tab":
            self.switch_pane()
            return
        if key in ("up", "k"):
            self.move(delta=-1)
            return
        if key in ("down", "j"):
            self.move(delta=1)
            return
        if key == "r":
            self.reload()
            return


    def switch_pane(self) -> None:
        """Cycle lists -> entries -> detail, skipping a pane with nothing in it."""
        if not self.visible_entries():
            self.pane = PANE_LISTS
            return
        _next = PANE_ORDER[
            (PANE_ORDER.index(self.pane) + 1) % len(PANE_ORDER)
        ]
        self.pane = _next

    def move(self, delta: int) -> None:
        if self.pane == PANE_LISTS:
            _rows = self.visible_lists()
            if not Validators.is_list_not_empty(value=_rows):
                return
            self.list_index = clamped_index(
                items=_rows, index=self.list_index + delta
            ).message
            self.entry_index = 0
            return
        _entries = self.visible_entries()
        if not Validators.is_list_not_empty(value=_entries):
            return
        self.entry_index = clamped_index(
            items=_entries, index=self.entry_index + delta
        ).message


def _as_text(value, fallback: str = "-") -> SocaResponse:
    if value is None or value == "":
        return SocaResponse(success=True, message=fallback)
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return SocaResponse(
        success=True,
        message=_cast.get("message") if _cast.get("success") else fallback,
    )


def _cell(cells: dict, column: SocaTuiColumnSpec) -> SocaResponse:
    return _as_text(value=cells.get(column.key), fallback=column.fallback)


def widest_label(fields: list) -> SocaResponse:
    """The widest label in a (label, value) list, for aligning one per line."""
    if not Validators.is_list_not_empty(value=fields):
        return SocaResponse(success=True, message=0)
    return SocaResponse(
        success=True, message=max(len(_label) for _label, _ in fields)
    )


def clamped_index(items: list, index: int) -> SocaResponse:
    """An index held inside items, or 0 when items is empty."""
    if not Validators.is_list_not_empty(value=items):
        return SocaResponse(success=True, message=0)
    if Validators.is_list_length_greater_than(value=items, number=index):
        return SocaResponse(success=True, message=max(0, index))
    return SocaResponse(success=True, message=len(items) - 1)


def _wrap(text: str, width: int, indent: str = "  ") -> list:
    """Fold one message to the screen width, breaking on spaces."""
    _room = max(20, width - len(indent))
    _words = _as_text(value=text, fallback="").message.split()
    if not _words:
        return []
    _lines = []
    _line = _words[0]
    for _word in _words[1:]:
        if Validators.is_string_length_greater_than(
            value=f"{_line} {_word}", number=_room
        ):
            _lines.append(indent + _line)
            _line = _word
        else:
            _line = f"{_line} {_word}"
    _lines.append(indent + _line)
    return _lines


def _entry_cell(row: dict) -> str:
    _count = row.get("entry_count")
    if _count is None:
        return "-"
    return f"{_count}/{row.get('max_entries')}"


def _entry_budget(row: dict) -> SocaResponse:
    """Used and free, each with its share of MaxEntries."""
    _max = row.get("max_entries") or 0
    _used = row.get("entry_count") or 0
    _free = row.get("free_entries") or 0
    if not _max:
        return SocaResponse(
            success=True, message=f"{_used} used, {_free} free"
        )
    return SocaResponse(
        success=True,
        message=(
            f"{_used} of {_max} used ({round(_used * 100 / _max)}%), "
            f"{_free} free ({round(_free * 100 / _max)}%)"
        ),
    )


def _sort_key_cidr(cidr) -> tuple:
    """Numeric order, so 10.2.0.0/16 does not sort before 10.11.0.0/16."""
    try:
        _network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return (9, 0, 0, _as_text(value=cidr).message)
    _address = SocaCastEngine(data=_network.network_address).cast_as(
        expected_type=int
    )
    if not _address.get("success"):
        return (9, 0, 0, _as_text(value=cidr).message)
    return (_network.version, _address.get("message"),
            _network.prefixlen, "")


def _flag_for(cidr: str, overlaps: dict, supernets: set) -> str:
    """! for an entry inside a wider one, + for the wider one itself."""
    if cidr in overlaps:
        return "!"
    if cidr in supernets:
        return "+"
    return ""


def detail_fields(state: BrowserState) -> SocaResponse:
    """The selected list as (label, value) pairs, read by both surfaces."""
    _row = state.selected_list()
    if _row is None:
        return SocaResponse(success=True, message=[])

    _refs = _row.get("referencing_rules")
    _groups = _row.get("referencing_security_groups") or []
    _fields = [
        ("name", _row.get("prefix_list_name")),
        ("id", _row.get("prefix_list_id")),
        ("family", _row.get("address_family")),
        ("state", _row.get("state")),
        ("version", _row.get("version")),
        ("owner", _row.get("owner_account")),
        ("origin", _row.get("origin")),
    ]
    if _row.get("managed_by"):
        _fields.append(("managed by", _row.get("managed_by")))
    _fields.append(
        (
            "entries",
            _entry_budget(row=_row).message
            if _row.get("entries_readable")
            else "not readable",
        )
    )
    _fields.append(
        (
            "referenced by",
            "unknown, security groups unreadable"
            if _refs is None
            else f"{_refs} rules across {len(_groups)} security groups",
        )
    )
    _overlaps = state.overlaps()
    if _overlaps:
        _fields.append(
            (
                "overlaps",
                f"{len(_overlaps)} "
                + (
                    "entry sits"
                    if Validators.is_list_length_equal_of(
                        value=list(_overlaps), number=1
                    )
                    else "entries sit"
                )
                + " inside a wider entry on this list",
            )
        )
    _fields.append(
        ("editable", "yes" if _row.get("operator_editable") else "no")
    )

    if not _row.get("operator_editable"):
        _fields.append(("refused", state.edit_refusal()))
    if not _row.get("entries_readable"):
        _fields.append(("why", _row.get("entries_unreadable_reason")))
    return SocaResponse(success=True, message=_fields)


FIELD_LEGEND = (
    ("state", "active, or a modify in progress"),
    ("version", "bumped by every change; a stale one is refused by EC2"),
    ("origin", "cluster is the operator's, subsystem is a daemon's, "
     "external is another owner's"),
    ("entries", "used against MaxEntries, the ceiling EC2 enforces"),
    ("referenced by", "each reference charges the whole MaxEntries to a "
     "group's rule quota"),
    ("editable", "whether writes are allowed here"),
    ("OVERLAPS", "the wider entry on this list that already admits this one"),
    ("!", "this entry sits inside a wider one"),
    ("+", "this entry is the wider one something else sits inside"),
    ("STAGED", "a change held locally; c sends the batch, u drops one"),
)


def _list_cells(row: dict) -> SocaResponse:
    return SocaResponse(
        success=True,
        message={
            "name": row.get("short_name"),
            "family": row.get("address_family"),
            "entries": _entry_cell(row=row),
            "rules": (
                "?" if row.get("referencing_rules") is None
                else row.get("referencing_rules")
            ),
            "origin": row.get("origin"),
            "edit": "yes" if row.get("operator_editable") else "no",
            "why": (
                row.get("managed_by")
                or (
                    row.get("owner_account")
                    if row.get("origin") == "external" else ""
                )
            ),
        },
    )


def _field_lines(label: str, value, label_width: int, width: int) -> list:
    """One labelled field, the value hanging under the label column if long.

    The label column is padded here, not by _wrap, which collapses padding.
    """
    _gutter = 2 + label_width + 2
    _wrapped = _wrap(
        text=_as_text(value=value).message, width=width - _gutter, indent=""
    ) or [""]
    _head = f"  {label.rjust(label_width)}  {_wrapped[0]}"
    return [_head] + [" " * _gutter + _line for _line in _wrapped[1:]]


def _widths(columns: list, rows: list) -> dict:
    """Each column as wide as its widest cell, never under its declared width."""
    _out = {}
    for _column in columns:
        _widest = max(
            [len(_column.header)]
            + [
                len(_cell(cells=_row, column=_column).message)
                for _row in rows
            ]
        )
        _out[_column.key] = max(_column.width, _widest)
    return _out


def _table(columns: list, rows: list, marker_of=None) -> list:
    """A header and its rows, aligned on the data. The last column is not padded."""
    _width = _widths(columns=columns, rows=rows)
    _last = columns[-1].key

    def _line(cells: dict, marker: str, header: bool = False) -> str:
        _parts = []
        for _column in columns:
            _text = (
                _column.header if header
                else _cell(cells=cells, column=_column).message
            )
            _parts.append(
                _text if _column.key == _last else _text.ljust(
                    _width[_column.key]
                )
            )
        return f"{marker} " + " ".join(_parts).rstrip()

    _lines = [_line(cells={}, marker=" ", header=True)]
    for _row in rows:
        _lines.append(
            _line(
                cells=_row,
                marker=" " if marker_of is None else marker_of(_row),
            )
        )
    return _lines


def _help_lines() -> list:
    _lines = ["", "  KEYS", ""]
    _section = None
    for _spec in KEYMAP:
        if _spec.section != _section:
            _section = _spec.section
            _lines.append(f"  {_section}")
        _lines.append(f"    {_spec.display.rjust(5)}  {_spec.label}")
    _lines.append("")
    return _lines


def _footer() -> str:
    return " " + "  ".join(
        f"{_s.display} {_s.footer}"
        for _s in keys_for(surface=SURFACE_ASCII).message
        if _s.footer
    )


def _view_strip(state: BrowserState) -> str:
    """The tab strip. The active view is bracketed on both surfaces."""
    return "  " + " ".join(
        f"[ {_label} ]" if state.view == _view else f"  {_label}  "
        for _view, _label in VIEW_LABELS
    )


def _pane_title(state: BrowserState, pane: str) -> str:
    """An uppercase pane title, marking which one has the cursor."""
    _title = PANE_TITLES[pane]
    return f"  {_title}  (active)" if state.pane == pane else f"  {_title}"


def _render_lists(state: BrowserState, width: int) -> list:
    _lists = state.visible_lists()
    if not _lists:
        return ["  no prefix lists"]

    _selected = state.selected_list()
    _lines = [_pane_title(state=state, pane=PANE_LISTS), ""]
    _lines += _table(
        columns=list_columns(order=LIST_TABLE_ORDER).message,
        rows=[_list_cells(row=_row).message for _row in _lists],
        marker_of=lambda _cells: (
            ">"
            if state.pane == PANE_LISTS
            and _selected is not None
            and _cells.get("name") == _selected.get("short_name")
            else " "
        ),
    )

    _lines.append("")
    if _selected is None:
        return _lines

    _lines += [_pane_title(state=state, pane=PANE_DETAIL), ""]
    _fields = detail_fields(state=state).message
    _label_width = widest_label(fields=_fields).message
    for _label, _value in _fields:
        _lines += _field_lines(
            label=_label, value=_value, label_width=_label_width, width=width
        )
    _lines.append("")

    if not _selected.get("entries_readable"):
        return _lines

    _entries = state.visible_entries()
    _lines += [_pane_title(state=state, pane=PANE_ENTRIES), ""]
    if not _entries:
        _lines.append("  no entries")
    else:
        _chosen = state.selected_entry()
        _lines += _table(
            columns=list(ENTRY_TABLE_COLUMNS),
            rows=_entries,
            marker_of=lambda _cells: (
                ">"
                if state.pane == PANE_ENTRIES
                and _chosen is not None
                and _cells.get("cidr") == _chosen.get("cidr")
                else " "
            ),
        )
    _lines.append("")

    _refs = _selected.get("referencing_rules")
    _groups = _selected.get("referencing_security_groups") or []
    _lines += _wrap(
        text=(
            "Referenced by an unknown number of rules; security groups "
            "unreadable"
            if _refs is None
            else f"Referenced by {_refs} rules across {len(_groups)} "
            "security groups"
        ),
        width=width,
    )
    return _lines


def _render_refs(state: BrowserState, width: int) -> list:
    _rows = state.reference_rows()
    if not _rows:
        return _wrap(
            text="No references, or security groups unreadable.",
            width=width,
        )
    return _table(columns=list(REFERENCE_TABLE_COLUMNS), rows=_rows)


def _render_capacity(state: BrowserState, width: int) -> list:
    _lines = _wrap(
        text=(
            "A prefix list reference charges the list's whole MaxEntries to "
            f"one side of a group's {DEFAULT_RULES_QUOTA}-rule quota, once "
            "per reference."
        ),
        width=width,
    ) + [""]
    _rows = state.capacity_rows()
    if not _rows:
        return _lines + ["  no security group references a prefix list"]
    return _lines + _table(
        columns=list(CAPACITY_TABLE_COLUMNS),
        rows=[
            {
                "group": _row["group"],
                "ingress": f"{_row['ingress']} of {_row['quota']}",
                "egress": f"{_row['egress']} of {_row['quota']}",
                "worst": "over" if _row["worst"] > _row["quota"] else "ok",
            }
            for _row in _rows
        ],
    )


def render(state: BrowserState, width: int = 100, height: int = 30) -> list:
    """The whole screen as lines. The ASCII surface and the frame dumps use it."""
    if state.show_help:
        return _help_lines()
    _counts = state.counts()
    _lines = [
        f" edhctl prefix-lists -- {state.cluster_id}"
        f"      {_counts['lists']} lists, {_counts['editable']} editable",
        "",
    ]
    _lines += [_view_strip(state=state), ""]
    if state.filter_text:
        _lines.append(f"  search: {state.filter_text}")
        _lines.append("")
    _lines += {
        VIEW_LISTS: _render_lists,
        VIEW_REFS: _render_refs,
        VIEW_CAPACITY: _render_capacity,
    }[state.view](state=state, width=width)
    if state.message:
        _lines += [""] + _wrap(text=state.message, width=width)
    _lines += ["", _footer()]
    return _lines


def _backend(ec2_client, cluster_id: str) -> SocaTuiBackend:
    """The real AWS backend. Every call returns a reason instead of exiting."""

    def _load():
        _groups = _pl._cluster_security_groups(
            ec2_client=ec2_client, cluster_id=cluster_id
        )
        _found = _pl.discover(
            ec2_client=ec2_client, cluster_id=cluster_id, security_groups=_groups
        )
        if not _found.success:
            return [], _groups, _reason_of(response=_found).message
        _lists = _found.message
        _self = _pl._self_account(prefix_lists=_lists, cluster_id=cluster_id)
        _rows = []
        for _prefix_list in _lists:
            _row = _pl._row(
                ec2_client=ec2_client,
                prefix_list=_prefix_list,
                cluster_id=cluster_id,
                output="text",
                self_account=_self,
                security_groups=_groups,
            )
            # Every write needs CurrentVersion and Tags, which the row flattens
            # away.
            _row["_api"] = _prefix_list
            _rows.append(_row)
        return _rows, _groups, ""

    def _read_entries(prefix_list_id: str):
        return _pl._entries(ec2_client=ec2_client, prefix_list_id=prefix_list_id)

    def _write(prefix_list: dict, **changes):
        return _first_refusal(
            _pl.modify(
                ec2_client=ec2_client, prefix_list=prefix_list, **changes
            )
        )

    def _settle(prefix_list_id: str):
        return _pl._settle(ec2_client=ec2_client, prefix_list_id=prefix_list_id)

    return SocaTuiBackend(
        load=_load, read_entries=_read_entries, write=_write, settle=_settle
    )


def browser_state(select: Optional[str] = None, search: Optional[str] = None,
                  view: str = VIEW_LISTS) -> tuple:
    """The state both entry points build from. Returns (state, reason)."""
    _cluster_id = get_cluster_id()
    _built = _pl.build_client()
    if not _built.success:
        return None, _reason_of(response=_built).message
    _client = _built.message
    _back = _backend(ec2_client=_client, cluster_id=_cluster_id)
    _rows, _groups, _reason = _back.load()
    if _reason:
        return None, _reason
    _state = BrowserState(
        cluster_id=_cluster_id,
        rows=_rows,
        security_groups=_groups,
        backend=_back,
        view=view,
        select=select,
        search=search,
    )
    return _state, ""


def open_prefix_lists(select: Optional[str] = None, search: Optional[str] = None,
                      view: str = VIEW_LISTS, mouse: Optional[bool] = None,
                      force_ascii: bool = False, frames: Optional[str] = None,
                      width: int = 120, height: int = 36,
                      last_frame_only: bool = False,
                      logger=None) -> SocaResponse:
    """Open the full-screen prefix list browser. The tui registry resolves here."""
    _state, _reason = browser_state(select=select, search=search, view=view)
    if _reason:
        print_output(message=_reason, error=True)
        return SocaResponse(success=False, message=_reason)
    if logger is not None:
        logger.info("Opening the prefix list browser for %s", _state.cluster_id)

    _keys = (
        []
        if not frames or frames.strip().lower() == "start"
        else [_k for _k in (_t.strip() for _t in frames.split(",")) if _k]
    )

    if not force_ascii:
        try:
            from commands.prefix_lists_browser_app import export_frames, run_app
        except ImportError as _err:
            print_output(
                message=(
                    f"textual not installed ({_err}); using the ASCII "
                    "renderer. --ascii silences this."
                )
            )
            force_ascii = True
        else:
            if frames:
                print_output(
                    message=export_frames(
                        state=_state,
                        keys=_keys,
                        width=width,
                        height=height,
                        last_frame_only=last_frame_only,
                    ).message
                )
                return SocaResponse(success=True, message=_state.cluster_id)
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                print_output(
                    message="No TTY: use --frames to render the screens "
                    "non-interactively.",
                    error=True,
                )
            run_app(state=_state, mouse=True if mouse is None else mouse)
            return SocaResponse(success=True, message=_state.cluster_id)

    if frames:
        _out = [(0, "opening screen", render(
            state=_state, width=width, height=height
        ))]
        for _index, _pressed in enumerate(_keys, start=1):
            _state.on_key(key=_pressed)
            _out.append(
                (
                    _index,
                    f"after {_pressed}",
                    render(state=_state, width=width, height=height),
                )
            )
            if _state.quit:
                break
        if last_frame_only:
            _out = _out[-1:]
        _text = []
        for _number, _label, _lines in _out:
            _text.append(f"--- frame {_number}: {_label} ({width}x{height}) ---")
            _text.extend(_lines)
            _text.append("")
        print_output(message="\n".join(_text))
        return SocaResponse(success=True, message=_state.cluster_id)

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print_output(
            message="No TTY: use --frames to render the screens "
            "non-interactively.",
            error=True,
        )
    print_output(message="\n".join(render(state=_state, width=width)))
    return SocaResponse(success=True, message=_state.cluster_id)
