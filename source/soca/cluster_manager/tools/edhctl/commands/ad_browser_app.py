# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
The Textual app behind `edhctl tui ad`.
"""

from __future__ import annotations

from typing import Optional

from rich.console import Group
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets.option_list import Option
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Input,
    OptionList,
    Static,
    TabbedContent,
    TabPane,
    Tabs,
    Tree,
)

from commands.ad_browser import (
    FINDING_TABLE_COLUMNS,
    INSTANCE_TABLE_COLUMNS,
    OBJECT_CLASS_COMPUTER,
    OBJECT_CLASS_GROUP,
    OBJECT_TABLE_ORDER,
    SURFACE_APP,
    matches_filter,
    OBJECT_CLASS_USER,
    SEV_CRIT,
    SEV_INFO,
    SEV_WARN,
    VIEW_FINDINGS,
    VIEW_INSTANCES,
    VIEW_OBJECTS,
    BrowserState,
    key_label,
    keys_for,
    object_columns,
    write_export,
)
from utils.cast import SocaCastEngine
from utils.response import SocaResponse

# rich style names, not CSS variables: rich drops an unparseable style silently.
_SEV_STYLE = {SEV_CRIT: "bold red", SEV_WARN: "yellow", SEV_INFO: "cyan"}


def _as_text(value) -> str:
    """A directory value or a count as text, through the cast engine."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.success:
        return _cast.message
    return ""


def _plain(value) -> str:
    """Escape a value so a markup parser treats it as text."""
    return escape(_as_text(value=value)) if value is not None else ""


class RelatedScreen(ModalScreen[Optional[str]]):
    """Pick a group to jump to, by keyboard or by click."""

    def __init__(self, related: list):
        super().__init__()
        self._related = related

    def compose(self) -> ComposeResult:
        with Vertical(id="related-box"):
            _options = []
            for _entry in self._related:
                _label = Text()
                _label.append(f"{_entry['relation']:10}", style="dim")
                _label.append(_entry["dn"])
                if not _entry["in_scope"]:
                    _label.append("  (outside this scope)", style="yellow")
                _options.append(Option(_label, id=_entry["dn"]))
            yield OptionList(*_options, id="related-list")
            yield Static(
                "[dim]enter or click to jump, escape to stay[/dim]",
                id="related-hint",
            )

    def on_mount(self) -> None:
        self.query_one("#related-box").border_title = "RELATED OBJECTS"
        self.query_one("#related-list", OptionList).focus()

    def on_option_list_option_selected(self, event) -> None:
        event.stop()
        self.dismiss(event.option.id)

    def on_key(self, event) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)


class ConfirmQuitScreen(ModalScreen[bool]):
    """A deliberate stop between q and exiting. ctrl+c stays unconditional."""

    def compose(self) -> ComposeResult:
        yield Static(
            "[bold]Quit the browser?[/bold]\n\n"
            "  [cyan]y[/cyan] or [cyan]q[/cyan] or [cyan]enter[/cyan]  quit\n"
            "  [cyan]n[/cyan] or [cyan]escape[/cyan] or any other key  stay\n\n"
            "[dim]the snapshot is re-read on the next run; r reloads it here[/dim]",
            id="quit-box",
        )

    def on_mount(self) -> None:
        self.query_one("#quit-box").border_title = "CONFIRM"

    def on_key(self, event) -> None:
        event.stop()
        self.dismiss(event.key in ("y", "q", "enter"))


class HelpScreen(ModalScreen):
    """The keymap and the column legend, over the whole terminal."""

    def compose(self) -> ComposeResult:
        with Horizontal(id="help-box"):
            yield Static(_HELP_KEYS_MARKUP, id="help-keys")
            yield Static(_HELP_COLUMNS_MARKUP, id="help-columns")

    def on_mount(self) -> None:
        self.query_one("#help-box").border_title = "HELP"

    def on_key(self, event) -> None:
        event.stop()
        self.dismiss()

    def on_mouse_down(self, event) -> None:
        event.stop()
        self.dismiss()


class AdBrowserApp(App):
    """Three panes over one AD snapshot."""

    TITLE = "edhctl tui ad [PREVIEW]"

    ENABLE_COMMAND_PALETTE = False

    CSS = """
    Screen { layers: base; }

    #views { height: 1fr; }
    TabPane { padding: 0; }

    #tree-pane, #objects-pane, #findings-table, #instances-table,
    #detail-pane, #findings-detail, #instances-note {
        border: round $panel;
        border-title-color: $text-muted;
    }
    #tree-pane:focus, #objects-pane:focus, #findings-table:focus,
    #instances-table:focus {
        border: round $accent;
        border-title-color: $accent;
        border-title-style: bold;
    }
    /* The detail panes hold scrollable children, so focus lands inside. */
    #detail-pane:focus-within, #findings-detail:focus-within {
        border: round $accent;
        border-title-color: $accent;
        border-title-style: bold;
    }

    #tree-pane {
        width: 36;
        margin-right: 1;
        border-title-align: left;
    }
    #objects-side { width: 1fr; }
    #objects-pane {
        height: 1fr;
        border-title-align: left;
    }
    #detail-pane {
        height: auto;
        min-height: 15;
        max-height: 50%;
        border-title-align: left;
    }
    /* scrollbar-gutter stable: without it the scrollbar overdraws the text. */
    #detail-attrs { width: 1fr; padding: 0 1; scrollbar-gutter: stable; }
    #detail-right { width: 1fr; padding: 0 1; scrollbar-gutter: stable; }
    #findings-table {
        height: 1fr;
        border-title-align: left;
    }
    #findings-detail {
        height: auto;
        max-height: 40%;
        border-title-align: left;
        padding: 0 1;
        scrollbar-gutter: stable;
    }
    #instances-table { border-title-align: left; }
    #instances-note {
        height: auto;
        border-title-align: left;
        padding: 0 1;
        color: $text-muted;
    }

    DataTable { height: 1fr; }
    /* $primary, not $accent: $accent is close to the WARN orange below. */
    DataTable > .datatable--cursor {
        background: $primary;
        color: $text;
        text-style: bold;
    }
    Tree { padding: 0 1; }
    #status { height: 1; padding: 0 1; background: $panel; color: $text; }
    #search { display: none; border: none; height: 1; padding: 0 1; }
    #search:focus { border: none; }

    HelpScreen { align: center middle; background: $background 60%; }
    RelatedScreen { align: center middle; background: $background 60%; }
    #related-box {
        width: 100;
        height: auto;
        max-height: 70%;
        border: round $accent;
        border-title-align: left;
        background: $surface;
        padding: 1 2;
    }
    #related-list { height: auto; max-height: 20; background: $surface; }
    #related-hint { padding: 1 0 0 0; }

    ConfirmQuitScreen { align: center middle; background: $background 60%; }
    #quit-box {
        width: 62;
        height: auto;
        border: round $accent;
        border-title-align: left;
        background: $surface;
        padding: 1 2;
    }
    #help-box {
        width: 116;
        height: auto;
        border: round $primary;
        border-title-align: left;
        background: $surface;
        padding: 1 2;
    }
    #help-keys { width: 56; }
    #help-columns { width: 56; }
    """

    BINDINGS = [
        Binding(
            _spec.key,
            _spec.action,
            _spec.footer,
            show=bool(_spec.footer),
            key_display=_spec.display,
        )
        for _spec in keys_for(surface=SURFACE_APP).message
    ]

    def __init__(self, state: BrowserState):
        super().__init__()
        self.state = state
        self.sub_title = state.cluster_id
        self.mouse_enabled = True
        self._syncing_tree = False

    # -- layout -----------------------------------------------------------
    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with TabbedContent(id="views"):
            with TabPane("Objects", id="objects"):
                with Horizontal():
                    yield Tree("directory", id="tree-pane")
                    with Vertical(id="objects-side"):
                        yield DataTable(id="objects-pane", cursor_type="row")
                        with Horizontal(id="detail-pane"):
                            yield VerticalScroll(
                                Static(id="detail-body"), id="detail-attrs"
                            )
                            yield VerticalScroll(
                                Static(id="detail-findings"), id="detail-right"
                            )
            with TabPane("Findings", id="findings"):
                with Vertical():
                    yield DataTable(id="findings-table", cursor_type="row")
                    yield VerticalScroll(
                        Static(id="findings-body"), id="findings-detail"
                    )
            with TabPane("Unjoined", id="instances"):
                with Vertical():
                    yield Static(id="instances-note")
                    yield DataTable(id="instances-table", cursor_type="row")
        yield Static(id="status")
        yield Input(
            placeholder="search name, dn, spn, upn, instance id, group ...",
            id="search",
        )
        yield Footer()

    def on_mount(self) -> None:
        _objects = self.query_one("#objects-pane", DataTable)
        for _col in object_columns(order=OBJECT_TABLE_ORDER).message:
            _objects.add_column(_col.header, width=_col.width, key=_col.key)
        _findings = self.query_one("#findings-table", DataTable)
        for _col in FINDING_TABLE_COLUMNS:
            _findings.add_column(_col.header, width=_col.width)
        _instances = self.query_one("#instances-table", DataTable)
        for _col in INSTANCE_TABLE_COLUMNS:
            _instances.add_column(_col.header, width=_col.width)
        # One tab stop for the detail pane, on the column that overflows.
        self.query_one("#detail-right", VerticalScroll).can_focus = False
        # TabbedContent leaves its tab bar unnamed, and a tab stop needs a name.
        self.query_one("#views").query_one(Tabs).id = "view-tabs"
        self.query_one("#tree-pane", Tree).border_title = "OU TREE"
        _objects.border_title = "OBJECTS"
        self.query_one("#detail-pane").border_title = "OBJECT"
        _findings.border_title = "FINDINGS"
        self.query_one("#findings-detail").border_title = "DETAIL"
        _instances.border_title = "INSTANCES WITH NO COMPUTER OBJECT"
        self.query_one("#instances-note").border_title = "WHAT THIS VIEW SHOWS"
        self.refresh_all()
        _objects.focus()
        # The driver is always built with mouse support so m can re-enable it.
        if not self.mouse_enabled:
            self._set_mouse_capture(enabled=False)

    # -- population -------------------------------------------------------
    def refresh_all(self) -> None:
        self._fill_tree()
        self._fill_objects()
        self._fill_findings()
        self._fill_instances()
        self._fill_detail()
        self._fill_status()

    def _fill_tree(self) -> None:
        _tree = self.query_one("#tree-pane", Tree)
        _tree.clear()
        _tree.show_root = True
        _nodes = {}
        _expected = (self.state.snap.expected_ou or self.state.root_base).lower()
        # containers(), not state.tree: the widget owns its own expansion, so
        # it needs every container. Reverse-DN order puts a parent before each
        # of its children, which the _nodes lookup below depends on.
        for _node in self.state.containers():
            _dn = _node["dn"]
            _label = Text(_dn.split(",", 1)[0].split("=", 1)[-1])
            _label.append(f"  {_node['subtree']}", style="dim")
            if _node["problems"]:
                _label.append(f"  {_node['problems']}!", style="bold red")
            _parent_dn = _dn.split(",", 1)[1] if "," in _dn else None
            _parent = _nodes.get((_parent_dn or "").lower())
            if _dn.lower() == self.state.root_base.lower():
                _tree.root.label = _label
                _tree.root.data = _dn
                _nodes[_dn.lower()] = _tree.root
            else:
                _target = _parent or _tree.root
                _child = _target.add(
                    _label, data=_dn, allow_expand=bool(_node.get("has_children"))
                )
                if _node.get("has_children") and _expected.endswith(_dn.lower()):
                    _child.expand()
                _nodes[_dn.lower()] = _child
        _tree.root.expand()

    def _objects_title(self) -> str:
        """OBJECTS, plus which container and what is in it."""
        _dn = self.state.selected_container()
        if not _dn:
            return "OBJECTS"
        _leaf = _dn.split(",", 1)[0].split("=", 1)[-1]
        _mix = []
        for _cls, _word in (
            (OBJECT_CLASS_COMPUTER, "computer"),
            (OBJECT_CLASS_USER, "user"),
            (OBJECT_CLASS_GROUP, "group"),
        ):
            _n = sum(
                1
                for _r in self.state.objects
                if (_r.get("object_class") or OBJECT_CLASS_COMPUTER) == _cls
            )
            if _n:
                _mix.append(f"{_n} {_word}" + ("" if _n == 1 else "s"))
        if not _mix:
            return f"OBJECTS  {_plain(value=_leaf)}  empty"
        return f"OBJECTS  {_plain(value=_leaf)}  {', '.join(_mix)}"

    def _fill_objects(self) -> None:
        _table = self.query_one("#objects-pane", DataTable)
        _table.border_title = self._objects_title()
        _table.clear()
        for _row in self.state.objects:
            _crit = any(
                _f["dn"] == _row["dn"] and _f["severity"] == SEV_CRIT
                for _f in self.state.snap.findings
            )
            _class = _row.get("object_class")
            _is_user = _class == OBJECT_CLASS_USER
            _is_group = _class == OBJECT_CLASS_GROUP
            # STATE is a different attribute per class, named by CLASS.
            if _is_group:
                _n = len(_row.get("members") or [])
                _state_text = Text(
                    f"{_n} member" + ("" if _n == 1 else "s"),
                    style="dim" if _n else "yellow",
                )
            elif _is_user:
                _state_text = (
                    Text("enabled", style="green")
                    if _row.get("enabled")
                    else Text("disabled", style="yellow")
                )
            elif _row["orphan"]:
                _state_text = Text("ORPHAN", style="bold red")
            else:
                _state_text = Text(
                    _row["instance_state"] or ("-" if _row["edh_named"] else "n/a"),
                    style="green" if _row["instance_state"] == "running" else "dim",
                )
            _table.add_row(
                Text("!", style="bold red") if _crit else "",
                Text(_row["name"], style="bold" if _crit else ""),
                Text("group", style="bright_green")
                if _is_group
                else (
                    Text("user", style="magenta")
                    if _is_user
                    else Text("computer", style="blue")
                ),
                Text("-", style="dim")
                if (_is_user or _is_group)
                else (
                    Text("EDH", style="cyan")
                    if _row["edh_named"]
                    else Text("other", style="yellow")
                ),
                _state_text,
                Text(_row["node_type"] or "-", style="dim"),
                Text(
                    "-"
                    if _row["password_age_days"] is None
                    else f"{_row['password_age_days']}d",
                    style="dim",
                ),
                key=_row["dn"],
            )

    def _fill_findings(self) -> None:
        _table = self.query_one("#findings-table", DataTable)
        _table.clear()
        _by_dn = {_r["dn"]: _r for _r in self.state.snap.rows}
        for _f in self.state.findings:
            _row = _by_dn.get(_f["dn"], {})
            _table.add_row(
                Text(_f["severity"], style=_SEV_STYLE.get(_f["severity"], "")),
                _f["name"],
                Text(_f["code"], style="bold" if _f["severity"] == SEV_CRIT else ""),
                Text(_f["attribute"], style="dim"),
                Text(_row.get("node_type") or "-", style="dim"),
                Text(_row.get("instance_id") or "-", style="dim"),
                key=f"{_f['dn']}|{_f['code']}",
            )
        self._fill_findings_detail()

    def _fill_instances(self) -> None:
        _table = self.query_one("#instances-table", DataTable)
        _table.clear()
        for _m in self.state.snap.missing:
            _table.add_row(
                _m["instance_id"],
                Text(_m["instance_state"] or "-", style="green"),
                _m["node_type"] or "-",
                Text(_m["expected_name"], style="bold red"),
                Text(_m["instance_name"] or "-", style="dim"),
                key=_m["instance_id"],
            )
        _note = self.query_one("#instances-note", Static)
        _lines = [
            "A node whose bootstrap performs an AD join and whose object is "
            "absent: the join never completed."
        ]
        if not self.state.snap.missing:
            _lines.append(
                "[green]None -- every node that joins AD in this cluster has "
                "its object.[/green]"
            )
        if self.state.snap.non_joining:
            _lines.append(
                "[dim]Not expected to join ("
                + _as_text(value=len(self.state.snap.non_joining))
                + "): "
                + ", ".join(
                    f"{_plain(value=_o['node_type'] or '?')} "
                    f"{_plain(value=_o['instance_id'])}"
                    for _o in self.state.snap.non_joining
                )
                + " -- these node types run no AD join, so a missing object is "
                "correct.[/dim]"
            )
        _note.update("\n".join(_lines))

    @staticmethod
    def _short_time(value) -> str:
        """An ISO timestamp with the microseconds dropped."""
        if not value:
            return "never"
        _text = _as_text(value=value)
        _head, _dot, _tail = _text.partition(".")
        if not _dot:
            return _text
        for _mark in ("+", "-", "Z"):
            _i = _tail.find(_mark)
            if _i != -1:
                return _head + _tail[_i:]
        return _head

    def _detail_renderable(self, row: Optional[dict]):
        """The left detail column: what AD holds for this object."""
        if row is None:
            return Text.from_markup("[dim]nothing selected[/dim]")
        if self.state.show_all_attrs:
            return self._all_attrs_renderable(row=row)
        _uac = row["user_account_control"]
        if row.get("object_class") == OBJECT_CLASS_GROUP:
            _members = row.get("members") or []
            _fields = [
                ("class", Text.from_markup("[bright_green]group[/bright_green]")),
                ("members", Text(_as_text(value=len(_members)))),
                ("gidNumber", Text(row.get("gid_number") or "-")),
                ("description", Text(row.get("description") or "-")),
                ("created", Text(self._short_time(value=row.get("when_created")))),
                ("changed", Text(self._short_time(value=row.get("when_changed")))),
            ]
        elif row.get("object_class") == OBJECT_CLASS_USER:
            _fields = [
                ("class", Text.from_markup("[magenta]user account[/magenta]")),
                (
                    "enabled",
                    Text.from_markup(
                        "[green]yes[/green]"
                        if row.get("enabled")
                        else "[yellow]no (ACCOUNTDISABLE)[/yellow]"
                    ),
                ),
                ("display", Text(row.get("display_name") or "-")),
                ("upn", Text(row.get("user_principal_name") or "-")),
                ("mail", Text(row.get("mail") or "-")),
                (
                    "uid/gid",
                    Text(
                        f"{row.get('uid_number') or '-'}"
                        f" / {row.get('gid_number') or '-'}"
                    ),
                ),
                ("shell", Text(row.get("login_shell") or "-")),
                ("home", Text(row.get("home_directory") or "-")),
                (
                    "uac",
                    Text(
                        f"{_uac.get('raw')} "
                        + ", ".join(_uac.get("flags") or ["-"])
                    ),
                ),
                (
                    "pwd set",
                    Text(
                        self._short_time(value=row["password_last_set"])
                        + (
                            f"  ({row['password_age_days']}d)"
                            if row["password_age_days"] is not None
                            else ""
                        )
                    ),
                ),
                ("logon", Text(self._short_time(value=row["last_logon"]))),
                ("groups", Text(_as_text(value=len(row.get("member_of") or [])))),
            ]
        else:
            _fields = [
                (
                    "class",
                    Text.from_markup(
                        "[blue]computer[/blue]  "
                        + (
                            "[cyan]EDH-named[/cyan]"
                            if row["edh_named"]
                            else "[yellow]not EDH-named[/yellow]"
                        )
                    ),
                ),
                (
                    "instance",
                    Text.assemble(
                        row["instance_id"],
                        " ",
                        (f"({row['instance_state']})", "green"),
                    )
                    if row["instance_id"]
                    else (
                        Text("NONE -- orphan", style="bold red")
                        if row["edh_named"]
                        else Text("n/a", style="dim")
                    ),
                ),
                ("node type", Text(row["node_type"] or "-")),
                ("os", Text(row["operating_system"] or "-")),
                ("dns", Text(row["dns_host_name"] or "-")),
                (
                    "uac",
                    Text(
                        f"{_uac.get('raw')} "
                        + ", ".join(_uac.get("flags") or ["-"])
                    ),
                ),
                (
                    "pwd set",
                    Text(
                        self._short_time(value=row["password_last_set"])
                        + (
                            f"  ({row['password_age_days']}d)"
                            if row["password_age_days"] is not None
                            else ""
                        )
                    ),
                ),
                ("logon", Text(self._short_time(value=row["last_logon"]))),
            ]
        _grid = Table.grid(padding=(0, 1))
        _grid.add_column(width=11, no_wrap=True)
        _grid.add_column(overflow="fold")
        # Every value above is already a Text. Directory data never reaches
        # from_markup, so a DN carrying brackets cannot be parsed as markup.
        for _label, _value in _fields:
            _grid.add_row(Text(_label, style="dim"), _value)
        return Group(
            Text(row["name"], style="bold"), Text(""), _grid
        )

    @staticmethod
    def _finding_block(finding: dict) -> list:
        """One finding as rich renderables, indented so wrapping stays legible."""
        _style = _SEV_STYLE.get(finding["severity"], "")
        return [
            Text.from_markup(
                f"[{_style}]{finding['severity']}[/{_style}] "
                f"[bold]{finding['code']}[/bold]"
            ),
            Padding(Text(finding["attribute"], style="dim"), (0, 0, 0, 2)),
            Padding(Text(finding["detail"]), (0, 0, 0, 2)),
            Text(""),
        ]

    def _dn_list_renderable(self, heading: str, dns: list):
        """A list of DNs with each one's class resolved from the snapshot."""
        _by_dn = {_r["dn"].lower(): _r for _r in self.state.snap.rows}
        _parts = [
            Text.assemble(
                (heading, "bold"), (f"  ({len(dns)})", "dim")
            ),
            Text(""),
        ]
        if not dns:
            _parts.append(Padding(Text("none", style="dim"), (0, 0, 0, 2)))
            return _parts
        _styles = {
            OBJECT_CLASS_GROUP: "bright_green",
            OBJECT_CLASS_USER: "magenta",
        }
        for _dn in dns:
            _text = _as_text(value=_dn)
            _row = _by_dn.get(_text.lower())
            _class = (_row or {}).get("object_class") or "not in scope"
            _label = Text()
            _label.append(f"{_class:11} ", style=_styles.get(_class, "dim"))
            _label.append(
                (_row or {}).get("name") or _text.split(",", 1)[0]
            )
            _parts.append(Padding(_label, (0, 0, 0, 2)))
            _parts.append(
                Padding(Text(_text, style="dim"), (0, 0, 0, 4))
            )
        return _parts

    def _detail_findings_renderable(self, row: Optional[dict]):
        """The right detail column, per class."""
        if row is None:
            return Text("")

        if row.get("object_class") == OBJECT_CLASS_GROUP:
            _parts = self._dn_list_renderable(heading="MEMBERS", dns=row.get("members") or [])
            if row.get("member_of"):
                _parts.append(Text(""))
                _parts.extend(
                    self._dn_list_renderable(heading="MEMBER OF", dns=row["member_of"])
                )
            return Group(*_parts)

        if row.get("object_class") == OBJECT_CLASS_USER:
            return Group(
                *self._dn_list_renderable(heading="MEMBER OF", dns=row.get("member_of") or [])
            )

        _findings = self.state.object_findings(row=row)
        if not _findings:
            _parts = [
                Text.from_markup("[green]FINDINGS[/green]"),
                Padding(Text("none -- this object looks correct"), (0, 0, 0, 2)),
                Text(""),
            ]
        else:
            _parts = [
                Text.from_markup(f"[bold]FINDINGS ({len(_findings)})[/bold]"),
                Text(""),
            ]
            for _f in _findings:
                _parts.extend(self._finding_block(finding=_f))
        _parts.append(Text.from_markup("[dim]spn[/dim]"))
        for _spn in row["service_principal_names"] or ["-"]:
            _parts.append(Padding(Text(_spn), (0, 0, 0, 2)))
        if row.get("member_of"):
            _parts.append(Text(""))
            _parts.extend(self._dn_list_renderable(heading="MEMBER OF", dns=row["member_of"]))
        return Group(*_parts)

    def _sync_tree_to_selection(self) -> None:
        """Move the tree cursor to the container the selected object lives in."""
        _row = self.state.selected_object()
        if _row is None or "," not in _row["dn"]:
            return
        _parent = _row["dn"].split(",", 1)[1].lower()
        _tree = self.query_one("#tree-pane", Tree)
        _target = None
        _stack = [_tree.root]
        while _stack:
            _node = _stack.pop()
            if _as_text(value=_node.data or "").lower() == _parent:
                _target = _node
                break
            _stack.extend(_node.children)
        if _target is None:
            return
        # Expand upwards so the node is on screen, then move the cursor to it.
        _walk = _target.parent
        while _walk is not None:
            _walk.expand()
            _walk = _walk.parent
        self._syncing_tree = True
        try:
            _tree.move_cursor(_target)
            _tree.scroll_to_node(_target)
        finally:
            self._syncing_tree = False

    def _fill_detail(self) -> None:
        _row = self.state.selected_object()
        self.query_one("#detail-body", Static).update(self._detail_renderable(row=_row))
        self.query_one("#detail-findings", Static).update(
            self._detail_findings_renderable(row=_row)
        )
        self.query_one("#detail-pane").border_title = self._detail_title(row=_row)

    def _detail_title(self, row: Optional[dict]) -> str:
        """The detail pane's title. Same source as its body, so they agree."""
        if row is None:
            return "OBJECT"
        _label = "ALL ATTRIBUTES" if self.state.show_all_attrs else "OBJECT"
        return f"{_label}  {_plain(value=row['dn'])}"

    def _fill_findings_detail(self) -> None:
        _body = self.query_one("#findings-body", Static)
        _pane = self.query_one("#findings-detail")
        if not self.state.findings:
            _pane.border_title = "DETAIL"
            _body.update(
                Text.from_markup(
                    "[green]No findings -- every EDH object looks correct.[/green]"
                )
            )
            return
        _f = self.state.findings[
            min(self.state.finding_index, len(self.state.findings) - 1)
        ]
        _style = _SEV_STYLE.get(_f["severity"], "")
        _pane.border_title = f"DETAIL  {_plain(value=_f['dn'])}"
        _body.update(
            Group(
                Text.from_markup(
                    f"[{_style}]{_f['severity']}[/{_style}]  "
                    f"[bold]{_f['code']}[/bold]"
                ),
                Text(""),
                Text.assemble(("object    ", "dim"), _f["name"]),
                Text.assemble(("attribute ", "dim"), _f["attribute"]),
                Text(""),
                Text.from_markup("[dim]what it means[/dim]"),
                Padding(Text(_f["detail"]), (0, 0, 0, 2)),
                Text(""),
                Text.from_markup("[dim]enter jumps to this object[/dim]"),
            )
        )

    def _fill_status(self) -> None:
        _c = self.state.counts()
        _flags = []
        if self.state.orphans_only:
            _flags.append("orphans")
        if self.state.problems_only:
            _flags.append("problems")
        if self.state.filter_text:
            _here = len(self.state.objects)
            _everywhere = sum(
                1
                for _r in self.state.snap.rows
                if matches_filter(
                    row=_r, needle=self.state.filter_text
                ).message
            )
            _match = f"/{_plain(value=self.state.filter_text)}  {_here}"
            if _everywhere != _here:
                _match += f" of {_everywhere}"
            _match += " match" if _everywhere == 1 else " matches"
            _flags.append(_match)
        if not self.mouse_enabled:
            _flags.append("mouse off, drag to select")
        _text = (
            f"[bold]{_c['computers']}[/bold] computers  "
            f"[bold]{_c['users']}[/bold] users  "
            f"[bold]{_c['groups']}[/bold] groups  "
            f"[bold red]{_c['crit']}[/bold red] crit  "
            f"[yellow]{_c['warn']}[/yellow] warn  "
            f"[bold red]{_c['missing']}[/bold red] unjoined  "
            f"[dim]sort={self.state.sort}[/dim]"
        )
        if _flags:
            # Parentheses, not square brackets: a flag of "/i" after "[cyan]["
            # spells "[/i]", which the markup parser rejects.
            _text += f"  [cyan]({' '.join(_flags)})[/cyan]"
        if self.state.message:
            _text += f"   [italic]{_plain(value=self.state.message)}[/italic]"
        self.query_one("#status", Static).update(_text)

    # -- events -----------------------------------------------------------
    def on_data_table_row_highlighted(self, event) -> None:
        _id = event.data_table.id
        if _id == "objects-pane":
            self.state.object_index = event.cursor_row
            self._fill_detail()
            self._sync_tree_to_selection()
        elif _id == "findings-table":
            self.state.finding_index = event.cursor_row
            self._fill_findings_detail()
        elif _id == "instances-table":
            self.state.instance_index = event.cursor_row
        self._fill_status()

    def on_tree_node_selected(self, event) -> None:
        if self._syncing_tree:
            # Moved to follow the selection, not clicked: re-scoping here
            # would discard the search that found it.
            return
        _dn = event.node.data
        if not _dn:
            return
        if not self.state.select_container(dn=_dn):
            return
        self._fill_objects()
        self._fill_detail()
        self._fill_status()

    # -- actions ----------------------------------------------------------
    def action_view(self, name: str) -> None:
        self.query_one("#views", TabbedContent).active = name
        self.state.view = {
            "objects": VIEW_OBJECTS,
            "findings": VIEW_FINDINGS,
            "instances": VIEW_INSTANCES,
        }[name]
        # Focus follows the view so the arrow keys drive the visible table.
        self.query_one(self._active_table_id(view=name), DataTable).focus()
        self._fill_status()

    @staticmethod
    def _active_table_id(view: str) -> str:
        return {
            "objects": "#objects-pane",
            "findings": "#findings-table",
            "instances": "#instances-table",
        }[view]

    def action_toggle(self, key: str) -> None:
        self.state.on_key(key=key)
        self._fill_objects()
        self._fill_detail()
        self._fill_status()

    def action_reload(self) -> None:
        self.state.on_key(key="r")
        self.refresh_all()

    def action_up(self) -> None:
        """Parent OU, widening the scope and re-reading past what was opened."""
        self.state.on_key(key="u")
        self.refresh_all()

    # -- search ------------------------------------------------------------
    def action_search(self) -> None:
        _input = self.query_one("#search", Input)
        _input.display = True
        _input.value = self.state.filter_text
        self.state.filter_active = True
        _input.focus()
        self._fill_status()

    def on_input_changed(self, event) -> None:
        if event.input.id != "search":
            return
        # Live, as typed.
        self.state.filter_text = event.value
        self.state._recompute()
        self._fill_objects()
        self._fill_findings()
        self._fill_detail()
        self._fill_status()

    def on_input_submitted(self, event) -> None:
        if event.input.id != "search":
            return
        self._close_search(clear=False)

    def _close_search(self, clear: bool) -> None:
        _input = self.query_one("#search", Input)
        if clear:
            _input.value = ""
            self.state.filter_text = ""
            self.state._recompute()
            self._fill_objects()
            self._fill_findings()
            self._fill_detail()
        _input.display = False
        self.state.filter_active = False
        self.query_one(
            self._active_table_id(view=self.query_one("#views", TabbedContent).active),
            DataTable,
        ).focus()
        self._fill_status()

    # -- mouse capture -----------------------------------------------------
    #
    # _enable/_disable_mouse_support early-return when the driver was built
    # with mouse=False, so run_app always builds it with mouse=True and the
    # starting state is set here. They are private to textual's concrete
    # driver and absent from HeadlessDriver, hence the capability check.
    def _set_mouse_capture(self, enabled: bool) -> bool:
        _driver = self._driver
        _method = f"_{'enable' if enabled else 'disable'}_mouse_support"
        if _driver is None or not hasattr(_driver, _method):
            return False
        getattr(_driver, _method)()
        self.mouse_enabled = enabled
        return True

    def action_toggle_mouse(self) -> None:
        _want = not self.mouse_enabled
        if not self._set_mouse_capture(enabled=_want):
            self.state.message = (
                "this terminal driver cannot toggle mouse capture; restart "
                "with --no-mouse to select text"
            )
            self._fill_status()
            return
        self.state.message = (
            "mouse capture ON: click to navigate, but the terminal cannot "
            "select -- press m again to copy"
            if _want
            else "mouse capture OFF: drag to select and copy; press m to click again"
        )
        self._fill_status()

    def _all_attrs_renderable(self, row: dict):
        """Every attribute the directory returned, verbatim."""
        _attrs = row.get("all_attributes") or {}
        if not _attrs:
            return Text.from_markup(
                "[yellow]no attributes read yet[/yellow]\n\n"
                "press [bold]A[/bold] again to re-read this object"
            )
        _grid = Table.grid(padding=(0, 1))
        _grid.add_column(width=26, no_wrap=True)
        _grid.add_column(overflow="fold")
        for _key in sorted(_attrs):
            _values = _attrs[_key] or ["-"]
            _grid.add_row(
                Text(_key, style="dim"), Text(_as_text(value=_values[0]))
            )
            for _extra in _values[1:]:
                _grid.add_row(Text(""), Text(_as_text(value=_extra)))
        return Group(
            Text.assemble(
                (row["name"], "bold"),
                ("  all attributes (", "dim"),
                (_as_text(value=len(_attrs)), "dim"),
                (")", "dim"),
            ),
            Text(""),
            _grid,
        )

    def action_all_attrs(self) -> None:
        self.state.toggle_all_attrs()
        self._fill_detail()
        self._fill_status()

    def action_goto_related(self) -> None:
        """Jump to a group this object belongs to, or a member of this group."""
        _row = self.state.selected_object()
        if _row is None:
            self.state.message = "no object selected to follow"
            self._fill_status()
            return
        _related = self.state.related_dns(row=_row)
        if not _related:
            self.state.message = "this object has no group membership to follow"
            self._fill_status()
            return
        self.push_screen(RelatedScreen(related=_related), self._goto_result)

    def _goto_result(self, dn: Optional[str]) -> None:
        if not dn:
            return
        if self.state.goto_dn(dn=dn):
            self.query_one("#views", TabbedContent).active = "objects"
            self.refresh_all()
            _table = self.query_one("#objects-pane", DataTable)
            _table.move_cursor(row=self.state.object_index)
            _table.focus()
            self.state.message = f"jumped to {self.state.selected_object()['name']}"
        else:
            # Not a silent no-op: a group in another OU, or in another domain
            # of the forest, is not in this snapshot. --ou widens the scope.
            self.state.message = (
                f"{dn} is outside the loaded scope -- reopen with --ou higher "
                f"up to include it"
            )
        self._fill_status()

    def action_clear_search(self) -> None:
        """Escape drops the search only; `a` clears every filter."""
        if not self.state.filter_text:
            self.state.message = "no search to clear"
            self._fill_status()
            return
        _was = self.state.filter_text
        self.query_one("#search", Input).value = ""
        self.state.filter_text = ""
        self.state._recompute()
        self._fill_objects()
        self._fill_findings()
        self._fill_detail()
        self.state.message = f"cleared the search for '{_was}'"
        self._fill_status()

    def action_export(self) -> None:
        self.state.on_key(key="e")
        self._fill_status()

    # -- getting text out ------------------------------------------------
    #
    # A DataTable cannot be selected with the mouse: ALLOW_SELECT is False and
    # forcing it True yields an empty selection. Only the Static panes are
    # drag-selectable. copy_to_clipboard emits OSC 52, which xterm.js (SSM in
    # the console) does not implement without @xterm/addon-clipboard, so c is
    # best-effort and C writes a file.
    def _selected_record(self) -> Optional[dict]:
        _active = self.query_one("#views", TabbedContent).active
        if _active == "instances":
            _missing = self.state.snap.missing
            if not _missing:
                return None
            return _missing[min(self.state.instance_index, len(_missing) - 1)]
        return self.state.selected_object()

    def action_copy_dn(self) -> None:
        _row = self._selected_record()
        if _row is None:
            self.state.message = "nothing selected to copy"
            self._fill_status()
            return
        # An unjoined instance has no DN; its identifier is the instance id.
        _value = _row.get("dn") or _row.get("instance_id") or ""
        if not _value:
            self.state.message = "this row carries no DN or instance id"
            self._fill_status()
            return
        self.copy_to_clipboard(_value)
        self.state.message = f"copied: {_value}"
        self._fill_status()

    def action_copy_record(self) -> None:
        _row = self._selected_record()
        if _row is None:
            self.state.message = "nothing selected to copy"
            self._fill_status()
            return
        _json = SocaCastEngine(data=_row).serialize_json(indent=2)
        if not _json.success:
            self.state.message = f"could not serialize the record: {_json.message}"
            self._fill_status()
            return
        _text = _json.message
        # write_export creates the file at 0600 inside a 0700 directory with
        # an unguessable name. A fixed /tmp path here would be a
        # symlink-following, world-readable write performed as root.
        _name = _row.get("name") or _row.get("instance_id") or "object"
        _written = write_export(payload=_row, label=_name)
        if not _written.success:
            self.state.message = f"could not write the record: {_written.message}"
            self._fill_status()
            return
        self.copy_to_clipboard(_text)
        self.state.message = (
            f"wrote {_name} to {_written.message} (0600); clipboard attempted"
        )
        self._fill_status()

    def action_delete(self) -> None:
        self.state.on_key(key="x")
        if self.state.pending_delete is not None:
            self.state.message = (
                f"DELETE {self.state.pending_delete['name']}? press y to confirm, "
                f"any other key to cancel"
            )
        self._fill_status()

    def action_request_quit(self) -> None:
        def _decide(confirmed: Optional[bool]) -> None:
            if confirmed:
                self.exit()
            else:
                self.state.message = "still here"
                self._fill_status()

        self.push_screen(ConfirmQuitScreen(), _decide)

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_cursor_down(self) -> None:
        self._active_table_move(delta=1)

    def action_cursor_up(self) -> None:
        self._active_table_move(delta=-1)

    def _active_table_move(self, delta: int) -> None:
        _active = self.query_one("#views", TabbedContent).active
        _table = self.query_one(self._active_table_id(view=_active), DataTable)
        _table.move_cursor(row=max(0, _table.cursor_row + delta))

    async def on_key(self, event) -> None:
        # Handled here rather than as a binding because the Input holds focus.
        if self.state.filter_active and event.key == "escape":
            event.stop()
            self._close_search(clear=True)
            return
        # The confirmation needs the raw key before the bindings get it.
        if self.state.pending_delete is not None:
            self.state.on_key(key=event.key if event.key in ("y", "Y") else "n")
            event.stop()
            self._fill_objects()
            self._fill_findings()
            self._fill_detail()
            self._fill_status()


def _help_keys_markup() -> str:
    """The key half of the help overlay, generated from KEYMAP."""
    _lines = [
        "[bold yellow]PREVIEW[/bold yellow]",
        "  this command is new -- views, columns, and output may",
        "  change between releases, so do not script on them",
        "  [dim]read-only: nothing here writes to the directory[/dim]",
    ]
    _section = None
    for _spec in keys_for(surface=SURFACE_APP).message:
        if _spec.section != _section:
            _section = _spec.section
            _lines += ["", f"[bold]{_section}[/bold]"]
        _lines.append(
            f"  [cyan]{_spec.display}[/cyan]  {key_label(spec=_spec).message}"
        )
        for _note in _spec.notes:
            _lines.append(f"     [dim]{_note}[/dim]")
    return "\n".join(_lines) + "\n"


_HELP_KEYS_MARKUP = _help_keys_markup()

_HELP_COLUMNS_MARKUP = """[bold]COLUMNS[/bold]
  [cyan]CLASS[/cyan]    [blue]computer[/blue]  a machine account
           [magenta]user[/magenta]      a person or service account
           [bright_green]group[/bright_green]     a security or POSIX group
  [cyan]ORIGIN[/cyan]   EDH      the name matches EDH-<10 hex>
           [yellow]other[/yellow]    created by something else
           -        not applicable to a user or group
  [cyan]STATE[/cyan]    reads per class:
           [green]running[/green]    the computer's EC2 instance
           [bold red]ORPHAN[/bold red]     EDH-named, no instance claims it
           [green]enabled[/green]    the user's ACCOUNTDISABLE bit
           N members  how many the group holds
  [cyan]PWD[/cyan]      days since the password was last set
  [bold]OU TREE[/bold]  a node's number counts OBJECTS in its
           subtree, of any class. The OBJECTS pane
           title breaks the selected container down
           by class.
  [bold red]![/bold red]        at least one critical finding

[bold]SEVERITY[/bold]
  [bold red]CRIT[/bold red]  proven broken: cannot authenticate
  [yellow]WARN[/yellow]  correct today, likely wrong tomorrow
  [cyan]INFO[/cyan]  worth knowing, not a defect on its own

[bold]WHAT IS NOT JUDGED[/bold]
  every finding is about a machine account; users
  and groups are listed, never flagged

[bold]DELETING[/bold]
  disabled in this build -- nothing here writes
  to the directory

[dim]any key closes this[/dim]
"""


def export_frames(
    state: BrowserState, keys: list, width: int, height: int
) -> SocaResponse:
    """Drive the app headlessly and return the composited screens as text."""
    import asyncio

    from rich.console import Console

    async def _run() -> str:
        import io

        _out = []
        _app = AdBrowserApp(state=state)

        def _capture() -> str:
            # Into a StringIO, not the real stdout: a Console bound to the
            # terminal leaks each frame's escape sequences ahead of the text.
            _console = Console(
                record=True, width=width, file=io.StringIO(), force_terminal=True
            )
            _console.print(_app.screen._compositor)
            return _console.export_text(styles=False)

        def _selection() -> str:
            # The export strips styles, and the row cursor IS a style, so the
            # selected row is named in characters instead.
            _obj = _app.state.selected_object()
            _flags = []
            if _app.state.orphans_only:
                _flags.append("orphans-only")
            if _app.state.problems_only:
                _flags.append("problems-only")
            return (
                f"[state] view={_app.state.view} "
                f"focus={_app.focused.id if _app.focused else None} "
                f"selected={_obj['name'] if _obj else None} "
                f"ou={_app.state.selected_container()} "
                f"sort={_app.state.sort} "
                f"filters={','.join(_flags) or 'none'}"
            )

        async with _app.run_test(size=(width, height)) as _pilot:
            await _pilot.pause()
            _out.append(f"--- frame 0: opening screen ({width}x{height}) ---")
            _out.append(_capture())
            _out.append(_selection())
            for _i, _key in enumerate(keys, start=1):
                await _pilot.press(_key)
                await _pilot.pause()
                _out.append(f"--- frame {_i}: after {_key} ({width}x{height}) ---")
                _out.append(_capture())
                _out.append(_selection())
        return "\n".join(_out)

    return SocaResponse(success=True, message=asyncio.run(_run()))


def run_app(state: BrowserState, mouse: bool = True) -> SocaResponse:
    """Start the app. Returns once the operator quits."""
    _app = AdBrowserApp(state=state)
    _app.mouse_enabled = mouse
    _app.run(mouse=True)
    return SocaResponse(success=True, message="the browser session ended")
