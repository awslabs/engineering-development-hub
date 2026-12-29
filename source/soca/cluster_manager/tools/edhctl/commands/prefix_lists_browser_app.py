# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Textual surface of the prefix list browser.

Holds no policy: every key routes into BrowserState. Layout and screens follow
ad_browser_app.
"""

from __future__ import annotations

from typing import Optional

from rich.markup import escape
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Input,
    Static,
    TabbedContent,
    TabPane,
    Tabs,
)

from commands import prefix_lists as pl
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators
from commands.prefix_lists_browser import (
    CAPACITY_TABLE_COLUMNS,
    ENTRY_TABLE_COLUMNS,
    FIELD_LEGEND,
    NAV_TABLE_ORDER,
    NEEDS_ANY_SOURCE,
    NEEDS_EMPTY,
    PANE_DETAIL,
    PANE_ENTRIES,
    PANE_LISTS,
    PANE_TITLES,
    REFERENCE_TABLE_COLUMNS,
    STAGE_ADD,
    STAGE_DELETE,
    STAGE_DESCRIBE,
    SURFACE_APP,
    _as_text,
    _reason_of,
    _cell,
    _entry_budget,
    _list_cells,
    detail_fields,
    keys_for,
    list_columns,
    widest_label,
)
from commands.prefix_lists_browser_options import (
    VIEW_CAPACITY,
    VIEW_LISTS,
    VIEW_REFS,
)

# What the prompt at the bottom is collecting. Search only; writes use
# EditScreen.
MODE_NONE = ""
MODE_SEARCH = "search"

_PROMPTS = {MODE_SEARCH: "search a list name, a CIDR or a description ..."}

_TAB_OF_VIEW = {VIEW_LISTS: "lists", VIEW_REFS: "refs", VIEW_CAPACITY: "capacity"}
_VIEW_OF_TAB = {_tab: _view for _view, _tab in _TAB_OF_VIEW.items()}

_TABLE_OF_VIEW = {
    VIEW_LISTS: "#lists-table",
    VIEW_REFS: "#refs-table",
    VIEW_CAPACITY: "#capacity-table",
}

_ACTION_OF = {
    "view('lists')": "view_lists",
    "view('refs')": "view_refs",
    "view('capacity')": "view_capacity",
    "switch_pane": "switch_pane",
    "move(-1)": "up",
    "move(1)": "down",
    "search": "search",
    "clear_search": "clear_search",
    "add": "add",
    "delete": "delete",
    "edit_description": "describe",
    "unstage": "unstage",
    "commit": "commit",
    "adopt": "adopt",
    "toggle_mouse": "toggle_mouse",
    "reload": "reload",
    "help": "help",
    "quit": "leave",
}

# Textual consumes tab before an app binding sees it.
_PRIORITY_KEYS = ("tab",)


def _plain(value) -> str:
    """Escape a value so the markup parser treats it as text."""
    if value is None:
        return ""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return escape(_cast.get("message")) if _cast.get("success") else ""


def _help_markup() -> str:
    _lines = []
    _section = None
    for _spec in keys_for(surface=SURFACE_APP).message:
        if _spec.section != _section:
            _section = _spec.section
            _lines.append(f"\n[bold]{_section}[/bold]")
        _lines.append(f"  [cyan]{_spec.display:>5}[/cyan]  {_spec.label}")
    return "\n".join(_lines).strip("\n")


def _legend_markup() -> str:
    """What each field in the detail pane and the entries table means."""
    _width = widest_label(fields=list(FIELD_LEGEND)).message
    _lines = ["[bold]FIELDS[/bold]"]
    for _label, _meaning in FIELD_LEGEND:
        _lines.append(f"  [cyan]{_label.rjust(_width)}[/cyan]  {_meaning}")
    return "\n".join(_lines)


class ConfirmScreen(ModalScreen[bool]):
    """A stop before something that writes or leaves.

    Accepting keys are a parameter: a subclass must not override on_key, which
    Textual dispatches along the whole MRO.
    """

    def __init__(self, title: str, body: str, accept=("y", "enter")):
        super().__init__()
        self._title = title
        self._body = body
        self._accept = tuple(accept)

    def compose(self) -> ComposeResult:
        yield Static(
            f"{self._body}\n\n"
            "  "
            + " or ".join(f"[cyan]{_k}[/cyan]" for _k in self._accept)
            + "  yes\n"
            "  [cyan]n[/cyan] or [cyan]escape[/cyan] or any other key  no",
            id="confirm-box",
        )

    def on_mount(self) -> None:
        self.query_one("#confirm-box").border_title = self._title

    def on_key(self, event) -> None:
        event.stop()
        self.dismiss(event.key in self._accept)


class ConfirmQuitScreen(ConfirmScreen):
    """The stop between q and exiting. ctrl+c stays unconditional."""

    def __init__(self, staged: int = 0):
        _note = (
            f"\n\n[yellow]{staged} staged, not sent. Lost on exit.[/yellow]"
            if staged
            else ""
        )
        super().__init__(
            title="CONFIRM",
            body=f"[bold]Quit the browser?[/bold]{_note}",
            accept=("y", "q", "enter"),
        )


class EditScreen(ModalScreen[Optional[dict]]):
    """A box for one value, with its validation shown inside the box.

    A rejected value keeps the box open.
    """

    def __init__(self, title: str, context: str, fields: list):
        super().__init__()
        self._title = title
        self._box_context = context
        # Not _context: MessagePump._context is a method.
        # [(key, label, initial, validator) ...]; validator returns a reason.
        self._fields = fields
        self._index = 0
        self._values = {_key: _initial for _key, _, _initial, _ in fields}

    def compose(self) -> ComposeResult:
        with Vertical(id="edit-box"):
            yield Static(self._box_context, id="edit-context")
            yield Static("", id="edit-label")
            yield Input(id="edit-input")
            yield Static("", id="edit-error")
            yield Static(
                "[dim]enter accepts, escape cancels[/dim]", id="edit-hint"
            )

    def on_mount(self) -> None:
        self.query_one("#edit-box").border_title = self._title
        self._show_field()

    def _show_field(self) -> None:
        _key, _label, _initial, _ = self._fields[self._index]
        self.query_one("#edit-label", Static).update(f"[bold]{_label}[/bold]")
        _input = self.query_one("#edit-input", Input)
        _input.value = self._values.get(_key) or ""
        _input.focus()
        self.query_one("#edit-error", Static).update("")

    def _fail(self, reason: str) -> None:
        self.query_one("#edit-error", Static).update(
            f"[bold red]{escape(reason)}[/bold red]"
        )

    def on_input_submitted(self, event) -> None:
        event.stop()
        _key, _, _, _validate = self._fields[self._index]
        _value = event.value.strip()
        _reason = _validate(value=_value) if _validate else ""
        if _reason:
            self._fail(reason=_reason)
            return
        self._values[_key] = _value
        if Validators.is_list_length_greater_than(
            value=self._fields, number=self._index + 1
        ):
            self._index += 1
            self._show_field()
            return
        self.dismiss(dict(self._values))

    def on_key(self, event) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)


class HelpScreen(ModalScreen):
    """The keymap and the field legend, over the whole terminal."""

    def compose(self) -> ComposeResult:
        with Horizontal(id="help-box"):
            yield Static(_help_markup(), id="help-keys")
            yield Static(_legend_markup(), id="help-legend")

    def on_mount(self) -> None:
        self.query_one("#help-box").border_title = "HELP"

    def on_key(self, event) -> None:
        event.stop()
        self.dismiss()

    def on_mouse_down(self, event) -> None:
        event.stop()


class PrefixListsApp(App):
    """The full-screen prefix list browser."""

    TITLE = "edhctl prefix-lists"
    ENABLE_COMMAND_PALETTE = False

    CSS = """
    #views { height: 1fr; }
    TabPane { padding: 0; }

    #lists-table, #entries-table, #detail-pane, #refs-table,
    #capacity-table, #capacity-note {
        border: round $panel;
        border-title-color: $text-muted;
        border-title-align: left;
    }
    #lists-table:focus, #entries-table:focus, #refs-table:focus,
    #capacity-table:focus {
        border: round $accent;
        border-title-color: $accent;
        border-title-style: bold;
    }
    /* :focus as well as :focus-within -- this pane IS the scrollable, so
       focus lands on it rather than on a child, and focus-within alone left
       it unhighlighted when clicked into. */
    #detail-pane:focus, #detail-pane:focus-within {
        border: round $accent;
        border-title-color: $accent;
        border-title-style: bold;
    }

    #lists-table { width: auto; min-width: 30; height: 1fr; margin-right: 1; }
    #centre { width: 1fr; }
    #entries-table { height: 1fr; min-height: 5; }
    #status.busy { background: $warning; color: $text; text-style: bold; }
    #detail-pane {
        height: auto;
        max-height: 50%;
        padding: 0 1;
        scrollbar-gutter: stable;
    }
    #refs-table, #capacity-table { height: 1fr; }
    #capacity-note { height: auto; padding: 0 1; color: $text-muted; }

    DataTable { height: 1fr; }
    /* $primary, not $accent: the focused border already owns $accent. */
    DataTable > .datatable--cursor {
        background: $primary;
        color: $text;
        text-style: bold;
    }

    #status { height: 1; padding: 0 1; background: $panel; color: $text; }
    #prompt { display: none; border: none; height: 1; padding: 0 1; }
    #prompt.asking { display: block; }
    #prompt:focus { border: none; }
    """

    BINDINGS = [
        Binding(
            _spec.key,
            _ACTION_OF[_spec.action],
            _spec.footer,
            show=bool(_spec.footer),
            key_display=_spec.display,
            priority=_spec.key in _PRIORITY_KEYS,
        )
        for _spec in keys_for(surface=SURFACE_APP).message
        if _spec.action in _ACTION_OF
    ]

    # A value worth coloring, and nothing else.
    _FIELD_STYLE = {
        "editable": {"yes": "green", "no": "yellow"},
        "origin": {
            "cluster": "green",
            "subsystem": "yellow",
            "external": "yellow",
        },
    }

    _PANE_OF_WIDGET = {
        "lists-table": PANE_LISTS,
        "entries-table": PANE_ENTRIES,
        "detail-pane": PANE_DETAIL,
    }

    def __init__(self, state, mouse: bool = True):
        super().__init__()
        # Not _state: App keeps its own attributes under short names.
        self.browser = state
        self.sub_title = state.cluster_id
        self.mouse_enabled = mouse
        self._mode = MODE_NONE
        self._switching_tab = False
        self._filling = False
        self._busy = False
        self._pane_before_work = PANE_LISTS

    # -- layout --------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with TabbedContent(id="views"):
            with TabPane("Lists", id="lists"):
                # Left nav, upper centre, lower centre: the AD browser's shape.
                with Horizontal():
                    yield DataTable(id="lists-table", cursor_type="row")
                    with Vertical(id="centre"):
                        yield VerticalScroll(
                            Static(id="detail-body"), id="detail-pane"
                        )
                        yield DataTable(id="entries-table", cursor_type="row")
            with TabPane("References", id="refs"):
                yield DataTable(id="refs-table", cursor_type="row")
            with TabPane("Capacity", id="capacity"):
                with Vertical():
                    yield Static(id="capacity-note")
                    yield DataTable(id="capacity-table", cursor_type="row")
        yield Static(id="status")
        yield Input(placeholder="", id="prompt")
        yield Footer()

    def on_mount(self) -> None:
        for _id, _columns in (
            ("#lists-table", list_columns(order=NAV_TABLE_ORDER).message),
            ("#entries-table", list(ENTRY_TABLE_COLUMNS)),
            ("#refs-table", list(REFERENCE_TABLE_COLUMNS)),
            ("#capacity-table", list(CAPACITY_TABLE_COLUMNS)),
        ):
            _table = self.query_one(_id, DataTable)
            for _column in _columns:
                # width=None auto-sizes; a fixed width truncated the headers.
                _table.add_column(
                    _column.header or " ", width=None, key=_column.key
                )
        # TabbedContent leaves its tab bar unnamed, and a tab stop needs a name.
        self.query_one("#views").query_one(Tabs).id = "view-tabs"
        for _pane_id, _pane in (
            ("#lists-table", PANE_LISTS),
            ("#entries-table", PANE_ENTRIES),
            ("#detail-pane", PANE_DETAIL),
        ):
            self.query_one(_pane_id).border_title = PANE_TITLES[_pane]
        self.query_one("#refs-table", DataTable).border_title = (
            "EVERY RULE POINTING AT A PREFIX LIST"
        )
        self.query_one("#capacity-table", DataTable).border_title = (
            "WHAT THOSE REFERENCES COST EACH SECURITY GROUP"
        )
        self.query_one("#capacity-note").border_title = "WHAT THIS VIEW SHOWS"
        self.query_one("#capacity-note", Static).update(
            "A reference charges the list's whole MaxEntries to one side of a "
            "group's quota, once per reference. Ingress and egress are "
            "separate quotas."
        )
        self._show_view(view=self.browser.view)
        self.refresh_all()
        # The table's cursor starts at 0 and would write that back over --select.
        self._sync_list_cursor()
        self._focus_active_table()
        # The driver is always built with mouse support so m can re-enable it.
        if not self.mouse_enabled:
            self._set_mouse_capture(enabled=False)

    def _sync_list_cursor(self) -> None:
        _table = self.query_one("#lists-table", DataTable)
        _row = min(self.browser.list_index, max(0, _table.row_count - 1))
        if _table.row_count and _table.cursor_row != _row:
            _table.move_cursor(row=_row, animate=False)

    # -- population ----------------------------------------------------------

    _STAGE_STYLE = {
        STAGE_ADD: "bold green",
        STAGE_DELETE: "bold red",
        STAGE_DESCRIBE: "bold yellow",
    }

    def _renderable(self, cells: dict, column) -> object:
        """One table cell. A flag is colored, as it is in the AD browser."""
        _text = _cell(cells=cells, column=column).message
        if column.key == "flag" and _text.strip():
            return Text(
                _text, style="bold red" if _text.strip() == "!" else "dim"
            )
        if column.key == "staged" and _text.strip():
            return Text(
                _text, style=self._STAGE_STYLE.get(_text.strip(), "bold")
            )
        return _plain(value=_text)

    def _fill(self, table_id: str, columns, rows: list) -> None:
        """Rebuild one table.

        _filling suppresses the RowHighlighted that clear() and add_row()
        emit; without it the handler re-enters this method.
        """
        _table = self.query_one(table_id, DataTable)
        _cursor = _table.cursor_row
        self._filling = True
        try:
            _table.clear()
            for _row in rows:
                _table.add_row(
                    *[
                        self._renderable(cells=_row, column=_c)
                        for _c in columns
                    ]
                )
            if _table.row_count and _cursor:
                _table.move_cursor(
                    row=min(_cursor, _table.row_count - 1), animate=False
                )
        finally:
            self._filling = False

    def _fill_lists(self) -> None:
        self._fill(
            table_id="#lists-table",
            columns=list_columns(order=NAV_TABLE_ORDER).message,
            rows=[
                _list_cells(row=_r).message
                for _r in self.browser.visible_lists()
            ],
        )

    def _fill_entries(self) -> None:
        _selected = self.browser.selected_list()
        self._fill(
            table_id="#entries-table",
            columns=list(ENTRY_TABLE_COLUMNS),
            rows=(
                self.browser.visible_entries()
                if _selected is not None and _selected.get("entries_readable")
                else []
            ),
        )

    def _fill_detail(self) -> None:
        self.query_one("#detail-body", Static).update(self._labelled_detail())

    def _fill_refs(self) -> None:
        self._fill(
            table_id="#refs-table",
            columns=list(REFERENCE_TABLE_COLUMNS),
            rows=self.browser.reference_rows(),
        )

    def _fill_capacity(self) -> None:
        self._fill(
            table_id="#capacity-table",
            columns=list(CAPACITY_TABLE_COLUMNS),
            rows=[
                {
                    "group": _r["group"],
                    "ingress": f"{_r['ingress']} of {_r['quota']}",
                    "egress": f"{_r['egress']} of {_r['quota']}",
                    "worst": "over" if _r["worst"] > _r["quota"] else "ok",
                }
                for _r in self.browser.capacity_rows()
            ],
        )

    def refresh_all(self) -> None:
        """Every pane. For a load or a reload, never for a keystroke."""
        self._fill_lists()
        self._fill_detail()
        self._fill_entries()
        self._fill_refs()
        self._fill_capacity()
        self._fill_status()

    def _labelled_detail(self) -> str:
        """The detail pane: one labelled field per line, from one source."""
        _fields = detail_fields(state=self.browser).message
        if not Validators.is_list_not_empty(value=_fields):
            return "[dim]no prefix list selected[/dim]"
        _width = widest_label(fields=_fields).message
        _lines = []
        for _label, _value in _fields:
            _text = _plain(value=_as_text(value=_value).message)
            _as_key = SocaCastEngine(data=_value).cast_as(expected_type=str)
            _style = (
                self._FIELD_STYLE.get(_label, {}).get(_as_key.get("message"))
                if _as_key.get("success")
                else None
            )
            if _style:
                _text = f"[{_style}]{_text}[/{_style}]"
            elif _label in ("overlaps", "refused", "why"):
                _text = f"[yellow]{_text}[/yellow]"
            _lines.append(f"[dim]{_label.rjust(_width)}[/dim]  {_text}")
        return "\n".join(_lines)

    def _fill_status(self) -> None:
        _state = self.browser
        _c = _state.counts()
        _text = (
            f"[bold]{_c['lists']}[/bold] lists  "
            f"[green]{_c['editable']}[/green] editable  "
            f"[dim]{_c['subsystem']} subsystem[/dim]  "
            f"[dim]{_c['external']} external[/dim]"
        )
        if _c["unreadable"]:
            _text += f"  [yellow]{_c['unreadable']} unreadable[/yellow]"
        if _c["overlapping"]:
            _text += f"  [yellow]{_c['overlapping']} overlapping[/yellow]"
        if _c["staged"]:
            _text += (
                f"  [bold yellow]{_c['staged']} staged, c sends"
                "[/bold yellow]"
            )
        # c sends this list only, so others are counted apart.
        _elsewhere = _c["staged_total"] - _c["staged"]
        if _elsewhere:
            _text += f"  [yellow]{_elsewhere} staged elsewhere[/yellow]"
        if not self.mouse_enabled:
            _text += "  [dim]mouse off, drag to select[/dim]"
        if _state.filter_text:
            _text += (
                f"  /{_plain(value=_state.filter_text)}  "
                f"{len(_state.visible_lists())} of {_c['lists']} match"
            )
        if _state.message:
            _text += f"  [dim]{_plain(value=_state.message)}[/dim]"
        self.query_one("#status", Static).update(_text)

    def _active_table_id(self) -> str:
        _state = self.browser
        if _state.view != VIEW_LISTS:
            return _TABLE_OF_VIEW[_state.view]
        return {
            PANE_LISTS: "#lists-table",
            PANE_ENTRIES: "#entries-table",
            PANE_DETAIL: "#detail-pane",
        }[_state.pane]

    def _focus_active_table(self) -> None:
        """Move focus deliberately. Never on a render, or every key refocuses."""
        if self._mode != MODE_NONE:
            return
        self.query_one(self._active_table_id()).focus()

    # -- blocking work -------------------------------------------------------

    def _set_busy(self, label: str) -> None:
        _status = self.query_one("#status", Static)
        _status.add_class("busy")
        _status.update(f"working: {_plain(value=label)} ...")

    def _in_background(self, label: str, work) -> None:
        """Run one blocking write off the event loop, with a visible state.

        A write is a ModifyManagedPrefixList, a settle poll of up to a minute,
        then a re-read.
        """
        if self._busy:
            self._refuse(reason="A change is already running.")
            return
        self._busy = True
        self._pane_before_work = self.browser.pane
        self._set_busy(label=label)

        def _run() -> None:
            # _work_finished clears _busy, so it must run even when work()
            # raises; otherwise every later write is refused.
            try:
                _message = work()
            except Exception as _error:  # noqa: BLE001
                _message = f"failed: {_error}"
            self.call_from_thread(self._work_finished, _message)

        self.run_worker(_run, thread=True, exclusive=True, group="write")

    def _work_finished(self, message: str) -> None:
        self._busy = False
        self.query_one("#status", Static).remove_class("busy")
        self.browser.message = message
        # The write reloaded the lists, so every pane is stale.
        self.refresh_all()
        # The pane the operator was working in keeps the cursor across a write.
        self.browser.pane = self._pane_before_work
        self._focus_active_table()

    # An override is offered at stage time, not here.

    # -- views ---------------------------------------------------------------

    def _show_view(self, view: str) -> None:
        self._switching_tab = True
        try:
            self.query_one("#views", TabbedContent).active = _TAB_OF_VIEW[view]
        finally:
            self._switching_tab = False

    def _set_view(self, view: str) -> None:
        self.browser.view = view
        self._show_view(view=view)
        self._focus_active_table()
        self._fill_status()

    def on_tabbed_content_tab_activated(self, event) -> None:
        if self._switching_tab:
            return
        _view = _VIEW_OF_TAB.get(getattr(event.pane, "id", ""))
        if _view and _view != self.browser.view:
            self.browser.view = _view
            self._focus_active_table()
            self._fill_status()

    def action_view_lists(self) -> None:
        self._set_view(view=VIEW_LISTS)

    def action_view_refs(self) -> None:
        self._set_view(view=VIEW_REFS)

    def action_view_capacity(self) -> None:
        self._set_view(view=VIEW_CAPACITY)

    # -- the search prompt ---------------------------------------------------

    def _ask(self, mode: str) -> None:
        self._mode = mode
        _prompt = self.query_one("#prompt", Input)
        _prompt.placeholder = _PROMPTS.get(mode, "")
        _prompt.value = ""
        _prompt.add_class("asking")
        _prompt.focus()

    def _close_prompt(self) -> None:
        self._mode = MODE_NONE
        _prompt = self.query_one("#prompt", Input)
        _prompt.value = ""
        _prompt.remove_class("asking")
        # Hiding a focused widget hands focus to the left nav; claim it back.
        self._focus_active_table()

    def on_input_changed(self, event) -> None:
        if self._mode != MODE_SEARCH or event.input.id != "prompt":
            return
        self.browser.filter_text = event.value
        self.browser._recompute()
        # Per typed character, so only the panes the search narrows.
        self._fill_lists()
        self._fill_detail()
        self._fill_entries()
        self._fill_status()

    def on_input_submitted(self, event) -> None:
        """Only the search prompt lands here; a write uses EditScreen."""
        if event.input.id != "prompt":
            return
        event.stop()
        self._close_prompt()
        self._fill_status()

    async def on_key(self, event) -> None:
        # Handled here rather than as a binding because the Input holds focus.
        if self._mode != MODE_NONE and event.key == "escape":
            event.stop()
            self._close_prompt()
            self.browser.filter_text = ""
            self.browser._recompute()
            self._fill_lists()
            self._fill_detail()
            self._fill_entries()
            self._fill_status()
            self._focus_active_table()

    # -- editing -------------------------------------------------------------

    def _refuse(self, reason: str) -> None:
        """A refusal changes the message and nothing else."""
        self.browser.message = reason
        self._fill_status()

    # Staging touches nothing remote; commit is the only call that writes.

    def _after_stage(self, message: str) -> None:
        self.browser.message = message
        self._fill_entries()
        self._fill_detail()
        self._fill_status()

    def _stage_add(self, cidr: str, description: str,
                   allow_any_source: bool = False) -> None:
        _message = self.browser.stage_add(
            cidr=cidr,
            description=description,
            allow_any_source=allow_any_source,
        )
        self._after_stage(message=_message)
        if not allow_any_source and NEEDS_ANY_SOURCE in _message:
            self._confirm_any_source(cidr=cidr, description=description)

    def _stage_delete(self, allow_empty: bool = False) -> None:
        _message = self.browser.stage_delete(allow_empty=allow_empty)
        self._after_stage(message=_message)
        if not allow_empty and NEEDS_EMPTY in _message:
            self._confirm_empty()

    def _confirm_any_source(self, cidr: str, description: str) -> None:
        def _answered(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._stage_add(
                    cidr=cidr,
                    description=description,
                    allow_any_source=True,
                )

        self.push_screen(
            ConfirmScreen(
                title="ADMITS THE WHOLE INTERNET",
                body=f"[bold]{_plain(value=cidr)}[/bold] admits any address, "
                "on every rule that references this list.\n\n"
                "[dim]stages only; c sends[/dim]",
            ),
            _answered,
        )

    def _confirm_empty(self) -> None:
        def _answered(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._stage_delete(allow_empty=True)

        self.push_screen(
            ConfirmScreen(
                title="LEAVES THE LIST EMPTY",
                body="This batch leaves [bold]no entries[/bold]. An empty "
                "list admits nobody.\n\n[dim]stages only; c sends[/dim]",
            ),
            _answered,
        )

    def _cidr_validator(self):
        """Reject a CIDR the way the write path would, before it is sent."""
        _row = self.browser.selected_list()
        _family = (_row or {}).get("address_family")
        _existing = {
            _entry.get("cidr") for _entry in self.browser.visible_entries()
        }

        def _validate(value: str) -> str:
            if not value:
                return "Give a CIDR, with an explicit mask."
            _response = pl.parse_cidr(value=value)
            if not _response.success:
                return _reason_of(response=_response).message
            _cidr = _response.message.get("cidr")
            _parsed = _response.message.get("address_family")
            if _parsed != _family:
                return f"{_cidr} is {_parsed} and this list is {_family}."
            if _cidr in _existing:
                return f"{_cidr} is already on this list."
            return ""

        return _validate

    def action_add(self) -> None:
        _refusal = self.browser.edit_refusal()
        if _refusal:
            self._refuse(reason=_refusal)
            return
        _row = self.browser.selected_list()

        def _answered(result) -> None:
            if not result:
                return
            self._stage_add(
                cidr=result["cidr"], description=result.get("description", "")
            )

        self.push_screen(
            EditScreen(
                title="STAGE AN ENTRY TO ADD",
                context=f"to [bold]{_plain(value=_row.get('short_name'))}"
                f"[/bold]   {_entry_budget(row=_row).message}",
                fields=[
                    ("cidr", "CIDR", "", self._cidr_validator()),
                    (
                        "description",
                        "Description, or empty for the default",
                        "",
                        None,
                    ),
                ],
            ),
            _answered,
        )

    def action_describe(self) -> None:
        _refusal = self.browser.edit_refusal()
        if _refusal:
            self._refuse(reason=_refusal)
            return
        _entry = self.browser.selected_entry()
        if _entry is None:
            self._refuse(reason="No entry is selected.")
            return
        _supernet = _entry.get("overlaps")
        _context = f"[bold]{_plain(value=_entry.get('cidr'))}[/bold]" + (
            f"   [yellow]overlaps {_plain(value=_supernet)}[/yellow]"
            if _supernet
            else ""
        )

        def _answered(result) -> None:
            if not result:
                return
            self._after_stage(
                message=self.browser.stage_describe(
                    description=result["description"]
                )
            )

        self.push_screen(
            EditScreen(
                title="STAGE A NEW DESCRIPTION",
                context=_context,
                fields=[
                    (
                        "description",
                        "Description",
                        _entry.get("description") or "",
                        None,
                    )
                ],
            ),
            _answered,
        )

    def action_delete(self) -> None:
        """Stage the selected entry for deletion. u unstages, c sends."""
        self._stage_delete()

    def action_unstage(self) -> None:
        self._after_stage(message=self.browser.unstage())

    def action_commit(self) -> None:
        """Send every staged change on this list as one EC2 call."""
        _staged = self.browser.staged_summary()
        if not _staged:
            self._refuse(reason="Nothing is staged.")
            return
        _row = self.browser.selected_list()

        def _answered(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._in_background(
                    label="sending the batch",
                    work=self.browser.commit,
                )

        self.push_screen(
            ConfirmScreen(
                title="SEND THE BATCH",
                body=f"One call to [bold]"
                f"{_plain(value=_row.get('short_name'))}[/bold]:\n\n"
                + "\n".join(self._staged_lines(staged=_staged))
                + "\n\n[dim]one call: deletes and adds together[/dim]",
            ),
            _answered,
        )

    _STAGE_VERB = {
        STAGE_ADD: ("add     ", "green"),
        STAGE_DELETE: ("delete  ", "red"),
        STAGE_DESCRIBE: ("describe", "yellow"),
    }

    def _staged_lines(self, staged: list) -> list:
        _lines = []
        for _change in staged:
            _verb, _color = self._STAGE_VERB[_change["action"]]
            _note = _change.get("description") or ""
            _lines.append(
                f"  [{_color}]{_verb}[/{_color}] "
                f"[bold]{_plain(value=_change['cidr'])}[/bold]"
                + (f"   [dim]{_plain(value=_note)}[/dim]" if _note else "")
            )
        return _lines

    def action_adopt(self) -> None:
        self._refuse(reason="Not available here. Use: edhctl prefix-lists adopt")

    # -- mouse capture -------------------------------------------------------
    #
    # The driver is always built with mouse=True; the app tracks what the
    # operator asked for separately.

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
            self._refuse(
                reason="This terminal cannot toggle mouse capture. Restart "
                "with --no-mouse to select text."
            )
            return
        self.browser.message = (
            "mouse ON: click and scroll; no text selection"
            if _want
            else "mouse OFF: drag to select text; m to turn it back on"
        )
        self._fill_status()

    # -- movement and the rest ----------------------------------------------

    def action_switch_pane(self) -> None:
        if self.browser.view != VIEW_LISTS:
            return
        self.browser.switch_pane()
        self._focus_active_table()
        self._fill_status()

    def _active_table_move(self, delta: int) -> None:
        """Move the active pane. RowHighlighted syncs the state from the widget.

        The detail pane is a VerticalScroll, so it scrolls instead.
        """
        _widget = self.query_one(self._active_table_id())
        # Asked by capability, not by class: the detail pane has no cursor to
        # move, so it scrolls instead.
        if getattr(_widget, "move_cursor", None) is None:
            _widget.scroll_relative(y=delta, animate=False)
            return
        if not _widget.row_count:
            return
        _widget.move_cursor(
            row=max(0, min(_widget.row_count - 1, _widget.cursor_row + delta)),
            animate=False,
        )

    def action_up(self) -> None:
        self._active_table_move(delta=-1)

    def action_down(self) -> None:
        self._active_table_move(delta=1)

    def action_search(self) -> None:
        self._ask(mode=MODE_SEARCH)

    def action_clear_search(self) -> None:
        self.browser.filter_text = ""
        self.browser._recompute()
        self._fill_lists()
        self._fill_detail()
        self._fill_entries()
        self._fill_status()

    def action_reload(self) -> None:
        self._in_background(label="re-reading the lists", work=self.browser.reload)

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_leave(self) -> None:
        def _answered(confirmed: Optional[bool]) -> None:
            if confirmed:
                self.exit(None)

        self.push_screen(
            ConfirmQuitScreen(staged=self.browser.staged_count()), _answered
        )

    def on_data_table_row_highlighted(self, event) -> None:
        """Sync state from the widget, then refill only what depends on it.

        Never refill the table this came from: it re-enters here.
        """
        if self._filling:
            return
        _state = self.browser
        _id = event.data_table.id
        if _id == "lists-table":
            _state.list_index = event.cursor_row
            _state.entry_index = 0
            self._fill_detail()
            self._fill_entries()
        elif _id == "entries-table":
            _state.entry_index = event.cursor_row
        self._fill_status()

    def on_data_table_row_selected(self, event) -> None:
        """Enter or a click on an entry opens its editor."""
        if event.data_table.id != "entries-table":
            return
        self.browser.pane = PANE_ENTRIES
        self.browser.entry_index = event.cursor_row
        self.action_describe()

    def on_descendant_focus(self, event) -> None:
        """Whatever took focus is the active pane, clicked or tabbed to.

        Focus, not RowHighlighted: a cursor move fires that too.
        """
        _pane = self._PANE_OF_WIDGET.get(getattr(event.widget, "id", "") or "")
        if _pane is None or self.browser.pane == _pane:
            return
        self.browser.pane = _pane
        self._fill_status()



def run_app(state, mouse: bool = True) -> SocaResponse:
    """Build the driver with mouse support always, so m can re-enable it.

    run(mouse=False) makes _enable_mouse_support a no-op.
    """
    _app = PrefixListsApp(state=state, mouse=mouse)
    _app.run(mouse=True)
    return SocaResponse(success=True, message=state.cluster_id)


def export_frames(state, keys: list, width: int = 120, height: int = 36,
                  last_frame_only: bool = False) -> SocaResponse:
    """Composited screens, for a report or a terminal with no TTY."""
    import asyncio
    import io

    from rich.console import Console

    def _snapshot(app, width: int) -> str:
        _console = Console(
            record=True, width=width, file=io.StringIO(), force_terminal=True
        )
        _console.print(app.screen._compositor)
        return _console.export_text(styles=False)

    async def _run() -> str:
        _app = PrefixListsApp(state=state)
        _out = []
        async with _app.run_test(size=(width, height)) as _pilot:
            await _pilot.pause()
            _out.append(("start", _snapshot(app=_app, width=width)))
            for _pressed in keys:
                await _pilot.press(_pressed)
                await _pilot.pause()
                _out.append((_pressed, _snapshot(app=_app, width=width)))
        _frames = list(enumerate(_out))
        if last_frame_only:
            _frames = _frames[-1:]
        return "\n".join(
            f"--- frame {_i}: {_label} ({width}x{height}) ---\n{_text}"
            for _i, (_label, _text) in _frames
        )

    return SocaResponse(success=True, message=asyncio.run(_run()))
