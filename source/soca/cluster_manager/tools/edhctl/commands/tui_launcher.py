# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
The launcher screen behind a bare `edhctl tui`.
"""

from __future__ import annotations

from rich.markup import escape
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import Footer, Header, OptionList, Static
from textual.widgets.option_list import Option

from utils.response import SocaResponse


class LauncherApp(App):
    """Pick a full-screen tool. Returns the chosen name, or None on quit."""

    TITLE = "edhctl"
    ENABLE_COMMAND_PALETTE = False

    CSS = """
    Screen { align: center middle; }
    #launcher-box {
        width: 86;
        height: auto;
        border: round $accent;
        border-title-align: left;
        background: $surface;
        padding: 1 2;
    }
    #launcher-list { height: auto; max-height: 16; background: $surface; }
    #launcher-hint { padding: 1 0 0 0; color: $text-muted; }
    """

    BINDINGS = [
        Binding("q", "quit_launcher", "Quit"),
        Binding("escape", "quit_launcher", "Quit", show=False),
    ]

    def __init__(self, registry):
        super().__init__()
        # Not _registry: textual's App keeps its mounted DOMNodes there, and
        # overwriting it makes shutdown walk this list instead.
        self._tuis = registry

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with Vertical(id="launcher-box"):
            yield OptionList(
                *[
                    Option(
                        f"{escape(_t.name)}"
                        + (f"  ({escape(_t.status)})" if _t.status else "")
                        + f"\n  {escape(_t.summary)}",
                        id=_t.name,
                    )
                    for _t in self._tuis
                ],
                id="launcher-list",
            )
            yield Static(
                "enter opens the tool, q quits", id="launcher-hint"
            )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#launcher-box").border_title = "FULL-SCREEN TOOLS"
        self.query_one("#launcher-list", OptionList).focus()

    def on_option_list_option_selected(self, event) -> None:
        self.exit(event.option.id)

    def action_quit_launcher(self) -> None:
        self.exit("")


def run_launcher(registry) -> SocaResponse:
    """Run the picker. An empty message means the operator quit."""
    return SocaResponse(
        success=True, message=LauncherApp(registry=registry).run() or ""
    )


def launcher_frames(registry, width: int = 100, height: int = 24) -> str:
    """The composited launcher screen, for a report or a test."""
    import asyncio
    import io

    from rich.console import Console

    async def _run() -> str:
        _app = LauncherApp(registry=registry)
        async with _app.run_test(size=(width, height)) as _pilot:
            await _pilot.pause()
            _console = Console(
                record=True, width=width, file=io.StringIO(), force_terminal=True
            )
            _console.print(_app.screen._compositor)
            return _console.export_text(styles=False)

    return asyncio.run(_run())
