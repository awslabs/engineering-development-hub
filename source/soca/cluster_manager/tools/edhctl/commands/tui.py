# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""`edhctl tui` -- the full-screen entry point, and the registry behind it."""

from __future__ import annotations

import sys
from collections import namedtuple

import click

from commands.common import print_output

# options and resolve are both callables, so a tool's module loads only when
# it is the one being opened.
TuiSpec = namedtuple(
    "TuiSpec", "name summary status resolve options", defaults=(None,)
)


def _ad_browse():
    from commands.ad_browser import open_browser

    return open_browser


def _ad_options():
    from commands.ad_browser import BROWSER_OPTIONS

    return BROWSER_OPTIONS


def _prefix_lists_browse():
    from commands.prefix_lists_browser import open_prefix_lists

    return open_prefix_lists


def _prefix_lists_options():
    from commands.prefix_lists_browser_options import BROWSER_OPTIONS

    return BROWSER_OPTIONS


# Every full-screen tool edhctl offers. A new one is a row here plus its own
# module; nothing else in this file changes.
REGISTRY = (
    TuiSpec(
        name="ad",
        summary="Browse AD users, computers, groups, and the OUs that hold them.",
        status="preview",
        resolve=_ad_browse,
        options=_ad_options,
    ),
    TuiSpec(
        name="prefix-lists",
        summary="Browse and edit the managed prefix lists this cluster owns.",
        status="preview",
        resolve=_prefix_lists_browse,
        options=_prefix_lists_options,
    ),
)


def registry_rows() -> list:
    return [
        {"name": _t.name, "status": _t.status, "summary": _t.summary}
        for _t in REGISTRY
    ]


def _spec(name: str):
    for _t in REGISTRY:
        if _t.name == name:
            return _t
    return None


def _registry_table() -> str:
    _width = max(len(_t.name) for _t in REGISTRY)
    _lines = ["", "edhctl full-screen tools", ""]
    for _t in REGISTRY:
        _status = f"[{_t.status}]" if _t.status else ""
        _lines.append(f"  {_t.name.ljust(_width)}  {_status:<10} {_t.summary}")
    _lines += ["", "  edhctl tui <name>   open one directly", ""]
    return "\n".join(_lines)


# Shared by every tool; a tool's own options come from its registry row.
_SURFACE_OPTIONS = (
    click.option(
        "--mouse/--no-mouse",
        "mouse",
        default=None,
        help="Mouse capture, on by default. Capture stops the terminal "
        "selecting text; the m key toggles it.",
    ),
    # Capture options, for rendering screens without a terminal. The no-TTY
    # refusal names --frames, so hiding them leaves no dead end.
    click.option(
        "--ascii",
        "force_ascii",
        is_flag=True,
        default=False,
        hidden=True,
        help="Render the plain-ASCII fallback instead of the Textual app.",
    ),
    click.option(
        "--frames",
        default=None,
        hidden=True,
        help="Print composited screens headlessly instead of starting the "
        "app. 'start' for the opening screen, or the keys to press, e.g. "
        "'2,down,enter'. Required where there is no TTY.",
    ),
    click.option(
        "--width", type=int, default=120, hidden=True,
        help="Frame width for --frames.",
    ),
    click.option(
        "--height", type=int, default=36, hidden=True,
        help="Frame height for --frames.",
    ),
    click.option(
        "--last-frame-only",
        is_flag=True,
        default=False,
        hidden=True,
        help="With --frames, print only the final screen.",
    ),
)


def _tool_command(spec: TuiSpec):
    """A subcommand that opens one registered tool."""

    @click.pass_context
    def _open(ctx, **options):
        spec.resolve()(
            logger=ctx.obj.get("logger") if ctx.obj else None, **options
        )

    _open.__doc__ = spec.summary
    _own = tuple(spec.options()) if spec.options else ()
    for _option in reversed(_own + _SURFACE_OPTIONS):
        _open = _option(_open)
    return click.command(
        name=spec.name,
        short_help=f"[{spec.status.upper()}] {spec.summary}"
        if spec.status
        else spec.summary,
    )(_open)


@click.group(
    name="tui",
    short_help="Open a full-screen edhctl tool.",
    invoke_without_command=True,
)
@click.option(
    "--list",
    "list_only",
    is_flag=True,
    default=False,
    help="Print the registered tools and exit.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def tui(ctx, list_only, output):
    """
    Open a full-screen edhctl tool, or pick one from the launcher.

    Each tool is a subcommand: `edhctl tui ad`. With no subcommand the
    launcher asks which one to open.
    """
    if ctx.invoked_subcommand is not None:
        return

    if list_only or output != "text":
        print_output(
            message=_registry_table()
            if output == "text"
            else {"tools": registry_rows()},
            output=output,
        )
        return

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print_output(
            message="No TTY: the launcher needs an interactive terminal, which "
            "an SSM run-command session does not provide. `edhctl tui --list` "
            "prints the tools, and each tool takes --frames to render "
            "non-interactively.",
            error=True,
        )

    _chosen = _launch_picker()
    if _chosen is None:
        print_output(message=_registry_table())
        return
    if _chosen:
        ctx.invoke(tui.get_command(ctx, _chosen))


def _launch_picker():
    """Ask which tool to open. None means the launcher could not run."""
    try:
        from commands.tui_launcher import run_launcher
    except ImportError:
        return None
    _picked = run_launcher(registry=REGISTRY)
    if not _picked.success:
        return None
    return _picked.message


for _spec_row in REGISTRY:
    tui.add_command(_tool_command(spec=_spec_row))
