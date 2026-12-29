# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The click options `edhctl tui prefix-lists` takes, for the tui registry.

Kept apart from the browser module: tui.py reads a row's options at import
time, so this one imports click and nothing else.
"""

from __future__ import annotations

import click

VIEW_LISTS = "lists"
VIEW_REFS = "refs"
VIEW_CAPACITY = "capacity"
VIEWS = (VIEW_LISTS, VIEW_REFS, VIEW_CAPACITY)

BROWSER_OPTIONS = (
    click.option(
        "--select",
        "select",
        default=None,
        help="Open with this list selected. Takes a PrefixListName, that name "
        "without the cluster prefix, or a pl- id.",
    ),
    click.option(
        "--search",
        "search",
        default=None,
        help="Open with the search already narrowed to this, "
        "case-insensitively.",
    ),
    click.option(
        "--view",
        "view",
        type=click.Choice(VIEWS),
        default=VIEW_LISTS,
        help="Which view to open on.",
    ),
)
