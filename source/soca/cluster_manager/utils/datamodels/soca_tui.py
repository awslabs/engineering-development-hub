# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Pydantic datamodels for the edhctl full-screen browsers.

The keymap, the table columns and the AWS calls a browser needs are declared
once here, so a screen and its ASCII export read the same shape.
"""

from typing import Callable, Tuple

from pydantic import BaseModel, ConfigDict


class SocaTuiKeySpec(BaseModel):
    """One key binding: what it shows, what it runs and where it appears."""

    model_config = ConfigDict(frozen=True)

    key: str
    display: str
    action: str
    label: str
    section: str
    surfaces: Tuple[str, ...]
    footer: str = ""


class SocaTuiColumnSpec(BaseModel):
    """One table column. width 0 takes the remaining room."""

    model_config = ConfigDict(frozen=True)

    key: str
    header: str
    width: int
    fallback: str = "-"


class SocaTuiBackend(BaseModel):
    """The AWS calls a browser makes, injected so tests run without EC2."""

    model_config = ConfigDict(frozen=True)

    load: Callable
    read_entries: Callable
    write: Callable
    settle: Callable
