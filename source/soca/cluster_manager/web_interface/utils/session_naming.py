######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################

"""
Clean a user-supplied virtual desktop title for storage and display.

A title is a DESCRIPTION, never an identifier. The CloudFormation stack name
is cluster + owner + UUID (``utils.stack_naming``), and every machine-facing
label -- EC2 and CloudFormation tag values, ``/dcv/SessionName`` -- uses the
first 8 characters of the session UUID. So there is no charset to protect
here, and titles are kept as typed: emoji, CJK, Hebrew, Arabic, accents.
``virtual_desktop_sessions.session_name`` is the only authority for a title.

Three things are removed, and none of them is a charset restriction:

    Control characters, which break a log line, a tag value and an SSM
    parameter alike.

    The bidi embedding, override and isolate controls (U+202A..U+202E,
    U+2066..U+2069), which reorder text that would otherwise render in logical
    order -- that is how a title is made to read as something other than what
    it contains. RTL scripts need none of them; the bidirectional algorithm
    handles Hebrew and Arabic from the letters alone.

    Zero-width space and BOM, which are invisible padding.

Three deliberate choices that look like oversights:

    ZWJ and ZWNJ are KEPT. ZWJ composes emoji sequences; ZWNJ is a spelling
    requirement in Persian and Indic scripts.

    NFC, not NFKC. NFKC folds a fullwidth digit to ASCII and halfwidth
    katakana to fullwidth, silently rewriting what a CJK user typed.

    U+3000 IDEOGRAPHIC SPACE is KEPT as itself. It is what a Japanese IME
    emits for the space bar, so folding it to an ASCII space narrows a gap the
    author chose. Every other space-like character does fold, because a
    no-break or figure space is usually an accident of pasting and two titles
    that differ only by one are indistinguishable on screen.
"""

import logging
import re
import unicodedata
from typing import Optional

from utils.cast import SocaCastEngine
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Well inside the VARCHAR(255) column; the limit is for the UI, not storage.
DISPLAY_NAME_MAX_CHARS = 64

# Cc controls, Cf invisible formatting (the bidi controls and ZWSP live here),
# Cs lone surrogates (raise on encode), Co/Cn private use and unassigned,
# Zl/Zp line and paragraph separators.
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

# Cf, but kept: see the module docstring.
_KEEP_FORMAT_CHARS = frozenset({"\u200c", "\u200d"})  # ZWNJ, ZWJ

# Cc, but becomes a space rather than being dropped: a pasted line break
# should separate two words, not weld them together.
_CONTROL_WHITESPACE = frozenset("\t\n\v\f\r")

# The one space-like character kept verbatim. See the module docstring.
_IDEOGRAPHIC_SPACE = "\u3000"

# Flag emoji are a pair of these, so a truncation between them renders as a
# letter in a box. Do NOT extend this to combining marks: a prefix cut always
# keeps the base, so a trailing mark is a complete cluster and stripping it
# throws away an accent the author typed.
_REGIONAL_INDICATOR_FIRST = 0x1F1E6
_REGIONAL_INDICATOR_LAST = 0x1F1FF

# ASCII spaces only. A \s+ pattern would match U+3000 too and collapse it to
# the ASCII space the loop above deliberately avoided producing.
_ASCII_SPACE_RUN = re.compile(r" {2,}")


def _is_regional_indicator(char: str) -> bool:
    return _REGIONAL_INDICATOR_FIRST <= ord(char) <= _REGIONAL_INDICATOR_LAST


def _strip_dangling_joiners(value: str) -> str:
    """Remove a joiner or a half-flag left stranded by a prefix truncation."""
    while value.endswith("\u200d"):
        value = value[:-1]

    _trailing_indicators = 0
    for _char in reversed(value):
        if not _is_regional_indicator(char=_char):
            break
        _trailing_indicators += 1
    if _trailing_indicators % 2 == 1:
        value = value[:-1]

    return value


def sanitize_display_name(
    raw: Optional[str], max_chars: int = DISPLAY_NAME_MAX_CHARS
) -> str:
    """Return the title to store and show, or "" when nothing usable survives.

    Permissive about script and symbol, strict about the invisible: see the
    module docstring for which formatting characters are dropped and why.
    Callers decide what an empty result means -- create rejects it, rename
    rejects it.
    """
    if raw is None:
        return ""

    # NFC so that two spellings of the same accented character compare and
    # sort as one, and so the stored length is the composed length.
    # Converted through SocaCastEngine rather than a bare str(), per the house
    # type-casting guideline. raw is not None by here, and cast_as(str) accepts
    # every other value a form field can carry, so the failure branch is not
    # reachable in practice -- it returns "" rather than guessing, which is the
    # same thing this function returns for a title with nothing usable in it.
    _cast = SocaCastEngine(data=raw).cast_as(expected_type=str)
    if _cast.get("success") is not True:
        return ""

    _value = unicodedata.normalize("NFC", _cast.get("message"))

    _kept = []
    for _char in _value:
        if _char in _KEEP_FORMAT_CHARS:
            _kept.append(_char)
            continue
        if _char in _CONTROL_WHITESPACE:
            _kept.append(" ")
            continue
        _category = unicodedata.category(_char)
        if _category in _DROP_CATEGORIES:
            continue
        if _category == "Zs":
            _kept.append(_char if _char == _IDEOGRAPHIC_SPACE else " ")
            continue
        _kept.append(_char)

    # strip() removes U+3000 at the edges as well, which is what we want: a
    # fullwidth space is meaningful between words and is padding around them.
    _value = _ASCII_SPACE_RUN.sub(" ", "".join(_kept)).strip()

    if Validators.is_string_length_greater_than(value=_value, number=max_chars):
        _value = _strip_dangling_joiners(value=_value[:max_chars]).rstrip()

    return _value
