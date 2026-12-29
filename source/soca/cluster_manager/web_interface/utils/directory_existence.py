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

import logging
from collections import defaultdict
from typing import Dict, List, Set

from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.http_client import SocaHttpClient
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Each name is sent as its own repeated query parameter, so the batch size is
# bounded by URL length rather than by the endpoint's 200-name filter cap.
EXISTS_BATCH_SIZE = 50


def existing_identities(
    endpoint: str, names: List[str], headers: Dict[str, str]
) -> SocaResponse:
    """The subset of names that exist, via GET <endpoint>?exists=.

    Returns the CALLER's spelling of each name that matched, stripped, not the
    directory's. AD matches sAMAccountName and cn case-insensitively, so a
    request for "John.Doe" comes back as "john.doe"; echoing that would make a
    caller's exact membership test reject a name the directory accepted.

    Callers must compare against the STRIPPED name, which is what this returns.

    Returns success=False with the endpoint's own message if any batch fails,
    so a caller never mistakes a failed lookup for "none of these exist".
    """
    _wanted = sorted({_n.strip() for _n in names or [] if _n and _n.strip()})
    if not _wanted:
        return SocaResponse(success=True, message=set())

    # A list per key, not one spelling: a caller may supply "John.Doe" and
    # "JOHN.DOE", which share a casefold key. Keeping only one would drop the
    # other from the result and fail that caller's membership check.
    _as_asked: Dict[str, List[str]] = defaultdict(list)
    for _n in _wanted:
        _as_asked[_n.casefold()].append(_n)

    _found: Set[str] = set()
    for _start in range(0, len(_wanted), EXISTS_BATCH_SIZE):
        _batch = _wanted[_start : _start + EXISTS_BATCH_SIZE]
        # A repeated parameter, not a joined string: a group cn may contain a
        # comma, and a comma-joined value would split it into two tokens that
        # match nothing, reporting a real group as nonexistent.
        _reply = SocaHttpClient(endpoint=endpoint, headers=headers).get(
            params={"exists": _batch}
        )
        if not _reply.get("success"):
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"{endpoint} could not verify {len(_batch)} name(s): {_reply.get('message')}"
            )
        _message = _reply.get("message")
        if not Validators.is_list(value=_message):
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"{endpoint} returned {type(_message).__name__}, expected a list"
            )
        for _returned in _message:
            _cast = SocaCastEngine(data=_returned).cast_as(expected_type=str)
            if not _cast.success:
                logger.warning("%s returned a non-string entry, ignored", endpoint)
                continue
            _originals = _as_asked.get(_cast.message.casefold())
            if not _originals:
                logger.warning(
                    "%s returned %r, which was not asked for", endpoint, _cast.message
                )
                continue
            _found.update(_originals)

    return SocaResponse(success=True, message=_found)
