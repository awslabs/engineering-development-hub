# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Scheduled task: reconcile stored API credentials with the directory.

Daily, reads every user holding a credential back from the directory and
suspends the tokens and legacy keys of a user who is missing or disabled,
lifting the suspension once that user resolves and is enabled again.

Suspension, not revocation: a temporarily disabled account may hold a key its
owner cannot retrieve again. A lookup that does not complete leaves the user
untouched, so a directory outage cannot suspend the whole cluster.
"""

import logging

from utils.account_state import (
    ACCOUNT_ACTIVE,
    ACCOUNT_DISABLED,
    ACCOUNT_MISSING,
    resolve_account_state,
)
from utils.response import SocaResponse
from utils.token_service import (
    lift_user_credential_suspension,
    suspend_user_credentials,
    users_holding_credentials,
)

logger = logging.getLogger("soca_logger")


def reconcile_directory_credentials(app) -> SocaResponse:
    """
    Suspend or restore stored credentials to match the directory. Runs daily.
    """
    with app.app_context():
        _users = users_holding_credentials().get("message") or []
        if not _users:
            logger.debug("reconcile_directory_credentials: no credentials stored")
            return SocaResponse(
                success=True,
                message={"checked": 0, "suspended": 0, "restored": 0, "unresolved": 0},
            )

        _suspended = 0
        _restored = 0
        _unknown = 0

        for _user in _users:
            _state = resolve_account_state(user=_user)
            if _state.get("success") is not True:
                _unknown += 1
                logger.warning(
                    "Leaving the credentials of %s alone: %s",
                    _user,
                    _state.get("message"),
                )
                continue

            _verdict = _state.get("message")
            if _verdict in (ACCOUNT_DISABLED, ACCOUNT_MISSING):
                _result = suspend_user_credentials(user=_user)
                if _result.get("success") is not True:
                    logger.error(
                        "Could not suspend the credentials of %s: %s",
                        _user,
                        _result.get("message"),
                    )
                    continue
                _counts = _result.get("message") or {}
                if _counts.get("tokens") or _counts.get("api_keys"):
                    _suspended += 1
                    logger.info(
                        "Suspended %s token(s) and %s key(s) for %s (%s)",
                        _counts.get("tokens"),
                        _counts.get("api_keys"),
                        _user,
                        _verdict,
                    )
            elif _verdict == ACCOUNT_ACTIVE:
                _result = lift_user_credential_suspension(user=_user)
                if _result.get("success") is not True:
                    logger.error(
                        "Could not restore the credentials of %s: %s",
                        _user,
                        _result.get("message"),
                    )
                    continue
                _counts = _result.get("message") or {}
                if _counts.get("tokens") or _counts.get("api_keys"):
                    _restored += 1
                    logger.info(
                        "Restored %s token(s) and %s key(s) for %s",
                        _counts.get("tokens"),
                        _counts.get("api_keys"),
                        _user,
                    )
            else:
                _unknown += 1

        logger.info(
            "reconcile_directory_credentials: %s checked, %s suspended, "
            "%s restored, %s unresolved",
            len(_users),
            _suspended,
            _restored,
            _unknown,
        )
        return SocaResponse(
            success=True,
            message={
                "checked": len(_users),
                "suspended": _suspended,
                "restored": _restored,
                "unresolved": _unknown,
            },
        )
