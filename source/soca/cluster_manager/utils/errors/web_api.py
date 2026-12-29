# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from typing import Optional
import inspect
from utils.error import SocaError


def HTTP_ERROR(
    endpoint: str,
    method: Optional[str] = str,
    helper: Optional[str] = None,
    status_code: Optional[int] = 500,
):
    if method is None:
        method = ""
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message=f"HTTP {method} request error for {endpoint}: ",
        helper=helper,
        status_code=status_code,
    )


def CLIENT_MISSING_PARAMETER(
    parameter: str,
    helper: Optional[str] = None,
    status_code: Optional[int] = 400,
):
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message=f"{parameter} parameter is missing in the request.",
        helper=helper,
        status_code=status_code,
    )


def CLIENT_INVALID_PARAMETER(
    parameter: str,
    reason: Optional[str] = None,
    helper: Optional[str] = None,
    status_code: Optional[int] = 400,
):
    """The parameter WAS supplied; its value is not acceptable.

    Separate from CLIENT_MISSING_PARAMETER, whose message says the parameter is
    absent. Overloading that one with a sentence produces text like "session_name
    must contain at least one visible character parameter is missing in the
    request", which describes neither the problem nor the fix.
    """
    _message = f"{parameter} parameter is invalid."
    if reason:
        _message = f"{parameter} parameter is invalid: {reason}"
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message=_message,
        helper=helper,
        status_code=status_code,
    )


def CLIENT_MISSING_HEADER(
    header: str,
    helper: Optional[str] = None,
    status_code: Optional[int] = 400,
):
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message=f"HTTP header {header} is missing.",
        helper=helper,
        status_code=status_code,
    )


def API_KEY_ERROR(
    helper: Optional[str] = None,
    status_code: Optional[int] = 500,
):
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message=f"Error managing API Key for user: ",
        helper=helper,
        status_code=status_code,
    )


def CROSS_SITE_REQUEST(
    helper: Optional[str] = None,
    status_code: Optional[int] = 403,
):
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message="Cross-site request rejected.",
        helper=helper,
        status_code=status_code,
    )


def SSO_REQUIRED(
    helper: Optional[str] = None,
    status_code: Optional[int] = 403,
):
    return SocaError.return_error(
        error_id=inspect.currentframe().f_code.co_name,
        error_message="This cluster requires single sign-on.",
        helper=helper,
        status_code=status_code,
    )
