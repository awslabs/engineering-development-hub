# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
from typing import Optional

from utils.cast import SocaCastEngine
from utils.config import CONFIG_KEY_NOT_FOUND_MESSAGE, SocaConfig
from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")

_SELF_SIGNED_PROVIDERS = ("", "self_signed")


def _as_text(value) -> str:
    _cast = SocaCastEngine(data=value if value is not None else "").cast_as(
        expected_type=str
    )
    if _cast.get("success") is False:
        return ""
    return _cast.get("message").strip()


def _read(key: str, parameters: Optional[dict]) -> tuple:
    """(value, readable). An unset key is readable and empty."""
    if parameters is not None:
        return _as_text(value=parameters.get(key, "")), True
    _value = SocaConfig(key=key).get_value(allow_unknown_key=True)
    if _value.get("success") is True:
        return _as_text(value=_value.get("message")), True
    if _value.get("message") == CONFIG_KEY_NOT_FOUND_MESSAGE:
        return "", True
    logger.warning("Unable to read %s: %s", key, _value.get("message"))
    return "", False


def get_dcv_gateway_host(parameters: Optional[dict] = None) -> SocaResponse:
    """
    The name DCV session URLs must use.

    A managed gateway certificate is valid only for its configured hostname, so
    that name is used while a managed provider is set; otherwise the frontend
    load balancer's own DNS name, which the self-signed certificate covers.

    parameters is an already-fetched SocaConfig root dict, when the caller has one.
    """
    _provider, _provider_ok = _read(
        key="/tls_certs/dcv_gateway/provider", parameters=parameters
    )
    _hostname, _ = _read(key="/tls_certs/dcv_gateway/hostname", parameters=parameters)
    _managed = _provider.lower() not in _SELF_SIGNED_PROVIDERS or not _provider_ok
    if _managed and _hostname:
        return SocaResponse(success=True, message=_hostname)
    _nlb, _ = _read(key="/dcv/frontend_nlb_dns", parameters=parameters)
    return SocaResponse(success=True, message=_nlb)
