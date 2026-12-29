# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Rotation probe for the offline_join route token.

Hit by the AdOtpWebTokenRotation Lambda's testSecret step. Confirms that the
AWSPENDING token -- the one about to become AWSCURRENT -- is the one this web
tier would accept, and that AWSCURRENT is still readable, so the overlap the
validator depends on is intact before the labels move.

Deliberately NOT @web_service_token: that decorator accepts AWSCURRENT and
AWSPREVIOUS, which is exactly the set the pending token is not in yet. This
route compares against AWSPENDING alone, so a token that would not work after
the swap cannot pass.

No state is mutated and no AD object is touched -- the real route provisions a
computer account, which is why rotation cannot be tested against it. Returns
204 on success, 401 otherwise.
"""

import hmac
import logging

from flask import request
from flask_restful import Resource

from utils.aws.secretsmanager_client import SocaSecret
from utils.config import SocaConfig, get_optional_config
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

_SECRET_ARN_KEY = "/configuration/UserDirectory/ad_otp_join/web_api_token_secret_arn"


def _token_at(arn: str, stage: str):
    _resp = SocaSecret(
        secret_id=arn, secret_id_prefix="", version_stage=stage
    ).get_secret()
    if not _resp.get("success"):
        return None
    return (_resp.get("message") or {}).get("token")


class AdOfflineJoinRotationTest(Resource):
    @staticmethod
    def post():
        """
        Verify offline_join route-token rotation (called by the rotation Lambda)
        ---
        openapi: 3.1.0
        operationId: testAdOfflineJoinRotation
        tags:
          - Active Directory
        parameters:
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: The AWSPENDING route token staged by the rotation Lambda
        responses:
          '204':
            description: The pending token verifies and the current one is still readable
          '401':
            description: The presented token is not the pending token
          '500':
            description: The route token secret is not configured
        """
        _arn_result = get_optional_config(key=_SECRET_ARN_KEY)
        if not _arn_result.success:
            logger.error(
                "rotation probe: unable to read %s: %s",
                _SECRET_ARN_KEY,
                _arn_result.message,
            )
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to read {_SECRET_ARN_KEY}",
                status_code=500,
            ).as_flask()
        _arn = _arn_result.message
        if not _arn:
            logger.error("rotation probe: %s is not configured", _SECRET_ARN_KEY)
            return SocaError.GENERIC_ERROR(
                helper=f"{_SECRET_ARN_KEY} is not configured",
                status_code=500,
            ).as_flask()

        _presented = request.headers.get("X-EDH-TOKEN", None)
        _pending = _token_at(arn=_arn, stage="AWSPENDING")
        _current = _token_at(arn=_arn, stage="AWSCURRENT")

        if not _presented or not _pending or not Validators.is_string(value=_pending):
            logger.warning("rotation probe: no presented or no AWSPENDING token")
            return SocaError.API_KEY_ERROR(
                helper="no presented token, or no AWSPENDING token to compare it to",
                status_code=401,
            ).as_flask()
        # Bytes: compare_digest rejects a str carrying any non-ASCII
        # codepoint, which a client controls through the header.
        if not hmac.compare_digest(_presented.encode(), _pending.encode()):
            logger.warning("rotation probe: presented token is not AWSPENDING")
            return SocaError.API_KEY_ERROR(
                helper="the presented token is not the AWSPENDING token",
                status_code=401,
            ).as_flask()
        if not _current:
            # Losing the outgoing token would break every in-flight caller the
            # moment the labels move.
            logger.error("rotation probe: AWSCURRENT is unreadable; refusing")
            return SocaError.GENERIC_ERROR(
                helper="AWSCURRENT is unreadable, so the rotation overlap cannot be confirmed",
                status_code=401,
            ).as_flask()

        logger.info("rotation probe: pending token verified, overlap intact")
        return SocaResponse(
            success=True, message="", status_code=204
        ).as_flask()
