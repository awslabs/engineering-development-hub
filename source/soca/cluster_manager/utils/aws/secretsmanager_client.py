# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import os
import json
import utils.aws.boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from typing import Optional

logger = logging.getLogger("soca_logger")


class SocaSecret:
    def __init__(
        self,
        secret_id: str,
        secret_id_prefix: Optional[
            str
        ] = f"/edh/{os.environ.get('EDH_CLUSTER_ID')}/",
        version_stage: str = "AWSCURRENT", # AWS Managed: AWSCURRENT, AWSPREVIOUS, AWSPENDING. Also accepts customers specific stage name
        version_id: Optional[str] = None,
        as_json: bool = True,

    ):
        self._secret_id = f"{secret_id_prefix}{secret_id}"
        self._version_stage = version_stage
        self._version_id = version_id
        self._as_json = as_json

    def get_secret(self) -> SocaResponse:
        logger.debug(f"Retrieving secret {self._secret_id} from secretsmanager ")
        _sm_client = utils_boto3.get_boto(service_name="secretsmanager").message
        try:
            _params = {"SecretId": self._secret_id}
            if self._version_id:
                _params["VersionId"] = self._version_id
            if self._version_stage:
                _params["VersionStage"] = self._version_stage
            _fetch_secret = _sm_client.get_secret_value(**_params)
            
            if _fetch_secret.get("SecretString", None) is None:
                return SocaError.AWS_API_ERROR(
                    service_name="secretsmanager",
                    helper=f" SecretId {self._secret_id}  (version stage {self._version_stage}, version id {self._version_id}) exists but is empty",
                )
            else:
                if self._as_json is False:
                    # Raw (non-JSON) secret -- e.g. cryptographic key material stored as a plain string.
                    return SocaResponse(success=True, message=_fetch_secret.get("SecretString"))
                try:
                    _secret_string = json.loads(_fetch_secret.get("SecretString"))
                    logger.debug(
                        f"SecretString for Secret {self._secret_id} retrieved successfully"
                    )
                    return SocaResponse(success=True, message=_secret_string)
                except Exception as e:
                    return SocaError.AWS_API_ERROR(
                        service_name="secretsmanager",
                        helper=f"SecretString (version stage {self._version_stage}, version id {self._version_id}) returned but unable to load as json due to {e}",
                    )

        except _sm_client.exceptions.ResourceNotFoundException:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"ResourceNotFoundException - SecretId {self._secret_id} does not exist",
            )

        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unknown error while trying to retrieve secret {self._secret_id}. Trace: {e}",
            )

    def put_secret(self, secret_value) -> SocaResponse:
        """Write a new SecretString version. Accepts a dict (JSON-encoded when
        as_json is True) or a raw string (as_json False). Mirrors get_secret so
        callers never touch the secretsmanager client directly."""
        _boto = utils_boto3.get_boto(service_name="secretsmanager")
        if _boto.get("success") is False:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Failed to get boto3 client while writing secret {self._secret_id}",
            )
        _sm_client = _boto.get("message")
        try:
            if self._as_json is True:
                _cast = SocaCastEngine(data=secret_value).serialize_json(indent=0)
                if _cast.get("success") is False:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Unable to serialize the value for secret {self._secret_id}"
                    )
                _payload = _cast.get("message")
            else:
                _payload = secret_value
            _sm_client.put_secret_value(
                SecretId=self._secret_id, SecretString=_payload
            )
            return SocaResponse(
                success=True, message=f"Secret {self._secret_id} updated"
            )
        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unable to write secret {self._secret_id}. Trace: {e}",
            )

    def get_version_stages(self) -> SocaResponse:
        """
        Return the set of staging labels currently attached to any version of
        this secret (e.g. {"AWSCURRENT", "AWSPREVIOUS", "AWSPENDING"}) via
        describe_secret.

        Lets a caller confirm an OPTIONAL stage exists BEFORE calling
        get_secret() for it. AWSPREVIOUS, for example, does not exist on a
        never-rotated secret; probing first avoids a spurious AWS_API_ERROR
        on the expected miss.
        """
        logger.debug(f"Describing staging labels for secret {self._secret_id}")
        _boto = utils_boto3.get_boto(service_name="secretsmanager")
        if _boto.get("success") is False:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Failed to get boto3 client while describing secret {self._secret_id}",
            )
        _sm_client = _boto.get("message")
        try:
            _meta = _sm_client.describe_secret(SecretId=self._secret_id)
            _stages = set()
            for _labels in _meta.get("VersionIdsToStages", {}).values():
                _stages.update(_labels)
            return SocaResponse(success=True, message=_stages)
        except _sm_client.exceptions.ResourceNotFoundException:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"ResourceNotFoundException - SecretId {self._secret_id} does not exist",
            )
        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unknown error while describing secret {self._secret_id}. Trace: {e}",
            )

    def describe(self) -> SocaResponse:
        """The secret's metadata, without reading its value.

        An audit needs KmsKeyId and RotationEnabled; get_secret() would fetch
        the secret material to learn them.
        """
        logger.debug("Describing secret %s", self._secret_id)
        _boto = utils_boto3.get_boto(service_name="secretsmanager")
        if _boto.get("success") is False:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Failed to get boto3 client while describing secret {self._secret_id}",
            )
        _sm_client = _boto.get("message")
        try:
            return SocaResponse(
                success=True,
                message=_sm_client.describe_secret(SecretId=self._secret_id),
            )
        except _sm_client.exceptions.ResourceNotFoundException:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"ResourceNotFoundException - SecretId {self._secret_id} does not exist",
            )
        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unknown error while describing secret {self._secret_id}. Trace: {e}",
            )

    def create_or_update_secret(
        self,
        secret_value: dict,
        description: Optional[str] = None,
        tags: Optional[list] = None,
    ) -> SocaResponse:
        """Write the secret, creating it when absent. Returns its ARN."""
        logger.debug("Writing secret %s", self._secret_id)
        _boto = utils_boto3.get_boto(service_name="secretsmanager")
        if _boto.get("success") is False:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Failed to get boto3 client while writing secret {self._secret_id}",
            )
        _sm_client = _boto.get("message")

        _cast = SocaCastEngine(data=secret_value).serialize_json(indent=0)
        if _cast.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to serialize the value for secret {self._secret_id}"
            )
        _payload = _cast.get("message")

        try:
            _params = {"Name": self._secret_id, "SecretString": _payload}
            if description:
                _params["Description"] = description
            if tags:
                _params["Tags"] = tags
            return SocaResponse(
                success=True, message=_sm_client.create_secret(**_params).get("ARN")
            )
        except _sm_client.exceptions.ResourceExistsException:
            pass
        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unknown error while creating secret {self._secret_id}. Trace: {e}",
            )

        try:
            _arn = _sm_client.put_secret_value(
                SecretId=self._secret_id, SecretString=_payload
            ).get("ARN")
        except Exception as e:
            return SocaError.AWS_API_ERROR(
                service_name="secretsmanager",
                helper=f"Unknown error while updating secret {self._secret_id}. Trace: {e}",
            )
        if tags:
            try:
                _sm_client.tag_resource(SecretId=self._secret_id, Tags=tags)
            except Exception as e:
                logger.warning("Unable to tag secret %s: %s", self._secret_id, e)
        return SocaResponse(success=True, message=_arn)
