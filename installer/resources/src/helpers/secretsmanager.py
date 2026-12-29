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

from aws_cdk import (
    aws_secretsmanager as secretsmanager,
    aws_kms as kms,
)
import ast
import logging
import sys
from typing import Optional
from constructs import Construct

logger = logging.getLogger("soca_logger")

def create_secret(
    scope: Construct,
    construct_id: str,
    secret_name: str,
    secret_string_template: str,
    exclude_characters: str = "!\"#$%&'()*+,-./\\:;<=>?@[]^_`{|}~",
    exclude_punctuation: bool = True,
    exclude_numbers: bool = False,
    exclude_lowercase: bool = False,
    exclude_uppercase: bool = False,
    require_each_included_type: bool = True,
    password_length: int = 20,
    include_space: bool = False,
    kms_key_id: kms.IKey = None,
) -> secretsmanager.Secret:
    return secretsmanager.Secret(
        scope=scope,
        id=construct_id,
        secret_name=secret_name,
        generate_secret_string=secretsmanager.SecretStringGenerator(
            exclude_characters=exclude_characters,
            exclude_numbers=exclude_numbers,
            exclude_punctuation=exclude_punctuation,
            exclude_lowercase=exclude_lowercase,
            exclude_uppercase=exclude_uppercase,
            require_each_included_type=require_each_included_type,
            include_space=include_space,
            secret_string_template=secret_string_template,
            password_length=password_length,
            generate_string_key="password",
        ),
        encryption_key=kms_key_id if kms_key_id else None,
    )


def resolve_secret_as_str(
    secret_construct: Construct, password_key: str = "password"
) -> str:
    return secret_construct.secret_value_from_json(password_key).to_string()


def _describe_secret_arn(secret_id: str, region_name: str) -> Optional[str]:
    from helpers.boto3_wrapper import get_shared_session

    _sm_client = get_shared_session().client("secretsmanager", region_name=region_name)
    try:
        return _sm_client.describe_secret(SecretId=secret_id).get("ARN")
    except _sm_client.exceptions.ResourceNotFoundException:
        return None


def resolve_secret_arn(secret_ref: Optional[str], region_name: str) -> Optional[str]:
    """ARN of secret_ref in region_name. An ARN naming another region is refused."""
    if not secret_ref:
        return secret_ref

    if not secret_ref.startswith("arn:"):
        _resolved = _describe_secret_arn(
            secret_id=secret_ref, region_name=region_name
        )
        if not _resolved:
            logger.fatal(
                f"Secret {secret_ref} not found in {region_name}. Create it there, "
                f"or replicate it with: aws secretsmanager replicate-secret-to-regions "
                f"--secret-id {secret_ref} --add-replica-regions Region={region_name}"
            )
            sys.exit(1)
        return _resolved

    _arn_parts = secret_ref.split(":")
    if len(_arn_parts) < 7:
        logger.fatal(f"{secret_ref} is not a valid Secrets Manager ARN.")
        sys.exit(1)

    _arn_region = _arn_parts[3]
    if _arn_region == region_name:
        return secret_ref

    _secret_name = ":".join(_arn_parts[6:]).rsplit("-", 1)[0]
    _local_arn = _describe_secret_arn(
        secret_id=_secret_name, region_name=region_name
    )
    if _local_arn:
        logger.fatal(
            f"Secret ARN names {_arn_region} and this cluster is in {region_name}. "
            f"A replica is already there: set "
            f"service_account_secret_name_arn to {_local_arn}, or to the name "
            f"{_secret_name} to resolve it per region."
        )
    else:
        logger.fatal(
            f"Secret ARN names {_arn_region} and this cluster is in {region_name}. "
            f"Replicate it: aws secretsmanager replicate-secret-to-regions "
            f"--secret-id {secret_ref} --add-replica-regions Region={region_name}"
        )
    sys.exit(1)


def retrieve_secret_value(secret_id: str, region_name: str) -> dict:
    # Route through shared-session cache; see helpers.boto3_wrapper.
    from helpers.boto3_wrapper import get_shared_session
    _sm_client = get_shared_session().client("secretsmanager", region_name=region_name)
    _get_secret = _sm_client.get_secret_value(SecretId=secret_id).get(
        "SecretString", None
    )
    if _get_secret:
        return ast.literal_eval(_get_secret)
    else:
        return {}
