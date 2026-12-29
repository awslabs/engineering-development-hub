# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import re

from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")

LICENSE_HEADER_LINES = (
    "# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.",
    "# SPDX-License-Identifier: Apache-2.0",
)


def clean_user_data(data: str, text_to_remove: tuple = LICENSE_HEADER_LINES) -> SocaResponse:
    """Strip comments, indentation and blank lines from rendered UserData. Keeps '#!'."""
    _ec2_user_data = data
    for _t in text_to_remove:
        _ec2_user_data = re.sub(re.escape(_t), "", _ec2_user_data, flags=re.IGNORECASE)
    _ec2_user_data = re.sub(r"^[ \t]+", "", _ec2_user_data, flags=re.MULTILINE)
    _ec2_user_data = re.sub(r"^(?!#!)#.*\n?", "", _ec2_user_data, flags=re.MULTILINE)
    _ec2_user_data = re.sub(r"^\s*\n", "", _ec2_user_data, flags=re.MULTILINE)
    return SocaResponse(success=True, message=_ec2_user_data)
