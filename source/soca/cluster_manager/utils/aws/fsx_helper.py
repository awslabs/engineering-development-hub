# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import logging
import utils.aws.boto3_wrapper as utils_boto3
from utils.error import SocaError
from utils.response import SocaResponse


client_fsx = utils_boto3.get_boto(service_name="fsx").message

logger = logging.getLogger("soca_logger")


def describe_file_systems(
    filesystem_ids: list,
) -> SocaResponse:
    logger.info(f"Running describe_file_systems with {filesystem_ids=}")
    try:
        _describe_filesystem = client_fsx.describe_file_systems(
            FileSystemIds=filesystem_ids
        )
        logger.debug(f"describe_filesystem Results: {_describe_filesystem}")
        return SocaResponse(success=True, message=_describe_filesystem)
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to run _describe_filesystem because of {err}"
        )


def describe_snapshots(volume_id: str) -> SocaResponse:
    """Every snapshot of one FSx volume, following pagination."""
    logger.info("Running describe_snapshots for volume %s", volume_id)
    try:
        _snapshots = []
        _kwargs = {"Filters": [{"Name": "volume-id", "Values": [volume_id]}]}
        while True:
            _response = client_fsx.describe_snapshots(**_kwargs)
            _snapshots.extend(_response.get("Snapshots", []))
            _next_token = _response.get("NextToken")
            if not _next_token:
                break
            _kwargs["NextToken"] = _next_token
        logger.debug("describe_snapshots returned %s snapshots", sum(1 for _ in _snapshots))
        return SocaResponse(success=True, message=_snapshots)
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to describe snapshots for volume {volume_id} because of {err}"
        )


def create_snapshot(volume_id: str, name: str, tags: list) -> SocaResponse:
    logger.info("Creating snapshot %s on volume %s", name, volume_id)
    try:
        _response = client_fsx.create_snapshot(
            VolumeId=volume_id, Name=name, Tags=tags
        )
        return SocaResponse(success=True, message=_response.get("Snapshot", {}))
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to create snapshot {name} on volume {volume_id} because of {err}"
        )


def delete_snapshot(snapshot_id: str) -> SocaResponse:
    logger.info("Deleting snapshot %s", snapshot_id)
    try:
        _response = client_fsx.delete_snapshot(SnapshotId=snapshot_id)
        return SocaResponse(success=True, message=_response)
    except Exception as err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to delete snapshot {snapshot_id} because of {err}"
        )
