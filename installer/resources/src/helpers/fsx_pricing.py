#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import logging
from typing import Optional

logger = logging.getLogger("soca_logger")

FSX_ONTAP_BUILDABLE: dict = {
    "MULTI_AZ_1": {
        "pricing_name": "Multi-AZ",
        "generation": 1,
        "multi_az": True,
        "throughputs": (128, 256, 512, 1024, 2048, 4096),
        "default_throughput": 128,
    },
    "MULTI_AZ_2": {
        "pricing_name": "Multi-AZ-2",
        "generation": 2,
        "multi_az": True,
        "throughputs": (384, 768, 1536, 3072, 6144),
        "default_throughput": 384,
    },
    "MULTI_AZ_3": {
        "pricing_name": "Multi-AZ-3",
        "generation": 3,
        "multi_az": True,
        "throughputs": (384, 768, 1536, 3072, 6144, 12288, 18432),
        "default_throughput": 384,
    },
    "SINGLE_AZ_1": {
        "pricing_name": "Single-AZ_2N",
        "generation": 1,
        "multi_az": False,
        "throughputs": (128, 256, 512, 1024, 2048, 4096),
        "default_throughput": 128,
    },
    "SINGLE_AZ_2": {
        "pricing_name": "Single-AZ_2N-2",
        "generation": 2,
        "multi_az": False,
        "throughputs": (1536, 3072, 6144),
        "default_throughput": 1536,
    },
    "SINGLE_AZ_3": {
        "pricing_name": "Single-AZ_2N-3",
        "generation": 3,
        "multi_az": False,
        "throughputs": (1536, 3072, 6144, 12288, 18432),
        "default_throughput": 1536,
    },
}

FSX_ONTAP_PRICING_NAMES: dict = {
    _name: _spec["pricing_name"] for _name, _spec in FSX_ONTAP_BUILDABLE.items()
}

OPENZFS_DEPLOYMENT_TYPES: dict = {
    "SINGLE_AZ_1": {
        "pricing_name": "Single-AZ",
        "multi_az": False,
        "throughputs": (64, 128, 256, 512, 1024, 2048, 3072, 4096),
        "default_throughput": 64,
    },
    "SINGLE_AZ_HA_1": {
        "pricing_name": "Single-AZ_HA",
        "multi_az": False,
        "throughputs": (128, 256, 512, 1024, 2048, 3072, 4096),
        "default_throughput": 128,
    },
    "SINGLE_AZ_2": {
        "pricing_name": "Single-AZ_2",
        "multi_az": False,
        "throughputs": (160, 320, 640, 1280, 2560, 3840, 5120, 7680, 10240),
        "default_throughput": 160,
    },
    "SINGLE_AZ_HA_2": {
        "pricing_name": "Single-AZ_HA_2",
        "multi_az": False,
        "throughputs": (160, 320, 640, 1280, 2560, 3840, 5120, 7680, 10240),
        "default_throughput": 160,
    },
    "MULTI_AZ_1": {
        "pricing_name": "Multi-AZ",
        "multi_az": True,
        "throughputs": (160, 320, 640, 1280, 2560, 3840, 5120, 7680, 10240),
        "default_throughput": 160,
    },
}

OPENZFS_AUTO_SAZ_PREFERENCE: tuple = (
    "SINGLE_AZ_HA_2",
    "SINGLE_AZ_2",
    "SINGLE_AZ_1",
    "SINGLE_AZ_HA_1",
)

ONTAP_FALLBACK_MULTI_AZ: str = "MULTI_AZ_1"
ONTAP_FALLBACK_SINGLE_AZ: str = "SINGLE_AZ_1"
OPENZFS_FALLBACK_MULTI_AZ: str = "MULTI_AZ_1"
OPENZFS_FALLBACK_SINGLE_AZ: str = "SINGLE_AZ_1"
OPENZFS_DEFAULT_DEPLOYMENT_TYPE: str = "SINGLE_AZ_1"

AUTO_DEPLOYMENT_TYPE: str = "AUTO"
AUTO_MAZ_DEPLOYMENT_TYPE: str = "AUTO-MAZ"
AUTO_SAZ_DEPLOYMENT_TYPE: str = "AUTO-SAZ"
AUTO_DEPLOYMENT_TYPES: frozenset = frozenset(
    {
        AUTO_DEPLOYMENT_TYPE,
        AUTO_MAZ_DEPLOYMENT_TYPE,
        AUTO_SAZ_DEPLOYMENT_TYPE,
    }
)


def ontap_auto_family(deployment_type) -> str:
    _value = str(deployment_type or "").upper()
    if _value in {AUTO_DEPLOYMENT_TYPE, AUTO_MAZ_DEPLOYMENT_TYPE}:
        return "MULTI_AZ"
    if _value == AUTO_SAZ_DEPLOYMENT_TYPE:
        return "SINGLE_AZ"
    return ""


def ontap_is_multi_az(deployment_type) -> bool:
    return bool(
        FSX_ONTAP_BUILDABLE.get(str(deployment_type or "").upper(), {}).get(
            "multi_az"
        )
    )


def ontap_deployment_preference(ontap_options, *, multi_az: bool = True) -> list:
    _available = [
        _name
        for _name, _spec in FSX_ONTAP_BUILDABLE.items()
        if bool(_spec["multi_az"]) is multi_az
        and _spec["pricing_name"] in (ontap_options or [])
    ]
    return sorted(
        _available,
        key=lambda _name: FSX_ONTAP_BUILDABLE[_name]["generation"],
        reverse=True,
    )


def openzfs_auto_family(deployment_type) -> str:
    return ontap_auto_family(deployment_type)


def openzfs_deployment_preference(options, *, multi_az: bool) -> list:
    if multi_az:
        _candidates = ("MULTI_AZ_1",)
    else:
        _candidates = OPENZFS_AUTO_SAZ_PREFERENCE
    _available = set(options or [])
    return [
        _name
        for _name in _candidates
        if OPENZFS_DEPLOYMENT_TYPES[_name]["pricing_name"] in _available
    ]


def ontap_deployment_choices(ontap_options) -> list:
    _options = set(ontap_options or [])
    _available = [
        _name
        for _name, _spec in FSX_ONTAP_BUILDABLE.items()
        if _spec["pricing_name"] in _options
    ]
    return sorted(
        _available,
        key=lambda _name: (
            not FSX_ONTAP_BUILDABLE[_name]["multi_az"],
            -FSX_ONTAP_BUILDABLE[_name]["generation"],
        ),
    )


def openzfs_deployment_choices(options) -> list:
    _available = set(options or [])
    return [
        _name
        for _name, _spec in OPENZFS_DEPLOYMENT_TYPES.items()
        if _spec["pricing_name"] in _available
    ]


def pricing_region_for(region: Optional[str]) -> str:
    if region:
        if region.startswith("ap"):
            return "ap-south-1"
        if region.startswith("eu"):
            return "eu-central-1"
    return "us-east-1"


def _default_client_factory(service_name: str, region_name: str, profile_name):
    from helpers import boto3_wrapper

    return boto3_wrapper.get_boto(
        service_name=service_name,
        profile_name=profile_name,
        region_name=region_name,
    )


def get_fsx_pricing_data(
    region: Optional[str], *, profile=None, client_factory=None
) -> list:
    _factory = client_factory or _default_client_factory
    _pricing_region = pricing_region_for(region)
    _pricing_data: list = []

    logger.debug(f"Using Pricing region endpoint from: {_pricing_region}")

    try:
        _pricing_client = _factory("pricing", _pricing_region, profile)
        _pricing_paginator = _pricing_client.get_paginator("get_products")

        _filters: list = []
        if not region:
            logger.debug("Retrieving pricing data for ALL AWS Regions")
        else:
            logger.debug(f"Retrieving pricing data for specific region: {region}")
            _filters.append(
                {"Field": "regionCode", "Value": region, "Type": "TERM_MATCH"}
            )

        _pricing_iterator = _pricing_paginator.paginate(
            ServiceCode="AmazonFSx",
            Filters=_filters,
            PaginationConfig={"MaxResults": 100},
        )

        _pricing_pages: int = 0
        for _page in _pricing_iterator:
            _pricing_pages += 1
            for _entry in _page.get("PriceList", {}):
                _pricing_data.append(_entry)

        logger.debug(
            f"Pricing data retrieved: {_pricing_pages} pages, "
            f"{len(_pricing_data)} entries"
        )
    except Exception as _pricing_error:
        logger.warning(
            f"FSx pricing lookup failed in {_pricing_region}: {_pricing_error}"
        )
        return []

    if not _pricing_data:
        logger.warning(
            f"No FSx pricing data for {region or 'all regions'} from "
            f"{_pricing_region}; check pricing API auth"
        )

    return _pricing_data


def get_fsx_deployment_options(
    region: Optional[str] = None, *, profile=None, client_factory=None
) -> dict:
    _reply_data: dict = {}
    _pricing_data = get_fsx_pricing_data(
        region=region, profile=profile, client_factory=client_factory
    )

    logger.debug(f"Pricing data retrieved len: {len(_pricing_data)} ")

    for _entry in _pricing_data:
        try:
            _pricing = json.loads(_entry)
        except (json.JSONDecodeError, TypeError) as _parse_error:
            logger.warning(f"Skipping unparseable FSx pricing entry: {_parse_error}")
            continue
        if not isinstance(_pricing, dict):
            logger.warning(
                f"Skipping non-dict FSx pricing entry: {type(_pricing).__name__}"
            )
            continue
        _attribs = _pricing.get("product", {}).get("attributes", {})
        if not _attribs:
            continue

        _region = _attribs.get("regionCode", "")
        _dep_type = _attribs.get("deploymentOption", "")
        _fs_type = _attribs.get("fileSystemType", "")

        if "N/A" in _dep_type or _dep_type == "":
            continue

        if _region not in _reply_data:
            _reply_data[_region] = {}

        if _fs_type not in _reply_data[_region]:
            _reply_data[_region][_fs_type] = []

        if _dep_type not in _reply_data[_region][_fs_type]:
            _reply_data[_region][_fs_type].append(_dep_type)
    logger.debug(f"Reply Data len: {len(_reply_data)}")
    return _reply_data


def get_fsx_deployment_options_by_region(
    region: str, *, profile=None, client_factory=None
) -> dict:
    logger.debug(f"Getting FSx deployment options for region {region}")

    _fsx_deployment_options: dict = get_fsx_deployment_options(
        region=region, profile=profile, client_factory=client_factory
    )

    if not _fsx_deployment_options:
        logger.warning(
            "Pricing API returned no FSx deployment options; availability unverified"
        )
        return {}

    if not _fsx_deployment_options.get(region, {}):
        logger.warning(f"No FSx deployment options reported for {region}")

    logger.debug(
        f"FSx Deployment Options for region {region}: "
        f"{len(_fsx_deployment_options.get(region, {}))}"
    )
    return {region: _fsx_deployment_options.get(region, {})}