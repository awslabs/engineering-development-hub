#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Do not trigger cdk deploy manually, Instead run ./edh_installer.sh.
All variables will be retrieved dynamically
"""

from aws_cdk import (
    Aws,
    Tags,
    CfnDeletionPolicy,
    aws_efs as efs,
    aws_ec2 as ec2,
    aws_fsx as fsx,
    aws_iam as iam,
    custom_resources as cr,
    CfnTag,
)

import json
import sys

from helpers import (
    security_groups as security_groups_helper,
    secretsmanager as secretsmanager_helper,
    ec2 as ec2_helper,
    directory_domain as directory_domain_helper,
    fsx_endpoints as fsx_endpoints_helper,
)
import logging

from helpers import fsx_pricing


# Note: cdk_construct.py is called via `cdk` CLI and not via install_soca.py, so we can't inherit the default logger and must create a new one

# Filesystem/storage construction (uses helpers/storage.get_filesystem_dns)

logger = logging.getLogger("soca_logger")


_FSX_ONTAP_BUILDABLE = fsx_pricing.FSX_ONTAP_BUILDABLE
_FSX_ONTAP_PRICING_NAMES = fsx_pricing.FSX_ONTAP_PRICING_NAMES
AUTO_DEPLOYMENT_TYPE = fsx_pricing.AUTO_DEPLOYMENT_TYPE
AUTO_MAZ_DEPLOYMENT_TYPE = fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE
AUTO_SAZ_DEPLOYMENT_TYPE = fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE
AUTO_DEPLOYMENT_TYPES = fsx_pricing.AUTO_DEPLOYMENT_TYPES
ontap_is_multi_az = fsx_pricing.ontap_is_multi_az
ontap_auto_family = fsx_pricing.ontap_auto_family
ontap_deployment_preference = fsx_pricing.ontap_deployment_preference


def _die(message: str) -> None:
    logger.fatal(message)
    sys.exit(1)


def resolve_ontap_deployment_type(*, configured, region, probe):
    _configured = str(configured or "").upper() or AUTO_DEPLOYMENT_TYPE
    _auto_family = ontap_auto_family(_configured)

    if not _auto_family and _configured not in _FSX_ONTAP_PRICING_NAMES:
        _die(
            f"Config.storage.<fs>.fsx_ontap.deployment_type must be one of "
            f"{sorted(AUTO_DEPLOYMENT_TYPES)} or "
            f"{sorted(_FSX_ONTAP_PRICING_NAMES)}, got {_configured}"
        )

    if not probe:
        if _auto_family:
            _fallback = (
                fsx_pricing.ONTAP_FALLBACK_MULTI_AZ
                if _auto_family == "MULTI_AZ"
                else fsx_pricing.ONTAP_FALLBACK_SINGLE_AZ
            )
            logger.warning(
                f"Pricing API unavailable for {region}; using {_fallback} unverified"
            )
            return _fallback, "auto-fallback (unverified)"
        logger.warning(
            f"Pricing API unavailable; using {_configured} in {region} unverified"
        )
        return _configured, "configured (unverified)"

    _ontap_options = probe.get(region, {}).get("ONTAP", [])

    if _auto_family:
        _multi_az = _auto_family == "MULTI_AZ"
        _preference = ontap_deployment_preference(
            _ontap_options, multi_az=_multi_az
        )
        if not _preference:
            _family = "Multi-AZ" if _multi_az else "Single-AZ"
            _die(
                f"No {_family} FSx/ONTAP type in {region}; offered: "
                f"{sorted(_ontap_options) or 'none'}"
            )
        return _preference[0], _configured.lower()

    if _FSX_ONTAP_PRICING_NAMES[_configured] not in _ontap_options:
        _die(
            f"Config.storage.<fs>.fsx_ontap.deployment_type {_configured} "
            f"({_FSX_ONTAP_PRICING_NAMES[_configured]}) is not offered in "
            f"{region}; offered: {sorted(_ontap_options) or 'none'}"
        )

    return _configured, "configured"


def resolve_ontap_throughput(*, configured_throughput, deployment_type):
    _spec = _FSX_ONTAP_BUILDABLE.get(deployment_type)
    if not _spec:
        _die(f"No throughput values for {deployment_type}")

    if not configured_throughput:
        return _spec["default_throughput"]

    if configured_throughput not in _spec["throughputs"]:
        _die(
            f"Invalid throughput_capacity {configured_throughput} for "
            f"{deployment_type}. Accepted values: {list(_spec['throughputs'])}"
        )

    return configured_throughput


FSX_ROUTE_TABLE_TAG_KEY = "AmazonFSx"
FSX_ROUTE_TABLE_TAG_VALUE = "ManagedByAmazonFSx"


def _tag_route_tables_for_fsx(
    scope,
    *,
    fs_key: str,
    route_table_ids: list,
    user_specified_variables=None,
):
    """
    Tag the route tables a Multi-AZ ONTAP filesystem is given.

    FSx authorizes its own route changes on those tables by this tag, and adds
    it itself only when the filesystem is created through the console or the
    API. Created through CloudFormation it does not, and the filesystem becomes
    unreachable. Returns the construct so the filesystem can depend on it.
    """
    if not route_table_ids:
        return None

    # No on_delete: the tag is removed only by removing the filesystem that
    # needs it, and a route table can carry more than one.
    _tagger = cr.AwsCustomResource(
        scope,
        f"FSxOntap{fs_key.capitalize()}RouteTableTag",
        install_latest_aws_sdk=False,
        on_create=cr.AwsSdkCall(
            service="EC2",
            action="createTags",
            parameters={
                "Resources": route_table_ids,
                "Tags": [
                    {
                        "Key": FSX_ROUTE_TABLE_TAG_KEY,
                        "Value": FSX_ROUTE_TABLE_TAG_VALUE,
                    }
                ],
            },
            physical_resource_id=cr.PhysicalResourceId.of(
                f"{user_specified_variables.cluster_id}-{fs_key}-fsx-route-table-tag"
            ),
        ),
        policy=cr.AwsCustomResourcePolicy.from_statements(
            [
                iam.PolicyStatement(
                    actions=["ec2:CreateTags"],
                    effect=iam.Effect.ALLOW,
                    resources=[
                        f"arn:{Aws.PARTITION}:ec2:{Aws.REGION}:{Aws.ACCOUNT_ID}:route-table/{_route_table_id}"
                        for _route_table_id in route_table_ids
                    ],
                )
            ]
        ),
    )

    logger.info(
        f"FSx/ONTAP {fs_key}: tagging route tables {route_table_ids} "
        f"{FSX_ROUTE_TABLE_TAG_KEY}={FSX_ROUTE_TABLE_TAG_VALUE}"
    )
    return _tagger


def ontap_service_account_secret_arns(*, get_config_key) -> list:
    """
    Per-filesystem ONTAP join service-account secret ARNs from Config.storage.
    Read from iam_roles(), which runs before storage() builds the filesystems.
    """
    _arns: list = []
    _fs_list: dict = get_config_key(
        key_name="Config.storage", required=False, expected_type=dict
    )

    for _fs_key in _fs_list:
        if not isinstance(_fs_list.get(_fs_key), dict):
            continue

        _arn: str = get_config_key(
            key_name=f"Config.storage.{_fs_key}.fsx_ontap.service_account_secret_arn",
            expected_type=str,
            required=False,
            default="",
        )
        if _arn and _arn not in _arns:
            _arns.append(_arn)

    return _arns


def storage(
    scope,
    *,
    get_config_key=None,
    user_specified_variables=None,
):
    """
    Create filesystems that will be mounted. This reads Config.storage to create all filesystems.
    An entry for apps and data are required. Others are optional.
    """

    _fs_list: dict = get_config_key(
        key_name="Config.storage", required=True, expected_type=dict
    )

    logger.debug(f"Storage Configuration tree: {_fs_list}")

    # First - make sure we have our required apps and data
    # , and they are mounted on /apps and /data
    for _req_fs in {"apps", "data"}:
        if not _fs_list.get(_req_fs):
            raise ValueError(f"Missing required {_req_fs} filesystem configuration")
        if not isinstance(_fs_list.get(_req_fs), dict):
            raise ValueError(f"Invalid {_req_fs} filesystem configuration")

        # Allow for mount_point or mountpoint in the YML
        _configured_mountpoint_str: str = _fs_list.get(_req_fs).get(
            "mount_point", _fs_list.get(_req_fs).get("mountpoint", "")
        )

        if not _configured_mountpoint_str:
            raise ValueError(f"Missing required {_req_fs} filesystem mountpoint")

        if _configured_mountpoint_str != f"/{_req_fs}":
            raise ValueError(
                f"Mountpoint for {_req_fs} must be /{_req_fs}. Found {_configured_mountpoint_str}"
            )

        logger.debug(f"Validated {_req_fs} filesystem configuration")

    # Do a quick sanity check on the names to make sure they are alnum
    for _fs in _fs_list:
        if _fs == "kms_key_id":
            logger.debug(
                "Skipping Storage-wide KMS key ID specification as a filesystem (Config.kms_key_id) - (this is perfectly OK)"
            )
            continue

        if not _fs.isalnum():
            raise ValueError(
                f"Invalid filesystem key name: {_fs} . Use only alphanumeric key names and try again"
            )

    # Do a quick scan to see if we need EFS/SNS alarms
    # We have to do this prior to the filesystem create loop since the downstream resources will need this to be created
    for _fs in _fs_list:
        if _fs == "kms_key_id":
            logger.debug(
                "Skipping Storage-wide KMS key ID specification as a filesystem (Config.kms_key_id) - (this is perfectly OK)"
            )
            continue

        _fs_provider: str = get_config_key(
            key_name=f"Config.storage.{_fs}.provider",
            required=False,
            expected_type=str,
            default="efs",
        ).lower()

    # Continue with creating filesystems
    for _fs in _fs_list:
        if _fs == "kms_key_id":
            logger.debug(
                "Skipping Storage-wide KMS key ID specification as a filesystem (Config.kms_key_id) - (this is perfectly OK)"
            )
            continue
        _fs_provider = getattr(user_specified_variables, f"fs_{_fs}_provider", None)
        _fs_id = getattr(user_specified_variables, f"fs_{_fs}", None)

        logger.debug(f"UserSpec Provider for {_fs=}: {_fs_provider=} / {_fs_id=}")

        #
        # Only call these methods to create/build _new_ filesystems
        # NOTE - New filesystems are responsible for returning an identifier for registration
        #
        if not _fs_id:
            match _fs_provider:
                case "efs":
                    _fs_id = scope._storage_build_efs_filesystem(fs_key=_fs)
                case "fsx_lustre":
                    _fs_id = scope._storage_build_fsx_lustre_filesystem(fs_key=_fs)
                case "fsx_ontap":
                    _fs_id = scope._storage_build_fsx_ontap_filesystem(fs_key=_fs)
                case "fsx_openzfs":
                    _fs_id = scope._storage_build_fsx_openzfs_filesystem(fs_key=_fs)
                case _:
                    raise ValueError(
                        f"Invalid provider: {_fs_provider} for {_fs} - unable to continue"
                    )
            logger.debug(
                f"After create - got back {_fs_id=} from _storage_build provider"
            )

        # Now that we have either created the new filesystems or gotten here via existing resources
        # we register it for our config tree
        logger.debug(
            f"Preparing to register filesystem {_fs=} / {_fs_id=} via {_fs_provider=}"
        )
        scope._storage_register_filesystem(
            fs_id=_fs_id, fs_key=_fs, fs_provider=_fs_provider
        )

    logger.debug(
        f"Storage Configuration completed. All SOCA filesystems: {scope.soca_filesystems=}"
    )


def _vpc_ip_inventory(
    scope,
    *,
    user_specified_variables=None,
    get_vpc_ip_inventory=None,
) -> dict:
    """VPC address inventory for this install, read once and cached."""
    _cached: dict = scope.soca_resources.get("vpc_ip_inventory", {})
    if _cached:
        return _cached

    if get_vpc_ip_inventory is None:
        logger.fatal(
            "FSx/ONTAP in an existing VPC requires get_vpc_ip_inventory"
        )
        sys.exit(1)

    _inventory: dict = get_vpc_ip_inventory(vpc_id=user_specified_variables.vpc_id)
    scope.soca_resources["vpc_ip_inventory"] = _inventory
    return _inventory


def _ontap_network_type(
    scope,
    *,
    fs_key: str,
    subnet_ids: list,
    user_specified_variables=None,
    get_vpc_ip_inventory=None,
):
    """NetworkType for this filesystem.

    FSx requires an Amazon-provided IPv6 CIDR on the subnets a dual-stack
    filesystem is created in. EDH assigns one to the subnets of a VPC it
    creates, so only an existing VPC can be short, and that is fatal: a cluster
    configured for IPv6 must not quietly get an IPv4-only filesystem.
    """
    _network_type = fsx_endpoints_helper.network_type(
        ipv6_enabled=scope.is_networking_af_enabled(address_family="ipv6")
    )

    if not _network_type or not user_specified_variables.vpc_id:
        return _network_type

    _ipv6_by_subnet: dict = _vpc_ip_inventory(
        scope,
        user_specified_variables=user_specified_variables,
        get_vpc_ip_inventory=get_vpc_ip_inventory,
    ).get("subnet_ipv6_cidrs", {})

    _missing: list = [
        _subnet_id
        for _subnet_id in subnet_ids
        if not _ipv6_by_subnet.get(_subnet_id)
    ]

    if _missing:
        logger.fatal(
            f"Config.feature_flags.Networking.EnableIPv6 is set, so FSx/ONTAP "
            f"{fs_key} must be dual-stack, but {_missing} have no associated IPv6 "
            "CIDR and FSx requires one on every subnet a dual-stack filesystem "
            "uses. Assign an Amazon-provided IPv6 CIDR to the VPC and to these "
            "subnets, or disable Config.feature_flags.Networking.EnableIPv6."
        )
        sys.exit(1)

    return _network_type


def _resolve_fsx_endpoint_range(
    scope,
    *,
    fs_key: str,
    config_key: str,
    service_label: str,
    shared_attribute: str,
    reservation_key: str,
    avoid_attribute: str,
    get_config_key=None,
    user_specified_variables=None,
    get_vpc_ip_inventory=None,
):
    _requested: str = get_config_key(
        key_name=config_key,
        expected_type=str,
        required=False,
        default="",
    )

    _shared: tuple = getattr(scope, shared_attribute, ())
    if not _requested and _shared:
        logger.info(
            f"{service_label} {fs_key}: using endpoint range {_shared[0]} already "
            f"resolved for this cluster ({_shared[1]})"
        )
        return _shared[0]

    _vpc_cidrs: list = []
    _subnet_cidrs: list = []

    if user_specified_variables.vpc_id:
        _inventory: dict = _vpc_ip_inventory(
            scope,
            user_specified_variables=user_specified_variables,
            get_vpc_ip_inventory=get_vpc_ip_inventory,
        )
        _vpc_cidrs = _inventory.get("vpc_cidrs", [])
        _subnet_cidrs = _inventory.get("subnet_cidrs", [])
        _avoid: tuple = getattr(scope, avoid_attribute, ())
        if _avoid:
            _subnet_cidrs = [*_subnet_cidrs, _avoid[0]]
    else:
        # Subnet CIDRs are CDK tokens at synth time, so the only safe value in a
        # new VPC is the block network.py reserved out of the carve.
        _vpc_cidrs = [user_specified_variables.vpc_cidr]
        if not _requested:
            _requested = scope.soca_resources.get(reservation_key, "")
        if not _requested:
            logger.fatal(
                f"{config_key} is unset and no endpoint block could be reserved in "
                f"{user_specified_variables.vpc_cidr}. Use a larger Config.network "
                f"VPC CIDR, set {config_key} to a CIDR outside every subnet this "
                f"install will create, or set it to {fsx_endpoints_helper.AWS_DEFAULT} "
                "to accept a floating range from 198.19.0.0/16 that peered and "
                "on-premises networks cannot reach."
            )
            sys.exit(1)

    try:
        _range, _provenance = fsx_endpoints_helper.resolve_endpoint_range(
            requested=_requested,
            vpc_cidrs=_vpc_cidrs,
            subnet_cidrs=_subnet_cidrs,
        )
    except (
        ValueError,
        fsx_endpoints_helper.EndpointRangeUnavailable,
    ) as _err:
        logger.fatal(f"{config_key}: {_err}")
        sys.exit(1)

    if _range is None:
        logger.warning(
            f"{service_label} {fs_key} endpoint range left to FSx ({_provenance}). A "
            "range outside the VPC CIDR is not reachable from peered or on-premises "
            "networks and cannot be changed after creation."
        )
        return None

    logger.info(f"{service_label} {fs_key} endpoint range {_range} ({_provenance})")
    setattr(scope, shared_attribute, (_range, _provenance))
    return _range


def _resolve_ontap_endpoint_range(
    scope,
    *,
    fs_key: str,
    get_config_key=None,
    user_specified_variables=None,
    get_vpc_ip_inventory=None,
):
    return _resolve_fsx_endpoint_range(
        scope,
        fs_key=fs_key,
        config_key=f"Config.storage.{fs_key}.fsx_ontap.endpoint_ip_address_range",
        service_label="FSx/ONTAP",
        shared_attribute="soca_filesystems_ontap_endpoint_range",
        reservation_key="ontap_endpoint_reservation",
        avoid_attribute="soca_filesystems_openzfs_endpoint_range",
        get_config_key=get_config_key,
        user_specified_variables=user_specified_variables,
        get_vpc_ip_inventory=get_vpc_ip_inventory,
    )


def _resolve_openzfs_endpoint_range(
    scope,
    *,
    fs_key: str,
    get_config_key=None,
    user_specified_variables=None,
    get_vpc_ip_inventory=None,
):
    return _resolve_fsx_endpoint_range(
        scope,
        fs_key=fs_key,
        config_key=f"Config.storage.{fs_key}.fsx_openzfs.endpoint_ip_address_range",
        service_label="FSx/OpenZFS",
        shared_attribute="soca_filesystems_openzfs_endpoint_range",
        reservation_key="openzfs_endpoint_reservation",
        avoid_attribute="soca_filesystems_ontap_endpoint_range",
        get_config_key=get_config_key,
        user_specified_variables=user_specified_variables,
        get_vpc_ip_inventory=get_vpc_ip_inventory,
    )


def _build_ontap_configuration_property(
    *,
    deployment_type,
    throughput_capacity,
    automatic_backup_retention_days,
    daily_automatic_backup_start_time,
    fsx_admin_password,
    preferred_subnet_id=None,
    route_table_ids=None,
    endpoint_ip_address_range=None,
):
    _kwargs: dict = {
        "deployment_type": deployment_type,
        "throughput_capacity": throughput_capacity,
        "automatic_backup_retention_days": automatic_backup_retention_days,
        "daily_automatic_backup_start_time": daily_automatic_backup_start_time,
        "fsx_admin_password": fsx_admin_password,
    }
    if ontap_is_multi_az(deployment_type):
        _kwargs.update(
            {
                "preferred_subnet_id": preferred_subnet_id,
                "route_table_ids": route_table_ids,
                "endpoint_ip_address_range": endpoint_ip_address_range,
            }
        )
    return fsx.CfnFileSystem.OntapConfigurationProperty(**_kwargs)


def _storage_build_fsx_ontap_filesystem(
    scope,
    fs_key: str,
    *,
    get_config_key=None,
    get_kms_key_id=None,
    user_specified_variables=None,
    get_subnet_route_table_by_subnet_id=None,
    get_vpc_ip_inventory=None,
):
    """
    Build an FSx/ONTAP filesystem.
    """
    logger.debug(f"_storage_build_fsx_ontap_filesystem called for {fs_key}")

    _configured_deployment_type: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.deployment_type",
        expected_type=str,
        required=False,
        default=fsx_endpoints_helper.DEFAULT_DEPLOYMENT_TYPE,
    ).upper()

    _fsx_regional_capability: dict = scope.get_fsx_deployment_options_by_region(
        region=user_specified_variables.region
    )

    _deployment_type, _deployment_type_source = resolve_ontap_deployment_type(
        configured=_configured_deployment_type,
        region=user_specified_variables.region,
        probe=_fsx_regional_capability,
    )
    logger.info(
        f"FSx/ONTAP {fs_key}: {_deployment_type} "
        f"({_deployment_type_source}) in {user_specified_variables.region}"
    )

    _is_multi_az: bool = ontap_is_multi_az(_deployment_type)

    _throughput_capacity: int = resolve_ontap_throughput(
        configured_throughput=get_config_key(
            key_name=f"Config.storage.{fs_key}.fsx_ontap.throughput_capacity",
            expected_type=int,
            required=False,
        ),
        deployment_type=_deployment_type,
    )

    _storage_capacity: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.storage_capacity",
        expected_type=int,
        required=False,
        default=1024,
    )

    _automatic_backup_retention_days: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.automatic_backup_retention_days",
        expected_type=int,
        required=False,
        default=7,
    )

    _daily_automatic_backup_start_time: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.daily_automatic_backup_start_time",
        expected_type=str,
        required=False,
        default="00:00",
    )

    _junction_path: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.junction_path",
        expected_type=str,
        required=True,
    )

    # Derived rather than required, so a fresh install needs no value and two
    # clusters cannot take the same name in one directory. The derivation and
    # its length ceiling live in directory_domain so the installer wizard can
    # show the same value it is about to use.
    _default_netbios_name: str = directory_domain_helper.default_svm_netbios_name(
        cluster_id=user_specified_variables.cluster_id, fs_key=fs_key
    )

    _netbios_name: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.netbios_name",
        expected_type=str,
        required=False,
        default=_default_netbios_name,
    ).upper()

    if len(_netbios_name) > directory_domain_helper.NETBIOS_MAX_LENGTH:
        logger.fatal(
            f"Config.storage.{fs_key}.fsx_ontap.netbios_name must be "
            f"{directory_domain_helper.NETBIOS_MAX_LENGTH} characters or less"
        )
        sys.exit(1)

    # Only AWS Managed AD has the delegated FSx administrators group. Domain
    # Admins exists in every AD domain and is what FSx itself applies when the
    # field is omitted.
    if (
        scope.directory_service_resource_setup.get("provider")
        == "aws_ds_managed_activedirectory"
    ):
        _default_administrators_group = "AWS Delegated FSx Administrators"
    else:
        _default_administrators_group = "Domain Admins"

    _file_system_administrators_group: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.file_system_administrators_group",
        expected_type=str,
        default=_default_administrators_group,
        required=False,
    ).upper()

    # Only AWS Managed AD has a derivable computer container. Any other
    # provider leaves this empty, which keeps it out of the filesystem's SSM
    # tree so the bootstrap falls back to computer_ou/storage then
    # computer_ou/default.
    if (
        scope.directory_service_resource_setup.get("provider")
        == "aws_ds_managed_activedirectory"
    ):
        _default_organizational_unit = f"OU=Computers, OU={scope.directory_service_resource_setup.get('short_name')},{scope.directory_service_resource_setup.get('domain_base')}"
    else:
        _default_organizational_unit = ""

    _organizational_unit_distinguished_name: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.organizational_unit_distinguished_name",
        expected_type=str,
        default=_default_organizational_unit,
        required=False,
    ).upper()

    # A secret of the same shape as the directory service account, for a
    # dedicated FSx join account. Unset: the SVM joins with the directory-wide
    # service account.
    _service_account_secret_arn: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_ontap.service_account_secret_arn",
        expected_type=str,
        default="",
        required=False,
    )

    _secret_name = (
        f"/edh/{user_specified_variables.cluster_id}/FSxOntapAdminPassword{fs_key}"
    )
    _fsx_admin_password = secretsmanager_helper.create_secret(
        scope=scope,
        construct_id=f"FSxOntapAdminPassword{fs_key}",
        secret_name=_secret_name,
        secret_string_template=json.dumps({"username": "fsxadmin"}),
        kms_key_id=(
            scope.soca_resources["secretsmanager_kms_key_id"]
            if scope.soca_resources["secretsmanager_kms_key_id"]
            else None
        ),
    )

    # Find all private subnets VPC to deploy FSxONTAP. Note Only 2 can be configured
    # Associate FSxN with all Private Route Tables of your VPC

    _vpc_subnets_id: list = []
    _route_table_ids: list = []

    logger.debug(
        f"FSx/ONTAP - User selected the following private subnets: {user_specified_variables.private_subnets=}"
    )

    # Determine our subnet usage
    # did we select private subnets / existing resources during installation?
    _fsx_ontap_source_subnets: dict = {}

    if user_specified_variables.private_subnets is not None:
        logger.debug(
            "FSx/ONTAP - User selected subnets - probable Existing Resources installation"
        )
        for _sn in user_specified_variables.private_subnets:
            # ['subnet-123,us-east-1b', ...]
            _sn_id: str = _sn.split(",")[0]
            if _sn_id not in _fsx_ontap_source_subnets:
                # route_table_id comes later
                _fsx_ontap_source_subnets[_sn_id] = {
                    "subnet_id": _sn_id,
                }
                logger.debug(
                    f"FSx/ONTAP - User selected the following private subnet: {_sn_id=} / AZ: {_sn.split(',')[1]}"
                )
            else:
                logger.fatal(
                    f"FSx/ONTAP - Duplicate subnet {_sn_id} selected. Subnets now {_fsx_ontap_source_subnets=}. Probable defect?"
                )
                sys.exit(1)

        # Now that we have built up _fsx_ontap_source_subnets, we need to populate the route table info
        _rt_dict: dict = {}
        if _is_multi_az:
            _rt_dict = get_subnet_route_table_by_subnet_id(
                subnet_ids=list(_fsx_ontap_source_subnets.keys())
            )

            if not _rt_dict:
                logger.fatal(
                    f"FSx/ONTAP - Unable to lookup route tables for {_fsx_ontap_source_subnets=}"
                )
                sys.exit(1)

        for _sn_id in _rt_dict:
            _rt_id: str = _rt_dict.get(_sn_id, "")
            if not _rt_id:
                logger.fatal(
                    f"FSx/ONTAP - Unable to lookup route table for subnet {_sn_id}"
                )
                sys.exit(1)
            logger.debug(
                f"FSx/ONTAP - Using Route Table {_rt_id} for subnet {_sn_id}"
            )
            _fsx_ontap_source_subnets[_sn_id].update({"route_table_id": _rt_id})

    else:
        # New VPC
        logger.debug(
            "FSx/ONTAP - No User selected subnets - probable New VPC installation"
        )
        for _sn in (
            scope.soca_resources["vpc"]
            .select_subnets(
                subnet_type=ec2_helper.private_subnet_type(
                    scope.soca_resources["vpc"]
                )
            )
            .subnets
        ):
            if _sn.subnet_id not in _fsx_ontap_source_subnets:
                _fsx_ontap_source_subnets[_sn.subnet_id] = {
                    "subnet_id": _sn.subnet_id,
                    "route_table_id": _sn.route_table.route_table_id,
                }
                logger.debug(
                    f"FSx/ONTAP - Using VPC subnet {_sn.subnet_id} / RTB: {_sn.route_table.route_table_id} . Subnets now {_fsx_ontap_source_subnets=}"
                )
            else:
                logger.fatal(
                    f"FSx/ONTAP - Duplicate subnet {_sn.subnet_id} selected. Subnets now {_fsx_ontap_source_subnets=}. Probable defect?"
                )
                sys.exit(1)

    logger.debug(
        f"FSx/ONTAP - Final FSx/Source Subnets/RTB for consideration: {_fsx_ontap_source_subnets=}"
    )

    for _subnet in list(_fsx_ontap_source_subnets.keys()):
        if _subnet not in _vpc_subnets_id:

            logger.debug(f"FSx/ONTAP - Adding VPC subnet {_subnet}")
            _vpc_subnets_id.append(_subnet)

            if not _is_multi_az:
                continue

            _route_id = _fsx_ontap_source_subnets.get(_subnet, {}).get(
                "route_table_id", ""
            )
            if not _route_id:
                logger.fatal(
                    f"FSx/ONTAP - Unable to lookup route table for subnet {_subnet}"
                )
                sys.exit(1)

            if _route_id not in _route_table_ids:
                _route_table_ids.append(_route_id)
                logger.debug(
                    f"FSx/ONTAP - Adding Route Table {_route_id} . Route Tables now {_route_table_ids=}"
                )
            else:
                # This is just when multiple subnets share the same route table, which is fine
                logger.info(
                    f"FSx/ONTAP - Route Table {_route_id} already exists for filesystem consideration. Route Tables now {_route_table_ids=} (not an indication of a problem)"
                )
        else:
            # This gets a warning as it shouldn't happen
            logger.warning(
                f"FSx/ONTAP - Subnet {_subnet} already exists. Subnets now {_vpc_subnets_id=}.  Defect?"
            )

    # Determine KMS config
    _kms_key_id = get_kms_key_id(
        config_key_names=[
            f"Config.storage.{fs_key}.kms_key_id",  # The proper location providing per-fs keys
            "Config.storage.kms_key_id",  # Fallback to a global storage kms_key_id
        ],
        allow_global_default=True,
    )
    logger.debug(f"FSx KMS for {fs_key}: {_kms_key_id}")

    # Create the Security group for the filesystem
    scope.soca_resources[f"fs_{fs_key}_sg"] = (
        security_groups_helper.create_security_groups(
            scope=scope,
            construct_id=f"FSxOntap{fs_key.capitalize()}SecurityGroup",
            vpc=scope.soca_resources["vpc"],
            allow_all_outbound=True,
            allow_all_ipv6_outbound=True,
            description=f"FSx/ONTAP {fs_key.capitalize()} Security Group",
        )
    )
    Tags.of(scope.soca_resources[f"fs_{fs_key}_sg"]).add(
        key="Name",
        value=f"{user_specified_variables.cluster_id}-ONTAP{fs_key.capitalize()}SG",
    )

    # Create our rules (TCP and UDP) for each peer expected to consume the filesystem
    # https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/limit-access-security-groups.html
    for _sg_peer in [
        f"fs_{fs_key}_sg",
        "compute_node_sg",
        "vdi_node_sg",
        "target_node_sg",
        "controller_sg",
        "login_node_sg",
    ]:
        for _port, _desc in {
            "22-11105": f"Allow FSx/ONTAP from {_sg_peer}"
        }.items():
            logger.debug(f"Adding TCP {_port} for {_sg_peer}")
            _rules: list[ec2.Port] = []
            if "-" in _port:
                _from_port: int = int(_port.split("-")[0])
                _to_port: int = int(_port.split("-")[1])
                _rules.append(
                    ec2.Port.tcp_range(start_port=_from_port, end_port=_to_port)
                )
                _rules.append(
                    ec2.Port.udp_range(start_port=_from_port, end_port=_to_port)
                )
            else:
                _rules.append(ec2.Port.tcp(int(_port)))
                _rules.append(ec2.Port.udp(int(_port)))

            for _rule in _rules:
                logger.debug(f"Adding ingress rule for {_rule}")
                security_groups_helper.create_ingress_rule(
                    security_group=scope.soca_resources[f"fs_{fs_key}_sg"],
                    peer=scope.soca_resources[_sg_peer],
                    connection=_rule,
                    description=f"{_sg_peer} {_port}",
                )

    if not _vpc_subnets_id:
        _die(f"FSx/ONTAP {_deployment_type} requires at least one private subnet")

    _subnet_ids: list = _vpc_subnets_id[: 2 if _is_multi_az else 1]

    if _is_multi_az and len(_vpc_subnets_id) < 2:
        _die(f"FSx/ONTAP {_deployment_type} requires two private subnets")

    _endpoint_ip_address_range = None
    if _is_multi_az:
        _endpoint_ip_address_range = _resolve_ontap_endpoint_range(
            scope,
            fs_key=fs_key,
            get_config_key=get_config_key,
            user_specified_variables=user_specified_variables,
            get_vpc_ip_inventory=get_vpc_ip_inventory,
        )

    # Multi-AZ only: Single-AZ is given no route tables and manages no routes.
    _route_table_tagger = None
    if _is_multi_az:
        _route_table_tagger = _tag_route_tables_for_fsx(
            scope,
            fs_key=fs_key,
            route_table_ids=_route_table_ids,
            user_specified_variables=user_specified_variables,
        )

    _ontap_configuration_property = _build_ontap_configuration_property(
        deployment_type=_deployment_type,
        throughput_capacity=_throughput_capacity,
        automatic_backup_retention_days=_automatic_backup_retention_days,
        daily_automatic_backup_start_time=_daily_automatic_backup_start_time,
        fsx_admin_password=secretsmanager_helper.resolve_secret_as_str(
            secret_construct=_fsx_admin_password, password_key="password"
        ),
        preferred_subnet_id=_vpc_subnets_id[0],
        route_table_ids=_route_table_ids,
        endpoint_ip_address_range=_endpoint_ip_address_range,
    )

    # Define the FSx for ONTAP filesystem
    _network_type = _ontap_network_type(
        scope,
        fs_key=fs_key,
        subnet_ids=_subnet_ids,
        user_specified_variables=user_specified_variables,
        get_vpc_ip_inventory=get_vpc_ip_inventory,
    )

    if _network_type:
        logger.info(
            f"FSx/ONTAP {fs_key} network type {_network_type}. FSx selects the IPv6 "
            "endpoint range from the VPC IPv6 CIDRs."
        )

    _ontap_filesystem = fsx.CfnFileSystem(
        scope,
        f"FSxOntap{fs_key.capitalize()}",
        subnet_ids=_subnet_ids,
        file_system_type="ONTAP",
        kms_key_id=_kms_key_id if _kms_key_id else "alias/aws/fsx",
        storage_capacity=_storage_capacity,
        network_type=_network_type,
        ontap_configuration=_ontap_configuration_property,
        security_group_ids=[
            scope.soca_resources[f"fs_{fs_key}_sg"].security_group_id
        ],
        tags=[
            {
                "key": "Name",
                "value": f"{user_specified_variables.cluster_id}-{fs_key.capitalize()}",
            },
            {
                "key": "edh:BackupPlan",
                "value": user_specified_variables.cluster_id,
            },
            {"key": "edh:FsxAdminSecretName", "value": _secret_name},
        ],
    )

    # The tag has to be on the route tables before FSx adds its routes.
    if _route_table_tagger is not None:
        _ontap_filesystem.node.add_dependency(_route_table_tagger)

    # Create the SVM
    if not scope.directory_service_resource_setup.get("domain_controller_ips", []):
        logger.fatal(
            "Unable to retrieve Domain Controller IPs. If using existing AD, you must specific dc_ips"
        )
        sys.exit(1)

    logger.debug(
        f"Using AD/DC IP addresses: {scope.directory_service_resource_setup.get('domain_controller_ips')}"
    )

    # The SVM is created WITHOUT its AD configuration; the controller bootstrap
    # joins it. AWS::FSx::StorageVirtualMachine creates and joins in one atomic
    # resource, so session-security-for-ad-ldap cannot be set first, and a
    # domain controller requiring LDAP signing refuses ONTAP's unsigned bind.
    scope.soca_resources[f"fs_{fs_key}"] = fsx.CfnStorageVirtualMachine(
        scope,
        f"SVMFSxOntap{fs_key.capitalize()}",
        file_system_id=_ontap_filesystem.ref,
        name=f"SVMFSxOntap{fs_key.capitalize()}",
        root_volume_security_style="UNIX",
    )

    # Join parameters the bootstrap cannot derive from the UserDirectory config.
    if not hasattr(scope, "soca_filesystems_svm_domain_join"):
        scope.soca_filesystems_svm_domain_join = {}
    scope.soca_filesystems_svm_domain_join[fs_key] = {
        "svm_netbios_name": _netbios_name,
        "svm_organizational_unit": _organizational_unit_distinguished_name,
        "svm_file_system_administrators_group": _file_system_administrators_group,
        "svm_service_account_secret_arn": _service_account_secret_arn,
    }

    if scope.directory_service_resource_setup.get("use_existing_directory") is False:
        scope.soca_resources[f"fs_{fs_key}"].node.add_dependency(
            scope.directory_service_resource_setup.get("ds")
        )

    _volume = fsx.CfnVolume(
        scope,
        f"VolumeFSxOntap{fs_key.capitalize()}",
        name=f"VolumeFSxOntap{fs_key.capitalize()}",
        volume_type="ONTAP",
        ontap_configuration=fsx.CfnVolume.OntapConfigurationProperty(
            storage_virtual_machine_id=scope.soca_resources[
                f"fs_{fs_key}"
            ].attr_storage_virtual_machine_id,
            ontap_volume_type="RW",
            storage_efficiency_enabled="true",
            volume_style="FLEXVOL",
            junction_path=_junction_path,
            size_in_bytes=str(_storage_capacity * 1024**3),
            security_style="UNIX",
        ),
        tags=[CfnTag(key="edh:OntapFirstSetup", value="true")],
    )

    return str(_volume.attr_volume_id)


_OPENZFS_DEPLOYMENT_TYPES = fsx_pricing.OPENZFS_DEPLOYMENT_TYPES


def _openzfs_configuration_property(
    *,
    deployment_type,
    throughput_capacity,
    automatic_backup_retention_days,
    daily_automatic_backup_start_time,
    preferred_subnet_id=None,
    route_table_ids=None,
    endpoint_ip_address_range=None,
):
    _kwargs: dict = {
        "deployment_type": deployment_type,
        "throughput_capacity": throughput_capacity,
        "automatic_backup_retention_days": automatic_backup_retention_days,
        "daily_automatic_backup_start_time": daily_automatic_backup_start_time,
        "root_volume_configuration": fsx.CfnFileSystem.RootVolumeConfigurationProperty(
            nfs_exports=[
                fsx.CfnFileSystem.NfsExportsProperty(
                    client_configurations=[
                        fsx.CfnFileSystem.ClientConfigurationsProperty(
                            clients="*",
                            options=["rw", "crossmnt"],
                        )
                    ]
                )
            ]
        ),
    }
    if _OPENZFS_DEPLOYMENT_TYPES[deployment_type]["multi_az"]:
        _kwargs.update(
            {
                "preferred_subnet_id": preferred_subnet_id,
                "route_table_ids": route_table_ids,
                "endpoint_ip_address_range": endpoint_ip_address_range,
            }
        )
    return fsx.CfnFileSystem.OpenZFSConfigurationProperty(**_kwargs)


def resolve_openzfs_deployment_type(*, configured, region, probe):
    _configured = (
        str(configured or "").upper()
        or fsx_pricing.OPENZFS_DEFAULT_DEPLOYMENT_TYPE
    )
    _auto_family = fsx_pricing.openzfs_auto_family(_configured)

    if _auto_family:
        if not probe:
            _fallback = (
                fsx_pricing.OPENZFS_FALLBACK_MULTI_AZ
                if _auto_family == "MULTI_AZ"
                else fsx_pricing.OPENZFS_FALLBACK_SINGLE_AZ
            )
            logger.warning(
                f"Pricing API unavailable for {region}; using {_fallback} unverified"
            )
            return _fallback, "auto-fallback (unverified)"

        _options = probe.get(region, {}).get("OpenZFS", [])
        _preference = fsx_pricing.openzfs_deployment_preference(
            _options, multi_az=_auto_family == "MULTI_AZ"
        )
        if not _preference:
            _family = "Multi-AZ" if _auto_family == "MULTI_AZ" else "Single-AZ"
            _die(
                f"No {_family} FSx/OpenZFS type in {region}; offered: "
                f"{sorted(_options) or 'none'}"
            )
        return _preference[0], _configured.lower()

    if _configured not in _OPENZFS_DEPLOYMENT_TYPES:
        _die(
            f"Config.storage.<fs>.fsx_openzfs.deployment_type must be one of "
            f"{sorted(_OPENZFS_DEPLOYMENT_TYPES)}, got {_configured}"
        )

    return _configured, "configured"


def _openzfs_subnet_targets(
    scope,
    *,
    user_specified_variables=None,
    get_subnet_route_table_by_subnet_id=None,
    multi_az=False,
):
    _source: dict = {}

    if user_specified_variables.private_subnets is not None:
        for _sn in user_specified_variables.private_subnets:
            _sn_id = _sn.split(",")[0]
            _source.setdefault(_sn_id, {"subnet_id": _sn_id})

        if multi_az:
            _rt_dict = get_subnet_route_table_by_subnet_id(
                subnet_ids=list(_source.keys())
            )
            if not _rt_dict:
                _die(f"FSx/OpenZFS - Unable to lookup route tables for {_source=}")
            for _sn_id in _source:
                _rt_id = _rt_dict.get(_sn_id, "")
                if not _rt_id:
                    _die(
                        f"FSx/OpenZFS - Unable to lookup route table for subnet {_sn_id}"
                    )
                _source[_sn_id]["route_table_id"] = _rt_id
    else:
        for _sn in (
            scope.soca_resources["vpc"]
            .select_subnets(
                subnet_type=ec2_helper.private_subnet_type(
                    scope.soca_resources["vpc"]
                )
            )
            .subnets
        ):
            _source[_sn.subnet_id] = {
                "subnet_id": _sn.subnet_id,
                "route_table_id": _sn.route_table.route_table_id,
            }

    _subnet_ids = list(_source)
    _route_table_ids: list = []
    if multi_az:
        for _info in _source.values():
            _rt_id = _info.get("route_table_id", "")
            if _rt_id and _rt_id not in _route_table_ids:
                _route_table_ids.append(_rt_id)

    return _subnet_ids, _route_table_ids


def _storage_build_fsx_openzfs_filesystem(
    scope,
    fs_key: str,
    *,
    get_config_key=None,
    get_kms_key_id=None,
    user_specified_variables=None,
    get_subnet_route_table_by_subnet_id=None,
    get_vpc_ip_inventory=None,
):
    logger.debug(f"_storage_build_fsx_openzfs_filesystem called for {fs_key}")

    _configured_deployment_type: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_openzfs.deployment_type",
        expected_type=str,
        required=False,
        default=fsx_pricing.OPENZFS_DEFAULT_DEPLOYMENT_TYPE,
    ).upper()

    _probe: dict = {}
    if fsx_pricing.openzfs_auto_family(_configured_deployment_type):
        _probe = scope.get_fsx_deployment_options_by_region(
            region=user_specified_variables.region
        )

    _deployment_type, _deployment_type_source = resolve_openzfs_deployment_type(
        configured=_configured_deployment_type,
        region=user_specified_variables.region,
        probe=_probe,
    )
    logger.info(
        f"FSx/OpenZFS {fs_key}: {_deployment_type} "
        f"({_deployment_type_source}) in {user_specified_variables.region}"
    )

    if _deployment_type not in _OPENZFS_DEPLOYMENT_TYPES:
        _die(
            f"Config.storage.{fs_key}.fsx_openzfs.deployment_type must be one "
            f"of {sorted(_OPENZFS_DEPLOYMENT_TYPES)}, got {_deployment_type}"
        )

    _spec = _OPENZFS_DEPLOYMENT_TYPES[_deployment_type]
    _throughput_capacity: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_openzfs.throughput_capacity",
        expected_type=int,
        required=False,
        default=0,
    )
    if not _throughput_capacity:
        _throughput_capacity = _spec["default_throughput"]
    elif _throughput_capacity not in _spec["throughputs"]:
        _die(
            f"Invalid throughput_capacity {_throughput_capacity} for "
            f"{_deployment_type}. Accepted values: {list(_spec['throughputs'])}"
        )

    _storage_capacity: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_openzfs.storage_capacity",
        expected_type=int,
        required=False,
        default=64,
    )
    if _storage_capacity < 64:
        _die(
            f"Config.storage.{fs_key}.fsx_openzfs.storage_capacity must be at "
            f"least 64 GiB"
        )

    _automatic_backup_retention_days: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_openzfs.automatic_backup_retention_days",
        expected_type=int,
        required=False,
        default=7,
    )
    _daily_automatic_backup_start_time: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_openzfs.daily_automatic_backup_start_time",
        expected_type=str,
        required=False,
        default="03:00",
    )

    _multi_az = _spec["multi_az"]
    _subnet_ids, _route_table_ids = _openzfs_subnet_targets(
        scope,
        user_specified_variables=user_specified_variables,
        get_subnet_route_table_by_subnet_id=get_subnet_route_table_by_subnet_id,
        multi_az=_multi_az,
    )

    if _multi_az and len(_subnet_ids) < 2:
        _die("FSx/OpenZFS MULTI_AZ_1 requires two private subnets")
    if not _subnet_ids:
        _die(f"FSx/OpenZFS - no private subnets available for {fs_key}")

    _subnet_ids = _subnet_ids[: 2 if _multi_az else 1]

    _kms_key_id = get_kms_key_id(
        config_key_names=[
            f"Config.storage.{fs_key}.kms_key_id",
            "Config.storage.kms_key_id",
        ],
        allow_global_default=True,
    )

    scope.soca_resources[f"fs_{fs_key}_sg"] = (
        security_groups_helper.create_security_groups(
            scope=scope,
            construct_id=f"FSxOpenZfs{fs_key.capitalize()}SecurityGroup",
            vpc=scope.soca_resources["vpc"],
            allow_all_outbound=True,
            allow_all_ipv6_outbound=True,
            description=f"FSx/OpenZFS {fs_key.capitalize()} Security Group",
        )
    )
    Tags.of(scope.soca_resources[f"fs_{fs_key}_sg"]).add(
        key="Name",
        value=f"{user_specified_variables.cluster_id}-OpenZFS{fs_key.capitalize()}SG",
    )

    for _sg_peer in [
        "compute_node_sg",
        "vdi_node_sg",
        "controller_sg",
        "login_node_sg",
        "target_node_sg",
    ]:
        security_groups_helper.create_ingress_rule(
            security_group=scope.soca_resources[f"fs_{fs_key}_sg"],
            peer=ec2.Peer.security_group_id(
                scope.soca_resources[_sg_peer].security_group_id
            ),
            connection=ec2.Port.tcp(2049),
            description=f"Allow NFS from {_sg_peer}",
        )

    _openzfs_configuration = _openzfs_configuration_property(
        deployment_type=_deployment_type,
        throughput_capacity=_throughput_capacity,
        automatic_backup_retention_days=_automatic_backup_retention_days,
        daily_automatic_backup_start_time=_daily_automatic_backup_start_time,
        preferred_subnet_id=_subnet_ids[0],
        route_table_ids=_route_table_ids,
        endpoint_ip_address_range=(
            _resolve_openzfs_endpoint_range(
                scope,
                fs_key=fs_key,
                get_config_key=get_config_key,
                user_specified_variables=user_specified_variables,
                get_vpc_ip_inventory=get_vpc_ip_inventory,
            )
            if _multi_az
            else None
        ),
    )

    _openzfs_filesystem = fsx.CfnFileSystem(
        scope,
        f"FSxOpenZfs{fs_key.capitalize()}",
        file_system_type="OPENZFS",
        subnet_ids=_subnet_ids,
        storage_capacity=_storage_capacity,
        storage_type="SSD",
        kms_key_id=_kms_key_id if _kms_key_id else "alias/aws/fsx",
        open_zfs_configuration=_openzfs_configuration,
        security_group_ids=[
            scope.soca_resources[f"fs_{fs_key}_sg"].security_group_id
        ],
        tags=[
            {
                "key": "Name",
                "value": f"{user_specified_variables.cluster_id}-{fs_key.capitalize()}",
            },
            {
                "key": "edh:BackupPlan",
                "value": user_specified_variables.cluster_id,
            },
        ],
    )

    return str(_openzfs_filesystem.ref)


def _storage_build_fsx_lustre_filesystem(
    scope,
    fs_key: str,
    *,
    get_config_key=None,
    get_kms_key_id=None,
    user_specified_variables=None,
):
    """
    Build an FSx/Lustre filesystem.
    """

    logger.debug(f"_storage_build_fsx_filesystem called for {fs_key}")

    _storage_type: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_lustre.storage_type",
        required=False,
        expected_type=str,
        default="SSD",
    ).upper()

    _deployment_type: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_lustre.deployment_type",
        expected_type=str,
        required=False,
        default="PERSISTENT_2",
    ).upper()

    _per_unit_storage_throughput: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_lustre.per_unit_storage_throughput",
        expected_type=int,
        required=False,
        default=125 if _deployment_type == "PERSISTENT_2" else 100,
    )

    _drive_cache_type: str = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_lustre.drive_cache_type",
        required=False,
        expected_type=str,
        default="READ",
    ).upper()

    _storage_capacity: int = get_config_key(
        key_name=f"Config.storage.{fs_key}.fsx_lustre.storage_capacity",
        expected_type=int,
        required=False,
        default=1200 if _deployment_type == "PERSISTENT_2" else 300,
    )

    match _storage_type:
        case "SSD":
            if _deployment_type in {"PERSISTENT_1", "PERSISTENT_2"}:
                lustre_configuration = (
                    fsx.CfnFileSystem.LustreConfigurationProperty(
                        per_unit_storage_throughput=_per_unit_storage_throughput,
                        deployment_type=_deployment_type,
                    )
                )
            else:
                lustre_configuration = (
                    fsx.CfnFileSystem.LustreConfigurationProperty(
                        deployment_type=_deployment_type
                    )
                )
        case "HDD":
            lustre_configuration = (
                fsx.CfnFileSystem.LustreConfigurationProperty(
                    deployment_type=_deployment_type,
                    per_unit_storage_throughput=_per_unit_storage_throughput,
                    drive_cache_type=_drive_cache_type,
                )
            )
        case _:
            raise ValueError(f"Invalid storage type: {_storage_type} for {fs_key}")

    # Determine KMS config
    _kms_key_id = get_kms_key_id(
        config_key_names=[
            f"Config.storage.{fs_key}.kms_key_id",  # The proper location providing per-fs keys
            "Config.storage.kms_key_id",  # Fallback to a global storage kms_key_id
        ],
        allow_global_default=True,
    )
    logger.debug(f"FSx KMS for {fs_key}: {_kms_key_id}")

    # Create the Security group for the filesystem
    scope.soca_resources[f"fs_{fs_key}_sg"] = (
        security_groups_helper.create_security_groups(
            scope=scope,
            construct_id=f"FSxLustre{fs_key.capitalize()}SecurityGroup",
            vpc=scope.soca_resources["vpc"],
            allow_all_outbound=True,
            allow_all_ipv6_outbound=True,
            description=f"FSx/Lustre {fs_key.capitalize()} Security Group",
        )
    )
    Tags.of(scope.soca_resources[f"fs_{fs_key}_sg"]).add(
        key="Name",
        value=f"{user_specified_variables.cluster_id}-FSxLustre{fs_key.capitalize()}SG",
    )

    # Create our rules for each peer expected to consume the filesystem
    for _sg_peer in [
        f"fs_{fs_key}_sg",
        "compute_node_sg",
        "vdi_node_sg",
        "controller_sg",
        "login_node_sg",
        "target_node_sg",
    ]:
        for _tcp_port_spec in {"988", "1018-1023"}:
            logger.debug(f"Adding TCP {_tcp_port_spec} for {_sg_peer}")

            if "-" in _tcp_port_spec:
                _tcp_from_port: int = int(_tcp_port_spec.split("-")[0])
                _tcp_to_port: int = int(_tcp_port_spec.split("-")[1])
                _conn_spec: ec2.Port = ec2.Port.tcp_range(
                    start_port=_tcp_from_port, end_port=_tcp_to_port
                )
            else:
                _conn_spec: ec2.Port = ec2.Port.tcp(int(_tcp_port_spec))

            logger.debug(f"Adding ingress rule for {_conn_spec}")
            security_groups_helper.create_ingress_rule(
                security_group=scope.soca_resources[f"fs_{fs_key}_sg"],
                peer=scope.soca_resources[_sg_peer],
                connection=_conn_spec,
                description=f"Allow FSx/Lustre from {_sg_peer}",
            )

    scope.soca_resources[f"fs_{fs_key}"] = fsx.CfnFileSystem(
        scope,
        f"FSxLustre{fs_key.capitalize()}",
        file_system_type="LUSTRE",
        subnet_ids=[
            scope.soca_resources["vpc"]
            .select_subnets(
                subnet_type=ec2_helper.private_subnet_type(
                    scope.soca_resources["vpc"]
                )
            )
            .subnets[0]
            .subnet_id
        ],
        lustre_configuration=lustre_configuration,
        security_group_ids=[
            scope.soca_resources[f"fs_{fs_key}_sg"].security_group_id
        ],
        storage_capacity=_storage_capacity,
        storage_type=_storage_type,
        kms_key_id=_kms_key_id if _kms_key_id else None,
    )

    scope.soca_resources[f"fs_{fs_key}"].node.add_dependency(
        scope.soca_resources[f"fs_{fs_key}_sg"]
    )

    Tags.of(scope.soca_resources[f"fs_{fs_key}"]).add(
        "Name", f"{user_specified_variables.cluster_id}-{fs_key.capitalize()}"
    )
    Tags.of(scope.soca_resources[f"fs_{fs_key}"]).add(
        "edh:BackupPlan", user_specified_variables.cluster_id
    )

    # Return our FSx/L ID for registration
    return str(scope.soca_resources[f"fs_{fs_key}"].ref)

def _storage_build_efs_filesystem(
    scope,
    fs_key: str,
    *,
    get_config_key=None,
    get_kms_key_id=None,
    user_specified_variables=None,
):
    """
    Build an EFS filesystem.
    """
    logger.debug(f"_storage_build_efs_filesystem called for {fs_key}")
    _kms_key_id: str = get_kms_key_id(
        config_key_names=[
            f"Config.storage.{fs_key}.kms_key_id",
            "Config.storage.kms_key_id",
        ],
        allow_global_default=True,
    )
    if _kms_key_id:
        logger.debug(f"EFS KMS for {fs_key}: {_kms_key_id}")

    scope.soca_resources[f"fs_{fs_key}"] = efs.CfnFileSystem(
        scope,
        id=f"EFS{fs_key.capitalize()}",
        encrypted=True,
        kms_key_id=_kms_key_id if _kms_key_id else "alias/aws/elasticfilesystem",
        throughput_mode=get_config_key(
            key_name=f"Config.storage.{fs_key}.efs.throughput_mode",
            required=False,
            expected_type=str,
            default="bursting",
        ),
        file_system_tags=[
            efs.CfnFileSystem.ElasticFileSystemTagProperty(
                key="edh:BackupPlan", value=user_specified_variables.cluster_id
            ),
            efs.CfnFileSystem.ElasticFileSystemTagProperty(
                key="Name",
                value=f"{user_specified_variables.cluster_id}-{fs_key.capitalize()}",
            ),
        ],
        lifecycle_policies=[
            efs.CfnFileSystem.LifecyclePolicyProperty(
                transition_to_ia=get_config_key(
                    key_name=f"Config.storage.{fs_key}.efs.transition_to_ia",
                    required=False,
                    expected_type=str,
                    default="AFTER_30_DAYS",
                )
            )
        ],
        performance_mode=get_config_key(
            key_name=f"Config.storage.{fs_key}.efs.performance_mode",
            required=False,
            expected_type=str,
            default="generalPurpose",
        ),
    )

    if (
        get_config_key(f"Config.storage.{fs_key}.efs.deletion_policy").upper()
        == "RETAIN"
    ):
        scope.soca_resources[f"fs_{fs_key}"].cfn_options.deletion_policy = (
            CfnDeletionPolicy.RETAIN
        )

    # Create the Security group for the filesystem
    scope.soca_resources[f"fs_{fs_key}_sg"] = (
        security_groups_helper.create_security_groups(
            scope=scope,
            construct_id=f"EFS{fs_key.capitalize()}SecurityGroup",
            vpc=scope.soca_resources["vpc"],
            allow_all_outbound=True,
            allow_all_ipv6_outbound=True,
            description=f"EFS {fs_key.capitalize()} Security Group",
        )
    )
    Tags.of(scope.soca_resources[f"fs_{fs_key}_sg"]).add(
        key="Name",
        value=f"{user_specified_variables.cluster_id}-EFS{fs_key.capitalize()}SG",
    )

    # Create our rules for each SG expected to consume the filesystem
    for _sg_peer in [
        "compute_node_sg",
        "vdi_node_sg",
        "controller_sg",
        "login_node_sg",
        "target_node_sg",
    ]:
        for _tcp_port in {2049}:
            security_groups_helper.create_ingress_rule(
                security_group=scope.soca_resources[f"fs_{fs_key}_sg"],
                peer=scope.soca_resources[_sg_peer],
                connection=ec2.Port.tcp(_tcp_port),
                description=f"Allow NFS from {_sg_peer}",
            )

    # Where do we need EFS mount points created?
    _efs_mount_subnets: list = []
    if not user_specified_variables.vpc_id:
        for _sn_id in [
            *scope.soca_resources["vpc"].isolated_subnets,
            *scope.soca_resources["vpc"].private_subnets,
        ]:
            if _sn_id.subnet_id not in _efs_mount_subnets:
                logger.debug(
                    f"Adding subnet for EFS mountpoint: {_sn_id.subnet_id}"
                )
                _efs_mount_subnets.append(_sn_id.subnet_id)

    else:
        # Existing subnets selected
        # Note - cannot include multiple subnets in a single AZ
        # TODO FIXME - deconflict the subnet/AZs
        # _subnets_for_efs_mounts: list = [*user_specified_variables.private_subnets, *user_specified_variables.public_subnets]
        _subnets_for_efs_mounts: list = [*user_specified_variables.private_subnets]

        logger.debug(
            f"Using existing subnets for EFS mountpoint: {_subnets_for_efs_mounts}"
        )
        for _sn_id in _subnets_for_efs_mounts:
            _exact_subnet_id = _sn_id.split(",")[0]
            if _exact_subnet_id not in _efs_mount_subnets:
                logger.debug(
                    f"Adding subnet for EFS mountpoint: {_exact_subnet_id}"
                )
                _efs_mount_subnets.append(_exact_subnet_id)

    # Complete list of subnets needing EFS mount points

    logger.debug(f"Creating EFS mount targets for {fs_key} - {_efs_mount_subnets}")

    for _i in range(len(_efs_mount_subnets)):
        logger.debug(
            f"Creating EFS mount target for {fs_key} - {_efs_mount_subnets[_i]}"
        )
        _efs_mt = efs.CfnMountTarget(
            scope,
            id=f"EFS{fs_key.capitalize()}MountTarget{_i + 1}",
            file_system_id=scope.soca_resources[f"fs_{fs_key}"].ref,
            security_groups=[
                scope.soca_resources[f"fs_{fs_key}_sg"].security_group_id,
            ],
            subnet_id=_efs_mount_subnets[_i],
        )
        # _efs_mt.node.add_dependency(
        #     scope.soca_resources[f"fs_{fs_key}"],
        #     scope.soca_resources[f"fs_{fs_key}_sg"],
        # )

    # Return our FS_ID for register process
    return str(scope.soca_resources[f"fs_{fs_key}"].attr_file_system_id)
