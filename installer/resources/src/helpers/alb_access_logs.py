#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Access logging for the web Application Load Balancer."""

import logging

from aws_cdk import Aws, Duration, RemovalPolicy
from aws_cdk import aws_elasticloadbalancingv2 as elbv2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3 as s3

logger = logging.getLogger("soca_logger")

LIFECYCLE_RULE_ID = "ExpireAlbAccessLogs"
BUCKET_MODES = ("dedicated", "existing")


def configure_alb_access_logs(
    scope,
    *,
    alb: elbv2.ApplicationLoadBalancer,
    get_config_key,
    user_specified_variables,
) -> None:
    """Send the web ALB access logs to S3 and let the controller manage them."""
    if not get_config_key(
        key_name="Config.network.alb_access_logs.enabled",
        expected_type=bool,
        required=False,
        default=True,
    ):
        logger.info("ALB access logs disabled")
        return

    _cluster_id = user_specified_variables.cluster_id
    _mode = str(
        get_config_key(
            key_name="Config.network.alb_access_logs.bucket_mode",
            expected_type=str,
            required=False,
            default="dedicated",
        )
    ).strip().lower()
    if _mode not in BUCKET_MODES:
        raise ValueError(
            f"Config.network.alb_access_logs.bucket_mode must be one of {list(BUCKET_MODES)} (got '{_mode}')"
        )
    _prefix = str(
        get_config_key(
            key_name="Config.network.alb_access_logs.bucket_prefix",
            expected_type=str,
            required=False,
            default="alb",
        )
        or ""
    ).strip("/")
    _retention_days = get_config_key(
        key_name="Config.network.alb_access_logs.retention_days",
        expected_type=int,
        required=False,
        default=90,
    )

    if _mode == "existing":
        _bucket_name = get_config_key(
            key_name="Config.network.alb_access_logs.existing_bucket",
            expected_type=str,
            required=True,
        )
        _bucket = s3.Bucket.from_bucket_name(
            scope, "AlbAccessLogsExistingBucket", _bucket_name
        )
    else:
        _bucket_name = (
            f"{_cluster_id}-alb-logs-{Aws.ACCOUNT_ID}-{scope.deployment_id[:8]}"
        )
        _bucket = s3.Bucket(
            scope,
            "AlbAccessLogsBucket",
            bucket_name=_bucket_name,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=False,
            removal_policy=RemovalPolicy.RETAIN,
            auto_delete_objects=False,
            lifecycle_rules=[
                s3.LifecycleRule(
                    id=LIFECYCLE_RULE_ID,
                    enabled=True,
                    expiration=Duration.days(_retention_days),
                    abort_incomplete_multipart_upload_after=Duration.days(1),
                ),
            ],
        )

    alb.log_access_logs(bucket=_bucket, prefix=_prefix or None)

    _bucket_arn = f"arn:{Aws.PARTITION}:s3:::{_bucket_name}"
    _object_arn = f"{_bucket_arn}/{_prefix}/*" if _prefix else f"{_bucket_arn}/*"
    _ctrl_role = scope.soca_resources.get("controller_role")
    if _ctrl_role is not None:
        _list = iam.PolicyStatement(actions=["s3:ListBucket"], resources=[_bucket_arn])
        if _prefix:
            _list.add_conditions({"StringLike": {"s3:prefix": [f"{_prefix}/*", _prefix]}})
        _statements = [
            _list,
            iam.PolicyStatement(
                actions=["s3:GetObject", "s3:DeleteObject"], resources=[_object_arn]
            ),
            iam.PolicyStatement(
                actions=["elasticloadbalancing:DescribeLoadBalancerAttributes"],
                resources=["*"],
            ),
            iam.PolicyStatement(
                actions=["elasticloadbalancing:ModifyLoadBalancerAttributes"],
                resources=[alb.load_balancer_arn],
            ),
        ]
        if _mode == "dedicated":
            _statements.append(
                iam.PolicyStatement(
                    actions=[
                        "s3:GetLifecycleConfiguration",
                        "s3:PutLifecycleConfiguration",
                    ],
                    resources=[_bucket_arn],
                )
            )
        _ctrl_role.attach_inline_policy(
            iam.Policy(
                scope,
                f"{_cluster_id}-AlbAccessLogsControllerPolicy",
                statements=_statements,
            )
        )

    scope._write_bulk_ssm_params(
        "BulkSSMAlbAccessLogs",
        resolved_params={
            f"/edh/{_cluster_id}/alb/access_logs/s3_bucket": _bucket_name,
            f"/edh/{_cluster_id}/alb/access_logs/s3_prefix": _prefix if _prefix else "~",
            f"/edh/{_cluster_id}/alb/access_logs/bucket_mode": _mode,
        },
    )
