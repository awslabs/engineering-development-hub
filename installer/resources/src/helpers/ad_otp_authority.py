# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
AD OTP-join authority: VPC Lambda + FIFO SQS request queue + DDB response
table that pre-creates AD computer accounts and mints one-time passwords, so
nodes join a pre-created account instead of self-creating with a standing
directory credential.

Flow:

  node  (aws sqs send-message; IAM allow on this queue ARN only; SQS
    |    attaches AWS-attested SenderId = <role-id>:<instance-id>)
    v
  FIFO SQS  {cluster_id}-ad-otp-requests.fifo  (group=instance_id, dedup)
    |  (event source mapping)
    v
  Lambda  AdOtpAuthority (VPC-attached, LDAPS-less):
    |     - trust attested SenderId, never body instance_id
    |     - msldap svc-acct (secret) -> pure-python SASL GSSAPI sign+seal /389
    |     - pre-create / idempotent-reset EDH-<hash> in per-node-type OU
    |     - set machine password (OTP) + dNSHostName + SPNs in Active Directory
    |     - write {status,hostname,otp,dc,ou} to DDB row PK = attested id
    v
  DDB  {cluster_id}-ad-otp-responses (CMK; PK=attested id; TTL)
    ^  node polls GetItem scoped by dynamodb:LeadingKeys=${aws:userid}
    |  (row-level isolation: a node can only read its own OTP row)
  node
"""
import json
import sys
import typing

from aws_cdk import Aws, Duration, Stack
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_cloudwatch_actions as cw_actions
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda
from aws_cdk import aws_lambda_event_sources as lambda_event_sources
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_ssm as ssm

from helpers import directory_domain


import logging

logger = logging.getLogger("soca_logger")

# Grants are attached to whichever of these roles exist in the deployment.
# Membership is the set of node types whose bootstrap renders
# join_activedirectory; target_node is absent because its user data is
# admin-supplied and EDH renders no AD join for it. controller_role is absent
# because the controller self-joins.
_NODE_ROLE_KEYS = (
    "compute_node_role",
    "vdi_node_role",
    "login_node_role",
    # PCS nodes render compute_node/02_setup with NodeType=pcs_node, so they
    # take the join when FeatureFlags/Hpc/JoinPCSNodesToAD is enabled.
    "pcs_node_role",
)

# The node class each of those roles identifies. The authority reads the role id
# SQS stamps into SenderId and places the computer object by this class, so the
# class is attested by the caller's own signature rather than sent in a message
# the node composes. Keys must match helpers/ad_computer_placement.NODE_CLASSES
# in the web tier, which resolves the class to a distinguished name.
_NODE_ROLE_CLASSES = {
    "compute_node_role": "compute_node",
    "vdi_node_role": "vdi_node",
    "login_node_role": "login_node",
    "pcs_node_role": "pcs_node",
}

JOIN_METHOD_KEY = "Config.directoryservice.join_method"
JOIN_METHOD_ODJ = "odj"
JOIN_METHOD_SELF_JOIN = "self_join"
_JOIN_METHODS = (JOIN_METHOD_ODJ, JOIN_METHOD_SELF_JOIN)


def odj_join_enabled(get_config_key) -> bool:
    """True when nodes join via the OTP/ODJ authority, False for self-join.

    Read by the msldap layer, this authority and the node-role GetSecretValue
    grant, which must agree. An unrecognized value exits.
    """
    _value = (
        str(
            get_config_key(
                key_name=JOIN_METHOD_KEY,
                required=False,
                default=JOIN_METHOD_ODJ,
                expected_type=str,
            )
        )
        .strip()
        .lower()
    )
    if _value not in _JOIN_METHODS:
        logger.fatal(
            f"{JOIN_METHOD_KEY} must be one of {list(_JOIN_METHODS)}, got {_value!r}"
        )
        sys.exit(1)
    return _value == JOIN_METHOD_ODJ


MSLDAP_VERSION_KEY = "Config.lambda_layers.AdOtpMsldapVersion"

# The authority's own timeout, and the web-tier call's budget inside it. A
# synchronous ODJ mint that hangs for the whole invocation is killed by Lambda
# before the per-record except can emit Failed/Stage=odj_blob or return
# batchItemFailures, so the batch fails with nothing for the mint-failed alarm
# to see. The headroom is what pays for that reporting.
_LAMBDA_TIMEOUT_SECONDS = 60
_WEB_API_REPORTING_HEADROOM_SECONDS = 15
_WEB_API_TIMEOUT_SECONDS = (
    _LAMBDA_TIMEOUT_SECONDS - _WEB_API_REPORTING_HEADROOM_SECONDS
)

# Seeded into SSM under ad_otp_join/ and read by the authority at runtime.
# otp_ttl_seconds: lifetime of a minted response row. mint_window_seconds: how
# long after a launch's first mint a repeat request is still served.
OTP_TIMING_KEY = "Config.directoryservice.ad_otp_join"
OTP_TIMING_DEFAULTS = {"otp_ttl_seconds": 900, "mint_window_seconds": 900}
OTP_TIMING_MIN_SECONDS = 300
OTP_TIMING_MAX_SECONDS = 3600


def otp_timing(get_config_key) -> dict:
    """OTP timing from the install config, each value range-checked. Exits on a bad one."""
    _timing = {}
    for _name, _default in OTP_TIMING_DEFAULTS.items():
        _value = get_config_key(
            key_name=f"{OTP_TIMING_KEY}.{_name}",
            required=False,
            default=_default,
            expected_type=int,
        )
        if (
            isinstance(_value, bool)
            or not isinstance(_value, int)
            or not OTP_TIMING_MIN_SECONDS <= _value <= OTP_TIMING_MAX_SECONDS
        ):
            logger.fatal(
                f"{OTP_TIMING_KEY}.{_name} must be an integer from "
                f"{OTP_TIMING_MIN_SECONDS} to {OTP_TIMING_MAX_SECONDS}, got {_value!r}"
            )
            sys.exit(1)
        _timing[_name] = _value
    return _timing


def require_msldap_version(get_config_key) -> str:
    """The msldap version the authority's layer is built from.

    AdOtpAuthority imports msldap at module scope on both the OTP and the ODJ
    path, so an odj cluster with this key blanked gets a Lambda whose every
    invocation raises ImportError, with nothing failing at synth. Exits here
    instead, the way an unrecognized architecture does, rather than letting
    join_method fall back to self_join and silently restore the credential on
    every node.
    """
    _version = str(
        get_config_key(
            key_name=MSLDAP_VERSION_KEY,
            required=False,
            default="",
            expected_type=str,
        )
        or ""
    ).strip()
    if not _version:
        logger.fatal(
            f"{JOIN_METHOD_KEY} is {JOIN_METHOD_ODJ}, which needs the msldap "
            f"Lambda layer, but {MSLDAP_VERSION_KEY} is empty. Set a version or "
            f"select {JOIN_METHOD_SELF_JOIN}."
        )
        sys.exit(1)
    return _version


def _node_role_classes(scope) -> list:
    """Role id to node class, for the roles this deployment actually has.

    The authority reads the role id out of the attested SenderId and places the
    computer object by this class, so the map has to be exact. Two deployments
    break that:

      * A BYO-role install imports its node roles with Role.from_role_arn, and
        role_id is not resolvable from an ARN -- CDK raises at synth.
      * That same install points vdi_node_role at the compute-node role
        (helpers/iam.py), so one role id would claim two classes and the
        authority could not tell a desktop from a compute node.

    Both are refused here rather than at the first join: without a usable map
    the authority declines every request, which is a cluster whose nodes never
    join and nothing to say why. An operator on BYO roles runs self_join until
    the authority can resolve a class another way.
    """
    _entries = []
    _seen = {}
    for _key, _class in _NODE_ROLE_CLASSES.items():
        _role = scope.soca_resources.get(_key)
        if _role is None:
            continue
        try:
            _role_id = _role.role_id
        except Exception:  # noqa: BLE001 -- imported roles have no role id
            logger.fatal(
                f"{JOIN_METHOD_KEY} is {JOIN_METHOD_ODJ}, which attests a node's "
                f"class from its instance role, but {_key} is an imported role "
                f"whose role id is not available. Let EDH create the node roles, "
                f"or select {JOIN_METHOD_SELF_JOIN}."
            )
            sys.exit(1)
        # Identity-based, not value-based: two class keys pointing at the SAME
        # role object is the BYO sharing above, while two freshly created roles
        # carry unresolved tokens that do not compare equal.
        if id(_role) in _seen:
            logger.fatal(
                f"{JOIN_METHOD_KEY} is {JOIN_METHOD_ODJ}, but {_key} and "
                f"{_seen[id(_role)]} are the same role, so the authority cannot "
                f"tell those node classes apart and would place their computer "
                f"objects in one OU. Give them separate roles, or select "
                f"{JOIN_METHOD_SELF_JOIN}."
            )
            sys.exit(1)
        _seen[id(_role)] = _key
        _entries.append({"role_id": _role_id, "node_class": _class})
    return _entries


def ad_otp_authority(
    scope,
    *,
    get_config_key=None,
    get_kms_key_id=None,
    user_specified_variables=None,
    principals_suffix=None,
    get_lambda_runtime_version=None,
):
    """Provision the OTP AD-join authority. No-op unless OTP mode is enabled."""
    if not odj_join_enabled(get_config_key):
        logger.debug(
            f"{JOIN_METHOD_KEY} is {JOIN_METHOD_SELF_JOIN}; "
            "skipping AD OTP-join authority"
        )
        return

    logger.info("Configuring AD OTP-join authority")
    _cluster_id: str = user_specified_variables.cluster_id
    _region: str = user_specified_variables.region
    _otp_timing = otp_timing(get_config_key)
    # The node bootstrap reads keys under this prefix as
    # context.get("/configuration/UserDirectory/ad_otp_join/...").
    _otp_ssm_prefix = f"/edh/{_cluster_id}/configuration/UserDirectory/ad_otp_join"

    # ----- 1. FIFO request queue + DLQ ---------------------------------
    # FIFO with message-group-id = instance_id gives per-node ordering.
    # Optional CMK via the shared get_kms_key_id resolution; falls back to
    # AWS-managed SQS encryption when no CMK is configured.
    _sqs_cmk_arn = get_kms_key_id(
        config_key_names=["Config.services.sqs.kms_key_id"],
        allow_global_default=True,
    )
    _sqs_cmk = (
        kms.Key.from_key_arn(scope, "AdOtpQueueKey", key_arn=_sqs_cmk_arn)
        if _sqs_cmk_arn
        else None
    )
    _sqs_encryption = (
        sqs.QueueEncryption.KMS if _sqs_cmk else sqs.QueueEncryption.SQS_MANAGED
    )
    _dlq = sqs.Queue(
        scope,
        "AdOtpRequestsDlq",
        queue_name=f"{_cluster_id}-ad-otp-requests-dlq.fifo",
        fifo=True,
        retention_period=Duration.days(7),
        encryption=_sqs_encryption,
        encryption_master_key=_sqs_cmk,
        enforce_ssl=True,
    )

    # Now - the actual working queue for AD OTP requests
    _queue = sqs.Queue(
        scope,
        "AdOtpRequestsQueue",
        queue_name=f"{_cluster_id}-ad-otp-requests.fifo",
        fifo=True,
        content_based_deduplication=True,
        retention_period=Duration.minutes(10),
        visibility_timeout=Duration.seconds(90),
        receive_message_wait_time=Duration.seconds(20),  # long-poll
        encryption=_sqs_encryption,
        encryption_master_key=_sqs_cmk,
        enforce_ssl=True,
        dead_letter_queue=sqs.DeadLetterQueue(queue=_dlq, max_receive_count=3),
    )
    scope.soca_resources["ad_otp_requests_queue"] = _queue

    # ----- 2. DDB response table (CMK, PK=attested id, TTL) ------------
    # TTL attribute is a cleanup backstop only (scrub-on-consume is the
    # real secret boundary, Lambda-side). PK is the AWS-attested caller
    # identity so IAM LeadingKeys row isolation (below) works as expected.
    _cmk_arn = get_kms_key_id(
        config_key_names=["Config.services.dynamodb.kms_key_id"],
        allow_global_default=True,
    )
    _cmk = (
        kms.Key.from_key_arn(scope, "AdOtpResponsesTableKey", key_arn=_cmk_arn)
        if _cmk_arn
        else None
    )
    _table = dynamodb.Table(
        scope,
        "AdOtpResponsesTable",
        table_name=f"{_cluster_id}-ad-otp-responses",
        partition_key=dynamodb.Attribute(
            name="caller_id", type=dynamodb.AttributeType.STRING
        ),
        billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
        encryption=(
            dynamodb.TableEncryption.CUSTOMER_MANAGED
            if _cmk
            else dynamodb.TableEncryption.AWS_MANAGED
        ),
        encryption_key=_cmk,
        time_to_live_attribute="ttl",
        point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
            point_in_time_recovery_enabled=False
        ),
    )
    scope.soca_resources["ad_otp_responses_table"] = _table

    # ----- 3. Lambda execution role -------------
    # Get our Service account ARN so we can allow the Lambda access to it
    _svc_secret_arn = scope.directory_service_resource_setup.get(
        "service_account_secret_arn"
    )
    _role = iam.Role(
        scope,
        "AdOtpAuthorityRole",
        description="IAM role for the AD OTP-join authority Lambda",
        assumed_by=iam.ServicePrincipal(principals_suffix["lambda"]),
        # VPC-attached: ENI create/describe/delete in the private subnets
        # so the Lambda can reach the domain controllers.
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name(
                "service-role/AWSLambdaVPCAccessExecutionRole"
            ),
        ],
    )
    _role.attach_inline_policy(
        iam.Policy(
            scope,
            "AdOtpAuthorityPolicy",
            statements=[
                iam.PolicyStatement(
                    sid="ReadDirectoryServiceAccount",
                    actions=["secretsmanager:GetSecretValue"],
                    resources=[_svc_secret_arn],
                ),
                iam.PolicyStatement(
                    sid="ConsumeOtpRequestQueue",
                    actions=[
                        "sqs:ReceiveMessage",
                        "sqs:DeleteMessage",
                        "sqs:GetQueueAttributes",
                    ],
                    resources=[_queue.queue_arn],
                ),
                iam.PolicyStatement(
                    sid="WriteOtpResponses",
                    actions=[
                        "dynamodb:PutItem",
                        "dynamodb:UpdateItem",
                        "dynamodb:DeleteItem",
                    ],
                    resources=[_table.table_arn],
                ),
                iam.PolicyStatement(
                    # Launch time for the mint ledger. DescribeInstances
                    # supports no resource types, so region is the only scope.
                    sid="ReadInstanceLaunchTime",
                    actions=["ec2:DescribeInstances"],
                    resources=["*"],
                    conditions={"StringEquals": {"ec2:Region": Aws.REGION}},
                ),
                iam.PolicyStatement(
                    sid="ReadOtpTiming",
                    actions=["ssm:GetParameters"],
                    resources=[
                        f"arn:{Aws.PARTITION}:ssm:{Aws.REGION}:{Aws.ACCOUNT_ID}"
                        f":parameter{_otp_ssm_prefix}/{_name}"
                        for _name in OTP_TIMING_DEFAULTS
                    ],
                ),
                iam.PolicyStatement(
                    sid="EmitMetrics",
                    actions=["cloudwatch:PutMetricData"],
                    resources=["*"],
                    conditions={
                        "StringEquals": {"cloudwatch:namespace": "EDH/AdOtpAuthority"}
                    },
                ),
                iam.PolicyStatement(
                    # The certificate pinned for the web-tier call.
                    # DescribeListeners supports no resource types, so region is
                    # the only scope.
                    sid="ReadWebTierListener",
                    actions=["elasticloadbalancing:DescribeListeners"],
                    resources=["*"],
                    conditions={
                        "StringEquals": {"aws:RequestedRegion": Aws.REGION}
                    },
                ),
                iam.PolicyStatement(
                    sid="ReadWebTierCertificate",
                    actions=["acm:GetCertificate"],
                    resources=[
                        f"arn:{Aws.PARTITION}:acm:{Aws.REGION}:{Aws.ACCOUNT_ID}"
                        ":certificate/*"
                    ],
                ),
                # TODO - fix resources *
                iam.PolicyStatement(
                    sid="LogsCommon",
                    actions=[
                        "logs:CreateLogGroup",
                        "logs:CreateLogStream",
                        "logs:PutLogEvents",
                    ],
                    resources=["*"],
                ),
            ],
        )
    )
    # CMK use for the response table (only when a CMK is in play; the
    # AWS-managed fallback needs no explicit grant).
    if _cmk is not None:
        _cmk.grant_encrypt_decrypt(_role)
    if _sqs_cmk is not None:
        _sqs_cmk.grant_decrypt(_role)
    scope.soca_resources["ad_otp_authority_role"] = _role

    # ----- 4. Lambda SG (egress to the domain controllers) -------------
    # TODO - scope to the AWS MAD SG if MAD in use?
    _lambda_sg = ec2.SecurityGroup(
        scope,
        "AdOtpAuthorityLambdaSG",
        vpc=scope.soca_resources["vpc"],
        description="AD OTP-join authority Lambda SG (egress to DCs + AWS endpoints)",
        allow_all_outbound=True,
    )
    scope.soca_resources["ad_otp_authority_lambda_sg"] = _lambda_sg

    # ----- 4b. Web-tier ODJ endpoint token (Windows join path) ----------
    # Windows nodes join via Offline Domain Join: the authority calls the web
    # tier over the internal LB to mint the provisioning blob. Authenticate that
    # call with a dedicated, ROUTE-SCOPED token (NOT the root API key) stored in
    # Secrets Manager (BSC5): the authority reads it to present in X-EDH-TOKEN,
    # the web tier reads it to validate the inbound call. Least-privilege grants
    # (GetSecretValue on this ARN only) on both sides. Rotated every 90 days by
    # AdOtpWebTokenRotation below.
    _web_api_token_secret = secretsmanager.Secret(
        scope,
        "AdOtpWebApiToken",
        secret_name=f"/edh/{_cluster_id}/AdOtpWebApiToken",
        description="Route-scoped token: AdOtpAuthority -> web /api/ad/offline_join",
        generate_secret_string=secretsmanager.SecretStringGenerator(
            secret_string_template=json.dumps({"principal": "ad-otp-authority"}),
            generate_string_key="token",
            exclude_punctuation=True,
            password_length=48,
        ),
    )
    scope.soca_resources["ad_otp_web_api_token_secret"] = _web_api_token_secret
    _web_api_token_secret.grant_read(_role)  # authority (caller)
    _web_validator = scope.soca_resources.get("controller_role")  # web tier today
    if _web_validator is not None:
        _web_api_token_secret.grant_read(_web_validator)
    # Publish the ARN so the web-tier guard can resolve + validate the token.
    ssm.StringParameter(
        scope,
        "AdOtpWebApiTokenSecretArnParam",
        parameter_name=(
            f"/edh/{_cluster_id}/configuration/UserDirectory/ad_otp_join"
            f"/web_api_token_secret_arn"
        ),
        string_value=_web_api_token_secret.secret_arn,
    )
    # The internal LB the authority POSTs to. cdk_construct calls viewer()
    # unconditionally and before this, so the ALB is always present in a real
    # synth -- but every mint path now depends on it, placement for the OTP path
    # and the blob itself for ODJ, so an empty endpoint is a cluster whose nodes
    # never join. Refused here rather than discovered at the first boot.
    _alb = scope.soca_resources.get("alb")
    _web_endpoint = _alb.load_balancer_dns_name if _alb is not None else ""
    if not _web_endpoint:
        logger.fatal(
            f"{JOIN_METHOD_KEY} is {JOIN_METHOD_ODJ}, which resolves computer "
            "placement and mints ODJ blobs through the controller web tier, but "
            "this stack has no load balancer to reach it. Deploy the web tier, "
            f"or select {JOIN_METHOD_SELF_JOIN}."
        )
        sys.exit(1)

    # ----- 5. Authority Lambda -----------------------------------------
    # Read the resolved values cdk_construct already derived and validated, the
    # same ones directory_service and the Route53 rule use. A second derivation
    # here can silently disagree with the rest of the install, which is what the
    # old `Config.directoryservice.name` lookup did: that key does not exist, so
    # every cluster fell back to <cluster_id>.local -- the mDNS-reserved suffix
    # directory_domain.py exists to keep out, since systemd-resolved answers a
    # .local query with a definitive error and nsswitch never reaches dns.
    _domain_name = scope.directory_service_resource_setup.get(
        "domain_name"
    ) or directory_domain.default_domain_name(_cluster_id)
    _realm = _domain_name.upper()
    _domain_base = scope.directory_service_resource_setup.get(
        "domain_base"
    ) or directory_domain.default_domain_base(_domain_name)
    # Per-cluster OU short name -- the cluster-wide directory short name
    # (Config.directoryservice.short_name). The handler builds
    # OU=<nodetype>,OU=<short_name>,<base-dn-from-domain>.
    _cluster_ou = scope.directory_service_resource_setup.get("short_name")
    _netbios = (
        scope.directory_service_resource_setup.get("short_name")
        or _realm.split(".")[0]
    )
    # Run in the same admin-selected private subnets as the other in-VPC
    # resources: all private subnets for a new VPC, or the operator-supplied
    # list for an existing VPC (entries are "subnet-id" or "subnet-id,az").
    if not user_specified_variables.vpc_id:
        _otp_subnet_ids = [
            _s.subnet_id for _s in scope.soca_resources["vpc"].private_subnets
        ]
    else:
        _otp_subnet_ids = [
            _s.split(",")[0] for _s in user_specified_variables.private_subnets
        ]
    _lambda = aws_lambda.Function(
        scope,
        f"{_cluster_id}-AdOtpAuthority",
        function_name=f"{_cluster_id}-AdOtpAuthority",
        description="AD computer-account pre-create + OTP mint",
        memory_size=512,  # pure-python msldap + crypto import headroom
        runtime=typing.cast(aws_lambda.Runtime, get_lambda_runtime_version()),
        # Must match the msldap layer wheels, which are fetched for
        # get_lambda_architecture(). Same call sets ad_otp_lambda_arch, so the
        # fallback is only reached if that assignment is ever moved after this.
        architecture=scope.soca_resources.get(
            "ad_otp_lambda_arch", aws_lambda.Architecture.X86_64
        ),
        timeout=Duration.seconds(_LAMBDA_TIMEOUT_SECONDS),
        log_group=scope.generate_log_group(name="AdOtpAuthorityLambda"),
        role=_role,
        handler="AdOtpAuthority.handler",
        code=aws_lambda.Code.from_asset("../functions/AdOtpAuthority"),
        environment={
            "EDH_CLUSTER_ID": _cluster_id,
            "EDH_REGION": _region,
            "EDH_AD_DOMAIN": _domain_name,
            "EDH_AD_REALM": _realm,
            # Passed explicitly rather than derived in the handler, so an
            # operator-set Config.directoryservice.domain_base reaches the
            # authority instead of being silently re-derived from the domain.
            "EDH_AD_BASE_DN": _domain_base,
            # The Kerberos bind principal is <netbios>\<user>, and the netbios
            # name cannot be derived from the realm.
            "EDH_AD_NETBIOS": _netbios,
            "EDH_AD_CLUSTER_OU": _cluster_ou,
            "EDH_AD_SVC_SECRET_ARN": _svc_secret_arn,
            "EDH_OTP_TABLE": _table.table_name,
            # Install-time fallbacks; the SSM keys under this prefix win.
            "EDH_OTP_TTL_SECONDS": str(_otp_timing["otp_ttl_seconds"]),
            "EDH_OTP_MINT_WINDOW_SECONDS": str(_otp_timing["mint_window_seconds"]),
            "EDH_OTP_TIMING_PARAM_PREFIX": _otp_ssm_prefix,
            # Windows ODJ path: internal LB endpoint + route-scoped token secret.
            "EDH_WEB_API_ENDPOINT": _web_endpoint,
            "EDH_WEB_API_TOKEN_SECRET_ARN": _web_api_token_secret.secret_arn,
            # No certificate on the LB names its DNS name, so the handler reads
            # the listener's current certificate and pins it for the call.
            "EDH_WEB_API_LB_ARN": _alb.load_balancer_arn,
            # Which node class each instance role identifies. The authority reads
            # the role id out of the attested SenderId and asks the controller to
            # place the computer object for that class, so an OU is never taken
            # from anything the joining node sends.
            "EDH_NODE_ROLE_CLASSES": Stack.of(scope).to_json_string(
                _node_role_classes(scope=scope)
            ),
            # Derived from the Lambda timeout above so the two cannot drift.
            "EDH_WEB_API_TIMEOUT_SECONDS": str(_WEB_API_TIMEOUT_SECONDS),
        },
        layers=[_l for _l in [scope.soca_resources.get("ad_otp_msldap_layer")] if _l],
        retry_attempts=0,
        vpc=scope.soca_resources["vpc"],
        vpc_subnets=ec2.SubnetSelection(
            subnet_filters=[ec2.SubnetFilter.by_ids(_otp_subnet_ids)]
        ),
        security_groups=[_lambda_sg],
    )
    scope.soca_resources["ad_otp_authority_lambda"] = _lambda
    _lambda.add_event_source(
        lambda_event_sources.SqsEventSource(
            _queue,
            batch_size=10,
            report_batch_item_failures=True,
        )
    )

    # ----- 5b. Route-token rotation (BSC5) -----------------------------
    # Same 4-step contract and 90-day cadence as DcvEventRelayRotation. Only
    # built when there is a web tier to probe: without an ALB there is no ODJ
    # path, so there is nothing presenting this token.
    if _web_endpoint:
        _rotation_role = iam.Role(
            scope,
            "AdOtpWebTokenRotationRole",
            description="IAM role for the AdOtpWebApiToken rotation Lambda",
            assumed_by=iam.ServicePrincipal(principals_suffix["lambda"]),
            # VPC-attached so testSecret can reach the internal LB.
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaVPCAccessExecutionRole"
                ),
            ],
        )
        _rotation_role.attach_inline_policy(
            iam.Policy(
                scope,
                "AdOtpWebTokenRotationPolicy",
                statements=[
                    iam.PolicyStatement(
                        sid="RotateOwnSecret",
                        actions=[
                            "secretsmanager:DescribeSecret",
                            "secretsmanager:GetSecretValue",
                            "secretsmanager:PutSecretValue",
                            "secretsmanager:UpdateSecretVersionStage",
                        ],
                        resources=[_web_api_token_secret.secret_arn],
                    ),
                    iam.PolicyStatement(
                        # The certificate pinned for the rotation probe.
                        # DescribeListeners supports no resource types, so
                        # region is the only scope.
                        sid="ReadWebTierListener",
                        actions=["elasticloadbalancing:DescribeListeners"],
                        resources=["*"],
                        conditions={
                            "StringEquals": {"aws:RequestedRegion": Aws.REGION}
                        },
                    ),
                    iam.PolicyStatement(
                        sid="ReadWebTierCertificate",
                        actions=["acm:GetCertificate"],
                        resources=[
                            f"arn:{Aws.PARTITION}:acm:{Aws.REGION}:{Aws.ACCOUNT_ID}"
                            ":certificate/*"
                        ],
                    ),
                    iam.PolicyStatement(
                        sid="LogsCommon",
                        actions=[
                            "logs:CreateLogGroup",
                            "logs:CreateLogStream",
                            "logs:PutLogEvents",
                        ],
                        resources=["*"],
                    ),
                ],
            )
        )
        _rotation_lambda = aws_lambda.Function(
            scope,
            f"{_cluster_id}-AdOtpWebTokenRotation",
            function_name=f"{_cluster_id}-AdOtpWebTokenRotation",
            description=(
                "SecretsManager rotation handler for the offline_join route "
                "token (4-step: create/set/test/finish)"
            ),
            memory_size=128,
            runtime=typing.cast(aws_lambda.Runtime, get_lambda_runtime_version()),
            timeout=Duration.minutes(2),
            log_group=scope.generate_log_group(name="AdOtpWebTokenRotationLambda"),
            role=_rotation_role,
            handler="AdOtpWebTokenRotation.handler",
            code=aws_lambda.Code.from_asset("../functions/AdOtpWebTokenRotation"),
            environment={
                "EDH_CLUSTER_ID": _cluster_id,
                "EDH_WEB_API_ENDPOINT": _web_endpoint,
                "EDH_WEB_API_LB_ARN": _alb.load_balancer_arn,
            },
            retry_attempts=0,
            vpc=scope.soca_resources["vpc"],
            vpc_subnets=ec2.SubnetSelection(
                subnet_filters=[ec2.SubnetFilter.by_ids(_otp_subnet_ids)]
            ),
            security_groups=[_lambda_sg],
        )
        scope.soca_resources["ad_otp_web_token_rotation_lambda"] = _rotation_lambda
        _web_api_token_secret.add_rotation_schedule(
            "AdOtpWebTokenRotationSchedule",
            rotation_lambda=_rotation_lambda,
            automatically_after=Duration.days(90),
        )

    # ----- 5c. Node-facing config (SSM) so the bootstrap OTP path can
    # discover the request queue + response table.
    # Published only under odj; absent, the bootstrap templates render the
    # legacy arm.
    ssm.StringParameter(
        scope,
        "AdOtpJoinMethodParam",
        parameter_name=f"/edh/{_cluster_id}/configuration/UserDirectory/join_method",
        string_value=JOIN_METHOD_ODJ,
    )
    ssm.StringParameter(
        scope,
        "AdOtpJoinRequestQueueUrlParam",
        parameter_name=f"{_otp_ssm_prefix}/request_queue_url",
        string_value=_queue.queue_url,
    )
    ssm.StringParameter(
        scope,
        "AdOtpJoinResponseTableParam",
        parameter_name=f"{_otp_ssm_prefix}/response_table",
        string_value=_table.table_name,
    )
    ssm.StringParameter(
        scope,
        "AdOtpJoinOtpTtlParam",
        parameter_name=f"{_otp_ssm_prefix}/otp_ttl_seconds",
        string_value=str(_otp_timing["otp_ttl_seconds"]),
    )
    ssm.StringParameter(
        scope,
        "AdOtpJoinMintWindowParam",
        parameter_name=f"{_otp_ssm_prefix}/mint_window_seconds",
        string_value=str(_otp_timing["mint_window_seconds"]),
    )

    # ----- 6. Node-role grants: send request + read OWN response -------
    # sqs:SendMessage is scoped to
    # this queue ARN; dynamodb:GetItem is scoped by LeadingKeys to the
    # caller's own aws:userid so a node cannot read another node's OTP
    # row. SQS SenderId + LeadingKeys are symmetric:
    # the key the Lambda trusts to write == the key IAM pins to read.
    for _role_key in _NODE_ROLE_KEYS:
        _node_role = scope.soca_resources.get(_role_key)
        if _node_role is None:
            continue
        _node_role.attach_inline_policy(
            iam.Policy(
                scope,
                f"AdOtpJoin{_role_key.replace('_', '')}",
                statements=[
                    iam.PolicyStatement(
                        sid="RequestOtp",
                        actions=["sqs:SendMessage"],
                        resources=[_queue.queue_arn],
                    ),
                    iam.PolicyStatement(
                        sid="ReadOwnOtpRow",
                        actions=["dynamodb:GetItem"],
                        resources=[_table.table_arn],
                        conditions={
                            "ForAllValues:StringEquals": {
                                "dynamodb:LeadingKeys": ["${aws:userid}"]
                            }
                        },
                    ),
                ],
            )
        )
        # A node reading a CMK-encrypted row MUST hold kms:Decrypt on the
        # CMK -- dynamodb:GetItem alone AccessDenies with a KMS error
        # No-op on the AWS-managed fallback (no customer CMK to grant).
        if _cmk is not None:
            _cmk.grant_decrypt(_node_role)
        # Sending to a CMK-encrypted queue needs GenerateDataKey + Decrypt.
        if _sqs_cmk is not None:
            _sqs_cmk.grant(_node_role, "kms:GenerateDataKey", "kms:Decrypt")

    # ----- 7. Controller ops-plane grant -----------------
    # The controller is the cluster's trusted management plane (it already
    # holds the directory service-account secret). Grant it table-wide
    # inspect + operational read/write on the OTP response table so
    # operators can check / repair / purge rows/entries.
    # Deliberately WITHOUT the LeadingKeys row-lock
    _controller = scope.soca_resources.get("controller_role")
    if _controller is not None:
        _controller.attach_inline_policy(
            iam.Policy(
                scope,
                "AdOtpControllerOps",
                statements=[
                    iam.PolicyStatement(
                        sid="OtpTableOps",
                        actions=[
                            "dynamodb:DescribeTable",
                            "dynamodb:GetItem",
                            "dynamodb:BatchGetItem",
                            "dynamodb:Query",
                            "dynamodb:Scan",
                            "dynamodb:PutItem",
                            "dynamodb:UpdateItem",
                            "dynamodb:DeleteItem",
                            "dynamodb:BatchWriteItem",
                        ],
                        resources=[
                            _table.table_arn,
                            f"{_table.table_arn}/index/*",
                        ],
                    ),
                    iam.PolicyStatement(
                        # Placement lookups for a node the authority attested.
                        # A compute node's alwayson-versus-ephemeral class is
                        # not on the instance, so the web tier resolves it from
                        # the launch that produced it: the instance's Auto
                        # Scaling group, then the stack that declares the group.
                        # Both are service-maintained, so neither can be forged
                        # by the node -- unlike a tag. Neither call supports
                        # resource-level permissions.
                        sid="ResolveComputerPlacement",
                        actions=[
                            "autoscaling:DescribeAutoScalingInstances",
                            "cloudformation:DescribeStackResources",
                        ],
                        resources=["*"],
                    ),
                ],
            )
        )
        # CMK use for the controller's reads + operational writes.
        if _cmk is not None:
            _cmk.grant_encrypt_decrypt(_controller)
        scope.soca_resources["ad_otp_controller_ops_attached"] = True

    # ----- 8. DLQ alarm --------------------------------
    # A message in the DLQ means a node could NOT be pre-created/joined
    # after all retries -- otherwise a silent, invisible failure. Alarm on
    # any visible DLQ message and wire it to the cluster SNS topic when the
    # notification infrastructure is enabled.
    _dlq_alarm = cloudwatch.Alarm(
        scope,
        "AdOtpDlqAlarm",
        alarm_name=f"{_cluster_id}-ad-otp-dlq-not-empty",
        alarm_description=(
            "AD OTP-join request(s) landed in the DLQ (failed pre-create / "
            "join after retries). Inspect the AdOtpAuthority Lambda logs."
        ),
        metric=_dlq.metric_approximate_number_of_messages_visible(
            period=Duration.minutes(1),
            statistic="Maximum",
        ),
        threshold=0,
        comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
        evaluation_periods=1,
        treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
    )
    _sns_topic = scope.soca_resources.get("sns_cluster_topic")
    if _sns_topic is not None:
        _dlq_alarm.add_alarm_action(cw_actions.SnsAction(_sns_topic))
        _dlq_alarm.add_ok_action(cw_actions.SnsAction(_sns_topic))
    scope.soca_resources["ad_otp_dlq_alarm"] = _dlq_alarm

    # ----- 9. Mint-failure, throttle and backlog alarms ----------------
    # The DLQ alarm above only fires after max_receive_count retries. A node
    # polls its response row for 5 minutes, so these fire first: Failed on the
    # first rejected request with the stage that rejected it, Throttles when
    # concurrency starves a boot storm, Errors when the handler dies before it
    # can emit anything, and queue age when a backlog would starve nodes.
    _alarms = {
        "AdOtpMintFailedAlarm": (
            f"{_cluster_id}-ad-otp-mint-failed",
            "AdOtpAuthority rejected a join request. The Stage dimension on "
            "EDH/AdOtpAuthority::Failed names what rejected it.",
            cloudwatch.Metric(
                namespace="EDH/AdOtpAuthority",
                metric_name="Failed",
                # The namespace is shared by every cluster in the account, so
                # the alarm has to name this one. Without it the alarm reads
                # every cluster's datums and one cluster's failed mint pages
                # the operators of all of them.
                dimensions_map={"ClusterId": _cluster_id},
                period=Duration.minutes(5),
                statistic="Sum",
            ),
            0,
        ),
        "AdOtpLambdaErrorsAlarm": (
            f"{_cluster_id}-ad-otp-authority-errors",
            "AdOtpAuthority invocations are failing outright, before any "
            "per-request metric is emitted.",
            _lambda.metric_errors(period=Duration.minutes(5), statistic="Sum"),
            0,
        ),
        "AdOtpLambdaThrottlesAlarm": (
            f"{_cluster_id}-ad-otp-authority-throttles",
            "AdOtpAuthority is being throttled; joining nodes will time out "
            "waiting for a credential.",
            _lambda.metric_throttles(period=Duration.minutes(5), statistic="Sum"),
            0,
        ),
        "AdOtpQueueBacklogAlarm": (
            f"{_cluster_id}-ad-otp-queue-backlog",
            "AD OTP requests are waiting longer than a joining node will. The "
            "node gives up after 5 minutes.",
            _queue.metric_approximate_age_of_oldest_message(
                period=Duration.minutes(1), statistic="Maximum"
            ),
            180,
        ),
    }
    for _id, (_name, _desc, _alarm_metric, _threshold) in _alarms.items():
        _alarm = cloudwatch.Alarm(
            scope,
            _id,
            alarm_name=_name,
            alarm_description=_desc,
            metric=_alarm_metric,
            threshold=_threshold,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            evaluation_periods=1,
            # An idle cluster mints nothing, so absent data is not a fault.
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        if _sns_topic is not None:
            _alarm.add_alarm_action(cw_actions.SnsAction(_sns_topic))
            _alarm.add_ok_action(cw_actions.SnsAction(_sns_topic))
        scope.soca_resources[f"ad_otp_alarm_{_id}"] = _alarm

    logger.info("AD OTP-join authority configured")
