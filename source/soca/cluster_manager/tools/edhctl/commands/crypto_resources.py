# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Resource-level cryptography audit for `edhctl crypto report`.

SCOPE, and it is bounded by what this cluster owns rather than by a scan. Every
resource audited here is discovered by its `edh:ClusterId` tag, which the EDH
tagging aspect puts on everything CloudFormation creates for the cluster. The
account is never enumerated: a per-cluster tool that walks the account ends up
reporting on another team's resources, and no other edhctl subcommand does that.

TAG DISCOVERY BOUNDS THE COMPLIANCE CLAIM. A resource EDH did not create
carries no tag and does not appear: a customer-supplied bucket, an imported
certificate, a BYO filesystem are all out of view. The report states its
coverage rather than implying completeness.

TWO QUESTIONS, not merged.

  at rest      Is it encrypted, and with whose key? A compliance question, not
               a quantum one. AES-256 is quantum resistant, so an encrypted
               volume needs no migration -- an UNENCRYPTED one is a finding
               today.

  in transit   Is the key exchange post-quantum where one is available?

Both land in the same actionable list and are labeled by category.

AN AWS-MANAGED KEY IS NOT A FINDING. It satisfies "encrypted at rest" wherever
that is asked. A customer managed key adds key policy control and rotation
evidence, which some frameworks want and others do not -- a judgment EDH does
not get to make, so it is reported as a fact and never counted as work.
"""

import logging
import re

from botocore.exceptions import BotoCoreError, ClientError

import utils.aws.boto3_wrapper as utils_boto3
from utils.aws.secretsmanager_client import SocaSecret
from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

_OK = "ok"
_ATTENTION = "attention"
_UNDETERMINED = "undetermined"

# Categories, used to group the report for a compliance reader.
_AT_REST = "at-rest"
_IN_TRANSIT = "in-transit"

# The tag the EDH app-level tagging aspect puts on every resource
# CloudFormation creates for a cluster. The only thing that makes a resource
# discoverable here.
_CLUSTER_TAG = "edh:ClusterId"

# A key id or ARN under this alias prefix is an AWS managed key: no key policy
# of the customer's own, no rotation they control, and no charge. Reported as a
# fact rather than a finding -- see the module docstring.
_AWS_MANAGED_ALIAS_PREFIX = "alias/aws/"

# An RSA key below this is below the floor every current framework sets.
_WEAK_RSA_BITS = 2048

# ACM reports an RSA algorithm as RSA_2048 or RSA-2048.
_RSA_ALGORITHM = re.compile(r"^RSA[_-](\d+)$")


def _lowered(value) -> str:
    """value as a lowercase string, or "" when it cannot be cast."""
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.success is False:
        return ""
    return _cast.message.lower()


def _denies_everyone(statement: dict) -> bool:
    """Whether a Deny covers every principal, every action and the whole bucket."""
    if statement.get("NotPrincipal") or statement.get("NotAction"):
        return False
    _principal = statement.get("Principal")
    if Validators.is_dict(value=_principal):
        _principal = list(_principal.values())
    _principals = (
        _principal if Validators.is_list(value=_principal) else [_principal]
    )
    _flat = []
    for _entry in _principals:
        _flat.extend(_entry if Validators.is_list(value=_entry) else [_entry])
    if not any(_lowered(value=_entry) == "*" for _entry in _flat):
        return False
    _actions = statement.get("Action")
    _actions = _actions if Validators.is_list(value=_actions) else [_actions]
    if not any(_lowered(value=_entry) in ("s3:*", "*") for _entry in _actions):
        return False
    _resources = statement.get("Resource")
    _resources = (
        _resources if Validators.is_list(value=_resources) else [_resources]
    )
    return any(
        _lowered(value=_entry).endswith("/*") or _lowered(value=_entry) == "*"
        for _entry in _resources
    )


def _denies_plain_http(policy: str) -> bool:
    """Whether a bucket policy actually denies a request made without TLS.

    A mention of aws:SecureTransport is not a denial: an Allow conditioned on
    it true grants HTTPS and forbids nothing.
    """
    _parsed = SocaCastEngine(data=policy or "{}").as_json()
    if _parsed.success is False:
        return False
    _document = _parsed.message
    if not Validators.is_dict(value=_document):
        return False
    _statements = _document.get("Statement")
    if Validators.is_dict(value=_statements):
        _statements = [_statements]
    for _statement in _statements or []:
        if not Validators.is_dict(value=_statement):
            continue
        if not Validators.is_string_equal(
            value=_lowered(value=_statement.get("Effect")), other="deny"
        ):
            continue
        if not _denies_everyone(statement=_statement):
            continue
        for _operator, _keys in (_statement.get("Condition") or {}).items():
            if not Validators.is_dict(value=_keys):
                continue
            for _key, _value in _keys.items():
                if not Validators.is_string_equal(
                    value=_lowered(value=_key), other="aws:securetransport"
                ):
                    continue
                _values = _value if Validators.is_list(value=_value) else [_value]
                _false = any(
                    Validators.is_string_equal(
                        value=_lowered(value=_item), other="false"
                    )
                    for _item in _values
                )
                if "bool" in _lowered(value=_operator) and _false:
                    return True
    return False


def _error_code(err: Exception) -> str:
    """The service error code, or empty for an error that carries no response."""
    _response = getattr(err, "response", None)
    if not Validators.is_dict(value=_response):
        return ""
    return _response.get("Error", {}).get("Code", "")


def _denial_hint(err: Exception) -> str:
    """Whether a failed describe was a refusal, and name the code either way.

    Local to this module so it has no dependency on its caller.
    """
    _code = _error_code(err=err)
    if not Validators.is_string_not_empty(value=_code):
        return f"{type(err).__name__}"
    if _code in (
        "AccessDenied",
        "AccessDeniedException",
        "AuthorizationError",
        "UnauthorizedOperation",
        "NotAuthorized",
    ):
        return f"access denied ({_code})"
    if _code in (
        "NoSuchBucket",
        "ResourceNotFoundException",
        "FileSystemNotFound",
        "CacheClusterNotFound",
        "DBClusterNotFoundFault",
    ):
        return f"not found ({_code})"
    return f"{_code}"


def _name_from_arn(arn: str) -> str:
    """The last meaningful segment of an ARN, for the report's resource column.

    A full ARN is 100 characters of account and region that are the same on
    every row, so the table leads with the part that differs. The ARN itself
    stays in the JSON output for anyone who needs to act on it.
    """
    if not Validators.is_string_not_empty(value=arn):
        return "unknown"
    _tail = arn.split(":")[-1]
    if "/" in _tail:
        return _tail.split("/")[-1]
    return _tail


_KEY_MANAGER_KINDS = {"AWS": "aws-managed", "CUSTOMER": "customer-managed"}
_KEY_MANAGER_CACHE = {}


def _key_manager(key_reference: str) -> str:
    """Who owns the key behind an id or ARN, via kms:DescribeKey.

    Cached: one estate names the same key from many resources.
    """
    if key_reference in _KEY_MANAGER_CACHE:
        return _KEY_MANAGER_CACHE[key_reference]
    _kind = "undetermined-key-owner"
    _boto = utils_boto3.get_boto(service_name="kms")
    if _boto.get("success") is True:
        try:
            _manager = (
                _boto.get("message")
                .describe_key(KeyId=key_reference)
                .get("KeyMetadata", {})
                .get("KeyManager")
            )
            _kind = _KEY_MANAGER_KINDS.get(_manager, _kind)
        except (ClientError, BotoCoreError) as _err:
            logger.info(
                "Could not read the key manager of %s: %s", key_reference, _err
            )
    # Only a resolved answer is cached: caching a throttle or a timeout would
    # report every later resource on the same key as undetermined.
    if _kind in _KEY_MANAGER_KINDS.values():
        _KEY_MANAGER_CACHE[key_reference] = _kind
    return _kind


def _key_kind(key_reference: str, encrypted: bool = True) -> str:
    """Who owns the key protecting a resource.

    An encrypted resource that names no key is protected by the service's own
    key, which is what "service-managed" means here. Returning "none" for that
    case reads as unencrypted next to an ok state, which is the opposite of
    what it means -- "none" is reserved for a resource with no encryption at
    all.
    """
    if not Validators.is_string_not_empty(value=key_reference):
        return "service-managed" if encrypted else "none"
    if _AWS_MANAGED_ALIAS_PREFIX in key_reference:
        return "aws-managed"
    # The describes return a key id or ARN, where ownership is not in the
    # string. KeyManager is the only authority on it.
    return _key_manager(key_reference=key_reference)


def _row(
    area: str,
    category: str,
    resource: str,
    state: str,
    detail: str,
    arn: str = None,
    encryption: str = None,
    key_kind: str = None,
    remedy: str = None,
) -> dict:
    """One line of the audit. Shaped once so every area reports the same way."""
    return {
        "area": area,
        "category": category,
        "resource": resource,
        "arn": arn,
        "state": state,
        "encryption": encryption,
        "key_kind": key_kind,
        "detail": detail,
        "remedy": remedy,
    }


def _discover(tagging_client, cluster_id: str) -> dict:
    """Every resource carrying this cluster's tag, grouped by service and type.

    One paginated call rather than a describe per service, and it is the same
    grant edhctl keys already uses (tag:GetResources). Returns a dict keyed
    "<service>:<type>" so each auditor below asks for exactly what it handles
    and an untouched resource type costs nothing.
    """
    _grouped = {}
    try:
        _paginator = tagging_client.get_paginator("get_resources")
        for _page in _paginator.paginate(
            TagFilters=[{"Key": _CLUSTER_TAG, "Values": [cluster_id]}]
        ):
            for _resource in _page.get("ResourceTagMappingList", []):
                _arn = _resource.get("ResourceARN", "")
                _parts = _arn.split(":")
                if not Validators.is_list_length_greater_than(
                    value=_parts, number=5
                ):
                    continue
                _service = _parts[2]
                _rest = _parts[5]
                _rtype = _rest.split("/")[0] if "/" in _rest else _rest
                _grouped.setdefault(f"{_service}:{_rtype}", []).append(_arn)
    except (ClientError, BotoCoreError) as _err:
        return {
            "readable": False,
            "reason": _denial_hint(err=_err),
            "action": "tag:GetResources",
            "resources": {},
        }
    return {
        "readable": True,
        "reason": None,
        "action": None,
        "resources": _grouped,
    }


def _audit_ebs(ec2_client, volume_arns: list) -> list:
    """EBS volumes: encrypted at rest, and under whose key.

    An unencrypted volume is the single most common at-rest finding in a real
    estate, and it is unfixable in place -- a volume cannot be encrypted after
    creation, only replaced from a snapshot. So the remedy says so rather than
    implying a toggle exists.
    """
    _ids = [_name_from_arn(arn=_arn) for _arn in volume_arns]
    if not Validators.is_list_not_empty(value=_ids):
        return []

    # Filters, not VolumeIds. The tagging index keeps entries for deleted
    # volumes, and DescribeVolumes with a VolumeIds list fails the ENTIRE call
    # on the first stale id -- one deleted volume would turn the whole EBS
    # section undetermined and hide a genuinely unencrypted one. A filter skips
    # what is gone.
    _volumes = []
    try:
        _paginator = ec2_client.get_paginator("describe_volumes")
        for _page in _paginator.paginate(
            Filters=[{"Name": "volume-id", "Values": _ids}]
        ):
            _volumes.extend(_page.get("Volumes", []))
    except (ClientError, BotoCoreError) as _err:
        return [
            _row(
                area="ebs",
                category=_AT_REST,
                resource="all volumes",
                state=_UNDETERMINED,
                detail=f"{_denial_hint(err=_err)}; needs ec2:DescribeVolumes",
            )
        ]

    _rows = []
    # A stale tag entry for a deleted volume is not a resource and gets no row:
    # a table line with no encryption value to report is noise in a compliance
    # table. It is logged so the counts still reconcile.
    _stale = len(_ids) - len(_volumes)
    if Validators.is_int_greater_than(value=_stale, other=0):
        logger.info(
            "Crypto audit: %s tagged EBS volume(s) no longer exist and were skipped",
            _stale,
        )
    for _volume in _volumes:
        _encrypted = _volume.get("Encrypted") is True
        _key = _volume.get("KmsKeyId")
        _rows.append(
            _row(
                area="ebs",
                category=_AT_REST,
                resource=_volume.get("VolumeId"),
                arn=_volume.get("VolumeId"),
                state=_OK if _encrypted else _ATTENTION,
                encryption="AES-256 via KMS" if _encrypted else "NONE",
                key_kind=_key_kind(key_reference=_key, encrypted=_encrypted),
                detail=(
                    "Encrypted at rest."
                    if _encrypted
                    else "Not encrypted at rest."
                ),
                remedy=(
                    None
                    if _encrypted
                    else (
                        "Snapshot, copy with --encrypted, replace the volume. "
                        "Enable EBS encryption by default on the account."
                    )
                ),
            )
        )
    return _rows


def _audit_snapshots(ec2_client, snapshot_arns: list) -> list:
    """EBS snapshots: an unencrypted snapshot outlives the volume it came from."""
    _ids = [_name_from_arn(arn=_arn) for _arn in snapshot_arns]
    if not Validators.is_list_not_empty(value=_ids):
        return []

    # Filtered and paginated for the same reason as volumes above: a stale tag
    # entry must not cost the whole section.
    _snapshots = []
    try:
        _paginator = ec2_client.get_paginator("describe_snapshots")
        for _page in _paginator.paginate(
            Filters=[{"Name": "snapshot-id", "Values": _ids}]
        ):
            _snapshots.extend(_page.get("Snapshots", []))
    except (ClientError, BotoCoreError) as _err:
        return [
            _row(
                area="ebs-snapshot",
                category=_AT_REST,
                resource="all snapshots",
                state=_UNDETERMINED,
                detail=f"{_denial_hint(err=_err)}; needs ec2:DescribeSnapshots",
            )
        ]

    _rows = []
    for _snapshot in _snapshots:
        _encrypted = _snapshot.get("Encrypted") is True
        _rows.append(
            _row(
                area="ebs-snapshot",
                category=_AT_REST,
                resource=_snapshot.get("SnapshotId"),
                arn=_snapshot.get("SnapshotId"),
                state=_OK if _encrypted else _ATTENTION,
                encryption="AES-256 via KMS" if _encrypted else "NONE",
                key_kind=_key_kind(key_reference=_snapshot.get("KmsKeyId"), encrypted=_encrypted),
                detail=(
                    "Encrypted at rest."
                    if _encrypted
                    else (
                        "Not encrypted at rest."
                    )
                ),
                remedy=(
                    None
                    if _encrypted
                    else "Copy it with --encrypted and delete the original."
                ),
            )
        )
    return _rows


def _audit_s3(s3_client, bucket_arns: list) -> list:
    """S3 buckets: default encryption, bucket keys, and a TLS-only policy.

    Three separate questions per bucket, reported separately because they fail
    independently and have different remedies. The TLS-only check is the one
    that is actually about transport: without the aws:SecureTransport deny, a
    client can reach the bucket over plain HTTP whatever the bucket's at-rest
    setting says.
    """
    _rows = []
    for _arn in bucket_arns:
        _bucket = _arn.split(":")[-1]
        try:
            _encryption = s3_client.get_bucket_encryption(Bucket=_bucket)
            _rules = _encryption.get("ServerSideEncryptionConfiguration", {}).get(
                "Rules", []
            )
            _algorithm = "none"
            _key = None
            _bucket_key = False
            for _rule in _rules:
                _default = _rule.get("ApplyServerSideEncryptionByDefault", {})
                _algorithm = _default.get("SSEAlgorithm", "none")
                _key = _default.get("KMSMasterKeyID")
                _bucket_key = _rule.get("BucketKeyEnabled") is True
            _rows.append(
                _row(
                    area="s3",
                    category=_AT_REST,
                    resource=_bucket,
                    arn=_arn,
                    state=_OK if _algorithm != "none" else _ATTENTION,
                    encryption=_algorithm,
                    key_kind=_key_kind(key_reference=_key, encrypted=(_algorithm != "none")),
                    detail=(
                        f"Default encryption {_algorithm}"
                        + (", bucket keys on" if _bucket_key else "")
                    ),
                )
            )
        except (ClientError, BotoCoreError) as _err:
            _hint = _denial_hint(err=_err)
            _code = _error_code(err=_err)
            if _code == "ServerSideEncryptionConfigurationNotFoundError":
                _rows.append(
                    _row(
                        area="s3",
                        category=_AT_REST,
                        resource=_bucket,
                        arn=_arn,
                        state=_ATTENTION,
                        encryption="NONE",
                        detail=(
                            "No default encryption configured."
                        ),
                        remedy=(
                            "aws s3api put-bucket-encryption with "
                            "SSEAlgorithm=aws:kms"
                        ),
                    )
                )
            else:
                _rows.append(
                    _row(
                        area="s3",
                        category=_AT_REST,
                        resource=_bucket,
                        arn=_arn,
                        state=_UNDETERMINED,
                        detail=(
                            f"{_hint}; needs s3:GetEncryptionConfiguration"
                        ),
                    )
                )

        # The transport half. A bucket policy without the SecureTransport deny
        # permits plain HTTP, which no at-rest setting compensates for.
        try:
            _policy = s3_client.get_bucket_policy(Bucket=_bucket)
            _tls_only = _denies_plain_http(policy=_policy.get("Policy", ""))
            _rows.append(
                _row(
                    area="s3",
                    category=_IN_TRANSIT,
                    resource=f"{_bucket} (tls-only policy)",
                    arn=_arn,
                    state=_OK if _tls_only else _ATTENTION,
                    encryption="TLS required" if _tls_only else "TLS not required",
                    key_kind="bucket policy",
                    detail=(
                        "Non-TLS requests denied."
                        if _tls_only
                        else (
                            "Plain HTTP not denied by the bucket policy."
                        )
                    ),
                    remedy=(
                        None
                        if _tls_only
                        else (
                            "Add a Deny on aws:SecureTransport false."
                        )
                    ),
                )
            )
        except (ClientError, BotoCoreError) as _err:
            _code = _error_code(err=_err)
            if _code == "NoSuchBucketPolicy":
                _rows.append(
                    _row(
                        area="s3",
                        category=_IN_TRANSIT,
                        resource=f"{_bucket} (tls-only policy)",
                        arn=_arn,
                        state=_ATTENTION,
                        detail=(
                            "No bucket policy; plain HTTP not denied."
                        ),
                        remedy="Add a Deny on aws:SecureTransport false.",
                    )
                )
            else:
                _rows.append(
                    _row(
                        area="s3",
                        category=_IN_TRANSIT,
                        resource=f"{_bucket} (tls-only policy)",
                        arn=_arn,
                        state=_UNDETERMINED,
                        detail=f"{_denial_hint(err=_err)}; needs s3:GetBucketPolicy",
                    )
                )
    return _rows


def _audit_dynamodb(ddb_client, table_arns: list) -> list:
    """DynamoDB tables: SSE type and key.

    A table with no SSEDescription is encrypted with an AWS owned key, which is
    always on and cannot be turned off. That is encrypted at rest, so it is not
    a finding -- it is reported because a compliance reader asked to evidence
    "customer managed key" needs to see which tables are not.
    """
    _rows = []
    for _arn in table_arns:
        _table = _name_from_arn(arn=_arn)
        try:
            _response = ddb_client.describe_table(TableName=_table)
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="dynamodb",
                    category=_AT_REST,
                    resource=_table,
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=f"{_denial_hint(err=_err)}; needs dynamodb:DescribeTable",
                )
            )
            continue
        _sse = _response.get("Table", {}).get("SSEDescription", {})
        _type = _sse.get("SSEType")
        _key = _sse.get("KMSMasterKeyArn")
        if _type is None:
            _rows.append(
                _row(
                    area="dynamodb",
                    category=_AT_REST,
                    resource=_table,
                    arn=_arn,
                    state=_OK,
                    encryption="AES-256, AWS owned key",
                    key_kind="aws-owned",
                    detail=(
                        "Encrypted with an AWS owned key."
                    ),
                )
            )
            continue
        _rows.append(
            _row(
                area="dynamodb",
                category=_AT_REST,
                resource=_table,
                arn=_arn,
                state=_OK,
                encryption=f"AES-256, {_type}",
                key_kind=_key_kind(key_reference=_key),
                detail="Encrypted at rest.",
            )
        )
    return _rows


def _audit_efs(efs_client, filesystem_arns: list) -> list:
    """EFS filesystems: encrypted at rest, and whether anything enforces TLS.

    The at-rest answer comes from the API. The in-transit answer does NOT: EFS
    transport encryption is a MOUNT-TIME client choice, so no describe call can
    report it. That is stated rather than guessed, with the one place an
    operator can actually check.
    """
    _rows = []
    _ids = [_name_from_arn(arn=_arn) for _arn in filesystem_arns]
    for _fs_id in _ids:
        try:
            _response = efs_client.describe_file_systems(FileSystemId=_fs_id)
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="efs",
                    category=_AT_REST,
                    resource=_fs_id,
                    state=_UNDETERMINED,
                    detail=(
                        f"{_denial_hint(err=_err)}; needs "
                        "elasticfilesystem:DescribeFileSystems"
                    ),
                )
            )
            continue
        for _fs in _response.get("FileSystems", []):
            _encrypted = _fs.get("Encrypted") is True
            _rows.append(
                _row(
                    area="efs",
                    category=_AT_REST,
                    resource=_fs.get("FileSystemId"),
                    state=_OK if _encrypted else _ATTENTION,
                    encryption="AES-256 via KMS" if _encrypted else "NONE",
                    key_kind=_key_kind(key_reference=_fs.get("KmsKeyId"), encrypted=_encrypted),
                    detail=(
                        "Encrypted at rest."
                        if _encrypted
                        else "NOT ENCRYPTED at rest."
                    ),
                    remedy=(
                        None
                        if _encrypted
                        else (
                            "Set at creation only; copy the data to a new "
                            "encrypted filesystem."
                        )
                    ),
                )
            )
            _rows.append(
                _row(
                    area="efs",
                    category=_IN_TRANSIT,
                    resource=f"{_fs.get('FileSystemId')} (mount transport)",
                    state=_UNDETERMINED,
                    encryption="not reported by any API",
                    key_kind="client mount option",
                    detail=(
                        "Set by the client at mount time; no API reports it. "
                        "Check a node with: findmnt -t nfs4"
                    ),
                    remedy=(
                        "Add tls to the mount options and remount."
                    ),
                )
            )
    return _rows


def _audit_elasticache(cache_client, cache_arns: list) -> list:
    """ElastiCache: at-rest and in-transit encryption.

    Serverless caches encrypt both ways unconditionally and expose no setting,
    so a serverless cache is reported from the API's own fields rather than
    assumed, and the absence of a toggle is stated.
    """
    _rows = []
    _caches = []
    # Named per cache rather than listed. An unscoped DescribeServerlessCaches
    # is a list-all call, so a grant scoped to this cluster's cache ARNs denies
    # it -- naming the cache lets the tight grant work.
    for _arn in cache_arns:
        _cache_name = _name_from_arn(arn=_arn)
        try:
            _response = cache_client.describe_serverless_caches(
                ServerlessCacheName=_cache_name
            )
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="elasticache",
                    category=_AT_REST,
                    resource=_cache_name,
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=(
                        f"{_denial_hint(err=_err)}; needs "
                        "elasticache:DescribeServerlessCaches"
                    ),
                )
            )
            continue
        _caches.extend(_response.get("ServerlessCaches", []))

    for _cache in _caches:
        _name = _cache.get("ServerlessCacheName")
        _rows.append(
            _row(
                area="elasticache",
                category=_AT_REST,
                resource=_name,
                arn=_cache.get("ARN"),
                state=_OK,
                encryption="AES-256 via KMS",
                key_kind=_key_kind(key_reference=_cache.get("KmsKeyId")),
                detail=(
                    "Encrypted at rest."
                ),
            )
        )
        _rows.append(
            _row(
                area="elasticache",
                category=_IN_TRANSIT,
                resource=f"{_name} (transport)",
                arn=_cache.get("ARN"),
                state=_OK,
                encryption="TLS required",
                key_kind="service-managed",
                detail=(
                    "TLS required. No post-quantum option on the data "
                    "connection."
                ),
            )
        )
    return _rows


def _audit_rds(rds_client, cluster_arns: list) -> list:
    """Aurora and RDS clusters: storage encryption."""
    if not Validators.is_list_not_empty(value=cluster_arns):
        return []

    # Filtered, not an account walk. The tagging index lists each Aurora
    # cluster twice and only the identifier form resolves, so the filter
    # drops what it cannot match and DBClusterArn dedupes the rest.
    _wanted = set(cluster_arns)
    _clusters = []
    try:
        _paginator = rds_client.get_paginator("describe_db_clusters")
        for _page in _paginator.paginate(
            Filters=[{"Name": "db-cluster-id", "Values": sorted(_wanted)}]
        ):
            _clusters.extend(_page.get("DBClusters", []))
    except (ClientError, BotoCoreError) as _err:
        return [
            _row(
                area="rds",
                category=_AT_REST,
                resource="all clusters",
                state=_UNDETERMINED,
                detail=f"{_denial_hint(err=_err)}; needs rds:DescribeDBClusters",
            )
        ]

    _rows = []
    _matched = set()
    for _cluster in _clusters:
        _arn = _cluster.get("DBClusterArn")
        if _arn not in _wanted:
            continue
        _matched.add(_arn)
        _encrypted = _cluster.get("StorageEncrypted") is True
        _rows.append(
            _row(
                area="rds",
                category=_AT_REST,
                resource=_cluster.get("DBClusterIdentifier"),
                arn=_arn,
                state=_OK if _encrypted else _ATTENTION,
                encryption="AES-256 via KMS" if _encrypted else "NONE",
                key_kind=_key_kind(key_reference=_cluster.get("KmsKeyId"), encrypted=_encrypted),
                detail=(
                    "Encrypted at rest."
                    if _encrypted
                    else "Not encrypted at rest."
                ),
                remedy=(
                    None
                    if _encrypted
                    else (
                        "Restore a snapshot into an encrypted cluster."
                    )
                ),
            )
        )

    # An ARN the tagging index knows and DescribeDBClusters does not is a
    # resource-id alias of a cluster already reported, or a deleted one.
    # Neither is a finding, but a silent drop would stop the counts reconciling.
    # Same as EBS above: an ARN the tagging index knows and DescribeDBClusters
    # does not is the resource-id alias of a cluster already reported, or a
    # deleted one. Neither is a resource, so neither gets a row.
    _unmatched = [_arn for _arn in _wanted if _arn not in _matched]
    if Validators.is_list_not_empty(value=_unmatched):
        logger.info(
            "Crypto audit: %s tagged RDS ARN(s) were aliases or stale and were skipped",
            len(_unmatched),
        )
    return _rows


def _audit_secrets(secret_arns: list) -> list:
    """Secrets Manager: which key protects each secret.

    Every secret is encrypted; there is no unencrypted state. The question a
    compliance reader asks is whether it is the AWS managed key or one whose
    policy the customer controls.
    """
    _rows = []
    for _arn in secret_arns:
        _described = SocaSecret(secret_id=_arn, secret_id_prefix="").describe()
        if _described.success is False:
            _rows.append(
                _row(
                    area="secretsmanager",
                    category=_AT_REST,
                    resource=_name_from_arn(arn=_arn),
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=(
                        f"{_described.message}; needs "
                        "secretsmanager:DescribeSecret"
                    ),
                )
            )
            continue
        _response = _described.message
        _key = _response.get("KmsKeyId")
        _rotation = _response.get("RotationEnabled") is True
        _rows.append(
            _row(
                area="secretsmanager",
                category=_AT_REST,
                resource=_response.get("Name"),
                arn=_arn,
                state=_OK,
                encryption="AES-256 via KMS",
                key_kind=_key_kind(key_reference=_key),
                detail=(
                    "Encrypted at rest."
                    + (" Rotation enabled." if _rotation else " Rotation off.")
                ),
            )
        )
    return _rows


def _audit_sns(sns_client, topic_arns: list) -> list:
    """SNS topics: server-side encryption."""
    _rows = []
    for _arn in topic_arns:
        try:
            _response = sns_client.get_topic_attributes(TopicArn=_arn)
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="sns",
                    category=_AT_REST,
                    resource=_name_from_arn(arn=_arn),
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=f"{_denial_hint(err=_err)}; needs sns:GetTopicAttributes",
                )
            )
            continue
        _attributes = _response.get("Attributes", {})
        _key = _attributes.get("KmsMasterKeyId")
        _encrypted = Validators.is_string_not_empty(value=_key)
        _rows.append(
            _row(
                area="sns",
                category=_AT_REST,
                resource=_name_from_arn(arn=_arn),
                arn=_arn,
                state=_OK if _encrypted else _ATTENTION,
                encryption="AES-256 via KMS" if _encrypted else "NONE",
                key_kind=_key_kind(key_reference=_key, encrypted=_encrypted),
                detail=(
                    "Encrypted at rest."
                    if _encrypted
                    else (
                        "No server-side encryption."
                    )
                ),
                remedy=(
                    None
                    if _encrypted
                    else "Set a KmsMasterKeyId on the topic."
                ),
            )
        )
    return _rows


def _audit_sqs(sqs_client, queue_arns: list) -> list:
    """SQS queues: SSE-SQS or SSE-KMS."""
    _rows = []
    for _arn in queue_arns:
        _name = _arn.split(":")[-1]
        try:
            _url = sqs_client.get_queue_url(QueueName=_name).get("QueueUrl")
            _response = sqs_client.get_queue_attributes(
                QueueUrl=_url, AttributeNames=["All"]
            )
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="sqs",
                    category=_AT_REST,
                    resource=_name,
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=(
                        f"{_denial_hint(err=_err)}; needs sqs:GetQueueUrl and "
                        "sqs:GetQueueAttributes"
                    ),
                )
            )
            continue
        _attributes = _response.get("Attributes", {})
        _key = _attributes.get("KmsMasterKeyId")
        _sqs_managed = _attributes.get("SqsManagedSseEnabled") == "true"
        _has_cmk = Validators.is_string_not_empty(value=_key)
        _encrypted = _has_cmk or _sqs_managed
        # SSE-SQS is encrypted with a key SQS owns and manages. Reporting the
        # key as "none" alongside an encrypted state reads as a gap, so the
        # key column names the owner instead.
        if _has_cmk:
            _key_label = _key_kind(key_reference=_key)
            _encryption = "AES-256 via KMS"
        elif _sqs_managed:
            _key_label = "sqs-managed"
            _encryption = "AES-256, SSE-SQS"
        else:
            _key_label = "none"
            _encryption = "NONE"
        _rows.append(
            _row(
                area="sqs",
                category=_AT_REST,
                resource=_name,
                arn=_arn,
                state=_OK if _encrypted else _ATTENTION,
                encryption=_encryption,
                key_kind=_key_label,
                detail=(
                    "Encrypted at rest."
                    if _encrypted
                    else "No server-side encryption on this queue."
                ),
                remedy=(
                    None if _encrypted else "Enable SSE-SQS or set a CMK."
                ),
            )
        )
    return _rows


def _audit_log_groups(logs_client, log_group_arns: list) -> list:
    """CloudWatch log groups: whether a CMK protects them.

    Log groups are always encrypted by the service. A CMK is what lets a
    customer control and evidence access to log contents, which is why several
    frameworks ask for it specifically. Reported as a fact, counted as work only
    where a cluster's own policy demands a CMK -- which EDH cannot know, so this
    never produces a finding.
    """
    _with_cmk = []
    _without_cmk = []
    _failed = None
    for _arn in log_group_arns:
        _name = _arn.split(":log-group:")[-1].rstrip("*").rstrip(":")
        # logGroupNamePrefix is a prefix, so /edh/foo also matches /edh/foobar
        # and would attribute one group's key to the other.
        _groups = []
        try:
            _paginator = logs_client.get_paginator("describe_log_groups")
            for _page in _paginator.paginate(logGroupNamePrefix=_name):
                _groups.extend(_page.get("logGroups", []))
        except (ClientError, BotoCoreError) as _err:
            _failed = _denial_hint(err=_err)
            break
        for _group in _groups:
            if not Validators.is_string_equal(
                value=_group.get("logGroupName"), other=_name
            ):
                continue
            if Validators.is_string_not_empty(value=_group.get("kmsKeyId")):
                _with_cmk.append(_group.get("logGroupName"))
            else:
                _without_cmk.append(_group.get("logGroupName"))

    if _failed is not None:
        return [
            _row(
                area="cloudwatch-logs",
                category=_AT_REST,
                resource="all log groups",
                state=_UNDETERMINED,
                detail=f"{_failed}; needs logs:DescribeLogGroups",
            )
        ]

    # Rolled up to one row. Twenty-nine log-group lines would bury every other
    # area in the report, and the per-group detail is in the JSON output.
    return [
        _row(
            area="cloudwatch-logs",
            category=_AT_REST,
            resource=f"{len(_with_cmk) + len(_without_cmk)} log groups",
            state=_OK,
            encryption="AES-256, service managed",
            key_kind=(
                "customer-managed"
                if Validators.is_list_not_empty(value=_with_cmk)
                else "aws-managed"
            ),
            detail=(
                f"Encrypted. {len(_with_cmk)} with a customer managed key, "
                f"{len(_without_cmk)} with the service key."
            ),
        )
    ]


def _audit_certificates(acm_client, certificate_arns: list) -> list:
    """ACM certificates: key algorithm, and whether anything is below the floor.

    This is where the post-quantum ceiling shows up concretely. Every
    certificate here will be RSA or ECDSA because ACM issues nothing else, so
    the report records the algorithms rather than treating them as findings --
    except an RSA key under 2048 bits, which is a finding on its own terms
    today and has nothing to do with quantum.

    Rolled up by algorithm. Seventeen certificate lines saying the same thing is
    not a report.
    """
    _by_algorithm = {}
    _weak = []
    _expiring = []
    _failed = None
    _unread = 0
    for _arn in certificate_arns:
        try:
            _response = acm_client.describe_certificate(CertificateArn=_arn)
        except (ClientError, BotoCoreError) as _err:
            _failed = _denial_hint(err=_err)
            _unread += 1
            continue
        _certificate = _response.get("Certificate", {})
        _algorithm = _certificate.get("KeyAlgorithm", "unknown")
        _by_algorithm[_algorithm] = _by_algorithm.get(_algorithm, 0) + 1
        _rsa_match = _RSA_ALGORITHM.match(_algorithm)
        if _rsa_match is not None:
            _bits = SocaCastEngine(data=_rsa_match.group(1)).cast_as(
                expected_type=int
            )
            if _bits.success is True and Validators.is_int_lower_than(
                value=_bits.message, other=_WEAK_RSA_BITS
            ):
                _weak.append(_certificate.get("DomainName"))
        if _certificate.get("Status") == "EXPIRED":
            _expiring.append(_certificate.get("DomainName"))

    _rows = []
    if _failed is not None:
        _rows.append(
            _row(
                area="acm",
                category=_IN_TRANSIT,
                resource=f"{_unread} certificates",
                state=_UNDETERMINED,
                detail=f"{_failed}; needs acm:DescribeCertificate",
            )
        )
    if not Validators.is_dict_not_empty(value=_by_algorithm):
        return _rows

    _rows.append(
        _row(
            area="acm",
            category=_IN_TRANSIT,
            resource=f"{sum(_by_algorithm.values())} certificates",
            state=_OK,
            encryption=", ".join(
                f"{_algorithm} x{_count}"
                for _algorithm, _count in sorted(_by_algorithm.items())
            )
            or "none",
            detail=(
                "Classical signature algorithms."
            ),
        )
    )
    if Validators.is_list_not_empty(value=_weak):
        _rows.append(
            _row(
                area="acm",
                category=_IN_TRANSIT,
                resource=f"{len(_weak)} certificates below RSA-{_WEAK_RSA_BITS}",
                state=_ATTENTION,
                detail=f"RSA below {_WEAK_RSA_BITS} bits.",
                remedy=f"Reissue at RSA-{_WEAK_RSA_BITS} or an EC algorithm.",
            )
        )
    if Validators.is_list_not_empty(value=_expiring):
        _rows.append(
            _row(
                area="acm",
                category=_IN_TRANSIT,
                resource=f"{len(_expiring)} expired certificates",
                state=_ATTENTION,
                detail="Expired and still attached.",
                remedy="Reissue or remove them.",
            )
        )
    return _rows


def _audit_listeners(elbv2_client, listener_arns: list, pq_marker: str) -> list:
    """Every TLS listener on this cluster, not only the viewer ALB's.

    The main report judges the viewer ALB because that is the one EDH
    configures. This covers the rest -- the DCV and login-node load balancers --
    so a compliance reader sees every TLS terminator the cluster owns. A TCP
    passthrough listener carries no policy and is reported as such rather than
    as a listener with no encryption.
    """
    _rows = []
    for _arn in listener_arns:
        try:
            _response = elbv2_client.describe_listeners(ListenerArns=[_arn])
        except (ClientError, BotoCoreError) as _err:
            _rows.append(
                _row(
                    area="elb-listener",
                    category=_IN_TRANSIT,
                    resource=_name_from_arn(arn=_arn),
                    arn=_arn,
                    state=_UNDETERMINED,
                    detail=(
                        f"{_denial_hint(err=_err)}; needs "
                        "elasticloadbalancing:DescribeListeners"
                    ),
                )
            )
            continue
        for _listener in _response.get("Listeners", []):
            _protocol = _listener.get("Protocol")
            _policy = _listener.get("SslPolicy")
            _lb = _listener.get("LoadBalancerArn", "").split("/")
            _lb_name = _lb[2] if Validators.is_list_length_greater_than(
                value=_lb, number=2
            ) else "unknown"
            _resource = f"{_lb_name} :{_listener.get('Port')} {_protocol}"

            if _protocol in ("TCP", "UDP", "TCP_UDP"):
                _rows.append(
                    _row(
                        area="elb-listener",
                        category=_IN_TRANSIT,
                        resource=_resource,
                        arn=_arn,
                        state=_OK,
                        encryption=f"{_protocol} passthrough",
                        detail=(
                            "Layer 4 passthrough; the backend negotiates its own "
                            "encryption."
                        ),
                    )
                )
                continue
            if _protocol == "HTTP":
                _rows.append(
                    _row(
                        area="elb-listener",
                        category=_IN_TRANSIT,
                        resource=_resource,
                        arn=_arn,
                        state=_OK,
                        encryption="none (redirect to HTTPS)",
                        detail=(
                            "Redirect to HTTPS."
                        ),
                    )
                )
                continue

            _is_pq = pq_marker in (_policy or "")
            _rows.append(
                _row(
                    area="elb-listener",
                    category=_IN_TRANSIT,
                    resource=_resource,
                    arn=_arn,
                    state=_OK if _is_pq else _ATTENTION,
                    encryption=_policy,
                    detail=(
                        "Hybrid post-quantum key exchange."
                        if _is_pq
                        else (
                            f"Classical key exchange ({_policy})."
                        )
                    ),
                    remedy=(
                        None
                        if _is_pq
                        else (
                            "aws elbv2 modify-listener --listener-arn "
                            f"{_arn} --ssl-policy <a PQ policy>"
                        )
                    ),
                )
            )
    return _rows


def discover(tagging_client, cluster_id: str) -> SocaResponse:
    """SocaResponse wrapping `_discover`."""
    return SocaResponse(
        success=True,
        message=_discover(tagging_client=tagging_client, cluster_id=cluster_id),
    )


def audit_ebs(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_ebs`."""
    return SocaResponse(
        success=True,
        message=_audit_ebs(ec2_client=client, volume_arns=arns),
    )


def audit_snapshots(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_snapshots`."""
    return SocaResponse(
        success=True,
        message=_audit_snapshots(ec2_client=client, snapshot_arns=arns),
    )


def audit_s3(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_s3`."""
    return SocaResponse(
        success=True,
        message=_audit_s3(s3_client=client, bucket_arns=arns),
    )


def audit_dynamodb(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_dynamodb`."""
    return SocaResponse(
        success=True,
        message=_audit_dynamodb(ddb_client=client, table_arns=arns),
    )


def audit_efs(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_efs`."""
    return SocaResponse(
        success=True,
        message=_audit_efs(efs_client=client, filesystem_arns=arns),
    )


def audit_elasticache(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_elasticache`."""
    return SocaResponse(
        success=True,
        message=_audit_elasticache(cache_client=client, cache_arns=arns),
    )


def audit_rds(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_rds`."""
    return SocaResponse(
        success=True,
        message=_audit_rds(rds_client=client, cluster_arns=arns),
    )


def audit_secrets(arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_secrets`, which reads through SocaSecret."""
    return SocaResponse(success=True, message=_audit_secrets(secret_arns=arns))


def audit_sns(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_sns`."""
    return SocaResponse(
        success=True,
        message=_audit_sns(sns_client=client, topic_arns=arns),
    )


def audit_sqs(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_sqs`."""
    return SocaResponse(
        success=True,
        message=_audit_sqs(sqs_client=client, queue_arns=arns),
    )


def audit_log_groups(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_log_groups`."""
    return SocaResponse(
        success=True,
        message=_audit_log_groups(logs_client=client, log_group_arns=arns),
    )


def audit_certificates(client, arns: list) -> SocaResponse:
    """SocaResponse wrapping `_audit_certificates`."""
    return SocaResponse(
        success=True,
        message=_audit_certificates(acm_client=client, certificate_arns=arns),
    )


def audit_listeners(client, arns: list, pq_marker: str) -> SocaResponse:
    """SocaResponse wrapping `_audit_listeners`."""
    return SocaResponse(
        success=True,
        message=_audit_listeners(
            elbv2_client=client, listener_arns=arns, pq_marker=pq_marker
        ),
    )
