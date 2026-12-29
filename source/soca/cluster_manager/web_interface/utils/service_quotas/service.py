# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Service Quota admin service layer.
#
# All public functions here return SocaResponse/SocaError and are consumed
# IN-PROCESS by the admin view (views/admin/service_quotas.py) and, later, by an
# admin API adapter. They are NOT Flask route handlers and MUST NOT append
# .as_flask() -- the calling view/adapter owns the HTTP boundary. This is the
# programmatic-dispatch contract; see AUTOSDE web-interface-patterns rule.
#
# Two-tier data model:
#   Tier 1 (definitions + applied limit): nearly static, @soca_cache long TTL.
#   Tier 2 (usage from CloudWatch GetMetricData): volatile, @soca_cache 300s.
# Curated list + thresholds ship in defaults.py, overridable via SSM overlay.

import logging
import re
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Optional

from botocore.exceptions import BotoCoreError, ClientError

import utils.aws.boto3_wrapper as utils_boto3
from utils.cache.decorator import soca_cache
from utils.config import SocaConfig
from utils.cast import SocaCastEngine
from utils.validators import Validators
from utils.response import SocaResponse
from utils.error import SocaError
from utils.service_quotas.defaults import (
    DEFAULT_CURATED_QUOTAS,
    DEFAULT_THRESHOLDS,
)

logger = logging.getLogger("soca_logger")

# Tier 2 usage cache TTL (seconds). Aligns with CloudWatch AWS/Usage cadence.
_USAGE_TTL_SECONDS = 300
# CloudWatch look-back window for the latest usage datapoint.
_USAGE_LOOKBACK_MINUTES = 15


def _cluster_region() -> Optional[str]:
    """Cluster deploy region, or None when it cannot be resolved.

    The boto3 client used for the fallback is built HERE rather than at module
    import. get_boto returns a SocaResponse whose .message is a SocaError when
    the client cannot be built, so taking .message at import time stored a
    SocaError where a client was expected; reading .meta.region_name off it
    then raised AttributeError, and because that ran at import, one failed AWS
    call at startup took the entire web_interface import down with it.
    """
    _resp = SocaConfig(key="/configuration/Region").get_value(
        default=None, allow_unknown_key=True
    )
    if _resp.get("success") and Validators.is_string(value=_resp.get("message")):
        return _resp.get("message")

    _client_resp = utils_boto3.get_boto(service_name="service-quotas")
    if _client_resp.get("success") is False:
        logger.warning(
            "service quotas: no cluster region and no client to infer one: %s",
            _client_resp.get("message"),
        )
        return None
    _region = getattr(_client_resp.message.meta, "region_name", None)
    if not Validators.is_string(value=_region):
        logger.warning("service quotas: client reported no region")
        return None
    return _region


def _effective_region(entry: dict, cluster_region: Optional[str]) -> Optional[str]:
    # internal helper: explicit per-entry region wins, else cluster region
    _region = entry.get("region")
    if Validators.is_string(value=_region):
        return _region
    return cluster_region


def _as_text(value) -> Optional[str]:
    """Text rendering of a value, or None when it cannot be rendered."""
    if value is None:
        return None
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.get("success") is False:
        return None
    return _cast.get("message")


def _ua_safe(actor: str) -> str:
    # internal helper: keep the User-Agent caller tag header-safe
    return re.sub(r"[^A-Za-z0-9._-]", "_", _as_text(value=actor) or "unknown")


def resolve_curated_quotas() -> SocaResponse:
    # consumed in-process by the admin view / future API adapter, never an HTTP response (no .as_flask())
    _quotas = list(DEFAULT_CURATED_QUOTAS)
    _overlay = SocaConfig(
        key="/configuration/ServiceQuotas/curated_quotas"
    ).get_value(default=None, allow_unknown_key=True)
    if _overlay.success and Validators.exist(value=_overlay.message):
        _parsed = SocaCastEngine(data=_overlay.message).as_json()
        if _parsed.success and Validators.is_list(value=_parsed.message):
            _valid = [
                _entry
                for _entry in _parsed.message
                if Validators.is_dict(value=_entry)
                and _entry.get("service_code")
                and _entry.get("quota_code")
            ]
            if Validators.is_list_not_empty(value=_valid):
                _quotas = _valid
            else:
                logger.warning(
                    "ServiceQuotas curated_quotas overlay has no valid "
                    "entries; using shipped default"
                )
        else:
            logger.warning(
                "ServiceQuotas curated_quotas overlay is not a valid JSON list; using shipped default"
            )
    return SocaResponse(success=True, message=_quotas)


def get_thresholds() -> SocaResponse:
    # consumed in-process by the admin view / future API adapter, never an HTTP response (no .as_flask())
    _thresholds = dict(DEFAULT_THRESHOLDS)
    _overlay = SocaConfig(
        key="/configuration/ServiceQuotas/thresholds"
    ).get_value(default=None, allow_unknown_key=True)
    if _overlay.success and Validators.exist(value=_overlay.message):
        _parsed = SocaCastEngine(data=_overlay.message).as_json()
        if _parsed.success and Validators.is_dict(value=_parsed.message):
            _thresholds.update(_parsed.message)
    return SocaResponse(success=True, message=_thresholds)


@soca_cache(prefix="servicequota:def", is_admin=True)
def get_quota_definitions(region: str) -> SocaResponse:
    # consumed in-process; @soca_cache Tier 1 (definitions rarely change), keyed by region
    _client_resp = utils_boto3.get_boto(
        service_name="service-quotas", region_name=region
    )
    if _client_resp.success is False:
        return _client_resp
    _sq = _client_resp.message

    _curated = resolve_curated_quotas().message
    _cluster_region_value = _cluster_region()
    _defs = []
    for _entry in _curated:
        if not Validators.is_string_equal(
            value=_effective_region(
                entry=_entry, cluster_region=_cluster_region_value
            ),
            other=region,
        ):
            continue
        _svc = _entry.get("service_code")
        _code = _entry.get("quota_code")
        try:
            _applied = _sq.get_service_quota(
                ServiceCode=_svc, QuotaCode=_code
            ).get("Quota", {})
        except (BotoCoreError, ClientError) as err:
            # Unresolved/denied code degrades to a skipped row, never a failure.
            logger.warning("get_service_quota skipped %s/%s: %s", _svc, _code, err)
            continue

        _default_value = None
        try:
            _default_value = (
                _sq.get_aws_default_service_quota(ServiceCode=_svc, QuotaCode=_code)
                .get("Quota", {})
                .get("Value")
            )
        except (BotoCoreError, ClientError) as err:
            logger.debug("aws default unavailable %s/%s: %s", _svc, _code, err)

        _defs.append(
            {
                "service_code": _svc,
                "quota_code": _code,
                "label": _entry.get("label"),
                "region": region,
                "limit": _applied.get("Value"),
                "default": _default_value,
                "adjustable": _applied.get("Adjustable", False),
                "usage_metric": _applied.get("UsageMetric"),
            }
        )
    return SocaResponse(success=True, message=_defs)


@soca_cache(prefix="servicequota:usage", ttl=_USAGE_TTL_SECONDS, is_admin=True)
def get_quota_usage(region: str) -> SocaResponse:
    # consumed in-process; @soca_cache Tier 2 (usage volatile, 5 min), keyed by region
    _defs_resp = get_quota_definitions(region=region)
    if _defs_resp.success is False:
        return _defs_resp
    _defs = _defs_resp.message

    _client_resp = utils_boto3.get_boto(service_name="cloudwatch", region_name=region)
    if _client_resp.success is False:
        return _client_resp
    _cw = _client_resp.message

    _queries = []
    _id_to_key = {}
    for _idx, _def in enumerate(_defs):
        _um = _def.get("usage_metric")
        if not Validators.is_dict(value=_um):
            continue  # no CloudWatch usage metric -> UI shows "usage n/a"
        _dims = [
            {"Name": _k, "Value": _v}
            for _k, _v in _um.get("MetricDimensions", {}).items()
        ]
        _query_id = f"u{_idx}"
        _id_to_key[_query_id] = f"{_def.get('service_code')}/{_def.get('quota_code')}"
        _queries.append(
            {
                "Id": _query_id,
                "MetricStat": {
                    "Metric": {
                        "Namespace": _um.get("MetricNamespace"),
                        "MetricName": _um.get("MetricName"),
                        "Dimensions": _dims,
                    },
                    "Period": _USAGE_TTL_SECONDS,
                    "Stat": _um.get("MetricStatisticRecommendation", "Maximum"),
                },
                "ReturnData": True,
            }
        )

    _usage = {}
    if not Validators.is_list_not_empty(value=_queries):
        return SocaResponse(success=True, message=_usage)

    _end = datetime.now(timezone.utc)
    _start = _end - timedelta(minutes=_USAGE_LOOKBACK_MINUTES)
    _query_iter = iter(_queries)
    for _chunk in iter(lambda: list(islice(_query_iter, 500)), []):
        try:
            _resp = _cw.get_metric_data(
                MetricDataQueries=_chunk,
                StartTime=_start,
                EndTime=_end,
                ScanBy="TimestampDescending",
            )
        except (BotoCoreError, ClientError) as err:
            return SocaError.AWS_API_ERROR(
                service_name="cloudwatch",
                helper=f"get_metric_data failed for quota usage in {region}: {err}",
            )
        for _mdr in _resp.get("MetricDataResults", []):
            _values = _mdr.get("Values", [])
            if Validators.is_list_not_empty(value=_values):
                _key = _id_to_key.get(_mdr.get("Id"))
                if Validators.is_string(value=_key):
                    _usage[_key] = _values[0]
    return SocaResponse(success=True, message=_usage)


def get_quota_history(service_code: str, quota_code: str, region: str) -> SocaResponse:
    # consumed in-process by the admin view / future API adapter, never an HTTP response (no .as_flask())
    _client_resp = utils_boto3.get_boto(
        service_name="service-quotas", region_name=region
    )
    if _client_resp.success is False:
        return _client_resp
    _sq = _client_resp.message

    _requests = []
    try:
        _paginator = _sq.get_paginator(
            "list_requested_service_quota_change_history_by_quota"
        )
        for _page in _paginator.paginate(
            ServiceCode=service_code, QuotaCode=quota_code
        ):
            for _req in _page.get("RequestedQuotas", []):
                _created = _req.get("Created")
                _updated = _req.get("LastUpdated")
                _requests.append(
                    {
                        "id": _req.get("Id"),
                        "status": _req.get("Status"),
                        "desired_value": _req.get("DesiredValue"),
                        "created": _as_text(value=_created),
                        "last_updated": _as_text(value=_updated),
                    }
                )
    except (BotoCoreError, ClientError) as err:
        return SocaError.AWS_API_ERROR(
            service_name="service-quotas",
            helper=f"list history failed for {service_code}/{quota_code}: {err}",
        )
    return SocaResponse(success=True, message=_requests)


def list_quota_overview(actor: str) -> SocaResponse:
    # consumed in-process by the admin view / future API adapter, never an HTTP response (no .as_flask())
    # Primary read entrypoint: assembles the JSON contract the page/API render.
    logger.debug("list_quota_overview requested by %s", actor)
    _thresholds = get_thresholds().message
    _curated = resolve_curated_quotas().message
    _cluster_region_value = _cluster_region()

    _regions = []
    _unresolved = 0
    for _entry in _curated:
        _region = _effective_region(
            entry=_entry, cluster_region=_cluster_region_value
        )
        # A curated entry with no region of its own is unusable when the
        # cluster region could not be resolved. Skipped with a count rather
        # than carried as None, which would reach get_boto as a region.
        if not Validators.is_string(value=_region):
            _unresolved += 1
            continue
        if _region not in _regions:
            _regions.append(_region)
    if _unresolved:
        logger.warning(
            "service quotas: %s curated quota(s) skipped, no region resolved",
            _unresolved,
        )

    _rows = []
    for _region in _regions:
        _defs_resp = get_quota_definitions(region=_region)
        if _defs_resp.success is False:
            logger.warning(
                "quota definitions unavailable for %s: %s",
                _region,
                _defs_resp.get("message"),
            )
            continue
        _usage_resp = get_quota_usage(region=_region)
        _usage_map = _usage_resp.message if _usage_resp.success else {}

        for _def in _defs_resp.message:
            _key = f"{_def.get('service_code')}/{_def.get('quota_code')}"
            _limit = _def.get("limit")
            _usage = _usage_map.get(_key)
            _usage_pct = None
            if (
                Validators.is_float(value=_limit)
                and _limit > 0
                and Validators.is_float(value=_usage)
            ):
                _usage_pct = round((_usage / _limit) * 100, 1)
            _rows.append(
                {
                    "service_code": _def.get("service_code"),
                    "quota_code": _def.get("quota_code"),
                    "label": _def.get("label"),
                    "region": _def.get("region"),
                    "limit": _limit,
                    "default": _def.get("default"),
                    "adjustable": _def.get("adjustable"),
                    "usage": _usage,
                    "usage_pct": _usage_pct,
                    "usage_source": "cloudwatch" if _usage is not None else "n/a",
                    "pending_request": None,  # Phase 3
                    "last_requested_by": None,  # Phase 3
                }
            )
    return SocaResponse(
        success=True, message={"thresholds": _thresholds, "quotas": _rows}
    )


def submit_quota_increase(
    actor: str,
    service_code: str,
    quota_code: str,
    desired_value: float,
    region: str,
) -> SocaResponse:
    # consumed in-process by the admin view / future API adapter, never an HTTP response (no .as_flask())
    # Write path: guardrails, attributed direct-role call (no AssumeRole), typed errors.
    _cast = SocaCastEngine(data=desired_value).cast_as(expected_type=float)
    if _cast.success is False:
        return SocaError.GENERIC_ERROR(
            helper="INVALID_DESIRED_VALUE: desired value must be numeric",
            status_code=400,
        )
    _desired = _cast.message

    _read_resp = utils_boto3.get_boto(
        service_name="service-quotas", region_name=region
    )
    if _read_resp.success is False:
        return _read_resp
    _sq_read = _read_resp.message
    try:
        _quota = _sq_read.get_service_quota(
            ServiceCode=service_code, QuotaCode=quota_code
        ).get("Quota", {})
    except (BotoCoreError, ClientError) as err:
        return SocaError.AWS_API_ERROR(
            service_name="service-quotas",
            helper=f"get_service_quota failed for {service_code}/{quota_code}: {err}",
        )

    if _quota.get("Adjustable", False) is False:
        return SocaError.GENERIC_ERROR(
            helper=f"QUOTA_NOT_ADJUSTABLE: {service_code}/{quota_code} cannot be increased via API",
            status_code=400,
        )
    _current = _quota.get("Value")
    if Validators.is_float(value=_current) and _desired <= _current:
        return SocaError.GENERIC_ERROR(
            helper=f"DESIRED_NOT_GREATER: desired {_desired} must exceed current limit {_current}",
            status_code=400,
        )

    # Idempotency guardrail: an open request already exists -> return it cleanly.
    _hist = get_quota_history(
        service_code=service_code, quota_code=quota_code, region=region
    )
    if _hist.success and Validators.is_list(value=_hist.message):
        for _req in _hist.message:
            if _req.get("status") in ("PENDING", "CASE_OPENED"):
                return SocaResponse(
                    success=True,
                    message={"status": "already_pending", "request": _req},
                )

    # Attributed write: User-Agent carries the acting principal for CloudTrail.
    _ua = f"EDH-QuotaConsole/requestedBy={_ua_safe(actor=actor)}"
    _write_resp = utils_boto3.get_boto_user_scoped(
        service_name="service-quotas", region_name=region, user_agent_extra=_ua
    )
    if _write_resp.success is False:
        return _write_resp
    _sq_write = _write_resp.message
    try:
        _resp = _sq_write.request_service_quota_increase(
            ServiceCode=service_code, QuotaCode=quota_code, DesiredValue=_desired
        )
    except (BotoCoreError, ClientError) as err:
        _err_code = (
            err.response.get("Error", {}).get("Code", "")
            if hasattr(err, "response")
            else ""
        )
        if _err_code in ("AccessDeniedException", "AccessDenied"):
            return SocaError.GENERIC_ERROR(
                helper="ACCESS_DENIED_MISSING_IAM: controller role is missing servicequotas:RequestServiceQuotaIncrease. Add it to the controller role (or SCP) and retry.",
                status_code=403,
            )
        return SocaError.AWS_API_ERROR(
            service_name="service-quotas",
            helper=f"request_service_quota_increase failed for {service_code}/{quota_code}: {err}",
        )

    _requested = _resp.get("RequestedQuota", {})
    # Domain audit line; the HTTP request itself is auto-captured by ApiAuditLog.
    logger.info(
        "service_quota_increase submitted actor=%s quota=%s/%s current=%s "
        "desired=%s request_id=%s status=%s",
        actor,
        service_code,
        quota_code,
        _current,
        _desired,
        _requested.get("Id"),
        _requested.get("Status"),
    )
    return SocaResponse(
        success=True,
        message={
            "status": _requested.get("Status"),
            "request_id": _requested.get("Id"),
            "service_code": service_code,
            "quota_code": quota_code,
            "current": _current,
            "desired": _desired,
        },
    )
