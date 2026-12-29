# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import gzip
import logging
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import click
from botocore.exceptions import ClientError

from commands.common import confirm, is_controller_instance, print_output
from commands.logs.common import build_boto3_client, parse_time_to_datetime
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

LIFECYCLE_RULE_ID = "ExpireAlbAccessLogs"
DELETE_BATCH_SIZE = 1000


def _read_param(key: str) -> str:
    _value = SocaConfig(key=key).get_value()
    if _value.get("success") is not True:
        return ""
    _message = _value.get("message")
    if _message in (None, "~"):
        return ""
    _cast = SocaCastEngine(data=_message).cast_as(expected_type=str)
    return _cast.message if _cast.success else ""


def _settings() -> dict:
    if not is_controller_instance():
        print_output(message="This command must be run on the controller instance.", error=True)
    _bucket = _read_param(key="/alb/access_logs/s3_bucket")
    _alb_arn = _read_param(key="/configuration/LoadBalancerArn")
    if not _bucket or not _alb_arn:
        print_output(message="ALB access logs are not configured on this cluster.", error=True)
    _arn_parts = _alb_arn.split(":")
    return {
        "bucket": _bucket,
        "prefix": _read_param(key="/alb/access_logs/s3_prefix").strip("/"),
        "bucket_mode": _read_param(key="/alb/access_logs/bucket_mode") or "dedicated",
        "alb_arn": _alb_arn,
        "region": _arn_parts[3],
        "account": _arn_parts[4],
    }


def _logs_root(settings: dict) -> str:
    _root = f"AWSLogs/{settings['account']}/elasticloadbalancing/{settings['region']}/"
    return f"{settings['prefix']}/{_root}" if settings["prefix"] else _root


def _key_day(key: str, root: str) -> Optional[date]:
    _parts = key.removeprefix(root).split("/")
    if not Validators.is_list_length_greater_equal_than(value=_parts, number=4):
        return None
    _ymd = [SocaCastEngine(data=_p).cast_as(expected_type=int) for _p in _parts[:3]]
    if not all(_c.success for _c in _ymd):
        return None
    try:
        return date(year=_ymd[0].message, month=_ymd[1].message, day=_ymd[2].message)
    except ValueError:
        return None


def _list_objects(s3_client, bucket: str, prefix: str) -> list[dict]:
    _objects = []
    _paginator = s3_client.get_paginator("list_objects_v2")
    try:
        for _page in _paginator.paginate(Bucket=bucket, Prefix=prefix):
            _objects.extend(_page.get("Contents", []))
    except ClientError as err:
        print_output(message=f"Unable to list s3://{bucket}/{prefix}: {err.response['Error']['Message']}", error=True)
    return _objects


def _objects_in_range(settings: dict, start: datetime, end: datetime) -> list[dict]:
    _s3 = build_boto3_client(service_name="s3")
    _root = _logs_root(settings=settings)
    _objects = []
    _day = start.date()
    while _day <= end.date():
        _day_prefix = f"{_root}{_day.year:04d}/{_day.month:02d}/{_day.day:02d}/"
        for _obj in _list_objects(s3_client=_s3, bucket=settings["bucket"], prefix=_day_prefix):
            if start <= _obj["LastModified"] <= end:
                _objects.append(_obj)
        _day += timedelta(days=1)
    return sorted(_objects, key=lambda _o: _o["LastModified"])


def _time_range(start_time: Optional[str], end_time: Optional[str]) -> tuple[datetime, datetime]:
    _end = parse_time_to_datetime(value=end_time) if end_time else datetime.now(tz=timezone.utc)
    _start = parse_time_to_datetime(value=start_time) if start_time else _end - timedelta(hours=24)
    if _start > _end:
        print_output(message="--from must be earlier than --to.", error=True)
    return _start, _end


def _alb_attributes(settings: dict) -> dict:
    try:
        _response = build_boto3_client(service_name="elbv2").describe_load_balancer_attributes(
            LoadBalancerArn=settings["alb_arn"]
        )
    except ClientError as err:
        print_output(message=f"Unable to read ALB attributes: {err.response['Error']['Message']}", error=True)
    return {_a["Key"]: _a["Value"] for _a in _response.get("Attributes", [])}


def _lifecycle_rules(s3_client, bucket: str) -> list[dict]:
    try:
        return s3_client.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules", [])
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        print_output(message=f"Unable to read lifecycle rules: {err.response['Error']['Message']}", error=True)


def _human_size(num_bytes: int) -> str:
    _cast = SocaCastEngine(data=num_bytes).cast_as(expected_type=float)
    if not _cast.success:
        return f"{num_bytes} B"
    _size = _cast.message
    for _unit in ("B", "KiB", "MiB", "GiB"):
        if _size < 1024:
            return f"{_size:.1f} {_unit}"
        _size /= 1024
    return f"{_size:.1f} TiB"


_range_options = [
    click.option("--from", "start_time", default=None, help="Start time: ISO 8601 or epoch seconds (default: 24 hours before --to)"),
    click.option("--to", "end_time", default=None, help="End time: ISO 8601 or epoch seconds (default: now)"),
]


def _with_range(func):
    for _option in reversed(_range_options):
        func = _option(func)
    return func


@click.group(name="alb")
def logs_alb() -> None:
    """Web ALB access logs stored in S3."""
    pass


@logs_alb.command()
@click.option("--output", "output_format", type=click.Choice(["text", "json"]), default="text")
def status(output_format: str) -> None:
    """Show whether access logging is on and where logs go."""
    _settings_values = _settings()
    _attrs = _alb_attributes(settings=_settings_values)
    _retention = None
    if _settings_values["bucket_mode"] == "dedicated":
        for _rule in _lifecycle_rules(s3_client=build_boto3_client(service_name="s3"), bucket=_settings_values["bucket"]):
            if _rule.get("ID") == LIFECYCLE_RULE_ID:
                _retention = _rule.get("Expiration", {}).get("Days")
    _result = {
        "load_balancer_arn": _settings_values["alb_arn"],
        "logging_enabled": _attrs.get("access_logs.s3.enabled") == "true",
        "alb_bucket": _attrs.get("access_logs.s3.bucket", ""),
        "alb_prefix": _attrs.get("access_logs.s3.prefix", ""),
        "configured_bucket": _settings_values["bucket"],
        "configured_prefix": _settings_values["prefix"],
        "bucket_mode": _settings_values["bucket_mode"],
        "retention_days": _retention,
    }
    if output_format == "json":
        print_output(message=_result, output="json")
        return
    for _key, _value in _result.items():
        click.echo(f"{_key:<20}: {'-' if _value in (None, '') else _value}")


@logs_alb.command(name="list")
@_with_range
@click.option("--limit", type=int, default=1000, help="Maximum number of objects to show (default: 1000)")
@click.option("--output", "output_format", type=click.Choice(["text", "json"]), default="text")
def list_logs(start_time: Optional[str], end_time: Optional[str], limit: int, output_format: str) -> None:
    """List access log objects in a time range."""
    _settings_values = _settings()
    _start, _end = _time_range(start_time=start_time, end_time=end_time)
    _objects = _objects_in_range(settings=_settings_values, start=_start, end=_end)[:limit]
    if output_format == "json":
        print_output(
            message=[{"key": _o["Key"], "size": _o["Size"], "last_modified": _o["LastModified"].isoformat()} for _o in _objects],
            output="json",
        )
        return
    if not _objects:
        print_output(message="No access log objects in this time range.")
        return
    for _obj in _objects:
        click.echo(f"{_obj['LastModified'].strftime('%Y-%m-%dT%H:%M:%S')}  {_human_size(num_bytes=_obj['Size']):>10}  {_obj['Key']}")


@logs_alb.command()
@_with_range
@click.option("--contains", multiple=True, help="Only show lines containing this text (repeatable, all must match)")
@click.option("--limit", type=int, default=100, help="Maximum number of log lines to show (default: 100)")
def fetch(start_time: Optional[str], end_time: Optional[str], contains: tuple[str, ...], limit: int) -> None:
    """Print access log lines in a time range."""
    _settings_values = _settings()
    _start, _end = _time_range(start_time=start_time, end_time=end_time)
    _s3 = build_boto3_client(service_name="s3")
    _shown = 0
    for _obj in _objects_in_range(settings=_settings_values, start=_start, end=_end):
        try:
            _body = _s3.get_object(Bucket=_settings_values["bucket"], Key=_obj["Key"])["Body"].read()
        except ClientError as err:
            logger.warning("Unable to read %s: %s", _obj["Key"], err.response["Error"]["Message"])
            continue
        _text = _body
        if _obj["Key"].endswith(".gz"):
            try:
                _text = gzip.decompress(_body)
            except (gzip.BadGzipFile, EOFError) as err:
                logger.warning("Unable to decompress %s: %s", _obj["Key"], err)
                continue
        for _line in _text.decode("utf-8", errors="replace").splitlines():
            if all(_needle in _line for _needle in contains):
                click.echo(_line)
                _shown += 1
                if _shown >= limit:
                    return
    if _shown == 0:
        print_output(message="No matching access log lines in this time range.")


@logs_alb.command()
@_with_range
@click.option("--dest", required=True, type=click.Path(file_okay=False), help="Local directory to download into")
def download(start_time: Optional[str], end_time: Optional[str], dest: str) -> None:
    """Download access log objects in a time range."""
    _settings_values = _settings()
    _start, _end = _time_range(start_time=start_time, end_time=end_time)
    _objects = _objects_in_range(settings=_settings_values, start=_start, end=_end)
    if not _objects:
        print_output(message="No access log objects in this time range.")
        return
    _dest = Path(dest)
    _dest.mkdir(parents=True, exist_ok=True)
    _s3 = build_boto3_client(service_name="s3")
    _total = 0
    _downloaded = 0
    for _obj in _objects:
        try:
            _s3.download_file(Bucket=_settings_values["bucket"], Key=_obj["Key"], Filename=str(_dest / Path(_obj["Key"]).name))
            _total += _obj["Size"]
            _downloaded += 1
        except ClientError as err:
            logger.warning("Unable to download %s: %s", _obj["Key"], err.response["Error"]["Message"])
    print_output(
        message=f"Downloaded {_downloaded} of {len(_objects)} object(s), {_human_size(num_bytes=_total)}, to {_dest}",
        error=not Validators.is_list_length_equal_of(value=_objects, number=_downloaded),
    )


@logs_alb.command()
@click.option("--before", required=True, help="Delete objects last modified before this time: ISO 8601 or epoch seconds")
@click.option("--apply", "apply_changes", is_flag=True, default=False, help="Delete after confirmation. Default is preview only.")
@click.option("--yes", "skip_prompt", is_flag=True, default=False, help="With --apply, skip the confirmation prompt.")
@click.option("--output", "output_format", type=click.Choice(["text", "json"]), default="text")
def purge(before: str, apply_changes: bool, skip_prompt: bool, output_format: str) -> None:
    """Delete access log objects older than a date. Preview only by default."""
    _settings_values = _settings()
    _cutoff = parse_time_to_datetime(value=before)
    _s3 = build_boto3_client(service_name="s3")
    _root = _logs_root(settings=_settings_values)
    _objects = [
        _o for _o in _list_objects(s3_client=_s3, bucket=_settings_values["bucket"], prefix=_root)
        if _o["LastModified"] < _cutoff and _key_day(key=_o["Key"], root=_root) is not None
    ]
    _total = sum(_o["Size"] for _o in _objects)
    _json = output_format == "json"
    if _json and apply_changes and not skip_prompt:
        print_output(message="--output json with --apply requires --yes.", error=True)
    _summary = {
        "bucket": _settings_values["bucket"],
        "prefix": _root,
        "before": _cutoff.isoformat(),
        "objects": len(_objects),
        "bytes": _total,
        "result": "preview",
        "deleted": 0,
    }
    if not _json:
        print_output(
            message=f"Objects before {_cutoff.isoformat()}: {len(_objects)} ({_human_size(num_bytes=_total)}) in s3://{_settings_values['bucket']}/{_root}"
        )
    if not _objects or not apply_changes:
        if _json:
            print_output(message=_summary, output="json")
        elif _objects:
            print_output(message="Preview only. Re-run with --apply to delete.")
        return
    if not skip_prompt and not confirm(prompt=f"Delete {len(_objects)} access log object(s)? This cannot be undone"):
        print_output(message="Aborted. Nothing deleted.")
        return

    _deleted = 0
    _failure = ""
    _pending = [{"Key": _o["Key"]} for _o in _objects]
    while _pending:
        _batch, _pending = _pending[:DELETE_BATCH_SIZE], _pending[DELETE_BATCH_SIZE:]
        try:
            _response = _s3.delete_objects(Bucket=_settings_values["bucket"], Delete={"Objects": _batch, "Quiet": True})
        except ClientError as err:
            _failure = err.response["Error"]["Message"]
            break
        _failed_keys = set()
        for _error in _response.get("Errors", []):
            _failed_keys.add(_error.get("Key"))
            logger.error("Unable to delete %s: %s", _error.get("Key"), _error.get("Message"))
        _deleted += sum(1 for _item in _batch if _item["Key"] not in _failed_keys)

    _complete = Validators.is_list_length_equal_of(value=_objects, number=_deleted)
    if _json:
        _summary.update({"result": "deleted" if _complete else "partial", "deleted": _deleted, "error": _failure})
        print_output(message=_summary, output="json", error=not _complete)
        return
    if _failure:
        print_output(message=f"Delete failed after {_deleted} object(s): {_failure}", error=True)
    print_output(message=f"Deleted {_deleted} of {len(_objects)} object(s).", error=not _complete)


def _set_logging(enabled: bool) -> None:
    _settings_values = _settings()
    _attributes = [{"Key": "access_logs.s3.enabled", "Value": "true" if enabled else "false"}]
    if enabled:
        _attributes.append({"Key": "access_logs.s3.bucket", "Value": _settings_values["bucket"]})
        _attributes.append({"Key": "access_logs.s3.prefix", "Value": _settings_values["prefix"]})
    try:
        build_boto3_client(service_name="elbv2").modify_load_balancer_attributes(
            LoadBalancerArn=_settings_values["alb_arn"], Attributes=_attributes
        )
    except ClientError as err:
        print_output(message=f"Unable to update ALB attributes: {err.response['Error']['Message']}", error=True)
    print_output(message=f"ALB access logging {'enabled' if enabled else 'disabled'}.")


@logs_alb.command()
def enable() -> None:
    """Turn ALB access logging on, to the configured bucket and prefix."""
    _set_logging(enabled=True)


@logs_alb.command()
def disable() -> None:
    """Turn ALB access logging off. Existing log objects are kept."""
    _set_logging(enabled=False)


@logs_alb.command()
@click.option("--days", required=True, type=click.IntRange(min=1), help="Days before log objects expire")
def retention(days: int) -> None:
    """Set how long the dedicated bucket keeps access logs."""
    _settings_values = _settings()
    if _settings_values["bucket_mode"] != "dedicated":
        print_output(message="Retention is managed by the bucket owner when bucket_mode is 'existing'.", error=True)
    _s3 = build_boto3_client(service_name="s3")
    _rules = [_r for _r in _lifecycle_rules(s3_client=_s3, bucket=_settings_values["bucket"]) if _r.get("ID") != LIFECYCLE_RULE_ID]
    _rules.append(
        {
            "ID": LIFECYCLE_RULE_ID,
            "Status": "Enabled",
            "Filter": {"Prefix": ""},
            "Expiration": {"Days": days},
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1},
        }
    )
    try:
        _s3.put_bucket_lifecycle_configuration(
            Bucket=_settings_values["bucket"], LifecycleConfiguration={"Rules": _rules}
        )
    except ClientError as err:
        print_output(message=f"Unable to update the lifecycle rule: {err.response['Error']['Message']}", error=True)
    print_output(message=f"Access logs now expire after {days} day(s).")
