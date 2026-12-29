# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import division
import argparse
import ast
import base64
import datetime
import json
import logging
from typing import Any
import os
import re
import sys
from utils.config import SocaConfig
from utils.analytics_client import SocaAnalyticsClient
from utils.logger import SocaLogger
from utils.error import SocaError
from utils.aws.boto3_wrapper import get_boto
from utils.cast import SocaCastEngine
from utils.datamodels.hpc.scheduler import get_schedulers, SocaHpcSchedulerProvider
from utils.validators import Validators

# The run block below rebinds this name to the same logger with a rotating file
# handler attached (SocaLogger(name=...) is logging.getLogger(name), so it is
# the same object). Bound here as well because the module-level functions log,
# and before this existed importing the module and calling one of them raised
# NameError: logger -- only the __main__ path ever defined it. The ingest cron
# is unaffected either way; a test or any other importer is not.
logger = logging.getLogger("analytics_job_tracking")

# Update EBS rate for your region
# EBS Formulas: https://aws.amazon.com/ebs/pricing/
# Estimated cost provided by SOCA are estimates only. Refer to Cost Explorer for exact data

EBS_GP3_STORAGE_COST = 0.08  # $ per gb per month
EBS_GP2_STORAGE_COST = 0.125  # $ per gb per month
EBS_IO2_STORAGE_COST = 0.125  # $ per gb per month
EBS_PROVISIONED_IO_COST = 0.065  # IOPS per month
FSX_LUSTRE_COST = 0.000194  # GB per hour

# How many days of accounting logs one run parses.
#
# This script runs @hourly from the controller crontab and issues ONE dedup
# query per job it finds, so the window is a cost knob, not just a coverage
# knob: a cluster running 5,000 jobs a day costs 5,000 queries per day of
# window, every hour. The shipped default stays 3 for that reason.
#
# Coverage is the other half. A run only ever looks back this far, so any
# stretch where the script did not run is never revisited and those finished
# jobs are absent from the index permanently. Widen the window for a ONE-OFF
# backfill (--days, or the config key below), then put it back.
_DEFAULT_DAYS_TO_INGEST = 3
_CONFIG_KEY_INGEST_DAYS = "/configuration/Analytics/job_ingest_days"
_MIN_DAYS_TO_INGEST = 1
_MAX_DAYS_TO_INGEST = 365

# The dedup lookup filters candidate documents by end_iso within a window.
# That window MUST cover the ingest window: a job older than the dedup window
# is never matched, so job_already_indexed() answers False and the job is
# indexed again on every run. Before this was tied together, raising the ingest
# window past the fixed 60-day dedup window silently produced duplicate
# documents, which inflates every count read off the index.
_DEFAULT_DEDUP_LOOKBACK_DAYS = 60
_DEDUP_MARGIN_DAYS = 7


def resolve_days_to_ingest(cli_days: int = None) -> int:
    """Days of accounting history one run parses.

    Precedence: --days, then the config store, then the shipped default. The
    config key exists because an admin may have neither a console nor a shell
    on the controller, and editing this literal is not a change they can make.
    """
    if cli_days is not None:
        _candidate = cli_days
        _source = "--days"
    else:
        _resp = SocaConfig(key=_CONFIG_KEY_INGEST_DAYS).get_value(
            default=_DEFAULT_DAYS_TO_INGEST, allow_unknown_key=True
        )
        if _resp.get("success") is False:
            return _DEFAULT_DAYS_TO_INGEST
        _candidate = _resp.get("message")
        _source = _CONFIG_KEY_INGEST_DAYS

    _cast = SocaCastEngine(data=_candidate).cast_as(expected_type=int)
    if _cast.get("success") is False:
        logger.warning(
            "%s=%r is not an integer, using %s",
            _source,
            _candidate,
            _DEFAULT_DAYS_TO_INGEST,
        )
        return _DEFAULT_DAYS_TO_INGEST
    _days = _cast.get("message")
    if _days < _MIN_DAYS_TO_INGEST or _days > _MAX_DAYS_TO_INGEST:
        logger.warning(
            "%s=%s is outside %s-%s, using %s",
            _source,
            _days,
            _MIN_DAYS_TO_INGEST,
            _MAX_DAYS_TO_INGEST,
            _DEFAULT_DAYS_TO_INGEST,
        )
        return _DEFAULT_DAYS_TO_INGEST
    return _days


def resolve_dedup_lookback_days(days_to_ingest: int) -> int:
    """Dedup window, always wide enough to cover the ingest window.

    Kept at the historical 60 days unless the ingest window reaches it, in
    which case it grows with a margin so a re-parsed job is still found and
    not duplicated.
    """
    return max(_DEFAULT_DEDUP_LOOKBACK_DAYS, days_to_ingest + _DEDUP_MARGIN_DAYS)


def cast_wrapper(data: Any, cast_as: [str, list, float, int, dict]):
    """Cast one value, returning SocaResponse on success and SocaError on failure.

    SocaError is a response object rather than an exception, so the caller
    decides what a bad value means instead of the cast aborting the process.
    """
    return SocaCastEngine(data=data).cast_as(expected_type=cast_as)


def resources_used_kb(job_info: dict, field: str):
    """A resources_used size such as "1234kb" as an int, or None if absent.

    None rather than 0: the job's usage is unknown, not measured as nothing,
    and an average over zeros would understate real memory use.
    """
    _raw = job_info.get(field)
    if _raw is None:
        return None
    _text = SocaCastEngine(data=_raw).cast_as(expected_type=str)
    if _text.get("success") is False:
        return None
    _cast = SocaCastEngine(
        data=_text.get("message").replace("kb", "")
    ).cast_as(expected_type=int)
    if _cast.get("success") is False:
        logger.debug(
            "resources_used.%s=%r is not an integer, leaving unset", field, _raw
        )
        return None
    return _cast.get("message")


def get_aws_pricing(ec2_instance_type):
    pricing = {}
    response = pricing_client.get_products(
        ServiceCode="AmazonEC2",
        Filters=[
            {
                "Type": "TERM_MATCH",
                "Field": "usageType",
                "Value": f"BoxUsage:{ec2_instance_type}",
            },
        ],
    )
    for data in response["PriceList"]:
        data = ast.literal_eval(data)
        for k, v in data["terms"].items():
            if k == "OnDemand":
                for skus in v.keys():
                    for ratecode in v[skus]["priceDimensions"].keys():
                        instance_data = v[skus]["priceDimensions"][ratecode]
                        if (
                            f"on demand linux {ec2_instance_type} instance hour"
                            in instance_data["description"].lower()
                        ):
                            pricing["ondemand"] = float(
                                instance_data["pricePerUnit"]["USD"]
                            )
            else:
                for skus in v.keys():
                    if (
                        v[skus]["termAttributes"]["OfferingClass"] == "standard"
                        and v[skus]["termAttributes"]["LeaseContractLength"] == "1yr"
                        and v[skus]["termAttributes"]["PurchaseOption"] == "No Upfront"
                    ):
                        for ratecode in v[skus]["priceDimensions"].keys():
                            instance_data = v[skus]["priceDimensions"][ratecode]
                            if (
                                "Linux/UNIX (Amazon VPC)"
                                in instance_data["description"]
                            ):
                                pricing["reserved"] = float(
                                    instance_data["pricePerUnit"]["USD"]
                                )

    return pricing


def job_already_indexed(
    job_uuid: str, days_to_check: int = _DEFAULT_DEDUP_LOOKBACK_DAYS
) -> bool:
    # Make sure the entry has not already been ingested on the OpenSearch cluster.
    # Job UUID is base64 encoded: <job_id>_<cluster_id>_<timestamp_when_job_completed>
    # We check if the job_uuid is found in the timedelta specified.
    #
    # days_to_check is passed in rather than fixed, because it has to cover the
    # ingest window: a job outside it is never matched here, so it would be
    # re-indexed on every run. See resolve_dedup_lookback_days().
    _days_to_check = days_to_check
    json_to_push = {
        "query": {
            "bool": {
                "must": [{"match": {"job_uuid": job_uuid}}],
                "filter": [
                    {
                        "range": {
                            "end_iso": {
                                # end_iso is stored as naive local time, so the
                                # bounds must use the same frame.
                                "gte": (
                                    datetime.datetime.now()
                                    - datetime.timedelta(days=_days_to_check)
                                ).isoformat(),
                                "lt": datetime.datetime.now().isoformat(),
                            }
                        }
                    }
                ],
            },
        },
    }

    _search_result = _analytics_client.search(index=_index_name, body=json_to_push)
    if _search_result.success is True:
        if any(d.get("job_uuid") == job_uuid for d in _search_result.message) is True:
            logger.debug("Job %s already indexed", job_uuid)
            return True
        else:
            logger.info(
                "Job %s not present in index, data can be indexed", job_uuid
            )
            return False
    return False


def read_file(filename: str) -> str:
    logger.info("Opening %s", filename)
    try:
        log_file = open(filename, "r")
        content = log_file.read()
        log_file.close()
    except FileNotFoundError:
        # handle case where file does not exist
        logger.warning("%s does not exist, ignoring ...", filename)
        content = ""
    except Exception as err:
        SocaError.ANALYTICS_ERROR(helper=f"Unable to read {filename} due to {err}")
        sys.exit(1)

    return content


def _group_accounting_lines(response: str, output: dict) -> int:
    """Group one accounting file's records by job id and return skipped lines."""
    _skipped = 0
    try:
        for line in response.splitlines():
            logger.debug("Processing %s", line)
            try:
                data = (line.rstrip()).split(";")
                if not Validators.is_list_length_equal_of(value=data, number=4):
                    logger.debug("Line length is not 4, ignoring %s", data)
                    continue
                timestamp = data[0]
                job_state = data[1]
                job_id = data[2].split(".")[0]
                job_data = data[3]
                logger.debug(
                    "Valid line detected, timestamp %s, "
                    "job_state %s, job_id %s, job_data %s",
                    timestamp,
                    job_state,
                    job_id,
                    job_data,
                )

                if job_id in output.keys():
                    output[job_id].append(
                        {
                            "utc_date": timestamp,
                            "job_state": job_state,
                            "job_id": job_id,
                            "job_data": job_data,
                        }
                    )
                else:
                    output[job_id] = [
                        {
                            "utc_date": timestamp,
                            "job_state": job_state,
                            "job_id": job_id,
                            "job_data": job_data,
                        }
                    ]
            except Exception as err:
                logger.error("Skipping accounting line: %s", err)
                _skipped += 1
                continue
    except Exception as err:
        logger.error("Skipping accounting file: %s", err)
        _skipped += 1
    return _skipped


def apply_ec2_pricing(
    job_info: dict,
    pricing_table: dict,
    runtime_seconds: float,
    has_instance_type: bool,
) -> None:
    """Fill the EC2 and roll-up price estimates on a parsed job, in place.

    runtime_seconds is the caller's simulation_time_seconds_with_penalty; the
    shorter name keeps the keyword call site readable at the nine levels of
    indentation the parse loop sits at.

    Extracted from the parse loop rather than guarded in place: the block sat
    nine levels deep, so wrapping it in a conditional pushed seventeen lines
    past the formatter width and buried the change in a whitespace diff.

    Two jobs cannot be priced, and they are recorded distinctly in
    pricing_status so a reader of the index can tell them apart:

        unpriced_no_instance_type   ran on capacity that already existed, so
                                    EDH provisioned nothing to price
        unpriced_no_rate            had an instance type, but the Pricing API
                                    returned no on-demand rate for it

    In both cases the EC2 and roll-up fields are left None rather than zero:
    zero reads as free and would drag down any average, while None is skipped
    by aggregations, which is the honest behaviour. The storage estimates are
    computed by the caller and do not depend on an instance type, so they are
    left untouched in every case.
    """
    if not has_instance_type:
        for _field in (
            "estimated_price_ec2_ondemand",
            "estimated_price_ec2_reserved",
            "estimated_price_ondemand",
            "estimated_price_reserved",
        ):
            job_info[_field] = None
        job_info["pricing_status"] = "unpriced_no_instance_type"
        return

    if (
        job_info["instance_types"].split("+")[0]
        not in pricing_table.keys()
    ):
        pricing_table[
            job_info["instance_types"].split("+")[0]
        ] = get_aws_pricing(
            ec2_instance_type=job_info["instance_types"].split("+")[0]
        )

    # An instance type with no on-demand rate is a second unpriceable case,
    # distinct from having no instance type at all. get_aws_pricing() returns
    # {} when the Pricing API answers with an empty PriceList or a shape it
    # cannot read -- a newly launched family, or a region the price list does
    # not cover -- and reading ["ondemand"] off that raised KeyError, which the
    # caller counted as an unparseable record and dropped the whole job. Null
    # fields and a status naming the reason index the job instead, for the same
    # reason the no-instance-type branch above does: zero reads as free.
    if (
        "ondemand"
        not in pricing_table[
            job_info["instance_types"].split("+")[0]
        ]
    ):
        logger.debug(
            "No on-demand rate for %s, indexing %s without an EC2 price "
            "estimate",
            job_info["instance_types"].split("+")[0],
            job_info.get("job_id"),
        )
        for _field in (
            "estimated_price_ec2_ondemand",
            "estimated_price_ec2_reserved",
            "estimated_price_ondemand",
            "estimated_price_reserved",
        ):
            job_info[_field] = None
        job_info["pricing_status"] = "unpriced_no_rate"
        return

    job_info["estimated_price_ec2_ondemand"] = (
        runtime_seconds
        * (
            pricing_table[
                job_info["instance_types"].split(
                    "+"
                )[0]
            ]["ondemand"]
            / 3600
        )
        * job_info["nodect"]
    )

    if (
        "reserved"
        in pricing_table[
            job_info["instance_types"].split("+")[0]
        ].keys()
    ):
        reserved_hourly_rate = (
            pricing_table[
                job_info["instance_types"].split(
                    "+"
                )[0]
            ]["reserved"]
            / 750
        )
        job_info["estimated_price_ec2_reserved"] = (
            runtime_seconds
            * (reserved_hourly_rate / 3600)
            * job_info["nodect"]
        )

        job_info["estimated_price_reserved"] = (
            job_info["estimated_price_ec2_reserved"]
            + job_info[
                "estimated_price_storage_root_size"
            ]
            + job_info[
                "estimated_price_storage_scratch_size"
            ]
            + job_info[
                "estimated_price_storage_scratch_iops"
            ]
            + job_info["estimated_price_fsx_lustre"]
        )

    job_info["estimated_price_ondemand"] = (
        job_info["estimated_price_ec2_ondemand"]
        + job_info[
            "estimated_price_storage_root_size"
        ]
        + job_info[
            "estimated_price_storage_scratch_size"
        ]
        + job_info[
            "estimated_price_storage_scratch_iops"
        ]
        + job_info["estimated_price_fsx_lustre"]
    )

    job_info["pricing_status"] = "priced"


if __name__ == "__main__":

    _parser = argparse.ArgumentParser(
        description=(
            "Index finished HPC jobs from the scheduler accounting logs. "
            "Runs hourly from the controller crontab with no arguments; pass "
            "--days for a one-off backfill of older accounting days."
        )
    )
    _parser.add_argument(
        "--days",
        type=int,
        default=None,
        help=(
            "Days of accounting history to parse in this run. Overrides "
            f"{_CONFIG_KEY_INGEST_DAYS}, which itself overrides the shipped "
            f"default of {_DEFAULT_DAYS_TO_INGEST}. Each extra day costs one "
            "dedup query per job in it, so widen it for a backfill rather "
            "than leaving it wide on the hourly run."
        ),
    )
    _args = _parser.parse_args()

    days_to_ingest = resolve_days_to_ingest(cli_days=_args.days)
    dedup_lookback_days = resolve_dedup_lookback_days(days_to_ingest=days_to_ingest)
    last_day_to_ingest = datetime.datetime.now()
    date_to_check = [
        last_day_to_ingest - datetime.timedelta(days=x) for x in range(days_to_ingest)
    ]

    _cluster_id = SocaConfig(key="/configuration/ClusterId").get_value().message
    _log_file_location = (
        f"/opt/edh/{_cluster_id}/cluster_manager/analytics/logs/job_tracking.log"
    )
    logger = SocaLogger(name="analytics_job_tracking").rotating_file_handler(
        file_path=_log_file_location
    )

    _ec2_response = get_boto(service_name="ec2")
    if _ec2_response.get("success") is False:
        logger.error(
            "Failed to get ec2 client: %s", _ec2_response.get("message")
        )
        sys.exit(1)
    ec2_client = _ec2_response.get("message")

    _pricing_response = get_boto(service_name="pricing", region_name="us-east-1")
    if _pricing_response.get("success") is False:
        logger.error(
            "Failed to get pricing client: %s", _pricing_response.get("message")
        )
        sys.exit(1)
    pricing_client = _pricing_response.get("message")



    logger.info("Tracking active HPC jobs . Log: %s", _log_file_location)

    _analytics_client = SocaAnalyticsClient(
        endpoint=SocaConfig(key="/configuration/Analytics/endpoint")
        .get_value()
        .get("message"),
        engine=SocaConfig(key="/configuration/Analytics/engine")
        .get_value()
        .get("message"),
    )

    if _analytics_client.is_enabled().success is False:
        logger.info("Analytics is not enabled, exiting")
        sys.exit(1)
    else:
        _analytics_client.initialize()
        logger.info("Analytics client initialized")

    _schedulers_to_query = get_schedulers()
    for _scheduler in _schedulers_to_query:
        if _scheduler.provider in [
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ]:
            _accounting_log_path = (
                f"{_scheduler.pbs_configuration.pbs_home}/server_priv/accounting/"
            )
            logger.info(
                "Scheduler detected: %s, proceeding with parsing accounting "
                "logs at %s for the last %s days (dedup lookback %s days)",
                _scheduler.provider,
                _accounting_log_path,
                days_to_ingest,
                dedup_lookback_days,
            )
            _index_name = f"edh_jobs_{_scheduler.identifier}_{_cluster_id}"
            pricing_table = {}
            management_chain_per_user = {}
            json_output = []
            output = {}
            skipped_array_parents = 0
            skipped_unparseable = 0

            for day in date_to_check:
                scheduler_log_format = day.strftime("%Y%m%d")
                response = read_file(f"{_accounting_log_path}{scheduler_log_format}")
                skipped_unparseable += _group_accounting_lines(
                    response=response, output=output
                )

            for job_id, values in output.items():
                logger.debug(
                    "Checking if %s can be index, ignoring all lines where "
                    "job_state is not 'e'",
                    job_id,
                )
                # A job ARRAY PARENT ("6[]") has an E record but no
                # resources_used fields: the work happened in its subjobs
                # ("6[0]", "6[1]", ...), each of which has its own E record and
                # is indexed on its own. Parsing the parent therefore reached
                # job_info["mem"] and raised KeyError, and the handler below
                # used to exit the whole run on it. Skipping the parent is also
                # correct independently of the crash, since indexing it would
                # double-count an array's usage.
                if job_id.endswith("[]"):
                    logger.debug(
                        "%s is a job array parent with no resource usage of its "
                        "own, its subjobs are indexed individually, skipping",
                        job_id,
                    )
                    skipped_array_parents += 1
                    continue
                try:
                    for data in values:
                        try:
                            if data["job_state"].lower() == "e":
                                logger.debug(
                                    "Valid job state, processing %s", data
                                )
                                # A job that ran on capacity which already
                                # existed -- an AlwaysOn node, or any
                                # pre-provisioned host -- carries no
                                # Resource_List.instance_type(s), because EDH
                                # provisioned no instance for it. Those jobs
                                # used to be dropped right here, which removed
                                # every pre-provisioned job from the index: on
                                # one cluster that was 87 of 144 finished jobs,
                                # and precisely the population that shows what
                                # committed capacity buys. They are indexed
                                # now, with only the EC2 price estimate left
                                # unset, since that is the single part of the
                                # record which actually needs an instance type.
                                has_instance_type = (
                                    "Resource_List.instance_type" in data["job_data"]
                                    or "Resource_List.instance_types"
                                    in data["job_data"]
                                )
                                if not has_instance_type:
                                    logger.debug(
                                        "No instance type for %s, indexing it "
                                        "without an EC2 price estimate",
                                        job_id,
                                    )
                                # Retained so the ~300-line body below keeps its
                                # indentation in this change rather than being
                                # re-indented wholesale, which would bury the
                                # actual fix in a whitespace diff. The
                                # instance-type condition that used to set it is
                                # gone, so nothing sets it True today.
                                ignore = False

                                if not ignore:
                                    used_resources = re.findall(
                                        r"(\w+)=([^\s]+)", data["job_data"]
                                    )
                                    logger.debug(
                                        "Checking used resources: %s", used_resources
                                    )
                                    if used_resources:
                                        job_info = {"job_id": job_id}
                                        _cast_failed = False
                                        _cast_error = None
                                        for res in used_resources:
                                            resource_name = res[0]
                                            resource_value = res[1]

                                            if resource_name == "select":
                                                # Extract meaningful info in select
                                                _options = {
                                                    "mpiprocs": {
                                                        "regex": r"mpiprocs=(\d+)",
                                                        "type": int,
                                                    },
                                                    "ppn": {
                                                        "regex": r"ppn=(\d+)",
                                                        "type": int,
                                                    },
                                                    "ncpus": {
                                                        "regex": r"ncpus=(\d+)",
                                                        "type": int,
                                                    },
                                                }

                                                for (
                                                    attr_name,
                                                    attr_info,
                                                ) in _options.items():
                                                    _attr_exist = re.search(
                                                        attr_info.get("regex"),
                                                        resource_value,
                                                    )
                                                    if _attr_exist:
                                                        _attr_value = cast_wrapper(
                                                            data=_attr_exist.group(1),
                                                            cast_as=attr_info.get(
                                                                "type"
                                                            ),
                                                        )
                                                        if (
                                                            _attr_value.get("success")
                                                            is False
                                                        ):
                                                            _cast_error = _attr_value
                                                            _cast_failed = True
                                                            break
                                                        job_info[attr_name] = (
                                                            _attr_value.get("message")
                                                        )
                                                if _cast_failed:
                                                    break

                                                # Finally add the entire select as str
                                                job_info["select"] = str(resource_value)

                                            elif resource_name in [
                                                "start",
                                                "end",
                                                "qtime",
                                                "ctime",
                                                "etime",
                                                "Exit_status",
                                                "root_size",
                                                "scratch_size",
                                                "nodect",
                                            ]:
                                                # Cast safe value to int
                                                _resource_cast = cast_wrapper(
                                                    data=resource_value, cast_as=int
                                                )
                                                if (
                                                    _resource_cast.get("success")
                                                    is False
                                                ):
                                                    _cast_error = _resource_cast
                                                    _cast_failed = True
                                                    break
                                                job_info[resource_name] = (
                                                    _resource_cast.get("message")
                                                )

                                            else:
                                                # Force cast everything else as string to avoid case where you start indexing as long/integer (eg: -l select=3)
                                                # and then you include some string value (eg: -l select=3:ppn=12)
                                                if resource_name == "instance_type":
                                                    # instance_types is the new expected format, rewrite it for backward compatibility
                                                    resource_name = "instance_types"

                                                job_info[resource_name] = str(
                                                    resource_value
                                                )

                                        if _cast_failed:
                                            logger.error(
                                                "Skipping job %s: %s",
                                                job_id,
                                                _cast_error.get("message"),
                                            )
                                            skipped_unparseable += 1
                                            continue

                                        # Adding custom field to index
                                        job_info["soca_cluster_id"] = _cluster_id
                                        job_info["simulation_time_seconds"] = (
                                            job_info["end"] - job_info["start"]
                                        )
                                        for (
                                            _time_field,
                                            _source_field,
                                            _divisor,
                                        ) in (
                                            (
                                                "simulation_time_minutes",
                                                "simulation_time_seconds",
                                                60,
                                            ),
                                            (
                                                "simulation_time_hours",
                                                "simulation_time_minutes",
                                                60,
                                            ),
                                            (
                                                "simulation_time_days",
                                                "simulation_time_hours",
                                                24,
                                            ),
                                        ):
                                            _time_cast = cast_wrapper(
                                                data=job_info[_source_field]
                                                / _divisor,
                                                cast_as=float,
                                            )
                                            if _time_cast.get("success") is False:
                                                _cast_error = _time_cast
                                                _cast_failed = True
                                                break
                                            job_info[_time_field] = (
                                                _time_cast.get("message")
                                            )

                                        if _cast_failed:
                                            logger.error(
                                                "Skipping job %s: %s",
                                                job_id,
                                                _cast_error.get("message"),
                                            )
                                            skipped_unparseable += 1
                                            continue

                                        job_info["mem_kb"] = resources_used_kb(
                                            job_info=job_info, field="mem"
                                        )
                                        job_info["vmem_kb"] = resources_used_kb(
                                            job_info=job_info, field="vmem"
                                        )
                                        job_info["qtime_iso"] = (
                                            datetime.datetime.fromtimestamp(
                                                job_info["qtime"]
                                            ).isoformat()
                                        )
                                        job_info["etime_iso"] = (
                                            datetime.datetime.fromtimestamp(
                                                job_info["etime"]
                                            ).isoformat()
                                        )
                                        job_info["ctime_iso"] = (
                                            datetime.datetime.fromtimestamp(
                                                job_info["ctime"]
                                            ).isoformat()
                                        )
                                        job_info["start_iso"] = (
                                            datetime.datetime.fromtimestamp(
                                                job_info["start"]
                                            ).isoformat()
                                        )
                                        job_info["end_iso"] = (
                                            datetime.datetime.fromtimestamp(
                                                job_info["end"]
                                            ).isoformat()
                                        )

                                        # Note: create a Job UUID, we will use it to ensure we don't index the same job twice
                                        job_info["job_uuid"] = base64.b64encode(
                                            f"{job_id}_{_cluster_id}_{job_info['end_iso']}".encode(
                                                "utf-8"
                                            )
                                        ).decode("utf-8")

                                        # Calculate price of the simulation
                                        # ESTIMATE ONLY. Refer to AWS Cost Explorer for exact data

                                        # Note 1: This calculates the price of the simulation based on run time only.
                                        # It does not include the time for EC2 to be launched and configured, so I artificially added a 5 minutes penalty (average time for an EC2 instance to be provisioned)

                                        EC2_BOOT_DELAY = 300

                                        simulation_time_seconds_with_penalty = (
                                            job_info["simulation_time_seconds"]
                                            + EC2_BOOT_DELAY
                                        )
                                        job_info[
                                            "estimated_price_storage_scratch_iops"
                                        ] = 0
                                        job_info[
                                            "estimated_price_storage_root_size"
                                        ] = 0  # alwayson
                                        job_info[
                                            "estimated_price_storage_scratch_size"
                                        ] = 0
                                        job_info["estimated_price_fsx_lustre"] = 0

                                        if "root_size" in job_info.keys():
                                            job_info[
                                                "estimated_price_storage_root_size"
                                            ] = (
                                                (
                                                    job_info["root_size"]
                                                    * EBS_GP3_STORAGE_COST
                                                    * simulation_time_seconds_with_penalty
                                                )
                                                / (86400 * 30)
                                            ) * job_info[
                                                "nodect"
                                            ]

                                        if "scratch_size" in job_info.keys():
                                            if "scratch_iops" in job_info.keys():
                                                job_info[
                                                    "estimated_price_storage_scratch_size"
                                                ] = (
                                                    (
                                                        int(job_info["scratch_size"])
                                                        * EBS_IO2_STORAGE_COST
                                                        * simulation_time_seconds_with_penalty
                                                    )
                                                    / (86400 * 30)
                                                ) * job_info[
                                                    "nodect"
                                                ]
                                                job_info[
                                                    "estimated_price_storage_scratch_iops"
                                                ] = (
                                                    (
                                                        int(job_info["scratch_iops"])
                                                        * EBS_PROVISIONED_IO_COST
                                                        * simulation_time_seconds_with_penalty
                                                    )
                                                    / (86400 * 30)
                                                ) * job_info[
                                                    "nodect"
                                                ]
                                            else:
                                                job_info[
                                                    "estimated_price_storage_scratch_size"
                                                ] = (
                                                    (
                                                        int(job_info["scratch_size"])
                                                        * EBS_GP3_STORAGE_COST
                                                        * simulation_time_seconds_with_penalty
                                                    )
                                                    / (86400 * 30)
                                                ) * job_info[
                                                    "nodect"
                                                ]

                                        if "fsx_lustre_bucket" in job_info.keys():
                                            if job_info["fsx_lustre_bucket"] != "false":
                                                if "fsx_lustre_size" in job_info.keys():
                                                    job_info[
                                                        "estimated_price_fsx_lustre"
                                                    ] = (
                                                        job_info["fsx_lustre_size"]
                                                        * FSX_LUSTRE_COST
                                                        * (
                                                            simulation_time_seconds_with_penalty
                                                            / 3600
                                                        )
                                                    )
                                                else:
                                                    # default lustre size
                                                    job_info[
                                                        "estimated_price_fsx_lustre"
                                                    ] = (
                                                        1200
                                                        * FSX_LUSTRE_COST
                                                        * (
                                                            simulation_time_seconds_with_penalty
                                                            / 3600
                                                        )
                                                    )

                                        apply_ec2_pricing(
                                            job_info=job_info,
                                            pricing_table=pricing_table,
                                            runtime_seconds=(
                                                simulation_time_seconds_with_penalty
                                            ),
                                            has_instance_type=has_instance_type,
                                        )
                                        json_output.append(job_info)
                        except Exception as err:
                            # One unparseable accounting record must not abort
                            # the run. This used to sys.exit(1), so a single
                            # odd record meant every job after it in that run
                            # went unindexed, and because the run died at the
                            # same record every hour the index silently stopped
                            # advancing. The count is reported at the end so
                            # the loss is visible rather than silent.
                            exc_type, exc_obj, exc_tb = sys.exc_info()
                            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
                            logger.error(
                                "Skipping job %s: %s, %s, %s, line %s. Record: %s",
                                job_id,
                                err,
                                exc_type,
                                fname,
                                exc_tb.tb_lineno,
                                data,
                            )
                            skipped_unparseable += 1
                            continue

                except Exception as err:
                    exc_type, exc_obj, exc_tb = sys.exc_info()
                    fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
                    logger.error(
                        "Skipping job %s: %s, %s, %s, line %s",
                        job_id,
                        err,
                        exc_type,
                        fname,
                        exc_tb.tb_lineno,
                    )
                    skipped_unparseable += 1
                    continue

            _index_exist = _analytics_client.index_exist(index=_index_name)
            for entry in json_output:
                if _index_exist.success is False:
                    logger.info(
                        "Index %s does not exist, creating it automatically ",
                        _index_name,
                    )
                    _analytics_client.index(index=_index_name, body=json.dumps(entry))
                else:
                    logger.debug(
                        "Index %s already exist, checking if %s is not already "
                        "indexed",
                        _index_name,
                        entry["job_uuid"],
                    )
                    if (
                        job_already_indexed(
                            job_uuid=f"{entry['job_uuid']}",
                            days_to_check=dedup_lookback_days,
                        )
                        is False
                    ):
                        _index_request = _analytics_client.index(
                            index=_index_name, body=json.dumps(entry)
                        )
                        if _index_request.get("success") is True:
                            logger.info(
                                "%s indexed successfully ", entry["job_uuid"]
                            )
                        else:
                            logger.error(
                                "Error while indexing %s - %s - %s",
                                entry["job_uuid"],
                                entry,
                                _index_request,
                            )
                    else:
                        logger.debug(
                            "%s already indexed", entry["job_uuid"]
                        )

            logger.info(
                "Run summary for %s: %s job(s) parsed over %s day(s), %s array "
                "parent(s) skipped, %s record(s) skipped as unparseable",
                _index_name,
                sum(1 for _ in json_output),
                days_to_ingest,
                skipped_array_parents,
                skipped_unparseable,
            )
            if skipped_unparseable:
                logger.warning(
                    "%s accounting record(s) could not be parsed and are absent "
                    "from %s. Anything reading this index is reporting an "
                    "incomplete sample.",
                    skipped_unparseable,
                    _index_name,
                )
        else:
            logger.info(
                "Scheduler detected:%s (%s), skipping as not supported yet "
                "(only PBSPro/OpenPBS supported currently)",
                _scheduler.identifier,
                _scheduler.provider,
            )
