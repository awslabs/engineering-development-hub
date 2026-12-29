# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Scheduled task: publish license availability to CloudWatch.

The dispatcher already queries each license daemon, but only for a job that
requested that license, and only while such a job sits in the queue (see the
`if job_info.licenses:` gate in orchestrator/dispatcher.py). So on a quiet
cluster nothing queries the license server and no datum exists, which is
exactly when an operator opens a dashboard to ask how many seats are free.

This sweep samples every configured daemon on a clock instead, so the series is
continuous whether or not anyone is submitting work. It is observational: the
dispatcher's own check at dispatch time remains the authority on whether a job
may start.

Registered on the APScheduler IntervalTrigger in app.py with max_instances=1.
No cross-host lease is taken, unlike refresh_pool_specs: every host would query
the same license server and publish the same value for the same minute, and no
level metric in this schema is read with the Sum statistic, so a duplicate
datum changes neither Maximum nor Average. The denial counter, which IS summed,
is emitted by the dispatcher rather than here, and the dispatcher is already a
singleton cron on the controller.
"""

import logging

from utils.config import SocaConfig
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Nested under HPC/Licenses rather than a top-level Licenses tree: the license
# daemon configuration itself is an HPC concern (the dispatcher is its only
# consumer today), so when that configuration moves out of the mapping file it
# lands in this same subtree and the keys stay together.
_CONFIG_KEY_ENABLED = "/configuration/HPC/Licenses/metrics_enabled"
_CONFIG_KEY_INTERVAL = "/configuration/HPC/Licenses/metrics_interval_minutes"

# Five minutes rather than the dispatcher's own cadence: each sweep is one
# lmstat round trip per configured feature to a license server EDH does not
# own, and customers are sensitive to query load on it. CloudWatch standard
# resolution is one minute, so a five-minute sample is the series granularity.
_DEFAULT_INTERVAL_MINUTES = 5
_MIN_INTERVAL_MINUTES = 1
_MAX_INTERVAL_MINUTES = 60


def metrics_interval_minutes() -> SocaResponse:
    """Sweep interval, read once when app.py registers the job. Changing the
    key therefore takes effect on the next web tier restart, not immediately.

    Imported by app.py, so it returns a SocaResponse rather than a raw int.
    It always succeeds: an unreadable key, a non-integer value and an
    out-of-range value all fall back to the default, because the alternative is
    a web tier that will not start over a mistyped interval. The message is
    always the number of minutes to use.
    """
    _value = SocaConfig(key=_CONFIG_KEY_INTERVAL).get_value(
        default=_DEFAULT_INTERVAL_MINUTES, allow_unknown_key=True
    )
    if _value.get("success") is False:
        return SocaResponse(success=True, message=_DEFAULT_INTERVAL_MINUTES)
    _cast = SocaCastEngine(data=_value.get("message")).cast_as(expected_type=int)
    if _cast.get("success") is False:
        logger.warning(
            "%s is not an integer, using %s",
            _CONFIG_KEY_INTERVAL,
            _DEFAULT_INTERVAL_MINUTES,
        )
        return SocaResponse(success=True, message=_DEFAULT_INTERVAL_MINUTES)
    _minutes = _cast.get("message")
    if not Validators.is_int_greater_or_equal(
        value=_minutes, other=_MIN_INTERVAL_MINUTES
    ) or not Validators.is_int_lower_or_equal(
        value=_minutes, other=_MAX_INTERVAL_MINUTES
    ):
        logger.warning(
            "%s=%s is outside %s-%s, using %s",
            _CONFIG_KEY_INTERVAL,
            _minutes,
            _MIN_INTERVAL_MINUTES,
            _MAX_INTERVAL_MINUTES,
            _DEFAULT_INTERVAL_MINUTES,
        )
        return SocaResponse(success=True, message=_DEFAULT_INTERVAL_MINUTES)
    return SocaResponse(success=True, message=_minutes)


def _metrics_enabled() -> bool:
    """Default on. A cluster with no license daemons configured publishes
    nothing anyway, so the flag exists for an operator who wants the sweep off
    while a license server is being worked on."""
    _value = SocaConfig(key=_CONFIG_KEY_ENABLED).get_value(
        default=True, allow_unknown_key=True
    )
    if _value.get("success") is False:
        return True
    _cast = SocaCastEngine(data=_value.get("message")).cast_as(expected_type=bool)
    if _cast.get("success") is False:
        return True
    return _cast.get("message")


def refresh_license_metrics(app) -> SocaResponse:
    """Query every configured license daemon and publish its levels.

    Never raises into the scheduler: a failed sweep is logged and retried on
    the next cycle. Returns the sweep outcome as a SocaResponse for consistency
    with the other scheduled tasks; the scheduler ignores the return value.
    """
    with app.app_context():
        try:
            if not _metrics_enabled():
                logger.debug(
                    "license metrics sweep skipped: %s is false", _CONFIG_KEY_ENABLED
                )
                return SocaResponse(success=True, message="disabled")

            from utils.hpc.license_metrics import collect_and_emit

            _resp = collect_and_emit()
            if _resp.get("success") is False:
                logger.warning(
                    "license metrics sweep returned error: %s", _resp.get("message")
                )
            else:
                logger.info("license metrics sweep: %s", _resp.get("message"))
            return _resp
        except Exception as err:
            logger.exception("license metrics sweep failed: %s", err)
            return SocaError.GENERIC_ERROR(
                helper=f"license metrics sweep failed: {err}"
            )
