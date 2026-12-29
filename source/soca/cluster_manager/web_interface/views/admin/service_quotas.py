# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
from flask import render_template, Blueprint, session, request

from decorators import login_required, admin_only, feature_flag
from utils.config import SocaConfig
from utils.service_quotas import service as quota_service

logger = logging.getLogger("soca_logger")

admin_service_quotas = Blueprint(
    "admin_service_quotas", __name__, template_folder="templates"
)


@admin_service_quotas.route("/admin/service_quotas", methods=["GET"])
@login_required
@admin_only
@feature_flag(flag_name="SERVICE_QUOTAS", mode="view")
def index():
    return render_template(
        "admin/service_quotas.html",
        user=session.get("user", ""),
        page="admin_service_quotas",
        region=SocaConfig(key="/configuration/Region").get_value().message or "",
    )


@admin_service_quotas.route("/admin/service_quotas/data", methods=["GET"])
@login_required
@admin_only
@feature_flag(flag_name="SERVICE_QUOTAS", mode="api")
def data():
    # HTTP boundary: the view owns .as_flask() on the service-layer response.
    _actor = session.get("user", "")
    return quota_service.list_quota_overview(actor=_actor).as_flask()


@admin_service_quotas.route("/admin/service_quotas/history", methods=["GET"])
@login_required
@admin_only
@feature_flag(flag_name="SERVICE_QUOTAS", mode="api")
def history():
    return quota_service.get_quota_history(
        service_code=request.args.get("service_code", ""),
        quota_code=request.args.get("quota_code", ""),
        region=request.args.get("region", ""),
    ).as_flask()


@admin_service_quotas.route("/admin/service_quotas/request", methods=["POST"])
@login_required
@admin_only
@feature_flag(flag_name="SERVICE_QUOTAS_WRITE", mode="api")
def request_increase():
    _actor = session.get("user", "")
    _payload = request.get_json(silent=True) or {}
    return quota_service.submit_quota_increase(
        actor=_actor,
        service_code=_payload.get("service_code", ""),
        quota_code=_payload.get("quota_code", ""),
        desired_value=_payload.get("desired_value"),
        region=_payload.get("region", ""),
    ).as_flask()
