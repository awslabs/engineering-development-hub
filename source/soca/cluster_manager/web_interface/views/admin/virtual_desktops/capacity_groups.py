# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
from flask import render_template, Blueprint, session, jsonify, request
from decorators import login_required, admin_only
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.cache.decorator import soca_cache

logger = logging.getLogger("soca_logger")
admin_virtual_desktops_capacity_groups = Blueprint(
    "admin_virtual_desktops_capacity_groups", __name__, template_folder="templates"
)


@soca_cache(prefix="edh:webui:aws:pricing:vdi_ondemand_hourly:v1", ttl=21600)
def _ondemand_hourly(instance_type: str):
    """On-demand hourly USD for one instance type in the cluster's region.

    Cached for 6h: the Pricing API is slow, lives only in us-east-1, and
    on-demand retail rates change rarely -- a per-row call on every page render
    would be painful. Reuses the existing get_compute_pricing helper rather
    than adding a second pricing path (pricing:GetProducts is already granted
    on ControllerEC2Read).

    Returns a float, or None when the price cannot be determined. None must
    render as "unavailable": a 0.0 would read as free.
    """
    try:
        from api.v1.cost_management.pricing import get_compute_pricing

        _p = get_compute_pricing(instance_type=instance_type) or {}
        _v = _p.get("ondemand")
        if not _v:
            return None
        _price = SocaCastEngine(data=_v).cast_as(expected_type=float)
        return _price.message if _price.success else None
    except Exception as err:  # noqa: BLE001 - advisory figure, never fatal
        logger.warning(f"pricing lookup failed for {instance_type}: {err}")
        return None


@admin_virtual_desktops_capacity_groups.route(
    "/admin/virtual_desktops/instance_pricing", methods=["GET"]
)
@login_required
@admin_only
def instance_pricing():
    """Session-authed on-demand hourly prices for the capacity-group editor.

    ?instance_types=c8i.2xlarge,m8i.large -> {"c8i.2xlarge": 0.408, ...}

    Same session-authed-view shape as the instance-type typeahead in
    views/admin/virtual_desktops/software_stacks.py. Advisory only: this is
    LINUX SHARED-TENANCY ON-DEMAND RETAIL, so it ignores Savings Plans, RIs,
    private pricing and the Windows premium. It is here to compare candidates
    against each other while ordering them, not to predict a bill.
    """
    _raw = (request.args.get("instance_types") or "").strip()
    _types = [t.strip().lower() for t in _raw.split(",") if t.strip()][:16]
    _region = SocaConfig(key="/configuration/Region").get_value().message or ""
    if _region.startswith("us-gov-"):
        # The Pricing API is not offered in aws-us-gov; say so rather than
        # returning zeros.
        return jsonify(
            {"success": True, "message": {}, "unavailable": "govcloud"}
        )
    return jsonify(
        {"success": True, "message": {t: _ondemand_hourly(instance_type=t) for t in _types}}
    )


@admin_virtual_desktops_capacity_groups.route(
    "/admin/virtual_desktops/capacity_groups", methods=["GET"]
)
@login_required
@admin_only
def index():
    # A capacity group is only walked by the async placement pipeline, so on a
    # cluster with AsyncPlacement off the groups configure fine but are never
    # offered on the launch form. Read the live value and let the template say
    # so only when it is actually true -- a hardcoded warning would be wrong on
    # every cluster that has the flag on.
    _async_placement = str(
        SocaConfig(key="/configuration/FeatureFlags/AsyncPlacement")
        .get_value()
        .get("message")
    ).lower() in ("true", "1", "yes")
    # The console links need a region before any reservation has loaded.
    _region = SocaConfig(key="/configuration/Region").get_value()
    return render_template(
        "admin/virtual_desktops/capacity_groups.html",
        user=session["user"],
        page="capacity_groups",
        async_placement_enabled=_async_placement,
        aws_region=_region.get("message") if _region.get("success") else "",
    )
