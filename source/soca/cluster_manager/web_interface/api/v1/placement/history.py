# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
GET /api/placement/history -- placement outcomes for any ordered candidate list.

DELIBERATELY OUTSIDE /api/dcv. The store is domain-neutral: a VDI capacity
group is one subject, an HPC queue is another, and burying the endpoint in the
DCV namespace would make every later caller look like a virtual desktop. The
area is `placement`, matching how the rest of this API is grouped
(/api/ldap, /api/user, /api/system, /api/ai_assistant).
"""

from flask_restful import Resource, reqparse

from decorators import admin_api
from helpers import placement_history as ph
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse


class PlacementHistory(Resource):
    """/api/placement/history -- aggregated or raw placement outcomes."""

    @admin_api
    def get(self):
        r"""
        Placement history for one subject
        ---
        openapi: 3.1.0
        operationId: getPlacementHistory
        tags:
          - Placement
        parameters:
          - name: domain
            in: query
            required: true
            schema:
              type: string
            description: >-
              Who owns the ordered candidate list. "vdi_capacity_group" today;
              any lower-case slug is accepted so a new subsystem (for example
              "hpc_queue") can record history without a change here.
          - name: subject_id
            in: query
            required: true
            schema:
              type: string
            description: Id of the candidate list within its domain
          - name: window_days
            in: query
            required: false
            schema:
              type: integer
            description: Look-back window; defaults to 30, capped at the 90-day retention
          - name: view
            in: query
            required: false
            schema:
              type: string
              enum: [summary, raw]
            description: >-
              summary (default) returns the aggregated counts: per candidate in
              LAUNCH units (reached / served / refused) and per (candidate, AZ)
              in PROBE units (probes and what each answered). raw returns the
              underlying records, newest first.
          - name: limit
            in: query
            required: false
            schema:
              type: integer
            description: Max records for view=raw (default 100, max 500)
        responses:
          '200':
            description: Success
          '400':
            description: Invalid input
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("domain", type=str, required=True, location="args")
        parser.add_argument("subject_id", type=str, required=True, location="args")
        parser.add_argument("window_days", type=str, location="args")
        parser.add_argument("view", type=str, location="args")
        parser.add_argument("limit", type=str, location="args")
        args = parser.parse_args()

        _domain = (args.get("domain") or "").strip().lower()
        if not ph.valid_domain(domain=_domain):
            return SocaError.GENERIC_ERROR(
                helper=(
                    "domain must be a lower-case slug such as "
                    "vdi_capacity_group"
                ),
                status_code=400,
            ).as_flask()

        _subject = (args.get("subject_id") or "").strip()
        if not _subject:
            return SocaError.GENERIC_ERROR(
                helper="subject_id is required", status_code=400
            ).as_flask()

        _window = ph.DEFAULT_WINDOW_DAYS
        if args.get("window_days"):
            _cast = SocaCastEngine(data=args["window_days"]).cast_as(expected_type=int)
            if not _cast.success or _cast.message < 1:
                return SocaError.GENERIC_ERROR(
                    helper="window_days must be a positive integer",
                    status_code=400,
                ).as_flask()
            # Capped at retention: a longer window would silently return a
            # partial answer, because the items themselves expire at 90 days.
            _window = min(_cast.message, ph.RETENTION_DAYS)

        _view = (args.get("view") or "summary").strip().lower()
        if _view not in ("summary", "raw"):
            return SocaError.GENERIC_ERROR(
                helper="view must be summary or raw", status_code=400
            ).as_flask()

        if _view == "raw":
            _limit = 100
            if args.get("limit"):
                _cast = SocaCastEngine(data=args["limit"]).cast_as(expected_type=int)
                if not _cast.success or _cast.message < 1:
                    return SocaError.GENERIC_ERROR(
                        helper="limit must be a positive integer",
                        status_code=400,
                    ).as_flask()
                _limit = min(_cast.message, ph.QUERY_LIMIT)
            # No history reads as an empty record list, not as a failed
            # request: the table does not exist on a cluster that has never
            # placed, and the view's job is to say "nothing recorded yet".
            _records = ph.raw_records(
                domain=_domain, subject_id=_subject, window_days=_window, limit=_limit
            )
            return SocaResponse(
                success=True,
                message={
                    "domain": _domain,
                    "subject_id": _subject,
                    "window_days": _window,
                    "records": _records.message if _records.success else [],
                },
            ).as_flask()

        # The summary's fall-through counts are relative to an order, and the
        # caller is the one who knows the CURRENT order for its own subject.
        # Without it every record counts as "written under a different order",
        # which is the truthful answer rather than a guess: see the
        # current_order / other_order_total split in the payload.
        return SocaResponse(
            success=True,
            message=ph.get_stats(
                    domain=_domain,
                    subject_id=_subject,
                    window_days=_window,
                ).message,
        ).as_flask()
