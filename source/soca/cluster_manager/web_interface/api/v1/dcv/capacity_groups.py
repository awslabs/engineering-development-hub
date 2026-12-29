# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
VDI capacity group admin API (ordered instance-type fallback, Phase 1).

Thin flask_restful handlers over utils.capacity_group_service. Admin-only.
Covers group CRUD, the ranked ladder (declarative replace), software stack
bindings, a bindings rollup and a revalidate probe.

Phase 1 ships dark: nothing in the launch path reads these groups yet. See
docs/VdiCapacityGroups-Design.md.
"""

import logging

from flask import request, session
from flask_restful import Resource, reqparse

from decorators import admin_api, feature_flag
from utils.error import SocaError
from utils.cast import SocaCastEngine
from utils.validators import Validators
import utils.capacity_group_service as cg_svc

logger = logging.getLogger("soca_logger")


def _actor():
    """Acting admin username: X-EDH-USER header (CLI/service) or the browser
    session cookie (AJAX). @admin_api has already authorized the caller."""
    return request.headers.get("X-EDH-USER") or session.get("user") or "admin"


def _truthy(value) -> bool:
    return str(value).lower() in ("1", "true", "yes")


def _parse_entries(raw):
    """Parse the `entries` form field into a list. Returns (ok, value).

    Accepts a JSON array of type strings or of objects carrying
    "instance_type". The service does all content validation; this only gets
    it out of the form field.
    """
    if raw is None or str(raw).strip() == "":
        return True, None
    # as_json() reports a parse failure in its response rather than raising,
    # so there is no except clause to pair with it.
    _cast = SocaCastEngine(data=raw).as_json()
    if not _cast.success:
        return False, None
    if not Validators.is_list(value=_cast.message):
        return False, None
    return True, _cast.message


class CapacityGroupsManager(Resource):
    """/api/dcv/capacity_groups -- list + create capacity groups."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self):
        r"""
        List VDI capacity groups
        ---
        openapi: 3.1.0
        operationId: listCapacityGroups
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: include_inactive
            in: query
            schema:
              type: string
            required: false
            description: Include inactive groups (1, true, or yes to enable)
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: array
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("include_inactive", type=str, location="args")
        args = parser.parse_args()
        return cg_svc.list_capacity_groups(
            include_inactive=_truthy(value=args.get("include_inactive"))
        ).as_flask()

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Create a VDI capacity group
        ---
        openapi: 3.1.0
        operationId: createCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - group_name
                properties:
                  group_name:
                    type: string
                    description: Name shown to users as "Auto-select: <name>"
                  description:
                    type: string
                    description: Optional description
                  entries:
                    type: string
                    description: >-
                      JSON array in rank order (first is tried first). Each
                      item is either an instance type string or an object
                      {"instance_type": "c8i.2xlarge", "lifecycle": "spot"},
                      where lifecycle is on-demand (default) or spot. The same
                      instance type may appear twice with different
                      lifecycles. Spot entries must come after every on-demand
                      entry. An on-demand item may also carry
                      capacity_reservation_id (cr-...) and
                      odcr_fallback_to_od_when_full (default true: a full
                      reservation overflows to ordinary on-demand capacity;
                      false makes the reservation that priority's cap). e.g.
                      [{"instance_type":"c8i.2xlarge"},{"instance_type":"c8i.2xlarge","lifecycle":"spot"}]
                  allow_user_floor:
                    type: string
                    description: >-
                      Let users truncate the ladder from the bottom at launch
                      (1/true/yes or 0/false/no; default true)
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
          '400':
            description: Invalid input (bad name, bad ladder, duplicate name)
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("group_name", type=str, required=True, location="form")
        parser.add_argument("description", type=str, location="form")
        parser.add_argument("entries", type=str, location="form")
        parser.add_argument("allow_user_floor", type=str, location="form")
        args = parser.parse_args()
        _ok, _entries = _parse_entries(raw=args.get("entries"))
        if not _ok:
            return SocaError.GENERIC_ERROR(
                helper="entries must be a JSON array of instance types",
                status_code=400,
            ).as_flask()
        _floor = args.get("allow_user_floor")
        return cg_svc.create_capacity_group(
            group_name=args["group_name"],
            description=args.get("description"),
            created_by=_actor(),
            entries=_entries,
            allow_user_floor=True if _floor is None else _truthy(value=_floor),
        ).as_flask()


class CapacityGroupDetail(Resource):
    """/api/dcv/capacity_groups/<id> -- get, update, deactivate."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self, group_id):
        r"""
        Get a VDI capacity group by ID
        ---
        openapi: 3.1.0
        operationId: getCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: group_id
            in: path
            schema:
              type: integer
            required: true
            description: Capacity group ID
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        return cg_svc.get_capacity_group(group_id=group_id).as_flask()

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def put(self, group_id):
        r"""
        Update a VDI capacity group
        ---
        openapi: 3.1.0
        operationId: updateCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: group_id
            in: path
            schema:
              type: integer
            required: true
            description: Capacity group ID
        requestBody:
          required: false
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                properties:
                  group_name:
                    type: string
                    description: Updated group name
                  description:
                    type: string
                    description: Updated description
                  allow_user_floor:
                    type: string
                    description: Active state (1/true/yes or 0/false/no)
                  is_active:
                    type: string
                    description: >-
                      Active state (1/true/yes or 0/false/no). Disabling clears
                      the group's software stack bindings.
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
          '400':
            description: Invalid input (empty or duplicate name)
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("group_name", type=str, location="form")
        parser.add_argument("description", type=str, location="form")
        parser.add_argument("allow_user_floor", type=str, location="form")
        parser.add_argument("is_active", type=str, location="form")
        args = parser.parse_args()
        _fields = {}
        if args.get("group_name") is not None:
            _fields["group_name"] = args["group_name"]
        if args.get("description") is not None:
            _fields["description"] = args["description"]
        if args.get("allow_user_floor") is not None:
            _fields["allow_user_floor"] = _truthy(value=args["allow_user_floor"])
        if args.get("is_active") is not None:
            _fields["is_active"] = _truthy(value=args["is_active"])
        return cg_svc.update_capacity_group(
            group_id=group_id, updated_by=_actor(), **_fields
        ).as_flask()

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def delete(self, group_id):
        r"""
        Deactivate a VDI capacity group
        ---
        openapi: 3.1.0
        operationId: deleteCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: group_id
            in: path
            schema:
              type: integer
            required: true
            description: Capacity group ID
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: string
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        return cg_svc.deactivate_capacity_group(
            group_id=group_id, deactivated_by=_actor()
        ).as_flask()


class CapacityGroupEntries(Resource):
    """/api/dcv/capacity_groups/<id>/entries -- replace the ranked ladder."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def put(self, group_id):
        r"""
        Replace a capacity group's ranked instance-type ladder
        ---
        openapi: 3.1.0
        operationId: setCapacityGroupEntries
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: group_id
            in: path
            schema:
              type: integer
            required: true
            description: Capacity group ID
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - entries
                properties:
                  entries:
                    type: string
                    description: >-
                      JSON array in rank order. List position IS the rank; a
                      submitted rank field is ignored. Each item is either an
                      instance type string or an object with instance_type, an
                      optional lifecycle (on-demand or spot), an optional
                      capacity_reservation_id (cr-..., on-demand entries only)
                      and an optional odcr_fallback_to_od_when_full. This is a
                      declarative replace -- entries absent from the array are
                      removed from the ladder.
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
                      properties:
                        group:
                          type: object
                        warnings:
                          type: array
          '400':
            description: >-
              Invalid ladder (too short, too long, duplicate or malformed type,
              or a type the bound stack's profile does not permit)
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("entries", type=str, required=True, location="form")
        args = parser.parse_args()
        _ok, _entries = _parse_entries(raw=args.get("entries"))
        if not _ok or _entries is None:
            return SocaError.GENERIC_ERROR(
                helper="entries must be a JSON array of instance types",
                status_code=400,
            ).as_flask()
        return cg_svc.set_entries(group_id=group_id, actor=_actor(), desired=_entries).as_flask()


class CapacityGroupBinding(Resource):
    """/api/dcv/capacity_groups/bind -- offer a group on a software stack."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Offer or stop offering a capacity group on a software stack
        ---
        openapi: 3.1.0
        operationId: bindCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - capacity_group_id
                  - software_stack_id
                properties:
                  capacity_group_id:
                    type: string
                    description: Capacity group ID
                  software_stack_id:
                    type: string
                    description: Software stack ID
                  bind:
                    type: string
                    description: >-
                      1/true/yes to offer the group on the stack, 0/false/no to
                      stop offering it. Default is to offer.
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
          '400':
            description: >-
              Non-integer id, an empty ladder, or a stack whose virtual desktop
              profile does not permit every type in the ladder
          '401':
            description: Authentication required
          '404':
            description: Capacity group or software stack not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument(
            "capacity_group_id", type=str, required=True, location="form"
        )
        parser.add_argument(
            "software_stack_id", type=str, required=True, location="form"
        )
        parser.add_argument("bind", type=str, location="form")
        args = parser.parse_args()
        _ids = {}
        for _field in ("capacity_group_id", "software_stack_id"):
            _cast = SocaCastEngine(data=args[_field]).cast_as(expected_type=int)
            if not _cast.success:
                return SocaError.GENERIC_ERROR(
                    helper=f"{_field} must be an integer", status_code=400
                ).as_flask()
            _ids[_field] = _cast.message
        _bind = args.get("bind")
        return cg_svc.set_stack_binding(
            group_id=_ids["capacity_group_id"],
            software_stack_id=_ids["software_stack_id"],
            bind=True if _bind is None else _truthy(value=_bind),
            actor=_actor(),
        ).as_flask()


class CapacityGroupReservations(Resource):
    """/api/dcv/capacity_groups/reservations -- selectable reservations."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self):
        r"""
        List capacity reservations a capacity group rung can target
        ---
        openapi: 3.1.0
        operationId: listCapacityGroupReservations
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: instance_type
            in: query
            schema:
              type: string
            required: false
            description: >-
              Narrow the list to reservations for this instance type. A
              reservation is pinned to one instance type, so an entry can only
              target a reservation of its own shape.
        responses:
          '200':
            description: >-
              Each row carries id, instance_type, availability_zone, state,
              total, available, platform, tenancy, instance_match_criteria,
              end_date, usable and reason.
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: array
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument("instance_type", type=str, location="args")
        parser.add_argument("capacity_group_id", type=int, location="args")
        args = parser.parse_args()
        return cg_svc.list_available_reservations(
            instance_type=args.get("instance_type"),
            capacity_group_id=args.get("capacity_group_id"),
        ).as_flask()


class CapacityGroupBindingsList(Resource):
    """/api/dcv/capacity_groups/bindings -- read-only rollup by stack."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self):
        r"""
        List software stacks that offer a capacity group
        ---
        openapi: 3.1.0
        operationId: listCapacityGroupBindings
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: array
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        return cg_svc.list_all_bindings().as_flask()


class CapacityGroupLaunchPolicy(Resource):
    """/api/dcv/capacity_groups/launch_policy -- per-stack launch-form policy."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Set what a software stack's launch form may offer
        ---
        openapi: 3.1.0
        operationId: setStackLaunchPolicy
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - software_stack_id
                  - instance_type_selection
                properties:
                  software_stack_id:
                    type: string
                    description: Software stack ID
                  instance_type_selection:
                    type: string
                    enum:
                      - both
                      - group
                      - type
                    description: >-
                      both = an instance type or a capacity group (default);
                      group = capacity groups only, the per-type picker is not
                      offered; type = instance types only, groups are not
                      offered. "group" is refused when the stack offers no
                      capacity group with instance types in it.
        responses:
          '200':
            description: Success
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: string
          '400':
            description: Invalid value, or group-only on a stack with no usable group
          '401':
            description: Authentication required
          '404':
            description: Software stack not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument(
            "software_stack_id", type=str, required=True, location="form"
        )
        parser.add_argument(
            "instance_type_selection", type=str, required=True, location="form"
        )
        args = parser.parse_args()
        _cast = SocaCastEngine(data=args["software_stack_id"]).cast_as(expected_type=int)
        if not _cast.success:
            return SocaError.GENERIC_ERROR(
                helper="software_stack_id must be an integer", status_code=400
            ).as_flask()
        return cg_svc.set_launch_policy(
            software_stack_id=_cast.message,
            selection=args["instance_type_selection"],
            actor=_actor(),
        ).as_flask()


class CapacityGroupAutoPermit(Resource):
    """/api/dcv/capacity_groups/auto_permit -- permit the group's own types."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Set whether a capacity group permits its own instance types
        ---
        openapi: 3.1.0
        operationId: setCapacityGroupAutoPermit
        tags:
          - Virtual Desktops
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - capacity_group_id
                  - auto_permit
                properties:
                  capacity_group_id:
                    type: integer
                  auto_permit:
                    type: string
                    description: >-
                      1/true/yes keeps the group's rungs usable on the stacks it
                      is offered on even when the stack profile does not list
                      them. 0/false/no holds the profile as the only authority
                      and re-checks the ladder against every bound stack.
        responses:
          '200':
            description: Success
          '400':
            description: >-
              Turning it off left a rung outside a bound stack's profile
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument(
            "capacity_group_id", type=int, required=True, location="form"
        )
        parser.add_argument(
            "auto_permit", type=str, required=True, location="form"
        )
        args = parser.parse_args()
        return cg_svc.set_auto_permit(
            group_id=args.get("capacity_group_id"),
            auto_permit=_truthy(value=args.get("auto_permit")),
            actor=_actor(),
        ).as_flask()


class CapacityGroupStartPreference(Resource):
    """/api/dcv/capacity_groups/start_preference -- speed vs the admin's order."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def post(self):
        r"""
        Set whether a launch from this group prefers a ready desktop or the order
        ---
        openapi: 3.1.0
        operationId: setCapacityGroupStartPreference
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            required: false
            schema:
              type: string
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - capacity_group_id
                  - start_preference
                properties:
                  capacity_group_id:
                    type: string
                    description: Capacity group id
                  start_preference:
                    type: string
                    enum: [ready_first, strict_order]
                    description: >-
                      ready_first tries a ready pool member of every
                      priority before warming or launching anything, because a
                      hot claim is instant and consumes no new capacity.
                      strict_order honours the priority order literally: hot
                      then warm per priority, in order.
        responses:
          '200':
            description: Success
          '400':
            description: Invalid input
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        parser = reqparse.RequestParser()
        parser.add_argument(
            "capacity_group_id", type=str, required=True, location="form"
        )
        parser.add_argument(
            "start_preference", type=str, required=True, location="form"
        )
        args = parser.parse_args()
        _cast = SocaCastEngine(data=args["capacity_group_id"]).cast_as(expected_type=int)
        if not _cast.success:
            return SocaError.GENERIC_ERROR(
                helper="capacity_group_id must be an integer", status_code=400
            ).as_flask()
        return cg_svc.set_start_preference(
            group_id=_cast.message,
            preference=args["start_preference"],
            actor=_actor(),
        ).as_flask()


class CapacityGroupRevalidate(Resource):
    """/api/dcv/capacity_groups/<id>/revalidate -- re-check a saved group."""

    @admin_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self, group_id):
        r"""
        Re-check a saved capacity group against the stacks that offer it
        ---
        openapi: 3.1.0
        operationId: revalidateCapacityGroup
        tags:
          - Virtual Desktops
        parameters:
          - name: X-EDH-USER
            in: header
            schema:
              type: string
            required: true
            description: EDH username for authentication
          - name: X-EDH-TOKEN
            in: header
            schema:
              type: string
            required: true
            description: EDH authentication token
          - name: group_id
            in: path
            schema:
              type: integer
            required: true
            description: Capacity group ID
        responses:
          '200':
            description: >-
              Success. message.valid is false when a later profile edit has
              stripped a type out from under the group.
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                    message:
                      type: object
                      properties:
                        valid:
                          type: boolean
                        error:
                          type: string
                        warnings:
                          type: array
          '401':
            description: Authentication required
          '404':
            description: Capacity group not found
          '500':
            description: Server error
        """
        return cg_svc.revalidate_group(group_id=group_id).as_flask()
