# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
End-user read API for instance-type hardware specs (drives the launch modal).

Route (registered in app.py):
    GET /api/dcv/virtual_desktops/instance_type_specs?instance_types=t1,t2,...

Returns, per requested instance type, the facts the launch modal renders on
the "Start instantly" chips and the all-sizes list rows. The spec dict is
produced by the SHARED parser (utils/aws/instance_type_specs.parse_instance_specs),
the exact same one the admin typeahead uses, so the spec line is identical on
the admin and end-user surfaces. Instance-type specs are immutable, so results
are cached in-process for the worker's lifetime -- the modal fetches this ONCE
per AMI selection (NOT on the ~15s availability poll, which only refreshes
ready-now counts).

    {
      "<instance_type>": {
          "type":        "<str>",
          "vcpu":        <int|None>,
          "mem_gib":     <int|None>,
          "gpu":         <int>,        # 0 for non-GPU types
          "gpu_name":    "<str>",
          "gpu_mem_gib": <int|None>,
          "gpu_frac":    "<str|None>", # e.g. "1/8" for fractional GPUs
          "arch":        "<str>",
          "clock_ghz":   <float|None>,
          "cpu_mfr":     "<str>",
          "disk":        "<str>"       # "<N> GB SSD" (instance store) or "EBS"
      }, ...
    }

VDI software stacks only.
"""

import logging

from flask import request
from flask_restful import Resource

from decorators import private_api, feature_flag
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.aws.ec2_helper import describe_instance_types
from utils.aws.instance_type_specs import parse_instance_specs
from utils.aws.ami_firmware import (
    FIRMWARE_BLOCK_NEEDS_TPM,
    FIRMWARE_BLOCK_NEEDS_UEFI,
    instance_type_firmware_block,
)
from flask_babel import gettext as _
from models import SoftwareStacks

logger = logging.getLogger("soca_logger")

# Instance-type specs never change -> cache parsed specs per type for the
# worker lifetime. Only types missing from the cache trigger an EC2 describe.
_SPEC_CACHE: dict = {}


def _firmware_block_text(reason: str, boot_mode, tpm_support) -> str:
    """Translate a firmware block reason code into text for the launch picker.

    The code comes from utils/aws/ami_firmware.py, which is deliberately
    prose-free; the wording lives here because this is the layer that has a
    request context to translate in. The text is shown inline on the greyed-out
    row, not in a tooltip -- a disabled <option> does not fire hover events in
    most browsers, so a tooltip would be invisible.
    """
    if reason == FIRMWARE_BLOCK_NEEDS_UEFI:
        return _("not available: this image needs UEFI boot")
    if reason == FIRMWARE_BLOCK_NEEDS_TPM:
        return _("not available: this image needs TPM %(version)s") % {
            "version": tpm_support or "2.0"
        }
    return _("not available: incompatible with this image")


class VdiInstanceTypeSpecs(Resource):
    """Cached vCPU/RAM/GPU/disk specs for the requested instance types."""

    @private_api
    @feature_flag(flag_name="VIRTUAL_DESKTOPS", mode="api")
    def get(self):
        r"""
        Get hardware specs for requested EC2 instance types (drives the launch modal)
        ---
        openapi: 3.1.0
        operationId: getVdiInstanceTypeSpecs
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
          - name: instance_types
            in: query
            schema:
              type: string
            required: true
            description: Comma-separated list of EC2 instance type names (e.g. m5.large,c5.xlarge)
          - name: software_stack_id
            in: query
            schema:
              type: integer
            required: false
            description: >-
              When supplied, each returned type that the stack's AMI cannot run
              (UEFI or TPM requirement unmet) carries incompatible_reason and
              incompatible_text. Types remain in the response so the UI can
              gray them out with the reason rather than hiding them.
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
                      additionalProperties:
                        type: object
                        properties:
                          type:
                            type: string
                          vcpu:
                            type: integer
                          mem_mib:
                            type: integer
                            nullable: true
                          mem_gib:
                            type: integer
                          hibernation_supported:
                            type: boolean
                            nullable: true
                          gpu:
                            type: integer
                          gpu_name:
                            type: string
                          gpu_mem_gib:
                            type: integer
                          gpu_frac:
                            type: string
                          arch:
                            type: string
                          clock_ghz:
                            type: number
                          cpu_mfr:
                            type: string
                          disk:
                            type: string
          '401':
            description: Authentication required
          '500':
            description: Server error
        """
        _raw = request.args.get("instance_types") or ""
        _types = sorted({t.strip() for t in _raw.split(",") if t.strip()})
        if not _types:
            return SocaResponse(success=True, message={}).as_flask()
        _out = {}
        _missing = []
        for _t in _types:
            if _t in _SPEC_CACHE:
                _out[_t] = _SPEC_CACHE[_t]
            else:
                _missing.append(_t)

        # describe_instance_types rejects >100 types per call.
        for _i in range(0, len(_missing), 100):
            _batch = _missing[_i : _i + 100]
            _resp = describe_instance_types(instance_types=_batch)
            if _resp.get("success") is not True:
                # Degrade gracefully: skip specs for this batch (modal still
                # renders without them) but surface the reason in logs.
                logger.warning(
                    "instance_type_specs: describe failed for %s: %s",
                    _batch,
                    _resp.get("message"),
                )
                continue
            for _info in (_resp.get("message") or {}).get("InstanceTypes", []):
                _name = _info.get("InstanceType")
                if not _name:
                    continue
                _spec = parse_instance_specs(info=_info).get("message") or {}
                _SPEC_CACHE[_name] = _spec
                _out[_name] = _spec

        # Optional per-stack firmware compatibility. When the caller names a
        # software stack, annotate each type that EC2 would refuse for that
        # stack's AMI so the picker can grey it out WITH the reason instead of
        # hiding it -- a type that silently vanishes from the list is
        # indistinguishable from a bug to the person looking for it.
        #
        # The verdict is computed here rather than in the browser so one helper
        # answers for the launch picker, the admin surfaces and the submit-time
        # guard, and so the reason text is translatable.
        #
        # The WHOLE block is guarded. These specs are what the launch modal
        # renders its vCPU/memory/GPU lines from; the firmware annotation is an
        # enhancement on top. An earlier revision let a failure here propagate,
        # which turned a 200 with specs into a 500 with nothing -- the modal
        # then showed "Instance details could not be loaded" AND silently lost
        # the grey-out, because the grey-out reads its reason out of this very
        # response. Never let the enhancement take down the payload.
        _stack_id_raw = request.args.get("software_stack_id")
        if _stack_id_raw:
            # request.args values are strings and software_stacks.id is an
            # Integer column. Postgres refuses `integer = character varying`
            # outright rather than coercing, so the cast is not cosmetic:
            # without it every annotated request is a 500.
            _stack_id_cast = SocaCastEngine(
                data=str(_stack_id_raw).strip()
            ).cast_as(expected_type=int)
            if _stack_id_cast.success:
                _stack_id = _stack_id_cast.message
            else:
                _stack_id = None
                logger.warning(
                    "instance_type_specs: software_stack_id %r is not an "
                    "integer; returning specs without firmware annotation",
                    _stack_id_raw,
                )
            if _stack_id is not None:
                try:
                    _stack = SoftwareStacks.query.filter_by(
                        id=_stack_id, is_active=True
                    ).first()
                    if _stack is None:
                        logger.warning(
                            "instance_type_specs: software_stack_id %s not "
                            "found or inactive; returning specs without "
                            "firmware annotation",
                            _stack_id,
                        )
                    elif _stack.ami_boot_mode or _stack.ami_tpm_support:
                        for _name, _spec in list(_out.items()):
                            _reason_resp = instance_type_firmware_block(
                                ami_boot_mode=_stack.ami_boot_mode,
                                ami_tpm_support=_stack.ami_tpm_support,
                                instance_boot_modes=_spec.get("boot_modes"),
                                instance_nitro_tpm=_spec.get("nitro_tpm"),
                                instance_nitro_tpm_support=_spec.get(
                                    "nitro_tpm_support"
                                ),
                            )
                            # Fails open: an unsuccessful response leaves the
                            # type selectable rather than greying it out.
                            _reason = (
                                _reason_resp.message if _reason_resp.success else None
                            )
                            if _reason is None:
                                continue
                            # COPY before annotating. _SPEC_CACHE holds these
                            # dicts for the worker's lifetime and is shared
                            # across every request, user and stack, so mutating
                            # one in place would stamp this stack's verdict onto
                            # every later response.
                            _annotated = dict(_spec)
                            _annotated["incompatible_reason"] = _reason
                            _annotated["incompatible_text"] = _firmware_block_text(
                                reason=_reason,
                                boot_mode=_stack.ami_boot_mode,
                                tpm_support=_stack.ami_tpm_support,
                            )
                            _out[_name] = _annotated
                except Exception as _e:
                    logger.warning(
                        "instance_type_specs: firmware annotation failed for "
                        "software_stack_id %s (%s); returning specs "
                        "unannotated",
                        _stack_id,
                        _e,
                    )

        return SocaResponse(success=True, message=_out).as_flask()
