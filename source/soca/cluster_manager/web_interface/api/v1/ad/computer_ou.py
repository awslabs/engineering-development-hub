# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Machine-facing computer-object placement endpoint.

The Linux join mints its one-time password in the authority Lambda, which binds
LDAP and creates the computer object itself. The Lambda cannot decide WHERE that
object goes: an OU carries GPO, delegation and access, and the two config splits
that matter (hpc/alwayson versus hpc/ephemeral, vdi/windows versus vdi/linux) sit
below the role boundary the Lambda can attest. This route answers that question
from the admin's configuration and the controller's own records, so placement is
decided by the cluster's management plane and never by the joining node.

The ODJ path needs no call here: that blob is minted by the web tier, which
resolves placement inline (api/v1/ad/offline_join).

Auth: @web_service_token -- the same route-scoped token the authority already
holds (design 10.7). Machine-only.
"""

import logging
import re

from flask_restful import Resource, reqparse
from decorators import web_service_token
from helpers.ad_computer_placement import NODE_CLASSES, resolve_computer_ou
from utils.response import SocaResponse
from utils.error import SocaError

logger = logging.getLogger("soca_logger")

_INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
# The authority splices this DN into an LDAP distinguished name, so a value
# carrying a quote, a backslash or a control character is refused here rather
# than at the directory. Spaces, ampersands and apostrophes are legal.
_OU_RE = re.compile(
    r"^[A-Za-z]{1,16}=[^\"\\,\x00-\x1f]+(?:,[A-Za-z]{1,16}=[^\"\\,\x00-\x1f]+)*$"
)


class AdComputerOu(Resource):
    @web_service_token
    def post(self):
        """
        Resolve the OU a node's computer object belongs in.
        ---
        openapi: 3.1.0
        operationId: resolveAdComputerOu
        tags:
          - Active Directory
        summary: Resolve computer-object placement for an attested node
        description: >
          Internal service endpoint. Returns the distinguished name of the OU
          this cluster places the node's computer object in, or an empty string
          when no OU is configured and the directory default applies.
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - instance_id
                  - node_class
                properties:
                  instance_id:
                    type: string
                    description: Instance the authority attested from SenderId
                  node_class:
                    type: string
                    description: Node class the authority read from the caller's role
        responses:
          '200':
            description: Placement resolved
          '400':
            description: Missing/invalid parameters, or an unusable configured DN
          '401':
            description: Not authorized
        """
        _parser = reqparse.RequestParser()
        _parser.add_argument("instance_id", type=str, location="form", required=True)
        _parser.add_argument("node_class", type=str, location="form", required=True)
        _args = _parser.parse_args()

        _instance_id = (_args.get("instance_id") or "").strip()
        _node_class = (_args.get("node_class") or "").strip()
        if not _INSTANCE_ID_RE.match(_instance_id):
            logger.warning("Refused instance_id %s", _instance_id)
            return SocaError.GENERIC_ERROR(
                helper="instance_id must be an EC2 instance id",
                status_code=400,
            ).as_flask()
        if _node_class not in NODE_CLASSES:
            logger.warning("Refused node_class %s", _node_class)
            return SocaError.GENERIC_ERROR(
                helper=f"node_class must be one of {', '.join(NODE_CLASSES)}",
                status_code=400,
            ).as_flask()

        _placement = resolve_computer_ou(
            instance_id=_instance_id, node_class=_node_class
        )
        if not _placement.get("success"):
            return _placement.as_flask()
        _ou = (_placement.get("message") or {}).get("ou") or None
        if _ou is not None and not _OU_RE.match(_ou):
            logger.error("computer_ou resolved to an unusable DN: %s", _ou)
            return SocaError.GENERIC_ERROR(
                helper=(
                    "the configured computer_ou is not a usable distinguished "
                    "name; fix UserDirectory/computer_ou"
                ),
                status_code=400,
            ).as_flask()
        logger.info(
            "placement for %s (%s): %s",
            _instance_id,
            _node_class,
            _ou or "(directory default)",
        )
        return SocaResponse(success=True, message={"ou": _ou or ""}).as_flask()
