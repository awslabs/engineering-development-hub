# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Machine-facing Offline Domain Join provisioning endpoint.

Called by the AD OTP authority Lambda (via the internal load balancer) to mint an
ODJ provisioning blob for a Windows node the authority has already attested and
named. The authority propagates the attested identity -- machine_name, instance
id and the node class it read from the caller's role -- and this route decides
WHERE the account goes before turning it into blob bytes.

Placement is not accepted from the caller. An OU carries GPO, delegation and
access, and the chain that produced the value a node used to send begins in that
node's own bootstrap, so the DN is resolved here from the admin's configuration
and the controller's own records (helpers/ad_computer_placement).

Auth: @web_service_token -- a dedicated, route-scoped token (X-EDH-TOKEN) stored
in Secrets Manager, NOT the root API key (design 10.7). The authority Lambda is the
only holder and the token works on this route only. Machine-only -- never a
human/admin path (the admin surface is a separate door).
"""

import logging
import re

from flask_restful import Resource, reqparse
from decorators import web_service_token
from helpers.ad_computer_placement import NODE_CLASSES, resolve_computer_ou
from helpers.ad_offline_join import provision_odj_blob
from utils.response import SocaResponse
from utils.error import SocaError

logger = logging.getLogger("soca_logger")

# machine_name reaches `net offlinejoin` as an f-string fragment that
# SocaSubprocessClient shlex-splits, so a value carrying whitespace or a double
# quote would break the hand-quoting and tokenize into additional net options.
# There is no shell, so this is argument injection rather than command
# injection, but the identity is the authority's to decide and the format is
# this route's to enforce.
#
# The name must be a legal NetBIOS computer name: the 15-char cap and this
# charset are what `net` itself requires, so nothing legitimate is refused.
_MACHINE_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,15}$")
_INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
# The resolved DN goes to `net` the same way, so it is checked after resolution
# rather than on the way in: an admin typo in computer_ou must not reach argv.
# Spaces, ampersands and apostrophes are legal inside a DN value and survive the
# quoting. A double quote closes the fragment, and a trailing backslash escapes
# the closing quote and leaves the token unterminated, so shlex refuses the whole
# command.
_OU_RE = re.compile(
    r"^[A-Za-z]{1,16}=[^\"\\,\x00-\x1f]+(?:,[A-Za-z]{1,16}=[^\"\\,\x00-\x1f]+)*$"
)


class AdOfflineJoin(Resource):
    @web_service_token
    def post(self):
        """
        Provision an Offline Domain Join blob for a Windows node.
        ---
        openapi: 3.1.0
        operationId: provisionOfflineDomainJoin
        tags:
          - Active Directory
        summary: Mint an ODJ provisioning blob (Windows no-NTLM join)
        description: >
          Internal service endpoint. Provisions an AD computer account in the OU
          this controller resolves for the node, and returns its [MS-ODJ]
          provisioning blob for `djoin /requestODJ /loadfile`.
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - machine_name
                  - instance_id
                  - node_class
                properties:
                  machine_name:
                    type: string
                    description: Computer name to provision (authority-decided)
                  instance_id:
                    type: string
                    description: Instance the authority attested from SenderId
                  node_class:
                    type: string
                    description: Node class the authority read from the caller's role
        responses:
          '200':
            description: Blob provisioned
          '400':
            description: Missing/invalid parameters or provisioning failure
          '401':
            description: Not authorized
        """
        _parser = reqparse.RequestParser()
        _parser.add_argument("machine_name", type=str, location="form", required=True)
        _parser.add_argument("instance_id", type=str, location="form", required=True)
        _parser.add_argument("node_class", type=str, location="form", required=True)
        _args = _parser.parse_args()

        _machine_name = (_args.get("machine_name") or "").strip()
        _instance_id = (_args.get("instance_id") or "").strip()
        _node_class = (_args.get("node_class") or "").strip()
        if not _machine_name:
            return SocaError.CLIENT_MISSING_PARAMETER(
                parameter="machine_name"
            ).as_flask()
        if not _MACHINE_NAME_RE.match(_machine_name):
            logger.warning("Refused machine_name %s", _machine_name)
            return SocaError.GENERIC_ERROR(
                helper=(
                    "machine_name must be 1-15 characters of letters, digits "
                    "and hyphens"
                ),
                status_code=400,
            ).as_flask()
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
            # The admin's own configuration, not caller input, so this is a
            # configuration error: refuse rather than silently place the object
            # in the directory default.
            logger.error("computer_ou resolved to an unusable DN: %s", _ou)
            return SocaError.GENERIC_ERROR(
                helper=(
                    "the configured computer_ou is not a usable distinguished "
                    "name; fix UserDirectory/computer_ou"
                ),
                status_code=400,
            ).as_flask()
        logger.info(
            "ODJ placement for %s (%s): %s",
            _instance_id,
            _node_class,
            _ou or "(directory default)",
        )

        _result = provision_odj_blob(machine_name=_machine_name, ou=_ou)
        if _result.get("success"):
            _message = dict(_result.get("message") or {})
            # The authority records this in the node's response row, so the OU
            # the object actually went into is readable without an AD query.
            _message["ou"] = _ou or ""
            return SocaResponse(success=True, message=_message).as_flask()
        return _result.as_flask()
