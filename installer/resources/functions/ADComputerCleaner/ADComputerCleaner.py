# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
ADComputerCleaner -- EventBridge-triggered Lambda that deletes the
Active Directory computer object for an ephemeral SOCA node when the
underlying EC2 instance enters the `shutting-down` state.

Why this exists
---------------
SOCA nodes join AD with a randomised computer-account name
(SOCA-<10 hex chars>) but adcli also auto-registers a
servicePrincipalName based on the OS hostname
(host/ip-X-X-X-X.<region>.compute.internal). Because the OS hostname
embeds the private IP, the SPN is shared by every instance that ever
holds the same private IP. SOCA has no teardown logic, so terminated
instances leave their AD computer object (and its SPN) behind. When a
new instance reuses the same private IP, realm-join fails with:
    AD error 000021C7 (CONSTRAINT_ATT_TYPE), Att 90303 (servicePrincipalName)

This Lambda removes the prior AD computer object on terminate so the
SPN goes with it, eliminating the cross-tenant collision.

Trigger
-------
EventBridge rule on AWS source `aws.ec2`, detail-type
`EC2 Instance State-change Notification`, state=`shutting-down`.
We use `shutting-down` (not `terminated`) so the SSM agent on the
controller still has time to dispatch adcli before AD propagation;
the EC2 instance itself doesn't need to still exist for cleanup of
the orphan AD object referencing it.

Filtering
---------
Acts only on instances whose EC2 tags satisfy ALL of:
- `edh:ClusterId` == this cluster (set via env var EDH_CLUSTER_ID)
- `edh:NodeType` in {compute_node, login_node, dcv_node}

Controllers are intentionally excluded -- they only terminate during
stack delete, and at that point the directory may also be going away.

Action
------
Sends an `AWS-RunShellScript` SSM command targeted at the cluster
controller (tag-based selection) that reads the AD service account from
Secrets Manager (secret: /edh/<cluster_id>/UserDirectoryServiceAccount)
with the controller's own role and runs `adcli delete-computer` with
those credentials. Fire-and-forget: this Lambda does not poll for the SSM
command result. Operators retain manual `adcli delete-computer` as the
recovery path; the SSM command output is captured in CloudWatch Logs
by the controller's SSM agent regardless.

Also deletes the terminating instance's row from the AD OTP/ODJ
response table (env `EDH_OTP_TABLE`, absent when OTP join is not
deployed). That row holds the machine-account credential the node
joined with, keyed on the SQS-attested `<RoleId>:<instance-id>`.

Idempotency / failure mode
--------------------------
adcli treats a delete of a non-existent computer name as success
(non-zero rc but logged warning). Running the cleanup twice is safe.
EventBridge retries are disabled at the rule level -- this is
best-effort cleanup, not a durable workflow. Any unexpected error is
logged and the Lambda still returns success so EventBridge does not
re-invoke.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shlex
from typing import Any

import boto3


logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

CLUSTER_ID = os.environ["EDH_CLUSTER_ID"]
REGION = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", "")
AD_SECRET_ARN = os.environ["AD_SERVICE_ACCOUNT_SECRET_ARN"]

# AD OTP/ODJ response table. Unset when OTP join is not deployed.
OTP_TABLE = os.environ.get("EDH_OTP_TABLE")

# Node types whose AD object should be deleted on EC2 terminate.
# These are ephemeral by design -- they re-register on every boot.
EPHEMERAL_NODE_TYPES = {"compute_node", "login_node", "dcv_node"}

# Tags that identify a virtual desktop when edh:NodeType is absent. Pool
# desktops are launched by the pool ASG and tagged again at claim, and until
# the claim site was fixed neither step set edh:NodeType -- so a desktop that
# predates that fix, or one terminated while still unclaimed, has no node type
# to filter on and its machine account survived termination.
#
# This is a positive identification, not a relaxation: every long-lived node
# (controller, login, dcv_broker, dcv_gateway) sets edh:NodeType and carries
# none of these, so none of them become reapable. Membership is by KEY, not by
# value -- a claimed desktop has edh:pool_id deliberately blanked to the empty
# string, which the allocator does because the claim policy grants CreateTags
# and not DeleteTags.
VDI_IDENTIFYING_TAGS = (
    "edh:DCVSessionUUID",
    "edh:DCVSystem",
    "edh:pool_id",
    "edh:pool_origin",
)


def _resolve_node_type(tags: dict[str, str]) -> tuple[str | None, bool]:
    """Return (node_type, inferred). Inferred is True when edh:NodeType was
    absent and the node was identified as a desktop from its DCV/pool tags."""
    node_type = tags.get("edh:NodeType")
    if node_type:
        return node_type, False
    if any(key in tags for key in VDI_IDENTIFYING_TAGS):
        return "dcv_node", True
    return node_type, False


def _compute_soca_ad_hostname(cluster_id: str, region: str, instance_id: str) -> str:
    """
    Recompute the SOCA AD computer name from instance metadata, mirroring
    the bootstrap-script logic in
    source/soca/cluster_node_bootstrap/templates/linux/user_directory/
    active_directory/join_activedirectory.sh.j2.

    Bash equivalent in the bootstrap:
        local AWS_REGION=$(instance_region)
        HOSTNAME_DATA=$(echo "${EDH_CLUSTER_ID}-${AWS_REGION}-${AWS_INSTANCE_ID}" \
            | openssl dgst -sha1 -binary | xxd -p)
        SHAKE_VALUE=${HOSTNAME_DATA: -10}
        SOCA_AD_HOSTNAME="EDH-${SHAKE_VALUE^^}"

    `echo "..."` adds a trailing newline before piping into openssl, so
    we append "\\n" to match.

    Historical context: prior to the AWS_REGION fix in the bootstrap,
    `${AWS_REGION}` evaluated to empty (it was never `local`-set inside
    join_ad() and the global was not in /etc/environment). The hash was
    therefore sha1("<cluster_id>--<instance_id>\\n"). This Lambda was
    updated in lockstep with the bootstrap fix to use the proper region.

    NetBIOS legacy caps computer names at 15 characters; "EDH-" prefix
    (4) + 10 hex chars = 14, safely under the 15-char cap. The 10-char
    suffix is fixed and MUST match the Windows (ad_join_helpers.ps.j2)
    and Linux (join_activedirectory.sh.j2) derivations exactly.

    This is the only source of the name. An instance can write its own
    tags, so a tag cannot be trusted to say which object to delete; the
    derivation needs no input the terminating instance controls.

    One case this cannot name: an object created by the pre-region-fix
    bootstrap, whose hash covered an empty region. Cleanup is best-effort
    and already exits 0 when the object is absent, so such an object is
    left in the directory rather than deleted, which is what an untagged
    instance of that vintage does today.
    """
    payload = f"{cluster_id}-{region}-{instance_id}\n"
    sha1_hex = hashlib.sha1(payload.encode("utf-8")).hexdigest()
    return f"EDH-{sha1_hex[-10:].upper()}"


def _instance_tags(ec2_client, instance_id: str) -> dict[str, str]:
    """
    Return the tag dict for the given instance. EC2 state-change events
    do not embed tags, so we have to call DescribeInstances. A
    `shutting-down` instance is still describable -- the API only
    starts rejecting once it reaches `terminated` and ages out.
    """
    resp = ec2_client.describe_instances(InstanceIds=[instance_id])
    reservations = resp.get("Reservations", [])
    if not reservations:
        return {}
    instances = reservations[0].get("Instances", [])
    if not instances:
        return {}
    return {t["Key"]: t["Value"] for t in (instances[0].get("Tags") or [])}


def _build_delete_command(
    ad_computer_name: str, instance_id: str, secret_arn: str, region: str
) -> str:
    """
    Build the bash payload the controller will run via SSM. The script:

      1. Reads the directory service account from Secrets Manager with the
         controller's own role. Only the secret ARN travels in the SSM
         command parameters, which SSM keeps in its command history.
      2. Reads the realm domain from `realm list`.
      3. Pipes the password into `adcli delete-computer --stdin-password`.
      4. Always exits 0 -- AD object already absent is logged but not
         fatal, and we don't want EventBridge to misinterpret a
         best-effort cleanup as a hard failure.

    Every value is quoted with shlex.quote rather than wrapped in hand-written
    single quotes, so a value carrying a quote character cannot end its literal
    and continue as script. The caller derives the computer name instead of
    reading it off the instance; quoting here means that assumption does not
    have to hold for the payload to stay a single command.
    """
    return f"""set +e
AD_NAME={shlex.quote(ad_computer_name)}
TERM_INSTANCE={shlex.quote(instance_id)}
SECRET_ARN={shlex.quote(secret_arn)}
SECRET_REGION={shlex.quote(region)}

DOMAIN=$(realm list 2>/dev/null | awk '/domain-name/ {{ print $2; exit }}')

if [[ -z "$DOMAIN" ]]; then
  echo "[ADComputerCleaner] Controller is not joined to a realm; cannot delete $AD_NAME"
  exit 0
fi

CREDS=$(aws secretsmanager get-secret-value --region "$SECRET_REGION" --secret-id "$SECRET_ARN" --query SecretString --output text 2>/dev/null)
if [[ -z "$CREDS" ]]; then
  echo "[ADComputerCleaner] Unable to read the directory service account secret; cannot delete $AD_NAME"
  exit 0
fi

USER=$(printf '%s' "$CREDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["username"].split("@")[0])' 2>/dev/null)
PASS=$(printf '%s' "$CREDS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["password"])' 2>/dev/null)
unset CREDS

if [[ -z "$USER" || -z "$PASS" ]]; then
  echo "[ADComputerCleaner] Directory service account secret is not usable; cannot delete $AD_NAME"
  exit 0
fi

echo "[ADComputerCleaner] Deleting AD computer object $AD_NAME from $DOMAIN (terminated EC2 $TERM_INSTANCE)"
echo "$PASS" | adcli delete-computer -U "$USER" --stdin-password --domain="$DOMAIN" "$AD_NAME" 2>&1
rc=$?
if [[ $rc -eq 0 ]]; then
  echo "[ADComputerCleaner] AD delete OK: $AD_NAME"
else
  echo "[ADComputerCleaner] AD delete returned rc=$rc for $AD_NAME (likely already absent); not failing"
fi
exit 0
"""


def _reap_otp_rows(instance_id: str) -> int:
    """
    Delete this instance's AD-join credential row(s) from the OTP
    response table.

    The row holds the machine-account credential (OTP, or the ODJ
    provisioning blob) the node used to join, so it outlives its
    subject unless removed here; the table's TTL is only a backstop.

    The key is the SQS-attested caller id, `<RoleId>:<instance-id>`.
    Filtering on the instance-id suffix rather than reconstructing the
    key also catches a row written under a RoleId the instance no
    longer presents (profile replaced, node role recreated).

    Returns the number of rows deleted. Never raises -- this is
    best-effort cleanup like the AD delete it accompanies.
    """
    if not OTP_TABLE:
        return 0
    _suffix = f":{instance_id}"
    _deleted = 0
    try:
        ddb = boto3.client("dynamodb", region_name=REGION)
        # Project the key only: the credential must not be read into
        # this process or its logs.
        scan_args: dict[str, Any] = {
            "TableName": OTP_TABLE,
            "ProjectionExpression": "caller_id",
            "FilterExpression": "contains(caller_id, :iid)",
            "ExpressionAttributeValues": {":iid": {"S": instance_id}},
        }
        while True:
            page = ddb.scan(**scan_args)
            for item in page.get("Items", []):
                key = (item.get("caller_id") or {}).get("S", "")
                if not key.endswith(_suffix):
                    continue
                ddb.delete_item(
                    TableName=OTP_TABLE, Key={"caller_id": {"S": key}}
                )
                _deleted += 1
            start_key = page.get("LastEvaluatedKey")
            if not start_key:
                break
            scan_args["ExclusiveStartKey"] = start_key
    except Exception as exc:  # pylint: disable=broad-except
        logger.warning(
            f"OTP row reap failed for {instance_id} on {OTP_TABLE} "
            f"(deleted {_deleted} before the error): {exc}"
        )
        return _deleted
    if _deleted:
        logger.info(
            f"Deleted {_deleted} OTP response row(s) for {instance_id} "
            f"from {OTP_TABLE}"
        )
    return _deleted


def _send_ssm_delete_command(
    ssm_client, ad_computer_name: str, instance_id: str
) -> str:
    """
    Send the delete command to the controller. Targets are tag-based
    so the command lands on whichever instance currently carries
    `edh:NodeType=controller` for this cluster -- this survives a
    controller replacement without the Lambda needing to know its
    instance ID.
    """
    cmd = _build_delete_command(
        ad_computer_name, instance_id, AD_SECRET_ARN, REGION
    )
    resp = ssm_client.send_command(
        Targets=[
            {"Key": "tag:edh:ClusterId", "Values": [CLUSTER_ID]},
            {"Key": "tag:edh:NodeType", "Values": ["controller"]},
        ],
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": [cmd]},
        Comment=f"ADComputerCleaner: delete {ad_computer_name} (term EC2 {instance_id})",
        TimeoutSeconds=120,
    )
    return resp["Command"]["CommandId"]


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    detail = event.get("detail") or {}
    instance_id = detail.get("instance-id")
    state = detail.get("state")

    if not instance_id:
        logger.warning("Event missing detail.instance-id; ignoring: %r", event)
        return {"action": "ignored", "reason": "no_instance_id"}

    logger.info(
        f"Received state-change for {instance_id} state={state} cluster={CLUSTER_ID}"
    )

    ec2 = boto3.client("ec2", region_name=REGION)
    try:
        tags = _instance_tags(ec2, instance_id)
    except Exception as exc:  # pylint: disable=broad-except
        # Race: describe failed (instance already aged out, throttled, etc.).
        # Without tags we can't filter or recover the AD name beyond a
        # bare hash recompute -- but we also don't know if it's our cluster.
        # Bail safely. The OTP row is still reaped: this is the one path
        # where no later invocation will ever clean it, and a row that is
        # not ours simply does not exist in our table.
        logger.warning(f"DescribeInstances failed for {instance_id}: {exc}")
        return {
            "action": "ignored",
            "reason": "describe_failed",
            "error": str(exc),
            "otp_rows_deleted": _reap_otp_rows(instance_id),
        }

    cluster = tags.get("edh:ClusterId")
    node_type, node_type_inferred = _resolve_node_type(tags)
    if node_type_inferred:
        logger.warning(
            f"{instance_id} has no edh:NodeType; identified as a virtual "
            f"desktop from its DCV/pool tags. Expected for a desktop launched "
            f"before the claim site set the tag, or terminated while unclaimed."
        )

    if cluster != CLUSTER_ID:
        return {
            "action": "ignored",
            "reason": "different_cluster",
            "cluster": cluster,
        }

    # Reap the credential row before the node-type and preserve filters
    # below. The controller and pcs_node both request a credential but get
    # no AD delete; and on the preserve path the machine account
    # deliberately survives, which is precisely when a stale blob for it
    # must not.
    _otp_rows_deleted = _reap_otp_rows(instance_id)

    if node_type not in EPHEMERAL_NODE_TYPES:
        return {
            "action": "ignored",
            "reason": "non_ephemeral_node",
            "node_type": node_type,
            "otp_rows_deleted": _otp_rows_deleted,
        }

    # Resume-From (Saved Desktops): the instance was captured for later resume, so
    # its AD computer object MUST survive termination -- the resumed clone reuses the
    # same machine identity and heals its secure channel with a light password reset
    # rather than a full re-provision. Preserving the object is best-effort; the
    # resume-side heal re-provisions if the object is absent for any reason.
    if tags.get("edh:PreserveAdObject", "").lower() == "true":
        logger.info(
            f"Preserving AD object for {node_type} {instance_id} "
            f"(edh:PreserveAdObject=true); skipping delete."
        )
        return {
            "action": "ignored",
            "reason": "ad_object_preserved",
            "instance_id": instance_id,
            "otp_rows_deleted": _otp_rows_deleted,
        }

    # Derived, never read from the instance. The name is a pure function of
    # cluster, region and instance id, and the join sites that create the
    # object compute it the same way, so there is nothing a tag can say that
    # this does not already know. A node can write its own tags, so trusting
    # one here would let any node choose which object this deletes and what
    # text reaches the shell payload below.
    ad_name = _compute_soca_ad_hostname(CLUSTER_ID, REGION, instance_id)

    _tagged_name = tags.get("edh:ADComputerName")
    if _tagged_name and _tagged_name != ad_name:
        # Not authoritative, so it does not change what is deleted. Logged
        # because a persistent disagreement means a join site stopped
        # agreeing with the shared derivation.
        logger.warning(
            "Ignoring edh:ADComputerName=%r on %s: it disagrees with the "
            "derived name %s",
            _tagged_name,
            instance_id,
            ad_name,
        )

    logger.info(
        f"Cleaning AD object for terminated {node_type} {instance_id}: "
        f"computer_name={ad_name} (derived)"
    )

    ssm = boto3.client("ssm", region_name=REGION)
    try:
        command_id = _send_ssm_delete_command(ssm, ad_name, instance_id)
    except Exception as exc:  # pylint: disable=broad-except
        logger.exception(f"SSM SendCommand failed for {ad_name}: {exc}")
        # Best-effort: do not fail the Lambda. EventBridge retry would
        # not help (the cause is likely permissions or controller
        # missing) and would just amplify noise.
        return {
            "action": "failed",
            "reason": "ssm_send_failed",
            "ad_computer_name": ad_name,
            "error": str(exc),
            "otp_rows_deleted": _otp_rows_deleted,
        }

    return {
        "action": "delete_dispatched",
        "ad_computer_name": ad_name,
        "instance_id": instance_id,
        "ssm_command_id": command_id,
        "otp_rows_deleted": _otp_rows_deleted,
    }
