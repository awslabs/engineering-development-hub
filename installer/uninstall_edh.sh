#!/bin/bash

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0   

#
# Uninstall an EDH (Engineering Design Hub) cluster and clean up all associated AWS resources.
#
# This script removes backup vaults, log groups, CloudFormation stacks, Aurora DB clusters,
# NLBs, and S3 data associated with the specified cluster. Destructive operations (backup
# deletion, S3 deletion) require interactive confirmation unless --force is specified.
#
# Prerequisites:
#   - AWS CLI configured with credentials that have sufficient permissions
#   - jq installed
#
# Usage:
#   ./uninstall_edh.sh --cluster-name <name> --region <region> --s3-bucket <bucket> [--force]
#
# Examples:
#   # Interactive mode (prompts before deleting backups and S3 data)
#   ./uninstall_edh.sh --cluster-name my-cluster --region us-east-1 --s3-bucket my-bucket
#
#   # Non-interactive mode (skip all confirmation prompts)
#   ./uninstall_edh.sh --cluster-name my-cluster --region us-east-1 --s3-bucket my-bucket --force


for cmd in aws jq; do
    if ! command -v "${cmd}" &> /dev/null; then
        echo "Error: '${cmd}' is required but not installed."
        exit 1
    fi
done

FORCE=false

function usage() {
    echo "usage: $0 --cluster-name <name> --region <region> --s3-bucket <bucket> [--force]"
    echo ""
    echo "Required:"
    echo "  --cluster-name    Name of the SOCA cluster to uninstall"
    echo "  --region          AWS region where the cluster is deployed"
    echo "  --s3-bucket       S3 bucket name used by the cluster"
    echo ""
    echo "Optional:"
    echo "  --force           Skip confirmation prompts for destructive operations"
    exit 1
}

function confirm() {
    local prompt="${1}"
    if [[ "${FORCE}" == "true" ]]; then
        echo "!!! WARNING: ${prompt} (--force: proceeding without confirmation)"
        return 0
    fi
    echo ""
    echo "!!! WARNING: ${prompt}"
    if [[ -t 0 ]]; then
        while read -r -t 1 _discard; do :; done
    fi
    read -r -p "Type 'yes' to confirm: " response
    if [[ "${response}" != "yes" ]]; then
        echo "Skipped."
        return 1
    fi
    return 0
}

# Poll until every named RDS instance or cluster is gone, printing progress.
#   $1 = instance | cluster, remaining args = identifiers.
function wait_rds_gone() {
    local _kind="$1"
    shift
    [[ $# -eq 0 ]] && return 0
    local _ids
    _ids=$(IFS=,; echo "$*")
    local _start=${SECONDS}
    local _left
    while (( SECONDS - _start < 2400 )); do
        if [[ "${_kind}" == "instance" ]]; then
            _left=$(aws rds describe-db-instances --region "${EDH_DEPLOYMENT_REGION}" \
                --filters "Name=db-instance-id,Values=${_ids}" \
                --query "length(DBInstances)" --output text) || _left="?"
        else
            _left=$(aws rds describe-db-clusters --region "${EDH_DEPLOYMENT_REGION}" \
                --filters "Name=db-cluster-id,Values=${_ids}" \
                --query "length(DBClusters)" --output text) || _left="?"
        fi
        [[ "${_left}" == "0" ]] && return 0
        echo "  ${_left} datastore ${_kind}(s) still deleting ($(( (SECONDS - _start) / 60 ))m$(( (SECONDS - _start) % 60 ))s)"
        sleep 30
    done
    warn "datastore ${_kind}(s) still deleting after 40 minutes: $*"
    return 1
}

WARNINGS=0

function warn() {
    echo "WARNING: $*"
    WARNINGS=$((WARNINGS + 1))
}

EDH_CLUSTER_NAME=""
EDH_DEPLOYMENT_REGION=""
EDH_BUCKET_NAME=""

while [[ $# -gt 0 ]]; do
    case "${1}" in
        --cluster-name)
            EDH_CLUSTER_NAME="${2}"
            shift 2
            ;;
        --region)
            EDH_DEPLOYMENT_REGION="${2}"
            shift 2
            ;;
        --s3-bucket)
            EDH_BUCKET_NAME="${2}"
            shift 2
            ;;
        --force)
            FORCE=true
            shift
            ;;
        *)
            echo "Unknown option: ${1}"
            usage
            ;;
    esac
done

if [[ -z "${EDH_CLUSTER_NAME}" || -z "${EDH_DEPLOYMENT_REGION}" || -z "${EDH_BUCKET_NAME}" ]]; then
    echo "Error: --cluster-name, --region, and --s3-bucket are required."
    usage
fi

if [[ ! "${EDH_CLUSTER_NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]]; then
    echo "Error: invalid cluster name '${EDH_CLUSTER_NAME}'. Letters, digits and '-' only."
    exit 1
fi

EDH_BUCKET_NAME="${EDH_BUCKET_NAME#s3://}"
EDH_BUCKET_NAME="${EDH_BUCKET_NAME%%/*}"

if ! aws sts get-caller-identity --region "${EDH_DEPLOYMENT_REGION}" &> /dev/null; then
    echo "Error: AWS credentials are not usable in ${EDH_DEPLOYMENT_REGION}. Nothing was deleted."
    exit 1
fi

echo ""
echo "This script will uninstall the EDH cluster '${EDH_CLUSTER_NAME}' in region '${EDH_DEPLOYMENT_REGION}'."
echo ""
echo "It will delete all resources that prevent CloudFormation from successfully deleting the stack, including:"
echo "  - Backup vault recovery points"
echo "  - CloudWatch log groups"
echo "  - Associated CloudFormation child stacks"
echo "  - Associated AutoScaling Group"
echo "  - Associated AWS Secrets"
echo "  - VPC Endpoints if the VPC was created by EDH"
echo "  - NAT Gateways if the VPC was created by EDH"
echo "  - Elastic IPs associated with the cluster"
echo "  - DynamoDB tables associated with the cluster"
echo "  - Termination/deletion protection on Aurora DB, NLB, and the main stack"
echo ""
echo "Once complete, it will delete the CloudFormation stack and S3 data."
echo ""

if ! confirm "Proceed with uninstalling cluster '${EDH_CLUSTER_NAME}'?"; then
    exit 0
fi

echo "============ Deleting Backup Vault ============"
VAULT_NAME="${EDH_CLUSTER_NAME}-BackupVault"
if VAULT_ERR=$(aws backup describe-backup-vault --region "${EDH_DEPLOYMENT_REGION}" --backup-vault-name "${VAULT_NAME}" 2>&1 > /dev/null); then
  if ! RECOVERY_POINT_ARNS=$(aws backup list-recovery-points-by-backup-vault --region "${EDH_DEPLOYMENT_REGION}" \
      --backup-vault-name "${VAULT_NAME}" \
      --query 'RecoveryPoints[*].RecoveryPointArn' --output text); then
    warn "could not list recovery points in ${VAULT_NAME}"
  elif [[ -z "${RECOVERY_POINT_ARNS}" ]]; then
    echo "No recovery points found"
  else
    for recovery_point_arn in ${RECOVERY_POINT_ARNS}; do
        echo "Deleting ${recovery_point_arn}"
        if ! aws backup delete-recovery-point --region "${EDH_DEPLOYMENT_REGION}" \
            --backup-vault-name "${VAULT_NAME}" \
            --recovery-point-arn "${recovery_point_arn}"; then
            warn "failed to delete recovery point ${recovery_point_arn}"
        fi
    done
  fi
elif [[ "${VAULT_ERR}" == *"ResourceNotFoundException"* ]]; then
    echo "${VAULT_NAME} doesn't exist. May have already been deleted."
else
    warn "could not read backup vault ${VAULT_NAME}: ${VAULT_ERR}"
fi

echo "============ Deleting CloudWatch Log Groups ============"

# Delete this cluster's CloudWatch Log Groups found under a search prefix.
#   $1 = --log-group-name-prefix to enumerate and delete.
# Both the native (/soca/<cluster>/) and vended (/aws/vendedlogs/<cluster>/)
# hierarchies are cluster-first, so a plain prefix is already cluster-scoped --
# no cross-cluster match is possible. Safe when the prefix yields no groups.
delete_cluster_log_groups() {
    local _prefix="$1"
    local _groups
    # Do NOT use --query with a JMESPath join here: single-quoted JMESPath
    # strings are RAW (no escape processing), so the separator became a literal
    # backslash-n and the whole list arrived as one oversized name, which
    # DeleteLogGroup rejects. Split on the tab that --output text already
    # emits; log group names cannot contain tabs.
    if ! _groups=$(aws logs describe-log-groups \
        --log-group-name-prefix "${_prefix}" \
        --region "${EDH_DEPLOYMENT_REGION}" \
        --query "logGroups[].logGroupName" \
        --output text); then
        warn "could not list log groups under ${_prefix}"
        return
    fi
    while read -r log_group; do
        if [[ -n "${log_group}" ]]; then
            echo "Deleting log group: ${log_group}"
            if ! aws logs delete-log-group --log-group-name "${log_group}" --region "${EDH_DEPLOYMENT_REGION}"; then
                warn "failed to delete log group ${log_group}"
            fi
        fi
    done < <(tr '\t' '\n' <<< "${_groups}")
}

# Native cluster log groups. Current EDH prefix is /edh/<cluster>/... (from
# generate_log_group); /soca/<cluster>/ is the legacy prefix, swept too so
# older clusters are covered.
delete_cluster_log_groups "/edh/${EDH_CLUSTER_NAME}/"
delete_cluster_log_groups "/soca/${EDH_CLUSTER_NAME}/"
# Vended-log delivery groups (API Gateway access logs, Step Functions, and any
# future service). These MUST live under the AWS-reserved /aws/vendedlogs/
# prefix (CloudWatch Logs auto-authorizes service delivery there), and EDH names
# them cluster-first as /aws/vendedlogs/<cluster>/<service>/<thing>, so this
# single cluster-scoped prefix cleans them all.
delete_cluster_log_groups "/aws/vendedlogs/${EDH_CLUSTER_NAME}/"
# Lambda DEFAULT log groups (/aws/lambda/<cluster>-<fn>). EDH-owned Lambdas now
# use custom /edh/<cluster>/ groups, but CDK-generated helper/provider Lambdas
# (and legacy-cluster functions) still land here under the flat <cluster>-<fn>
# naming; the trailing '-' keeps the prefix cluster-safe, so a cluster whose
# name extends this one's does not match.
delete_cluster_log_groups "/aws/lambda/${EDH_CLUSTER_NAME}-"

# Delete VPC Endpoints for GuardDuty only if the VPC was created by eDH
echo "============  Delete VPC Endpoint automatically ============ "
GUARDDUTY_SERVICE_NAME="com.amazonaws.${EDH_DEPLOYMENT_REGION}.guardduty-data"

# Fetch the VPC ID associated with the given VPC name
if ! VPC_ID=$(aws ec2 describe-vpcs --region "${EDH_DEPLOYMENT_REGION}" \
    --filters "Name=tag:Name,Values=${EDH_CLUSTER_NAME}-VPC" "Name=tag:edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
    --query "Vpcs[*].VpcId" \
    --output text); then
    VPC_ID=""
    warn "could not read VPC ${EDH_CLUSTER_NAME}-VPC; VPC endpoint and NAT Gateway cleanup skipped"
elif [[ -z "$VPC_ID" ]]; then
    echo "No VPC found with the name: ${EDH_CLUSTER_NAME}-VPC"
else
    # Fetch the VPC endpoint ID for GuardDuty
    if ! VPC_ENDPOINT_ID=$(aws ec2 describe-vpc-endpoints --region "${EDH_DEPLOYMENT_REGION}" \
        --filters "Name=service-name,Values=${GUARDDUTY_SERVICE_NAME}" "Name=vpc-id,Values=${VPC_ID}" \
        --query "VpcEndpoints[*].VpcEndpointId" \
        --output text); then
        warn "could not list VPC endpoints in ${VPC_ID}"
    elif [[ -z "$VPC_ENDPOINT_ID" ]]; then
        echo "No VPC endpoint found for service: ${GUARDDUTY_SERVICE_NAME}"
    else
        echo "Found VPC endpoint: $VPC_ENDPOINT_ID"
        if _VPCE_UNSUCCESSFUL=$(aws ec2 delete-vpc-endpoints --region "${EDH_DEPLOYMENT_REGION}" --vpc-endpoint-ids ${VPC_ENDPOINT_ID} \
            --query "length(Unsuccessful)" --output text) && [[ "${_VPCE_UNSUCCESSFUL}" == "0" ]]; then
            echo "Successfully deleted VPC endpoint: $VPC_ENDPOINT_ID"
        else
            warn "failed to delete VPC endpoint: $VPC_ENDPOINT_ID"
        fi
    fi
fi


# Delete NAT Gateways only if the VPC was created by eDH
echo "============ Delete NAT Gateways ============"
if [[ -z "$VPC_ID" ]]; then
    echo "No VPC to clean, skipping NAT Gateway deletion."
else
    if ! NAT_GATEWAY_IDS=$(aws ec2 describe-nat-gateways --region "${EDH_DEPLOYMENT_REGION}" \
        --filter "Name=vpc-id,Values=${VPC_ID}" "Name=state,Values=available" "Name=tag:edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
        --query "NatGateways[*].NatGatewayId" \
        --output text); then
        warn "could not list NAT Gateways in ${VPC_ID}"
    elif [[ -z "$NAT_GATEWAY_IDS" ]]; then
        echo "No NAT Gateways found in VPC: ${VPC_ID}"
    else
        DELETING_NAT_IDS=""
        for NAT_GW_ID in ${NAT_GATEWAY_IDS}; do
            echo "Deleting NAT Gateway: ${NAT_GW_ID}"
            if aws ec2 delete-nat-gateway --region "${EDH_DEPLOYMENT_REGION}" --nat-gateway-id "${NAT_GW_ID}" > /dev/null; then
                echo "Successfully deleted NAT Gateway: ${NAT_GW_ID}"
                DELETING_NAT_IDS="${DELETING_NAT_IDS} ${NAT_GW_ID}"
            else
                warn "failed to delete NAT Gateway: ${NAT_GW_ID}"
            fi
        done

        for NAT_GW_ID in ${DELETING_NAT_IDS}; do
            echo "Waiting for NAT Gateway ${NAT_GW_ID} to be deleted..."
            STATE=""
            for i in $(seq 1 60); do
                STATE=$(aws ec2 describe-nat-gateways --region "${EDH_DEPLOYMENT_REGION}" \
                    --nat-gateway-ids "${NAT_GW_ID}" \
                    --query "NatGateways[0].State" --output text 2>/dev/null)
                if [[ "${STATE}" == "deleted" ]]; then
                    echo "NAT Gateway ${NAT_GW_ID} deleted."
                    break
                fi
                sleep 5
            done
            if [[ "${STATE}" != "deleted" ]]; then
                warn "NAT Gateway ${NAT_GW_ID} not deleted after 5 minutes (state: ${STATE:-unknown})"
            fi
        done
    fi
fi


echo "============ Releasing Elastic IPs ============"
if ! EIP_ALLOCATIONS=$(aws ec2 describe-addresses --region "${EDH_DEPLOYMENT_REGION}" \
    --filters "Name=tag:edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
    --query "Addresses[*].[AllocationId,PublicIp,AssociationId]" \
    --output text); then
    warn "could not list Elastic IPs tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
elif [[ -z "${EIP_ALLOCATIONS}" ]]; then
    echo "No Elastic IPs found with tag edh:ClusterId=${EDH_CLUSTER_NAME}"
else
    while read -r ALLOC_ID PUBLIC_IP ASSOC_ID; do
        if [[ -n "${ASSOC_ID}" && "${ASSOC_ID}" != "None" ]]; then
            echo "Disassociating EIP ${PUBLIC_IP} (${ASSOC_ID})"
            if ! aws ec2 disassociate-address --region "${EDH_DEPLOYMENT_REGION}" --association-id "${ASSOC_ID}"; then
                warn "failed to disassociate Elastic IP: ${PUBLIC_IP}"
            fi
        fi
        echo "Releasing Elastic IP: ${PUBLIC_IP} (${ALLOC_ID})"
        if aws ec2 release-address --region "${EDH_DEPLOYMENT_REGION}" --allocation-id "${ALLOC_ID}"; then
            echo "Successfully released Elastic IP: ${PUBLIC_IP}"
        else
            warn "failed to release Elastic IP: ${PUBLIC_IP}"
        fi
    done <<< "${EIP_ALLOCATIONS}"
fi


echo "============ Deleting CloudFormation stacks associated to this cluster ============"
EDH_STACK_NAMES=""
if ! EDH_STACKS=$(aws cloudformation describe-stacks --region "${EDH_DEPLOYMENT_REGION}" \
    --query "Stacks[?contains(Tags[?Key=='edh:ClusterId'].Value, '${EDH_CLUSTER_NAME}')].StackName" \
    --output json); then
    warn "could not list CloudFormation stacks tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
elif ! EDH_STACK_NAMES=$(jq -r '.[]' <<< "${EDH_STACKS}"); then
    warn "could not parse the CloudFormation stack list"
    EDH_STACK_NAMES=""
fi

while read -r STACK_NAME; do
    [[ -z "${STACK_NAME}" ]] && continue
    echo "Processing ${STACK_NAME}"

    if [[ "${STACK_NAME}" == "CDKToolkit" ]] || [[ "${STACK_NAME}" == "${EDH_CLUSTER_NAME}" ]]; then
        echo "Skipping stack: ${STACK_NAME}"
    else
        echo "Deleting stack: ${STACK_NAME}"
        if ! aws cloudformation delete-stack --region "${EDH_DEPLOYMENT_REGION}" --stack-name "${STACK_NAME}"; then
            warn "failed to delete stack: ${STACK_NAME}"
        fi
    fi
done <<< "${EDH_STACK_NAMES}"


echo "============ Removing Termination Protection ============"

echo "Remove deletion protection for Aurora DB cluster"
AURORA_CLUSTER_IDS=$(aws rds describe-db-clusters --region "${EDH_DEPLOYMENT_REGION}" \
    --query "DBClusters[?contains(TagList[?Key=='edh:ClusterId'].Value, '${EDH_CLUSTER_NAME}')].DBClusterIdentifier" \
    --output text)
AURORA_RC=$?

if [[ ${AURORA_RC} -ne 0 ]]; then
    warn "describe-db-clusters failed (rc=${AURORA_RC}); Aurora deletion protection not verified"
elif [[ -z "${AURORA_CLUSTER_IDS}" ]]; then
    echo "No Aurora DB cluster found with tag edh:ClusterId=${EDH_CLUSTER_NAME}"
fi
for AURORA_CLUSTER_ID in ${AURORA_CLUSTER_IDS}; do
    echo "Disabling deletion protection for Aurora cluster: ${AURORA_CLUSTER_ID}"
    # A silent failure here leaves the cluster protected and orphans it when the stack is deleted.
    if aws rds modify-db-cluster --region "${EDH_DEPLOYMENT_REGION}" \
        --db-cluster-identifier "${AURORA_CLUSTER_ID}" \
        --no-deletion-protection \
        --apply-immediately > /dev/null; then
        echo "Successfully disabled deletion protection for ${AURORA_CLUSTER_ID}"
    else
        warn "failed to disable deletion protection for ${AURORA_CLUSTER_ID}"
        echo "         the stack delete will fail and leave the cluster behind"
    fi
done

echo "Remove termination protection for NLB"
NLB_NAME="${EDH_CLUSTER_NAME}-nlb"
if ! NLB_ARN=$(aws elbv2 describe-load-balancers --region "${EDH_DEPLOYMENT_REGION}" \
    --query "LoadBalancers[?LoadBalancerName=='${NLB_NAME}'].LoadBalancerArn" \
    --output text); then
    warn "could not read NLB ${NLB_NAME}; deletion protection not verified"
elif [[ -z "${NLB_ARN}" ]]; then
    echo "No NLB found with the name: ${NLB_NAME}"
else
    echo "Disabling termination protection for ${NLB_ARN}"
    if ! aws elbv2 modify-load-balancer-attributes --region "${EDH_DEPLOYMENT_REGION}" \
        --load-balancer-arn "${NLB_ARN}" \
        --attributes "Key=deletion_protection.enabled,Value=false" > /dev/null; then
        warn "failed to disable deletion protection for ${NLB_NAME}"
    fi
fi

echo "Remove termination protection for the main CloudFormation stack"
if TP_ERR=$(aws cloudformation update-termination-protection --region "${EDH_DEPLOYMENT_REGION}" \
    --stack-name "${EDH_CLUSTER_NAME}" \
    --no-enable-termination-protection 2>&1 > /dev/null); then
    echo "Termination protection disabled for ${EDH_CLUSTER_NAME}"
elif [[ "${TP_ERR}" == *"does not exist"* ]]; then
    echo "Stack ${EDH_CLUSTER_NAME} does not exist"
else
    warn "failed to disable termination protection for ${EDH_CLUSTER_NAME}: ${TP_ERR}"
fi


echo "============ Deleting Auto Scaling Groups ============"
if ! ASG_NAMES=$(aws autoscaling describe-auto-scaling-groups --region "${EDH_DEPLOYMENT_REGION}" \
    --query "AutoScalingGroups[?contains(Tags[?Key=='edh:ClusterId'].Value, '${EDH_CLUSTER_NAME}')].AutoScalingGroupName" \
    --output text); then
    warn "could not list Auto Scaling Groups tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
elif [[ -z "${ASG_NAMES}" ]]; then
    echo "No Auto Scaling Groups found with tag edh:ClusterId=${EDH_CLUSTER_NAME}"
else
    for ASG_NAME in ${ASG_NAMES}; do
        echo "Deleting Auto Scaling Group: ${ASG_NAME}"
        if aws autoscaling delete-auto-scaling-group --region "${EDH_DEPLOYMENT_REGION}" \
            --auto-scaling-group-name "${ASG_NAME}" \
            --force-delete > /dev/null; then
            echo "Successfully deleted Auto Scaling Group: ${ASG_NAME}"
        else
            warn "failed to delete Auto Scaling Group: ${ASG_NAME}"
        fi
    done
fi

echo "============ Deleting DynamoDB Tables ============"
if ! TAGGED_TABLES=$(aws resourcegroupstaggingapi get-resources --region "${EDH_DEPLOYMENT_REGION}" \
    --resource-type-filters "dynamodb:table" \
    --tag-filters "Key=edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
    --query "ResourceTagMappingList[*].ResourceARN" \
    --output text); then
    warn "could not list DynamoDB tables tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
    TAGGED_TABLES=""
fi

if ! PREFIX_TABLES=$(aws dynamodb list-tables --region "${EDH_DEPLOYMENT_REGION}" \
    --query "TableNames[?starts_with(@, '${EDH_CLUSTER_NAME}.dcv-broker.')]" \
    --output text); then
    warn "could not list DynamoDB tables named ${EDH_CLUSTER_NAME}.dcv-broker.*"
    PREFIX_TABLES=""
fi

DDB_TABLES=""
if [[ -n "${TAGGED_TABLES}" ]]; then
    for ARN in ${TAGGED_TABLES}; do
        TABLE_NAME="${ARN##*/}"
        DDB_TABLES="${DDB_TABLES} ${TABLE_NAME}"
    done
fi
if [[ -n "${PREFIX_TABLES}" ]]; then
    DDB_TABLES="${DDB_TABLES} ${PREFIX_TABLES}"
fi

DDB_TABLES=$(echo "${DDB_TABLES}" | tr ' ' '\n' | sort -u | tr '\n' ' ')

if [[ -z "$(echo "${DDB_TABLES}" | tr -d ' ')" ]]; then
    echo "No DynamoDB tables found for cluster ${EDH_CLUSTER_NAME}"
else
    for TABLE_NAME in ${DDB_TABLES}; do
        echo "Deleting DynamoDB table: ${TABLE_NAME}"
        if aws dynamodb delete-table --region "${EDH_DEPLOYMENT_REGION}" \
            --table-name "${TABLE_NAME}" > /dev/null; then
            echo "Successfully deleted DynamoDB table: ${TABLE_NAME}"
        else
            warn "failed to delete DynamoDB table: ${TABLE_NAME}"
        fi
    done
fi

echo "============ Deleting CloudFormation Stack ${EDH_CLUSTER_NAME} ============"
if confirm "This will permanently delete your EDH environment ${EDH_CLUSTER_NAME}. This action cannot be undone."; then
    # Scheduler datastore clusters live in the stack's subnet group and security group,
    # so they must be gone before the stack delete reaches those.
    if ! PBS_DS_CLUSTERS=$(aws rds describe-db-clusters --region "${EDH_DEPLOYMENT_REGION}" \
        --query "DBClusters[?contains(TagList[?Key=='edh:ClusterId'].Value, '${EDH_CLUSTER_NAME}') && length(TagList[?Key=='edh:SchedulerIdentifier']) > \`0\`].DBClusterIdentifier" \
        --output text); then
        warn "could not list scheduler datastore clusters for ${EDH_CLUSTER_NAME}"
        PBS_DS_CLUSTERS=""
    fi
    PBS_DS_BLOCKED=""
    if [[ -n "${PBS_DS_CLUSTERS}" ]]; then
        PBS_DS_INSTANCES=""
        for PBS_DS_CLUSTER in ${PBS_DS_CLUSTERS}; do
            echo "Deleting scheduler datastore cluster: ${PBS_DS_CLUSTER}"
            aws rds modify-db-cluster --region "${EDH_DEPLOYMENT_REGION}" \
                --db-cluster-identifier "${PBS_DS_CLUSTER}" \
                --no-deletion-protection --apply-immediately > /dev/null \
                || warn "failed to clear deletion protection on ${PBS_DS_CLUSTER}"
            for PBS_DS_INSTANCE in $(aws rds describe-db-clusters --region "${EDH_DEPLOYMENT_REGION}" \
                --db-cluster-identifier "${PBS_DS_CLUSTER}" \
                --query "DBClusters[0].DBClusterMembers[].DBInstanceIdentifier" --output text); do
                if aws rds delete-db-instance --region "${EDH_DEPLOYMENT_REGION}" \
                    --db-instance-identifier "${PBS_DS_INSTANCE}" > /dev/null; then
                    PBS_DS_INSTANCES="${PBS_DS_INSTANCES} ${PBS_DS_INSTANCE}"
                else
                    warn "failed to delete instance ${PBS_DS_INSTANCE}"
                fi
            done
        done
        wait_rds_gone instance ${PBS_DS_INSTANCES}

        PBS_DS_DELETING=""
        for PBS_DS_CLUSTER in ${PBS_DS_CLUSTERS}; do
            PBS_DS_SNAPSHOT="${PBS_DS_CLUSTER:0:30}"
            PBS_DS_SNAPSHOT="${PBS_DS_SNAPSHOT%-}-$(printf '%s' "${PBS_DS_CLUSTER}" | cksum | cut -d' ' -f1)-final-$(date +%Y%m%d%H%M%S)"
            if aws rds delete-db-cluster --region "${EDH_DEPLOYMENT_REGION}" \
                --db-cluster-identifier "${PBS_DS_CLUSTER}" \
                --final-db-snapshot-identifier "${PBS_DS_SNAPSHOT}" > /dev/null; then
                echo "Final snapshot: ${PBS_DS_SNAPSHOT}"
                PBS_DS_DELETING="${PBS_DS_DELETING} ${PBS_DS_CLUSTER}"
            else
                warn "failed to delete ${PBS_DS_CLUSTER}"
                PBS_DS_BLOCKED=true
            fi
        done
        wait_rds_gone cluster ${PBS_DS_DELETING} || PBS_DS_BLOCKED=true
    fi
    if [[ -n "${PBS_DS_BLOCKED}" ]]; then
        warn "scheduler datastore clusters remain; stack ${EDH_CLUSTER_NAME} not deleted. Re-run once they are gone"
    elif ! aws cloudformation delete-stack --region "${EDH_DEPLOYMENT_REGION}" --stack-name "${EDH_CLUSTER_NAME}"; then
        warn "failed to delete stack: ${EDH_CLUSTER_NAME}"
    fi
fi

echo "============ Deleting S3 Data ============"
if confirm "This will permanently delete all data at s3://${EDH_BUCKET_NAME}/${EDH_CLUSTER_NAME}/. This action cannot be undone."; then
    echo "Deleting s3://${EDH_BUCKET_NAME}/${EDH_CLUSTER_NAME}/"
    if ! aws s3 rm "s3://${EDH_BUCKET_NAME}/${EDH_CLUSTER_NAME}/" --recursive --region "${EDH_DEPLOYMENT_REGION}"; then
        warn "failed to delete s3://${EDH_BUCKET_NAME}/${EDH_CLUSTER_NAME}/"
    fi
fi

echo "============ Deleting Secrets ============"
# Secrets are deleted LAST on purpose. The Aurora cluster carries a managed-secret
# reference, so deleting the secret first makes the cluster's own delete fail with
# ResourceNotFoundException and strands the cluster outside CloudFormation.
stack_status() {
    local _out
    if _out=$(aws cloudformation describe-stacks --region "${EDH_DEPLOYMENT_REGION}" \
        --stack-name "${EDH_CLUSTER_NAME}" \
        --query "Stacks[0].StackStatus" --output text 2>&1); then
        echo "${_out}"
    elif [[ "${_out}" != *"does not exist"* ]]; then
        echo "UNREADABLE"
    fi
}

STACK_STATUS=$(stack_status)

if [[ "${STACK_STATUS}" == "DELETE_IN_PROGRESS" ]]; then
    echo "Waiting for ${EDH_CLUSTER_NAME} to finish deleting, this can take several minutes"
    aws cloudformation wait stack-delete-complete --region "${EDH_DEPLOYMENT_REGION}" \
        --stack-name "${EDH_CLUSTER_NAME}" 2> /dev/null
    STACK_STATUS=$(stack_status)
fi

if [[ -n "${STACK_STATUS}" ]]; then
    warn "stack ${EDH_CLUSTER_NAME} is ${STACK_STATUS} and was not deleted"
    echo "         leaving secrets in place, removing them now would strand the Aurora cluster"
    echo "         on the next delete attempt"
    aws cloudformation describe-stack-events --region "${EDH_DEPLOYMENT_REGION}" \
        --stack-name "${EDH_CLUSTER_NAME}" \
        --query "StackEvents[?ResourceStatus=='DELETE_FAILED'].[LogicalResourceId,ResourceStatusReason]" \
        --output text 2> /dev/null | head -5
else
    if ! SECRET_ARNS=$(aws secretsmanager list-secrets --region "${EDH_DEPLOYMENT_REGION}" \
        --filters "Key=tag-key,Values=edh:ClusterId" "Key=tag-value,Values=${EDH_CLUSTER_NAME}" \
        --query "SecretList[?Tags[?Key=='edh:ClusterId' && Value=='${EDH_CLUSTER_NAME}']].ARN" \
        --output text); then
        warn "could not list secrets tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
    elif [[ -z "${SECRET_ARNS}" ]]; then
        echo "No secrets found with tag edh:ClusterId=${EDH_CLUSTER_NAME}"
    else
        for SECRET_ARN in ${SECRET_ARNS}; do
            echo "Deleting secret: ${SECRET_ARN}"
            if aws secretsmanager delete-secret --region "${EDH_DEPLOYMENT_REGION}" \
                --secret-id "${SECRET_ARN}" \
                --force-delete-without-recovery > /dev/null; then
                echo "Successfully deleted secret: ${SECRET_ARN}"
            else
                warn "failed to delete secret: ${SECRET_ARN}"
            fi
        done
    fi
fi

echo "============ Deleting SSM Parameters ============"
# CloudFormation does not own these, so the stack delete leaves them behind.
if ! PARAM_NAMES=$(aws ssm get-parameters-by-path --region "${EDH_DEPLOYMENT_REGION}" \
    --path "/edh/${EDH_CLUSTER_NAME}/" --recursive \
    --query "Parameters[].Name" --output text); then
    warn "could not list parameters under /edh/${EDH_CLUSTER_NAME}/"
    PARAM_NAMES=""
fi

if [[ -z "${PARAM_NAMES}" ]]; then
    echo "No parameters remain under /edh/${EDH_CLUSTER_NAME}/"
else
    # delete-parameters accepts at most 10 names per call.
    echo "${PARAM_NAMES}" | tr '\t' '\n' | sed '/^$/d' | xargs -n 10 | while read -r _batch; do
        if ! aws ssm delete-parameters --region "${EDH_DEPLOYMENT_REGION}" \
            --names ${_batch} > /dev/null; then
            warn "failed to delete parameters: ${_batch}"
        fi
    done
    echo "Deleted parameters under /edh/${EDH_CLUSTER_NAME}/"
fi

echo "============ Deleting ElastiCache Users ============"
# The user group holds the admin user as its default user, so the user cannot be
# deleted while the group exists. Delete the group first.
for _cache_type in usergroup user; do
    if ! CACHE_ARNS=$(aws resourcegroupstaggingapi get-resources --region "${EDH_DEPLOYMENT_REGION}" \
        --resource-type-filters "elasticache:${_cache_type}" \
        --tag-filters "Key=edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
        --query "ResourceTagMappingList[*].ResourceARN" --output text); then
        warn "could not list ElastiCache ${_cache_type}s tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
        continue
    fi

    if [[ -z "${CACHE_ARNS}" ]]; then
        echo "No ElastiCache ${_cache_type}s remain for ${EDH_CLUSTER_NAME}"
        continue
    fi

    for CACHE_ARN in ${CACHE_ARNS}; do
        _cache_id="${CACHE_ARN##*:}"
        if [[ "${_cache_type}" == "usergroup" ]]; then
            if aws elasticache delete-user-group --region "${EDH_DEPLOYMENT_REGION}" \
                --user-group-id "${_cache_id}" > /dev/null; then
                echo "Deleted ElastiCache user group: ${_cache_id}"
            else
                warn "failed to delete ElastiCache user group: ${_cache_id}"
            fi
        else
            if aws elasticache delete-user --region "${EDH_DEPLOYMENT_REGION}" \
                --user-id "${_cache_id}" > /dev/null; then
                echo "Deleted ElastiCache user: ${_cache_id}"
            else
                warn "failed to delete ElastiCache user: ${_cache_id}"
            fi
        fi
    done
done

echo "============ Verifying teardown ============"
# The tagging API keeps listing deleted resources for a while, so each ARN is
# checked against its own service: live, gone, or kept on deletion by design.
function aws_lookup() {
    local _out
    if _out=$("$@" 2>&1); then
        [[ "${_out}" == "None" ]] && echo "NOTFOUND" || echo "${_out}"
    elif [[ "${_out}" == *"NotFound"* || "${_out}" == *"does not exist"* || "${_out}" == *"(404)"* ]]; then
        echo "NOTFOUND"
    else
        echo "ERROR"
    fi
}

function classify_arn() {
    local _arn="$1"
    local _id="${_arn##*/}"
    local _r=(--region "${EDH_DEPLOYMENT_REGION}" --output text)
    local _state
    case "${_arn}" in
        arn:*:ec2:*:instance/*)
            _state=$(aws_lookup aws ec2 describe-instances "${_r[@]}" --instance-ids "${_id}" \
                --query "Reservations[0].Instances[0].State.Name")
            [[ "${_state}" =~ ^(NOTFOUND|terminated|shutting-down)$ ]] && echo gone || echo live ;;
        arn:*:ec2:*:volume/*)
            _state=$(aws_lookup aws ec2 describe-volumes "${_r[@]}" --volume-ids "${_id}" --query "Volumes[0].State")
            [[ "${_state}" =~ ^(NOTFOUND|deleting|deleted)$ ]] && echo gone || echo live ;;
        arn:*:ec2:*:network-interface/*)
            _state=$(aws_lookup aws ec2 describe-network-interfaces "${_r[@]}" --network-interface-ids "${_id}" \
                --query "NetworkInterfaces[0].Status")
            [[ "${_state}" == "NOTFOUND" ]] && echo gone || echo live ;;
        arn:*:ec2:*:prefix-list/*)
            _state=$(aws_lookup aws ec2 describe-managed-prefix-lists "${_r[@]}" --prefix-list-ids "${_id}" \
                --query "PrefixLists[0].State")
            [[ "${_state}" =~ ^(NOTFOUND|delete-in-progress|delete-complete)$ ]] && echo gone || echo live ;;
        arn:*:ec2:*:capacity-reservation/*)
            _state=$(aws_lookup aws ec2 describe-capacity-reservations "${_r[@]}" --capacity-reservation-ids "${_id}" \
                --query "CapacityReservations[0].State")
            [[ "${_state}" =~ ^(NOTFOUND|cancelled|expired|failed)$ ]] && echo gone || echo live ;;
        arn:*:ec2:*:fleet/*)
            _state=$(aws_lookup aws ec2 describe-fleets "${_r[@]}" --fleet-ids "${_id}" --query "Fleets[0].FleetState")
            [[ "${_state}" =~ ^(NOTFOUND|deleted.*)$ ]] && echo gone || echo live ;;
        arn:*:kms:*:key/*)
            _state=$(aws_lookup aws kms describe-key "${_r[@]}" --key-id "${_id}" --query "KeyMetadata.KeyState")
            [[ "${_state}" =~ ^(NOTFOUND|PendingDeletion|PendingReplicaDeletion)$ ]] && echo gone || echo live ;;
        arn:*:s3:::*)
            _state=$(aws_lookup aws s3api head-bucket --region "${EDH_DEPLOYMENT_REGION}" --bucket "${_arn##*:}")
            [[ "${_state}" == "NOTFOUND" ]] && echo gone || echo kept ;;
        arn:*:rds:*:cluster-snapshot:*|arn:*:rds:*:snapshot:*)
            echo kept ;;
        arn:*:acm:*)
            echo kept ;;
        arn:*:batch:*:job-definition/*)
            _state=$(aws_lookup aws batch describe-job-definitions "${_r[@]}" --job-definitions "${_id}" \
                --query "jobDefinitions[0].status")
            [[ "${_state}" =~ ^(NOTFOUND|INACTIVE)$ ]] && echo gone || echo kept ;;
        *)
            echo live ;;
    esac
}

LEFTOVER_CHECKS=10
LEFTOVER_LIVE=""
LEFTOVER_KEPT=""
for _check in $(seq 1 "${LEFTOVER_CHECKS}"); do
    LEFTOVER_ARNS=$(aws resourcegroupstaggingapi get-resources --region "${EDH_DEPLOYMENT_REGION}" \
        --tag-filters "Key=edh:ClusterId,Values=${EDH_CLUSTER_NAME}" \
        --query "ResourceTagMappingList[*].ResourceARN" \
        --output text)
    LEFTOVER_RC=$?
    [[ ${LEFTOVER_RC} -ne 0 ]] && break
    LEFTOVER_LIVE=""
    LEFTOVER_KEPT=""
    for LEFTOVER_ARN in ${LEFTOVER_ARNS}; do
        case "$(classify_arn "${LEFTOVER_ARN}")" in
            live) LEFTOVER_LIVE="${LEFTOVER_LIVE} ${LEFTOVER_ARN}" ;;
            kept) LEFTOVER_KEPT="${LEFTOVER_KEPT} ${LEFTOVER_ARN}" ;;
        esac
    done
    if [[ -z "${LEFTOVER_LIVE}" || -n "${STACK_STATUS}" || ${_check} -eq ${LEFTOVER_CHECKS} ]]; then
        break
    fi
    echo "$(wc -w <<< "${LEFTOVER_LIVE}" | tr -d ' ') resource(s) tagged edh:ClusterId=${EDH_CLUSTER_NAME} still live, rechecking in 30s (${_check}/${LEFTOVER_CHECKS})"
    sleep 30
done

if [[ ${LEFTOVER_RC} -ne 0 ]]; then
    warn "could not list resources tagged edh:ClusterId=${EDH_CLUSTER_NAME}; teardown not verified."
else
    if [[ -n "${LEFTOVER_KEPT}" ]]; then
        echo "Kept on deletion by design (remove by hand if not needed):"
        for LEFTOVER_ARN in ${LEFTOVER_KEPT}; do
            echo "  ${LEFTOVER_ARN}"
        done
    fi
    if [[ -z "${LEFTOVER_LIVE}" ]]; then
        echo "No live resources remain tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
    else
        warn "the following resources are still live and tagged edh:ClusterId=${EDH_CLUSTER_NAME}"
        for LEFTOVER_ARN in ${LEFTOVER_LIVE}; do
            echo "  ${LEFTOVER_ARN}"
        done
        echo "Teardown is incomplete. Review the resources above before considering this cluster removed."
    fi
fi

if [[ ${WARNINGS} -gt 0 ]]; then
    echo "Uninstall finished with ${WARNINGS} warning(s)."
    exit 1
fi
