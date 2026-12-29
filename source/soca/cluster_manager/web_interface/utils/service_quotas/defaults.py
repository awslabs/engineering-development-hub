# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# Shipped-default curated quota list + usage thresholds for the Service Quota
# admin page. Overridable per-cluster at runtime via SSM overlay (see service.py).
#
# Each entry:
#   service_code : AWS Service Quotas ServiceCode (e.g. "ec2")
#   quota_code   : AWS Service Quotas QuotaCode (e.g. "L-1216C47A")
#   label        : friendly name shown in the UI
#   region       : None = cluster region; set explicitly (e.g. "us-east-1") for
#                  global-service quotas that only live in us-east-1
#
# QuotaCodes below are the well-known AWS values. Verify each against
# ListServiceQuotas during Phase 1 bring-up; an unresolved code degrades to a
# single skipped row, never a page failure.

DEFAULT_CURATED_QUOTAS = [
    # EC2 On-Demand vCPUs (cluster region)
    {
        "service_code": "ec2",
        "quota_code": "L-1216C47A",
        "label": "Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-F7808C92",
        "label": "Running On-Demand HPC instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-43DA4232",
        "label": "Running On-Demand High Memory instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-DB2E81BA",
        "label": "Running On-Demand G and VT instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-417A185B",
        "label": "Running On-Demand P instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-1945791B",
        "label": "Running On-Demand Inf instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-2C3B7624",
        "label": "Running On-Demand Trn instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-6E869C2A",
        "label": "Running On-Demand DL instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-74FC7D96",
        "label": "Running On-Demand F instances",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-7295265B",
        "label": "Running On-Demand X instances",
        "region": None,
    },
    # EC2 Spot vCPUs (cluster region). HPC and High Memory have no Spot quota.
    {
        "service_code": "ec2",
        "quota_code": "L-34B43A08",
        "label": "All Standard (A, C, D, H, I, M, R, T, Z) Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-3819A6DF",
        "label": "All G and VT Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-7212CCBC",
        "label": "All P Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-B5D1601B",
        "label": "All Inf Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-6B0D517C",
        "label": "All Trn Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-85EED4F7",
        "label": "All DL Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-88CF9481",
        "label": "All F Spot Instance Requests",
        "region": None,
    },
    {
        "service_code": "ec2",
        "quota_code": "L-E3A00192",
        "label": "All X Spot Instance Requests",
        "region": None,
    },
    # EC2 networking (cluster region)
    {
        "service_code": "ec2",
        "quota_code": "L-0263D0A3",
        "label": "EC2-VPC Elastic IPs",
        "region": None,
    },
    # VPC networking (cluster region)
    {
        "service_code": "vpc",
        "quota_code": "L-F678F1CE",
        "label": "VPCs per Region",
        "region": None,
    },
    {
        "service_code": "vpc",
        "quota_code": "L-DF5E4CA3",
        "label": "Network interfaces per Region",
        "region": None,
    },
    # EBS storage (cluster region)
    {
        "service_code": "ebs",
        "quota_code": "L-D18FCD1D",
        "label": "Storage for gp3 volumes (TiB)",
        "region": None,
    },
    # Elastic Load Balancing (cluster region)
    {
        "service_code": "elasticloadbalancing",
        "quota_code": "L-53DA6B97",
        "label": "Application Load Balancers per Region",
        "region": None,
    },
    # Global-service quota example (us-east-1)
    {
        "service_code": "route53",
        "quota_code": "L-4EA4796A",
        "label": "Hosted zones",
        "region": "us-east-1",
    },
]

# Usage coloring thresholds (percent of applied limit). Fixed defaults in v1,
# tunable later via the SSM overlay /configuration/ServiceQuotas/thresholds.
DEFAULT_THRESHOLDS = {"amber": 80, "red": 90}
