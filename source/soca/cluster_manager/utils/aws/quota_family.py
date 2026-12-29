# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Instance family reduction for EC2 On-Demand Service Quota matching.

Deliberately dependency-free (stdlib `re` only) so it can be unit tested without
boto3 clients or AWS credentials.
"""

from __future__ import annotations

import re

# Families whose reduced token is multi-letter but which belong to a single-letter
# Standard quota designator, so equality against the quota's family list still holds.
# Im4gn and Is4gen are "I" family members covered by the Standard quota.
STANDARD_FAMILY_TOKEN_ALIASES = {"im": "i", "is": "i"}

# Gr6 and Gr6f are G6 variants with more memory per vCPU, listed by AWS among the
# G families. Mapped to the "g" designator of the "G and VT" quota. Not measured
# against a live usage metric.
G_FAMILY_TOKEN_ALIASES = {"gr": "g"}

_FAMILY_TOKEN_ALIASES = {**STANDARD_FAMILY_TOKEN_ALIASES, **G_FAMILY_TOKEN_ALIASES}

# The leading letters of the family name. Anchored at the start so a digit after a
# hyphen (p6-b200, p6e-gb200) cannot extend the token.
_FAMILY_LETTERS = re.compile(r"[a-z]+")

# The sentinel this codebase uses for the High Memory family, because the quota is
# named "high memory" rather than after a family letter. See
# ec2_helper._families_in_quota(), which yields exactly this token for that row.
HIGH_MEMORY_FAMILY_TOKEN = "u-"

# High Memory family names: a "u" designator, an optional generation and suffix,
# then the memory size. Covers u-6tb1, u7i-12tb, u7in-32tb and u7inh-32tb. Matched
# on the family name rather than the reduced token, which is "u" for all of them.
_HIGH_MEMORY_FAMILY = re.compile(r"^u[a-z0-9]*-\d+tb")


def reduce_instance_family_token(instance_type: str) -> str:
    """
    Reduce an instance type to the family token used inside the EC2 On-Demand quota
    names: the leading letters of the family. hpc8a.96xlarge gives "hpc",
    h1.16xlarge gives "h", c7i.48xlarge gives "c", p6-b200.48xlarge gives "p".

    Compare this token for EQUALITY against a quota's family list, never with
    startswith(). The Standard quota advertises single-letter designators
    (A, C, D, H, I, M, R, T, Z) and hpc*, inf*, trn* and mac* each begin with one
    of those letters while belonging to their own separate quota. A prefix match
    therefore charges HPC, Inf and Trn vCPUs against the Standard limit, which
    rejects Standard-family jobs for a limit they are not consuming.

    This is the RAW token. To compare against a quota's Families list use
    quota_match_token() instead, which also collapses the High Memory family.
    """
    _family = instance_type.split(".")[0].lower()
    _match = _FAMILY_LETTERS.match(_family)
    _token = _match.group(0) if _match else _family
    return _FAMILY_TOKEN_ALIASES.get(_token, _token)


def quota_match_token(instance_type: str) -> str:
    """
    The token to compare against a quota's Families list.

    This is the ONLY function that should be used for that comparison. The raw
    reduction is not enough on its own: a High Memory quota row carries the single
    family token "u-", while the raw reduction of u-6tb1.metal and of
    u7i-12tb.224xlarge is "u", so an equality test against the raw token never
    matches. The High Memory test is on the family name, because the reduction
    drops the generation and the hyphen.

    find_quota_for_instance() and both usage loops in _vcpus_in_use() must use this
    same function, or the lookup and the usage count disagree about which family an
    instance belongs to.
    """
    _family = instance_type.split(".")[0].lower()
    if _HIGH_MEMORY_FAMILY.match(_family):
        return HIGH_MEMORY_FAMILY_TOKEN
    return reduce_instance_family_token(instance_type)
