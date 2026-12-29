# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Resolve the EC2 tenancy a launch should use.

Before this helper existed, `launch_tenancy` on a software stack was
write-only: the admin APIs validated and stored it, the edit page read it back
for display, and no launch path ever consulted it. Tenancy came only from the
launch form, whose markup hard-selected "default". So an admin could pin a
stack to dedicated tenancy and every desktop launched from it still landed on
shared hardware, with nothing logged and nothing shown.

THE SOFTWARE STACK IS AUTHORITATIVE. `launch_tenancy` is an administrator
control, not a user preference, so a per-launch value cannot weaken it. That
matters because tenancy is how an operator enforces Microsoft's licensing terms
for a Windows client OS: those are licensed per user through a VDA E3/E5
subscription and require dedicated infrastructure, so a shared-tenancy launch
is a compliance breach rather than a cheaper choice. A control a user can click
past is not a control.

Resolution order:

1. The software stack's `launch_tenancy`, whenever it is set and valid. A
   request that disagrees is ignored and logged.
2. Otherwise a per-launch value, for a legacy stack row that has none.
3. Otherwise `dedicated` for a Windows client base OS and `default` for
   everything else.

Nothing refuses a shared-tenancy Windows client stack, here or in the admin
APIs. Those warn and store what the administrator asked for: whether a given
customer's agreement actually requires dedicated infrastructure is a fact
about their license, not about this AMI or this cluster, so EDH says what the
usual VDA terms are and leaves the decision with the operator. Step 3 above is
a default for the case where nobody has expressed a preference, not an
override of one.
"""

import logging
from typing import Optional

from utils.datamodels.constants import WINDOWS_CLIENT_BASE_OS

logger = logging.getLogger("soca_logger")

# CreateCapacityReservation accepts only "default" and "dedicated"; "host" is a
# valid EC2 launch tenancy but not a reservation tenancy. Callers that probe for
# capacity must handle "host" separately rather than feeding it to that API.
VALID_LAUNCH_TENANCIES = ("default", "dedicated", "host")

# The subset a launch can actually build a CloudFormation template for.
#
# "host" is a valid EC2 tenancy and the software stack form offers it, but
# dcv_cloudformation_builder reads launch_parameters["host_id"] for it and NO
# launch path supplies that key, so a host-pinned stack died on a bare
# KeyError surfaced as "Unable to generate CloudFormation for DCV because of
# 'host_id'". Until a Launch Host ID is threaded through, both launch paths
# refuse host by name instead.
LAUNCHABLE_TENANCIES = frozenset({"default", "dedicated"})


def tenancy_can_launch(tenancy) -> bool:
    """Whether a launch can build a template for this tenancy."""
    return (tenancy or "default").strip().lower() in LAUNCHABLE_TENANCIES


def is_windows_client_base_os(base_os) -> bool:
    """Whether this base OS is licensed per user and so needs dedicated tenancy.

    Normalized, because the value arrives from a form field, a database column
    and an AMI description, and WINDOWS_CLIENT_BASE_OS holds lower-case values.
    A raw comparison fails OPEN -- "Windows11" would read as a server OS and
    take the shared-tenancy default -- and failing open is the wrong direction
    for a licensing gate.
    """
    return (base_os or "").strip().lower() in WINDOWS_CLIENT_BASE_OS


def resolve_launch_tenancy(
    requested_tenancy: Optional[str],
    software_stack_tenancy: Optional[str],
    base_os: Optional[str],
) -> str:
    """Return the tenancy to launch with, logging why it was chosen."""
    _is_client_os = is_windows_client_base_os(base_os=base_os)
    _implicit_default = "dedicated" if _is_client_os else "default"

    _requested = (requested_tenancy or "").strip().lower()
    _stack = (software_stack_tenancy or "").strip().lower()

    # 1. The admin's pin wins.
    if _stack in VALID_LAUNCH_TENANCIES:
        if _requested and _requested != _stack:
            logger.warning(
                f"resolve_launch_tenancy: ignoring per-launch tenancy {_requested!r}; "
                f"the software stack pins {_stack!r} and that is an administrator "
                "setting a user cannot override"
            )
        else:
            logger.info(
                f"resolve_launch_tenancy: using the software stack tenancy {_stack!r}"
            )
        return _stack

    if _stack:
        logger.warning(
            f"resolve_launch_tenancy: software stack tenancy {software_stack_tenancy!r} "
            f"is not one of {VALID_LAUNCH_TENANCIES}, ignoring it"
        )

    # 2. No usable stack value (legacy row): fall back to the request.
    if _requested in VALID_LAUNCH_TENANCIES:
        if _is_client_os and _requested == "default":
            logger.warning(
                f"resolve_launch_tenancy: base_os {base_os!r} is a Windows client OS "
                "and the software stack sets no tenancy, so a shared-tenancy request "
                "was taken. Windows client BYOL requires dedicated infrastructure "
                "under Microsoft's licensing terms; set launch_tenancy on the "
                "software stack to enforce it."
            )
        else:
            logger.info(
                f"resolve_launch_tenancy: software stack sets no tenancy, using the "
                f"requested {_requested!r}"
            )
        return _requested

    if _requested:
        logger.warning(
            f"resolve_launch_tenancy: ignoring invalid requested tenancy "
            f"{requested_tenancy!r}"
        )

    # 3. Nothing set anywhere.
    if _is_client_os:
        logger.info(
            f"resolve_launch_tenancy: no tenancy on the software stack or the request; "
            f"base_os {base_os!r} is a Windows client OS, defaulting to 'dedicated' "
            "for licensing compliance"
        )
    else:
        logger.info(
            "resolve_launch_tenancy: no tenancy on the software stack or the request, "
            f"using {_implicit_default!r}"
        )
    return _implicit_default
