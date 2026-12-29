# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0  

import re
from enum import Enum

# A well-formed EC2 instance type: a family (letters and digits, with an
# optional -suffix such as m8i-flex) then a size, which may ALSO carry a
# -suffix -- c7i.metal-24xl and r7iz.metal-32xl are real shapes. Matched
# against an already-lowercased value, which is what the rest of EDH stores.
#
# It lives in this module, which imports nothing but the standard library,
# because three places need it: the capacity-group save-time validator and
# both control-plane event checks in api/v1/dcv/session_event.py. Each used
# to carry its own copy. The size suffix was added to one of them, and the
# other two then rejected exactly the shapes that change set out to accept --
# so a walk could save a c7i.metal-24xl ladder and then have its own placed
# event refused as malformed.
INSTANCE_TYPE_RE = re.compile(
    r"^[a-z][a-z0-9]*(-[a-z0-9]+)*\.[a-z0-9]+(-[a-z0-9]+)*$"
)


class SocaLinuxBaseOS(str, Enum):
    AMAZON_LINUX_2 = "amazonlinux2"
    AMAZON_LINUX_2023 = "amazonlinux2023"
    AMAZON_LINUX_2027 = "amazonlinux2027"
    RHEL_8 = "rhel8"
    RHEL_9 = "rhel9"
    RHEL_10 = "rhel10"
    ROCKY_8 = "rocky8"
    ROCKY_9 = "rocky9"
    ROCKY_10 = "rocky10"
    UBUNTU_22_04 = "ubuntu2204"
    UBUNTU_24_04 = "ubuntu2404"
    UBUNTU_26_04 = "ubuntu2604"

    # Note: Legacy BaseOS
    # RHEL_7 = "rhel7"
    # CENTOS_7 = "centos7"


# The token every caller writes, and the key SSM and the AMI map use. Spell it
# out for click.Choice: 8.1 matched an enum choice on its value and 8.2 changed
# that to the member name, so the accepted word moved with the click pin.
LINUX_BASE_OS_VALUES = tuple(_o.value for _o in SocaLinuxBaseOS)


class SocaWindowsBaseOS(str, Enum):
    WINDOWS_SERVER_2019 = "windows2019"
    WINDOWS_SERVER_2022 = "windows2022"
    WINDOWS_SERVER_2025 = "windows2025"
    # Pre-GA. No license-included AMI, so a software stack needs an admin-supplied image.
    WINDOWS_SERVER_2028 = "windows2028"
    # Windows client OS. There is no license-included Windows client on EC2, so
    # a software stack on this base OS is always an admin-supplied BYOL AMI and
    # must run on dedicated tenancy to satisfy Microsoft's licensing terms.
    WINDOWS_11 = "windows11"


# WINDOWS_CLIENT_BASE_OS: Microsoft licenses the Windows client OS per USER via
# a VDA E3/E5 subscription and requires dedicated infrastructure, so tenancy on
# these is a licensing constraint rather than a cost or isolation preference.
# Windows Server is licensed per physical core and has its own, different rule
# (Dedicated Hosts), which is why the two are not one set.
WINDOWS_CLIENT_BASE_OS = frozenset(
    {
        SocaWindowsBaseOS.WINDOWS_11.value,
    }
)


# WAYLAND_BASE_OS: these run Wayland rather than X11, and Amazon DCV serves
# VIRTUAL sessions only on Wayland, so a console session is refused instead of
# resolved. It lives in this stdlib-only module because the VDI launch API and
# the pool render helper both need it, and the helper cannot import config.
# https://docs.aws.amazon.com/dcv/latest/adminguide/setting-up-installing-linux-wayland.html
WAYLAND_BASE_OS = frozenset(
    {
        SocaLinuxBaseOS.AMAZON_LINUX_2027.value,
        SocaLinuxBaseOS.RHEL_10.value,
        SocaLinuxBaseOS.ROCKY_10.value,
        SocaLinuxBaseOS.UBUNTU_26_04.value,
    }
)


# Base OS metadata for EC2 instance hibernation. This is OS metadata only --
# the policy that decides when hibernation is turned on for a launch lives in
# helpers/vdi_hibernation.py.
#
# HIBERNATION_CAPABLE_BASE_OS: AWS publishes hibernation support per AMI
# family, and an AMI outside that list cannot hibernate whatever the instance
# type's HibernationSupported says. A base OS absent here is absent from AWS's
# list (rocky8, rocky9, rhel10, rocky10, ubuntu2404, ubuntu2604, windows2025,
# windows2028, windows11, amazonlinux2027), not overlooked.
HIBERNATION_CAPABLE_BASE_OS = frozenset(
    {
        SocaLinuxBaseOS.AMAZON_LINUX_2.value,
        SocaLinuxBaseOS.AMAZON_LINUX_2023.value,
        SocaLinuxBaseOS.RHEL_8.value,
        SocaLinuxBaseOS.RHEL_9.value,
        SocaLinuxBaseOS.UBUNTU_22_04.value,
        SocaWindowsBaseOS.WINDOWS_SERVER_2019.value,
        SocaWindowsBaseOS.WINDOWS_SERVER_2022.value,
    }
)

# HIBERNATION_GUEST_CONFIG_BASE_OS: capable per AWS, but only after in-guest
# configuration EDH does not perform. EC2 accepts HibernationOptions at launch
# for these and allocates the RAM-sized space on the root volume, then falls
# back to an ordinary shutdown when the guest cannot suspend-to-disk -- so an
# unconfigured guest pays the EBS cost and still loses the session. Excluded
# from automatic enablement for that reason; an admin can opt one back in
# through /configuration/FeatureFlags/VirtualDesktops/AutoEnableHibernationBaseOS
# once the guest is configured. Every member must also be in
# HIBERNATION_CAPABLE_BASE_OS.
#
# ubuntu2204: EDH does not install ec2-hibinit-agent on it -- os/ubuntu2204.sh.j2
# carries no hibinit package, unlike rhel8/rhel9/rocky8/rocky9 -- so nothing
# sizes a swapfile to hold RAM or sets up a resume device. (AWS also recommends
# disabling KASLR, which the bootstrap does not do, but the missing agent is
# what decides it.) RHEL is NOT a member -- the bootstrap installs and
# enables ec2-hibinit-agent and sizes its swap target to RAM (see
# templates/linux/system_packages/configure_hibernation.sh.j2), which is the
# configuration AWS asks for.
HIBERNATION_GUEST_CONFIG_BASE_OS = frozenset(
    {
        SocaLinuxBaseOS.UBUNTU_22_04.value,
    }
)

# HIBERNATION_NITRO_ONLY_BASE_OS: AWS supports hibernation on these only on
# Nitro-based instances. HibernationSupported is a property of the instance
# TYPE and is true for pre-Nitro families too (T2, M4, C4, R4 among others),
# so without this gate a RHEL desktop on a Xen instance passes every other
# check and then performs an ordinary shutdown instead of hibernating.
HIBERNATION_NITRO_ONLY_BASE_OS = frozenset(
    {
        SocaLinuxBaseOS.RHEL_8.value,
        SocaLinuxBaseOS.RHEL_9.value,
    }
)

# describe_instance_types reports this for Nitro instance types.
EC2_NITRO_HYPERVISOR = "nitro"

# As reported in SupportedArchitectures (and as normalized by the instance
# typeahead, which folds the "aarch64" display spelling onto this one).
EC2_ARM64_ARCH = "arm64"

# HIBERNATION_NO_ARM64_BASE_OS: base OSes for which AWS publishes no
# hibernation-capable arm64 image. The published hibernation AMI list names
# RHEL only under its Intel/AMD heading; the Graviton heading covers Amazon
# Linux and Ubuntu 20.04/22.04 only.
#
# This is a SEPARATE gate from HIBERNATION_NITRO_ONLY_BASE_OS above, and not
# redundant with it: HibernationSupported is a property of the instance TYPE
# and is true for Graviton families, and Graviton IS Nitro -- so a RHEL
# desktop on an arm64 type clears the type check AND the Nitro check, then
# performs an ordinary shutdown instead of hibernating.
#
# Scoped to RHEL deliberately. Rocky is a RHEL rebuild and Ubuntu 24.04 is
# newer than anything on the published list, so neither is named for arm64
# OR x86_64; absent a statement from AWS this gate does not guess at them.
HIBERNATION_NO_ARM64_BASE_OS = frozenset(
    {
        SocaLinuxBaseOS.RHEL_8.value,
        SocaLinuxBaseOS.RHEL_9.value,
    }
)

# The state transition reason EC2 reports for a stop that REQUESTED
# hibernation. It is a better signal than a session's hibernation intent
# (support_hibernation), which only says the desktop was launched able to
# hibernate -- but it does NOT prove a RAM image exists.
#
# This was previously commented as proving one. It does not: a desktop whose
# image write stalls keeps this reason code while it sits in `stopping`, keeps
# it after EC2 force-stops it, and then cold-boots with
# `PM: Image not found (code -22)`. Measured repeatedly -- it was the signature
# of the CPU-offlining stall, where every failed attempt reported this code.
#
# So read it as "hibernation was asked for and EC2 did not refuse it". Nothing
# short of the resume itself proves the image was written: a restored boot_id,
# a surviving tmpfs file, or `PM: hibernation: hibernation exit` in the
# kernel log.
EC2_HIBERNATED_STATE_REASON = "Client.UserInitiatedHibernate"