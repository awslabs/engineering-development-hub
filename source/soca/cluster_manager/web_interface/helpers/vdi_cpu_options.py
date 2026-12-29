# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
SMT (hyperthreading) control for virtual desktop launches, via EC2 CpuOptions.

Until now a Linux desktop launched with every thread presented and then had
half of them taken away in-guest: 03_setup_post_reboot.sh runs
templates/linux/disable_hyperthreading.sh.j2, which writes 0 to
/sys/devices/system/cpu/cpuN/online for every thread sibling. There was no
admin or user control over it -- the VDI launch path has no ht_support concept,
so the gate `if not ht_support` was always true.

Three things are wrong with doing it that way:

  1. A hibernation image write cannot complete while CPUs are runtime-offlined.
     The write stalls at `PM: Image saving progress: 0%` and EC2 force-stops
     the instance, so the desktop returns as a cold boot with the session gone.
     Measured: a host that had hibernated successfully fourteen times in a row
     stalled on the first attempt after nothing but disable_hyperthreading was
     run on it.
  2. The sysfs write does not persist. A reboot brings every sibling back, so
     a desktop silently stops honouring the setting it was built with.
  3. There is a window on every launch where the desktop is running on all
     threads, and the bootstrap pulls them out from under itself partway
     through.

CpuOptions has none of those properties: the hypervisor presents one thread per
core, the guest never sees a sibling to offline, and the setting is a property
of the instance for its whole lifetime. The HPC orchestrator already does this
(orchestrator/cloudformation_builder.py), so this is EDH's own established
mechanism rather than a new one -- the VDI path simply never used it.

Verified against hibernation: an AL2023 desktop launched with
CoreCount=4,ThreadsPerCore=1 wrote its image in 2.75 s and resumed with its
boot_id and a tmpfs sentinel intact, with SMT still off
(/sys/devices/system/cpu/smt/control reporting `notsupported`).
"""

import logging
from typing import NamedTuple, Optional

import utils.aws.boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.datamodels.constants import SocaWindowsBaseOS

logger = logging.getLogger("soca_logger")

# Hot key: an admin flip applies to the next launch without a restart.
#
# Default false, which is what every Linux desktop effectively ran with before
# this existed -- the bootstrap offlined the siblings unconditionally. Setting
# it true is how an admin gets a desktop with SMT on, which was previously not
# expressible at all.
#
# Named and namespaced to match AutoEnableHibernation deliberately. The two are
# the same shape: a cluster-level policy that a per-launch tri-state choice can
# later defer to. If a launch-modal control is added, its Automatic setting
# reads this key, exactly as the hibernation one reads its own. Settling that
# now rather than later matters because a key an operator has already written
# into SSM cannot be renamed without a migration.
HYPERTHREADING_KEY = (
    "/configuration/FeatureFlags/VirtualDesktops/AutoEnableHyperThreading"
)

# Read once at import: the enum is static, and this is only used to keep
# Windows out of a setting that replaces a Linux-only in-guest mechanism.
_WINDOWS_BASE_OS = frozenset(_os.value.lower() for _os in SocaWindowsBaseOS)


class CpuOptionsDecision(NamedTuple):
    core_count: int
    threads_per_core: int

    @property
    def vcpus(self) -> int:
        return self.core_count * self.threads_per_core


def hyperthreading_enabled() -> bool:
    """True when an admin has opted desktops back into SMT.

    Any read or cast failure counts as off, matching the behaviour desktops
    have always had rather than silently changing a running cluster.
    """
    _flag = SocaConfig(key=HYPERTHREADING_KEY).get_value(
        default="false", allow_unknown_key=True
    )
    if _flag.get("success") is not True:
        return False
    _cast = SocaCastEngine(_flag.get("message")).cast_as(bool)
    return _cast.get("success") is True and _cast.get("message") is True


def _vcpu_facts(instance_type: str):
    """(default_cores, valid_threads_per_core, bare_metal) for an instance type.

    A live describe_instance_types for the single type being launched. The
    Valkey-backed catalog does not carry DefaultCores or ValidThreadsPerCore,
    so there is nothing to read from it; this is one call on a path that
    already makes several, and a desktop launch is not a hot loop.

    Returns (None, None, None) when the call fails, which the caller treats as
    "do not set CpuOptions" rather than guessing a topology. See
    resolve_cpu_options for what that costs: it is a soft failure, and the
    desktop comes up hyperthreaded.
    """
    try:
        _boto = utils_boto3.get_boto(service_name="ec2")
        if _boto.get("success") is False:
            # Without this check .message is the error string, and the first
            # attribute access on it raises an AttributeError that hides the
            # real credential or region failure.
            logger.error(
                f"vdi_cpu_options: unable to build an ec2 client "
                f"({_boto.get('message')}); leaving CpuOptions unset, so "
                f"{instance_type} will launch hyperthreaded"
            )
            return None, None, None
        _client = _boto.get("message")
        _resp = _client.describe_instance_types(InstanceTypes=[instance_type])
        _types = _resp.get("InstanceTypes") or []
        if not _types:
            logger.error(
                f"vdi_cpu_options: describe_instance_types returned nothing for "
                f"{instance_type}; leaving CpuOptions unset, so it will launch "
                f"hyperthreaded"
            )
            return None, None, None
        _info = _types[0]
        _vcpu = _info.get("VCpuInfo") or {}
        return (
            _vcpu.get("DefaultCores"),
            _vcpu.get("ValidThreadsPerCore"),
            bool(_info.get("BareMetal", False)),
        )
    except Exception as _err:
        # error, not warning: get_boto already retries three times (standard
        # retry mode), so a failure reaching here is persistent, and the
        # consequence is a desktop that diverges from the configured SMT
        # policy. An operator needs to see it.
        logger.error(
            f"vdi_cpu_options: describe_instance_types for {instance_type} "
            f"failed ({_err}); leaving CpuOptions unset, so it will launch "
            f"hyperthreaded"
        )
        return None, None, None


def resolve_cpu_options(
    instance_type: str, base_os: Optional[str] = None
) -> Optional[CpuOptionsDecision]:
    """CpuOptions for a desktop launch, or None to leave them unset.

    None is returned whenever the topology cannot be stated with confidence, or
    whenever the instance type has no SMT to control. EC2 then launches the
    type's default topology.

    That is a SOFT FAILURE, not a no-op, and it is a deliberate choice: the
    desktop comes up hyperthreaded. Before this existed, an unset CpuOptions
    still produced an SMT-off desktop, because the bootstrap offlined every
    thread sibling in-guest afterwards. 03_setup_post_reboot.sh.j2 no longer
    does that for a dcv_node, so CpuOptions is the only SMT control a desktop
    has, and leaving it unset genuinely means SMT on -- which is the opposite
    of an AutoEnableHyperThreading=false policy.

    A launch is worth more than the policy here: failing it over a persistent
    describe_instance_types error would deny a user their desktop to avoid
    giving them extra vCPUs. So the launch proceeds and _vcpu_facts logs the
    divergence at error level for the operator. Hibernation is unaffected --
    the image-write stall came from OFFLINING CPUs, and a fully-online
    hyperthreaded desktop hibernates normally.

    The guards match the HPC orchestrator's, so the two paths agree about which
    types can carry CpuOptions at all:
      - bare metal has no hypervisor to present a reduced topology
      - a missing VCpuInfo means the type's topology is unknown
      - ValidThreadsPerCore == [1] means the type has one thread per core
        already (Graviton, for instance), so there is nothing to disable

    A Windows desktop is left alone regardless. This setting replaces an
    in-guest mechanism that only ever existed on Linux -- there is no HT
    handling anywhere in cluster_node_bootstrap/windows_virtual_desktop -- so
    applying it to Windows would not be preserving behaviour, it would be
    halving the vCPUs of every Windows desktop as a side effect. Bringing
    Windows in is a deliberate decision for whoever wants it, not a
    consequence of fixing Linux.
    """
    _type = (instance_type or "").strip()
    if not _type:
        return None

    if str(base_os or "").strip().lower() in _WINDOWS_BASE_OS:
        logger.info(
            f"vdi_cpu_options: {base_os} is a Windows desktop, which never had "
            f"hyperthreading disabled; leaving CpuOptions unset"
        )
        return None

    _cores, _valid_threads, _bare_metal = _vcpu_facts(_type)

    if _bare_metal:
        logger.info(
            f"vdi_cpu_options: {_type} is bare metal, CpuOptions not supported"
        )
        return None
    if not _cores or not _valid_threads:
        logger.warning(
            f"vdi_cpu_options: no usable VCpuInfo for {_type} "
            f"({_cores=}, {_valid_threads=}); leaving CpuOptions unset"
        )
        return None
    if list(_valid_threads) == [1]:
        logger.info(
            f"vdi_cpu_options: {_type} already runs one thread per core, "
            f"CpuOptions would be a no-op"
        )
        return None

    if hyperthreading_enabled():
        if 2 in _valid_threads:
            _threads = 2
        else:
            logger.warning(
                f"vdi_cpu_options: hyperthreading requested but {_type} does "
                f"not support 2 threads per core, using 1"
            )
            _threads = 1
    else:
        _threads = 1

    _decision = CpuOptionsDecision(core_count=int(_cores), threads_per_core=_threads)
    logger.info(
        f"vdi_cpu_options: {_type} resolved to {_decision.core_count} cores x "
        f"{_decision.threads_per_core} threads ({_decision.vcpus} vCPU)"
    )
    return _decision
