# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Decide whether a VDI launch gets EC2 instance hibernation, and what that
costs the root volume.

Hibernation can only be enabled AT LAUNCH -- there is no retrofit onto a
running or stopped instance -- so this decision is made once, before the root
volume is sized, and the result is carried through the rest of the launch.

Two ways hibernation gets turned on:

    explicit   the user ticked "Hibernation support" in the launch modal.
               Validated strictly: an unsupported instance type, an
               over-ceiling RAM size or a base OS AWS does not support is an
               ERROR naming the reason, because the user asked for something
               that cannot be delivered.

    automatic  /configuration/FeatureFlags/VirtualDesktops/AutoEnableHibernation
               is true and the launch qualifies. Validated conservatively:
               anything unknown or unsupported silently means "no
               hibernation", never an error, because the user did not ask for
               it and an automatic policy must not turn a working launch into
               a failed one.

Four gates decide "qualifies", and all four must pass:

    1. the instance type reports HibernationSupported (accelerated-computing
       and bare metal families never do)
    2. the instance RAM is at or under the OS-specific ceiling AWS enforces
       (16 GiB Windows, 150 GiB Linux by default; both admin-tunable)
    3. the software stack's base OS is one AWS publishes a hibernation-capable
       AMI for, minus the ones needing in-guest configuration EDH does not
       perform (see constants.HIBERNATION_GUEST_CONFIG_BASE_OS)
    4. for a base OS AWS supports only on Nitro (RHEL), the instance type is
       Nitro-based (see constants.HIBERNATION_NITRO_ONLY_BASE_OS)

Gates 3 and 4 exist because gates 1 and 2 are properties of the instance type
and say nothing about the AMI. EC2 accepts HibernationOptions for any instance
type that supports it, allocates RAM-sized space on the root volume, and then
performs an ordinary shutdown if the guest cannot suspend-to-disk -- a silent
fallback that costs EBS and loses the session. Gates 3 and 4 are what keep an
automatic policy out of that state.
"""

import logging
import math
from dataclasses import dataclass
from typing import Any, Optional, Set

import utils.aws.boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.datamodels.constants import (
    EC2_NITRO_HYPERVISOR,
    HIBERNATION_CAPABLE_BASE_OS,
    HIBERNATION_GUEST_CONFIG_BASE_OS,
    HIBERNATION_NITRO_ONLY_BASE_OS,
)

logger = logging.getLogger("soca_logger")

AUTO_ENABLE_FLAG_KEY = (
    "/configuration/FeatureFlags/VirtualDesktops/AutoEnableHibernation"
)
# Namespaced beside the flag it modifies rather than under /configuration/DCV/.
# The uppercase DCV tree has no entry in socaconfig_key_validator.yml, and
# config_editor_service._writability() renders a key with no schema entry
# read-only -- so a key placed there is visible in the config editor and cannot
# be changed in it, which is the wrong failure for the one setting an admin
# needs to touch to opt a base OS in.
AUTO_ENABLE_BASE_OS_KEY = (
    "/configuration/FeatureFlags/VirtualDesktops/AutoEnableHibernationBaseOS"
)

# The launch form's hibernation choice. Three states, not two: with
# AutoEnableHibernation on, "not ticked" has to mean "let the policy decide",
# which leaves no way to say "not this desktop" -- and opting out matters,
# because a hibernating desktop pays for RAM-sized EBS whether or not it ever
# hibernates. A checkbox cannot carry the third state.
HIBERNATE_CHOICE_AUTO = "auto"
HIBERNATE_CHOICE_ON = "true"
HIBERNATE_CHOICE_OFF = "false"


def parse_hibernate_choice(value: Any) -> Optional[bool]:
    """Form value to the tri-state `requested` that resolve_hibernation takes.

    True   the user requires hibernation; every gate becomes a launch error
    False  the user refuses it; no hibernation and no root volume headroom
    None   no preference, so the AutoEnableHibernation policy decides

    An absent or empty value is None rather than False. That is what makes an
    unticked checkbox and an unset API field mean "let the policy decide": when
    the flag is off, resolve_hibernation turns None into off anyway, so the
    behavior of an existing client that omits the field is unchanged on a
    cluster that never enables the flag.

    Anything unrecognized is None as well, not an error. A malformed value must
    not fail a launch, and the policy path is the conservative reading.
    """
    if value is None:
        return None
    _raw = str(value).strip().lower()
    if _raw in ("", HIBERNATE_CHOICE_AUTO):
        return None
    _cast = SocaCastEngine(_raw).cast_as(expected_type=bool)
    if _cast.get("success") is not True:
        logger.warning(
            f"hibernate={value!r} is not a recognized choice; treating it as "
            f"{HIBERNATE_CHOICE_AUTO!r}"
        )
        return None
    return _cast.get("message") is True


@dataclass(frozen=True)
class HibernationDecision:
    """enabled plus why, so a caller can log the reason and build an error.

    source  "explicit"  the user asked for it
            "automatic" the AutoEnableHibernation flag turned it on
            "declined"  the user turned it off for this desktop
            "off"       not enabled
    reason  user-facing explanation. Set whenever hibernation was requested
            and refused (source "off" with requested True), and for an
            automatic decision so the launch log says which gate decided it.
    ram_gib RAM the image has to fit, rounded up; 0 when unknown or disabled.
             This is what the root volume has to carry on top of its normal
             minimum.
    """

    enabled: bool
    source: str
    reason: Optional[str] = None
    ram_gib: int = 0

    @property
    def requires_root_volume_headroom(self) -> bool:
        return self.enabled and self.ram_gib > 0


def _ram_gib(mem_mib: Any) -> int:
    """RAM in whole GiB, rounded UP. EC2 allocates space for the full RAM
    image, so a 15.5 GiB instance needs 16 GiB, not 15. Unknown or
    non-positive counts as 0, which the callers treat as "no headroom known"
    rather than "no headroom needed"."""
    if mem_mib is None or str(mem_mib).strip() == "":
        return 0
    _cast = SocaCastEngine(mem_mib).cast_as(int)
    if _cast.get("success") is not True:
        return 0
    _mib = _cast.get("message") or 0
    if _mib <= 0:
        return 0
    return int(math.ceil(_mib / 1024))


def auto_enable_is_on() -> bool:
    """True when the AutoEnableHibernation feature flag is set. Read live (the
    key is hot) so an admin flip applies to the next launch without a restart.
    Any read or cast failure counts as off."""
    _flag = SocaConfig(key=AUTO_ENABLE_FLAG_KEY).get_value(
        default="false", allow_unknown_key=True
    )
    if _flag.get("success") is not True:
        return False
    _cast = SocaCastEngine(_flag.get("message")).cast_as(bool)
    return _cast.get("success") is True and _cast.get("message") is True


def auto_enable_base_os() -> Set[str]:
    """Base OS values eligible for AUTOMATIC hibernation.

    Default is the AWS-capable set minus the ones needing in-guest
    configuration EDH does not perform (ubuntu2204, which EDH does not install
    ec2-hibinit-agent on). An admin who has configured that guest opts it back
    in by listing it in AUTO_ENABLE_BASE_OS_KEY; a listed value that AWS does
    not publish a hibernation-capable AMI for is ignored and logged, because
    enabling it would only buy a launch that cannot hibernate.
    """
    _default = set(HIBERNATION_CAPABLE_BASE_OS) - set(HIBERNATION_GUEST_CONFIG_BASE_OS)
    _opt_in = SocaConfig(key=AUTO_ENABLE_BASE_OS_KEY).get_value(
        default="", allow_unknown_key=True
    )
    if _opt_in.get("success") is not True:
        return _default
    _raw = str(_opt_in.get("message") or "").strip()
    if not _raw:
        return _default
    _extra = set()
    for _entry in _raw.split(","):
        _value = _entry.strip().lower()
        if not _value:
            continue
        if _value not in HIBERNATION_CAPABLE_BASE_OS:
            logger.warning(
                f"{AUTO_ENABLE_BASE_OS_KEY} lists {_value!r}, which AWS does not "
                f"publish a hibernation-capable AMI for; ignoring it"
            )
            continue
        _extra.add(_value)
    return _default | _extra


def base_os_hibernation_capable(base_os: Optional[str]) -> bool:
    """True when AWS publishes a hibernation-capable AMI for this base OS."""
    return str(base_os or "").strip().lower() in HIBERNATION_CAPABLE_BASE_OS


def instance_hibernation_facts(instance_type: str, base_os: Optional[str] = None):
    """(hibernation_supported, mem_mib, hypervisor) for an instance type.

    Reads the Valkey-backed instance-type catalog first, which every launch
    already has loaded. The catalog can have no answer -- a transient load
    failure, a type released after the cache was populated, or an absent
    HibernationSupported field -- and an explicit user request must not be
    silently permitted on an unknown, so a gap falls back to a live
    describe_instance_types for that one type.

    `hibernation_supported` is tri-state: True, False, or None when neither
    source could answer. None is a data gap, not "unsupported".

    `hypervisor` is only fetched on a cache miss when `base_os` actually needs
    it (HIBERNATION_NITRO_ONLY_BASE_OS). The field was added to the cached spec
    after this cache shape shipped, so entries written by an older web tier
    have no `hypervisor` key; making every launch chase that gap would cost a
    describe call per launch until the cache rolls over.
    """
    from api.v1.dcv.instance_type_search import catalog_spec

    _needs_hypervisor = (
        str(base_os or "").strip().lower() in HIBERNATION_NITRO_ONLY_BASE_OS
    )
    _spec = catalog_spec(instance_type) or {}
    _supported = _spec.get("hibernation_supported")
    _mem_mib = _spec.get("mem_mib")
    _hypervisor = _spec.get("hypervisor")
    if (
        _supported is not None
        and _mem_mib
        and (_hypervisor or not _needs_hypervisor)
    ):
        return _supported, _mem_mib, _hypervisor

    try:
        _boto = utils_boto3.get_boto(service_name="ec2")
        if _boto.get("success") is False:
            # Without this check .message is the error string, and the first
            # attribute access on it raises an AttributeError that hides the
            # real credential or region failure.
            logger.warning(
                f"instance_hibernation_facts: unable to build an ec2 client "
                f"({_boto.get('message')}); hibernation support unknown"
            )
            return _supported, _mem_mib, _hypervisor
        _client = _boto.get("message")
        _resp = _client.describe_instance_types(InstanceTypes=[instance_type])
        _types = _resp.get("InstanceTypes") or []
        if _types:
            if _supported is None:
                _supported = _types[0].get("HibernationSupported")
            if not _mem_mib:
                _mem_mib = (_types[0].get("MemoryInfo") or {}).get("SizeInMiB")
            if not _hypervisor:
                _hypervisor = _types[0].get("Hypervisor")
    except Exception as _err:
        logger.warning(
            f"instance_hibernation_facts: live describe_instance_types for "
            f"{instance_type} failed ({_err}); hibernation support unknown"
        )
    return _supported, _mem_mib, _hypervisor


def resolve_hibernation(
    requested: Optional[bool],
    instance_type: str,
    base_os: Optional[str],
    hibernation_supported: Optional[bool],
    mem_mib: Any,
    hypervisor: Optional[str] = None,
) -> HibernationDecision:
    """Single decision point for a launch's hibernation setting.

    `requested` is tri-state (see parse_hibernate_choice): True requires
    hibernation, False refuses it outright, None defers to the
    AutoEnableHibernation policy.

    `hibernation_supported` and `mem_mib` come from the instance-type catalog.
    `hibernation_supported` is tri-state on purpose: None means the catalog
    has no answer, which is a data gap rather than "unsupported".

    An EXPLICIT request keeps EDH's existing strict behavior -- the caller
    turns a disabled decision carrying a `reason` into a launch error. An
    AUTOMATIC decision never errors; it just declines and says why.
    """
    _base_os = str(base_os or "").strip().lower()
    _ram = _ram_gib(mem_mib)
    _nitro_ok, _nitro_reason = _nitro_requirement_met(_base_os, hypervisor)

    def _refuse(reason: str) -> HibernationDecision:
        return HibernationDecision(enabled=False, source="off", reason=reason)

    if requested is False:
        # An explicit opt-out. Never consult the policy and never reserve the
        # root volume headroom: the whole point of the choice is to avoid
        # paying for a RAM image this desktop will not use.
        return HibernationDecision(
            enabled=False, source="declined", reason="turned off for this desktop"
        )

    if requested:
        # The user asked for it: every gate is an error, not a decline.
        # `is not True` rather than `is not False` -- instance_hibernation_facts
        # has already tried the catalog AND a live describe, so None here means
        # support genuinely could not be established. Launching anyway would
        # fail at CloudFormation with a worse message than this one.
        if hibernation_supported is not True:
            return _refuse(
                f"{instance_type} does not support hibernation. Either disable "
                f"hibernation support or pick a different instance type."
            )
        if not base_os_hibernation_capable(_base_os):
            return _refuse(
                f"AWS does not publish a hibernation-capable AMI for "
                f"{_base_os or 'this software stack'}. Either disable "
                f"hibernation support or pick a different software stack."
            )
        if (
            _base_os in HIBERNATION_GUEST_CONFIG_BASE_OS
            and _base_os not in auto_enable_base_os()
        ):
            # AWS publishing a hibernation-capable AMI is NOT the same as EDH
            # having configured the guest, and only the second one makes a stop
            # actually hibernate. On a HIBERNATION_GUEST_CONFIG_BASE_OS stack
            # EDH installs no hibernation agent and sizes no swapfile, so EC2
            # reserves the RAM-sized root volume space, the guest cannot
            # suspend to disk, and the stop degrades to an ordinary shutdown:
            # the user pays for the volume and still loses the session. That is
            # the exact outcome this module's gates exist to prevent.
            #
            # This previously let an explicit request through, reasoning that
            # the user had asked for it knowingly. They cannot: that EDH skips
            # the agent on this OS is internal, not something the launch form
            # tells them. So it is refused unless an admin has opted the OS in
            # through AutoEnableHibernationBaseOS, which is the same switch
            # that governs the automatic path and the admin's assertion that
            # they HAVE configured the guest.
            return _refuse(
                f"EDH does not configure {_base_os} for hibernation, so the "
                f"desktop would reserve root volume space and still shut down "
                f"instead of hibernating. An administrator can enable it with "
                f"{AUTO_ENABLE_BASE_OS_KEY} once the guest is configured."
            )
        if not _nitro_ok:
            return _refuse(f"{instance_type}: {_nitro_reason}")
        _ok, _ceiling_reason = _ram_within_ceiling(mem_mib, _base_os)
        if not _ok:
            return _refuse(f"{instance_type}: {_ceiling_reason}")
        if not _ram:
            # Same reason the automatic path declines on unknown RAM, but an
            # error because the user asked for this explicitly. Returning
            # enabled with ram_gib=0 makes requires_root_volume_headroom False,
            # so the caller reserves nothing -- and EC2 still reserves
            # RAM-sized space at launch, so the stack fails at CloudFormation
            # with a volume-too-small error instead of here with a reason.
            return _refuse(
                f"RAM size for {instance_type} is unknown, so the root volume "
                f"cannot be sized to hold the memory image. Either disable "
                f"hibernation support or pick a different instance type."
            )
        return HibernationDecision(
            enabled=True,
            source="explicit",
            ram_gib=_ram,
            reason=(
                f"requested by the user; {_ram} GiB of root volume reserved for "
                f"the RAM image"
            ),
        )

    if not auto_enable_is_on():
        return HibernationDecision(enabled=False, source="off")

    # Automatic: decline on anything that is not an affirmative yes. Note the
    # `is not True` rather than `is not False` -- a catalog data gap must not
    # auto-enable a capability the launch may not be able to deliver.
    if hibernation_supported is not True:
        return HibernationDecision(
            enabled=False,
            source="off",
            reason=(
                f"AutoEnableHibernation: {instance_type} does not report "
                f"hibernation support"
            ),
        )
    _eligible = auto_enable_base_os()
    if _base_os not in _eligible:
        return HibernationDecision(
            enabled=False,
            source="off",
            reason=(
                f"AutoEnableHibernation: base OS {_base_os or 'unknown'} is not "
                f"eligible for automatic hibernation"
            ),
        )
    if not _nitro_ok:
        return HibernationDecision(
            enabled=False,
            source="off",
            reason=f"AutoEnableHibernation: {instance_type}: {_nitro_reason}",
        )
    _ok, _ceiling_reason = _ram_within_ceiling(mem_mib, _base_os)
    if not _ok:
        return HibernationDecision(
            enabled=False,
            source="off",
            reason=f"AutoEnableHibernation: {instance_type}: {_ceiling_reason}",
        )
    if not _ram:
        # Unknown RAM means the root volume floor cannot be computed, so the
        # launch could come up with a volume too small to hold the image.
        return HibernationDecision(
            enabled=False,
            source="off",
            reason=(
                f"AutoEnableHibernation: RAM size for {instance_type} is unknown, "
                f"cannot size the root volume for a RAM image"
            ),
        )
    return HibernationDecision(
        enabled=True,
        source="automatic",
        ram_gib=_ram,
        reason=(
            f"AutoEnableHibernation: {instance_type} on {_base_os} qualifies; "
            f"{_ram} GiB of root volume reserved for the RAM image"
        ),
    )


def _ram_within_ceiling(mem_mib: Any, base_os: Optional[str]):
    """(ok, reason) against the OS-specific hibernation RAM ceiling.

    Delegates to the existing instance_type_search helper so there is one
    implementation of the ceiling and both paths read the same admin-tunable
    config keys. Imported lazily to keep this module importable from the
    datamodels side without pulling in the API package.
    """
    from api.v1.dcv.instance_type_search import hibernation_ram_ok

    return hibernation_ram_ok(mem_mib, base_os)


def _nitro_requirement_met(base_os: str, hypervisor: Optional[str]):
    """(ok, reason) for the Nitro-only base OSes.

    An unknown hypervisor is NOT a pass. The catalog carries the field and
    instance_hibernation_facts falls back to a live describe for exactly these
    base OSes, so None here means neither source could answer -- and launching
    into a silent ordinary shutdown is worse than refusing with a reason.
    """
    if base_os not in HIBERNATION_NITRO_ONLY_BASE_OS:
        return True, None
    _hypervisor = str(hypervisor or "").strip().lower()
    if _hypervisor == EC2_NITRO_HYPERVISOR:
        return True, None
    if not _hypervisor:
        return False, (
            f"AWS supports hibernation on {base_os} only on Nitro-based "
            f"instances, and the hypervisor for this instance type could not "
            f"be determined."
        )
    return False, (
        f"AWS supports hibernation on {base_os} only on Nitro-based instances, "
        f"and this instance type is {_hypervisor}-based. Either disable "
        f"hibernation support or pick a Nitro-based instance type."
    )


def drop_automatic_for_stack_cap(
    decision: HibernationDecision,
    min_root_size_gib: Any,
    stack_max_root_gib: Any,
) -> Optional[HibernationDecision]:
    """The replacement decision when an automatic hibernation cannot fit the
    software stack's root volume cap, or None when the decision stands.

    An automatic hibernation must not fail a launch: the user did not ask for
    it. But enabling one raises the launch's minimum root size to hold the RAM
    image, and SoftwareStacksHelper.validate() later REFUSES any root size
    above the stack profile's max_root_size. So a stack whose cap sits below
    "normal minimum plus RAM" turned an automatic hibernation into a refused
    desktop, reported as a root size the user never chose exceeding a limit
    they never set.

    The cap wins. An admin's max_root_size is a hard limit; an automatic
    hibernation is a convenience, so the hibernation is dropped and the
    desktop launches without it.

    Only an AUTOMATIC decision is dropped. An explicit request keeps the
    refusal, because a user who ticked the box has to be told this stack
    cannot hold the image rather than being handed a desktop that silently
    will not hibernate.

    A cap or a minimum that cannot be read as a positive number leaves the
    decision alone: there is no basis for overriding a decision on an unknown,
    and this must not become a way for a missing profile field to silently
    disable the feature.
    """
    if decision.source != "automatic":
        return None
    if not decision.requires_root_volume_headroom:
        return None

    _min = SocaCastEngine(min_root_size_gib).cast_as(int)
    _cap = SocaCastEngine(stack_max_root_gib).cast_as(int)
    if _min.get("success") is not True or _cap.get("success") is not True:
        return None
    _min_gib = _min.get("message") or 0
    _cap_gib = _cap.get("message") or 0
    if _min_gib <= 0 or _cap_gib <= 0:
        return None
    if _min_gib <= _cap_gib:
        return None

    return HibernationDecision(
        enabled=False,
        source="off",
        reason=(
            f"AutoEnableHibernation: the RAM image needs a {_min_gib} GiB root "
            f"volume, above the {_cap_gib} GiB this software stack allows"
        ),
    )
