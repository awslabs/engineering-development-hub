#!/usr/bin/env python3

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


from __future__ import annotations

import atexit
import datetime
import signal
import urllib3
import questionary
import ipaddress
import traceback
import os
import re
import shutil
import textwrap
import time
import json
import base64
import sys


from questionary import Choice, Separator
from urllib.parse import urlparse
from requests.exceptions import Timeout, ConnectionError
from botocore.client import ClientError
from botocore.exceptions import ValidationError
from requests import get
from pydantic import ValidationError
from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from helpers.installer.install_cli_args import build_arg_parser
from helpers.installer.install_model import (
    BaseOS,
    BASE_OS_LABELS,
    BASE_OS_PREVIEW,
    base_os_choice_rows,
    base_os_role_target,
    acm_cert_dcv_blockers,
    DCV_CERT_REUSE_WEBUI,
    DcvCertProvider,
    dcv_cert_choice_rows,
    dcv_hostname_prompt_validator,
    FilesystemProvider,
    InstallParameters,
    resolve_dcv_cert_selection,
    validate_stream_hostname,
    WebUiCertProvider,
    WEB_UI_CHOICE_CREATE,
    WEB_UI_CHOICE_LETSENCRYPT,
    WEB_UI_CHOICE_BYO,
    AcmeMode,
    acme_mode_choice_rows,
    acme_requested_names,
    resolve_web_ui_cert_selection,
    web_ui_cert_choice_rows,
    web_ui_choice_to_config,
)
from helpers.ami_launch_probe import (
    PROBE_REJECTED,
    all_rejected_choice_rows,
    format_attempts,
    infrastructure_probe_targets,
    instance_architecture,
    probe_candidates,
    root_device_for_base_os,
)
from helpers.installer.helpers import (
    kms_prepare_account_aliases,
    get_default_region,
    build_boto3_client,
    build_logger,
    detect_customer_ip,
    get_install_properties,
    resolve_config_paths,
    get_sts_info,
    get_ami_mapping,
    stream_subprocess,
    retrieve_secret_value,
    upload_objects,
    build_lambda_dependency,
    inline_validate_with,
    normalize_cidr_input,
    is_private_deployment,
    existing_vpc_subnet_requirement,
    ipv6_shortfall_reason,
    subnets_missing_ipv6,
    supplied_subnets_error,
    check_prefix_list,
    ensure_config_path,
    list_acm_certificates,
    create_self_signed_certificate_and_upload_to_acm,
    check_kms_key_principals,
    resources_mirroring,
    get_edh_version,
    report_installer_tree_integrity,
)

import helpers.installer.constants as constants
from helpers.installer import bucket_picker
from helpers import boto3_wrapper
from helpers import fsx_pricing
from helpers.installer.cdk_bootstrap import (
    CDK_BOOTSTRAP_MIN_VERSION,
    build_bootstrap_command,
    cdk_bootstrap_is_current,
)
from helpers.installer.existing_resources import (
    check_nfs_cidr_access,
    discover_filesystems,
    discover_opensearch_domains,
    get_mount_target_security_groups,
)
from helpers.installer.i18n import _
from helpers import directory_domain as directory_domain_helper

console = Console()
logger = build_logger(console=console)
urllib3.disable_warnings()


def show_banner(config_path: str) -> None:
    info_table = Table(show_header=False, box=None, padding=(0, 2))
    info_table.add_column(style="bold #8a9bb8", no_wrap=True)
    info_table.add_column(style="#e8eef7")
    info_table.add_row(
        "💻 Source Code",
        "[#4db8ff]https://github.com/awslabs/engineering-development-hub[/]",
    )
    info_table.add_row(
        "📖 Documentation",
        "[#4db8ff]https://awslabs.github.io/engineering-development-hub-documentation/[/]",
    )
    info_table.add_row("📁 Config File", f"[#4db8ff]{config_path}[/]")
    info_table.add_row(
        "🔕 Silent Installation",
        "[#8a9bb8]Use --help to see all the options you can pass via CLI arguments to perform a silent installation[/]",
    )
    info_table.add_row(
        "🔑 AWS STS Identity",
        f"[#8a9bb8]{_sts_caller_identity.get("Arn", "")}[/]",
    )

    info_panel = Panel(
        info_table,
        border_style="cyan",
        padding=(1, 2),
    )

    console.print("\n")
    console.print(
        Panel(
            Group(
                Align.center(f"[bold #ffcc00]{constants.EDH_ASCII}[/]\n"),
                info_panel,
                Align.center(_("[italic #8a9bb8]Press Ctrl+C to exit at any time[/]")),
            ),
            title=_("[bold #e8eef7]Engineering Development Hub (EDH)[/]"),
            border_style="cyan",
            subtitle=f"Version {get_edh_version()}",
            padding=(1, 4),
        )
    )
    console.print()


def override_keys(keys_to_override: list, install_properties: dict) -> dict:
    override_mapping: dict = {}

    for key in keys_to_override:
        override_info = key.split(",")
        if len(override_info) != 3:
            logger.error(
                f"Override information must use the following format: '<key_name>,<type>,<new_value>' (ex: Config.termination_protection,Bool,False). Detected {key}"
            )
            sys.exit(1)
        else:
            key_name = override_info[0]
            value_type = override_info[1]
            key_value = override_info[2]

            _value_type = value_type.lower()

            match _value_type:
                case "bool":
                    if key_value.lower() == "true":
                        key_value = True
                    elif key_value.lower() == "false":
                        key_value = False
                    else:
                        logger.error(
                            f"{key_name} does not seem to be a valid boolean. Please specify either True or False."
                        )
                        sys.exit(1)
                case "str" | "string":
                    key_value = str(key_value)
                case "list":
                    key_value = key_value.split("+")
                case "int" | "integer":
                    try:
                        key_value = int(key_value)
                    except ValueError:
                        logger.error(f"Expected {value_type} but detected {key_value}")
                        sys.exit(1)
                case _:
                    logger.error(
                        f"Value type must be bool/boolean/str/string/int/integer/list. Detected {_value_type}"
                    )
                    sys.exit(1)
        override_mapping[key_name] = key_value

    override_lines = "\n".join(
        f"  [bold #8a9bb8]{k}[/] = [#4db8ff]{v}[/]" for k, v in override_mapping.items()
    )
    console.print(
        Panel(
            override_lines,
            border_style="cyan",
            title="[bold #e8eef7]CLI Configuration Overrides[/]",
            padding=(1, 2),
        )
    )

    for key, value in override_mapping.items():
        keys = key.split(".")
        temp_dict = install_properties
        try:
            for k in keys[:-1]:
                temp_dict = temp_dict[k]
        except KeyError:
            logger.warning(
                f"Override key '{key}' does not exist in configuration, skipping"
            )
            continue
        if keys[-1] not in temp_dict:
            logger.warning(
                f"Override key '{key}' does not exist in configuration, skipping"
            )
            continue
        temp_dict[keys[-1]] = value

    return install_properties


def spinner(message: str, spinner: str = "aesthetic"):
    logger.debug(f"Displaying spinner with message: {message}")
    return console.status(f"[bold #4db8ff]{message}[/bold #4db8ff]", spinner=spinner)


def extract_kms_keys(data: dict, path: str = "") -> list[dict[str, str]]:
    """Recursively extract all kms_key_id and volume_kms_key_id values from a nested dict."""
    results = []
    for key, value in data.items():
        current_path = f"{path}.{key}" if path else key
        if key in ("kms_key_id", "volume_kms_key_id") and value is not None:
            results.append({"path": current_path, "value": value})
        elif isinstance(value, dict):
            results.extend(extract_kms_keys(value, current_path))
    return results


def preflight_ami_launch_checks(
    client_ec2,
    install_properties: dict,
    region: str,
    base_os: str,
    region_map: dict,
) -> list:
    """
    Probe every infrastructure role's AMI against its configured instance types.

    Returns the roles for which no candidate was accepted, each with its attempt
    table. A role that found a usable candidate is logged and not returned.
    """
    _rejections: list = []
    _arch_cache: dict = {}

    for _target in infrastructure_probe_targets(install_properties=install_properties):
        _role_base_os = base_os_role_target(base_os=base_os, role=_target["role"])
        if _role_base_os is None:
            # A role with no registered substitute for this base OS is rejected
            # later by its own helper, with a message about the OS rather than
            # the AMI.
            continue

        def _image_for(instance_type: str) -> str:
            _arch = instance_architecture(
                ec2_client=client_ec2, instance_type=instance_type, cache=_arch_cache
            )
            if not _arch:
                return ""
            _override = (_target["ami_overrides"] or {}).get(_arch, "")
            if _override:
                return _override
            return ((region_map.get(region) or {}).get(_arch) or {}).get(
                _role_base_os, ""
            )

        _walk = probe_candidates(
            ec2_client=client_ec2,
            image_id_for_instance=_image_for,
            instance_types=_target["instance_types"],
            root_device_name=root_device_for_base_os(base_os=_role_base_os),
            volume_size=_target["volume_size"],
        )

        if _walk["instance_type"]:
            for _attempt in _walk["attempts"]:
                if _attempt["verdict"] == PROBE_REJECTED:
                    logger.warning(
                        f"{_target['role']}: {_attempt['instance_type']} is refused by the "
                        f"configured AMI ({_attempt['code']}: {_attempt['message']})"
                    )
            if _walk["volume_size"] > _target["volume_size"]:
                logger.warning(
                    f"{_target['role']}: {_target['config_path']}.volume_size raised from "
                    f"{_target['volume_size']} GB to {_walk['volume_size']} GB to clear the "
                    f"AMI root snapshot"
                )
            logger.debug(
                "%s: %s accepted by %s",
                _target["role"],
                _walk["instance_type"],
                _walk["image_id"],
            )
            continue

        _rejections.append({**_target, "attempts": _walk["attempts"]})

    return _rejections


def resolve_ami_launch_rejections(
    client_ec2,
    rejections: list,
    install_properties: dict,
) -> None:
    """
    Report roles whose AMI refused every candidate and, on a terminal, offer a
    way out. Without a terminal the install stops here rather than synthesizing a
    template EC2 will refuse.

    An instance type or AMI entered at the prompt is re-probed: an unprobed
    override only moves the same failure into synth.
    """
    _interactive = sys.stdin.isatty() and sys.stdout.isatty()

    for _rejection in rejections:
        console.print()
        console.print(
            Panel(
                f"[bold #ffcc00]No instance type in {_rejection['config_path']}.instance_type "
                f"can launch the configured AMI.[/]\n\n"
                f"{format_attempts(attempts=_rejection['attempts'])}",
                title=f"[bold #e8eef7]{_rejection['role']} AMI check[/]",
                border_style="#ffcc00",
                padding=(1, 2),
            )
        )

        if not _interactive:
            logger.error(
                f"{_rejection['role']}: no configured instance type can launch the "
                f"configured AMI. Correct {_rejection['config_path']} and re-run."
            )
            sys.exit(1)

        _resolved = False
        while not _resolved:
            _choice = questionary.select(
                _("How do you want to proceed?"),
                choices=[
                    questionary.Choice(title=_title, value=_value, description=_description)
                    for _title, _value, _description in all_rejected_choice_rows(
                        config_path=_rejection["config_path"]
                    )
                ],
                style=constants.EDH_STYLE,
            ).unsafe_ask()

            if _choice == "abort":
                logger.error(
                    f"Aborted at the AMI check for {_rejection['role']}. No AWS resource "
                    f"was created."
                )
                sys.exit(1)

            if _choice == "enter_instance_type":
                _entered = questionary.text(
                    _("Instance type to probe:"),
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
                _candidates = [_entered.strip()] if _entered else []
                # The AMI stays the one the refused candidates were probed
                # against.
                _image_id = next(
                    (
                        _attempt.get("image_id", "")
                        for _attempt in _rejection["attempts"]
                        if _attempt.get("image_id")
                    ),
                    "",
                )
            else:
                _entered = questionary.text(
                    _("AMI id to use for this role:"),
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
                _candidates = list(_rejection["instance_types"])
                _image_id = _entered.strip() if _entered else ""

            if not _candidates or not _image_id:
                logger.warning("Nothing entered; asking again.")
                continue

            _walk = probe_candidates(
                ec2_client=client_ec2,
                image_id_for_instance=lambda instance_type: _image_id,
                instance_types=_candidates,
                volume_size=_rejection["volume_size"],
            )
            if _walk["instance_type"]:
                _set_config_override(
                    install_properties=install_properties,
                    config_path=_rejection["config_path"],
                    instance_type=_walk["instance_type"],
                    image_id=_image_id,
                    volume_size=_walk["volume_size"],
                    architecture=instance_architecture(
                        ec2_client=client_ec2,
                        instance_type=_walk["instance_type"],
                    ),
                )
                logger.info(
                    f"{_rejection['role']}: using {_walk['instance_type']} with "
                    f"{_image_id}"
                )
                _resolved = True
            else:
                console.print(
                    f"[#ffcc00]{format_attempts(attempts=_walk['attempts'])}[/]"
                )


def _set_config_override(
    install_properties: dict,
    config_path: str,
    instance_type: str,
    image_id: str,
    volume_size: int,
    architecture: str = "",
) -> None:
    """
    Apply an operator's answer to the merged config so the CDK app receives it.

    The AMI is written under the accepted instance type's architecture only: an
    image belongs to one architecture and writing it under both would hand the
    other arch an image it cannot boot.
    """
    _node = install_properties
    for _part in config_path.split("."):
        _node = _node.setdefault(_part, {})
    _node["instance_type"] = [instance_type]
    if volume_size:
        _node["volume_size"] = volume_size
    if architecture:
        _node["ami"] = {**(_node.get("ami") or {}), architecture: image_id}


# ── AWS region discovery + grouping ─────────────────────────────────────────
# Logical grouping used in the install-time region picker. Keys are the
# region-code prefix (e.g. "us-east" → "Americas"). Order here defines the
# order groups appear in the picker.
_REGION_GROUP_ORDER: list[tuple[str, tuple[str, ...]]] = [
    ("Americas", ("us-east", "us-west", "ca-", "sa-", "mx-")),
    ("Europe", ("eu-",)),
    ("Europe (Sovereign)", ("eusc-",)),
    ("Asia Pacific", ("ap-",)),
    ("Middle East", ("me-", "il-")),
    ("Africa", ("af-",)),
    ("GovCloud (US)", ("us-gov-",)),
    ("China", ("cn-",)),
]


def _region_group(code: str) -> str:
    """Return the group label for a given region code. Unknown prefixes fall
    into 'Other' so a newly-announced region never breaks the picker."""
    for group, prefixes in _REGION_GROUP_ORDER:
        if any(code.startswith(p) for p in prefixes):
            return group
    return "Other"


def _fetch_region_metadata(client_ssm, codes: list[str]) -> dict[str, dict[str, str]]:
    """Batch SSM lookups for longName + geolocationCountry for each region.

    Uses ssm:GetParameters (chunks of 10) rather than ssm:GetParameter per
    region. Falls back to deriving a display name from the code when SSM is
    unavailable or a region is missing from the metadata store.
    """
    needed: list[str] = []
    for c in codes:
        needed.append(f"/aws/service/global-infrastructure/regions/{c}/longName")
        needed.append(
            f"/aws/service/global-infrastructure/regions/{c}/geolocationCountry"
        )

    resolved: dict[str, dict[str, str]] = {c: {} for c in codes}
    try:
        for i in range(0, len(needed), 10):
            chunk = needed[i : i + 10]
            resp = client_ssm.get_parameters(Names=chunk)
            for p in resp.get("Parameters", []):
                parts = p["Name"].split("/")
                code = parts[-2]
                key = parts[-1]
                resolved.setdefault(code, {})[key] = p["Value"]
    except Exception as err:
        # SSM perms missing or service hiccup — degrade gracefully rather than
        # fail the install. The picker will still work; entries just show the
        # region code in place of the long name.
        #
        # TODO: cross-partition SSM fallback. AWS's public region-metadata
        # parameters (/aws/service/global-infrastructure/*) are ONLY populated
        # in the commercial partition. When this installer runs INSIDE
        # GovCloud / China / EUSC, the local SSM has no such params and we
        # land in this except block, dropping back to code-only labels.
        # Fix: try a second lookup against commercial us-east-1 using creds
        # from an AWS_COMMERCIAL_PROFILE env var, if set. Deferred — out of
        # scope for the initial uplift.
        logger.warning(
            f"SSM region metadata lookup failed, falling back to code-only labels: {err}"
        )
    # Sensible defaults for anything the SSM lookup didn't fill in
    for code, data in resolved.items():
        data.setdefault("longName", code)
        data.setdefault("geolocationCountry", code.split("-")[0].upper())

    # Ensure EU Sovereign Cloud regions show "Sovereign Cloud" in the picker.
    for code, data in resolved.items():
        if code.startswith("eusc-") and "Sovereign" not in data["longName"]:
            data["longName"] = f"{data['longName']} (Sovereign Cloud)"
    return resolved


def _build_region_choices(region_meta: dict[str, dict[str, str]]) -> list:
    """Build the questionary.select choices list with:
    - regions grouped by geography via non-selectable Separator headers
    - regions sorted alphabetically by code within each group
    - fixed-width columns, right-padded to keep visual alignment in the picker
    - each row left-padded with whitespace so the block of choices sits roughly
      centred in the terminal, matching the centered-data-residency hint
      printed above the picker
    """
    import shutil

    # Bucket by group label
    buckets: dict[str, list[str]] = {label: [] for label, _ in _REGION_GROUP_ORDER}
    buckets["Other"] = []
    for code in region_meta:
        buckets[_region_group(code)].append(code)

    # Fixed-width row format:
    #   <code:16>  [<country:2>]   <long name>
    # e.g. "us-east-1         [US]   US East (N. Virginia)"
    # Brackets around the country code make the data-residency hint visually
    # obvious at a glance without requiring color support.
    ROW_FMT = "{code:<16}  [{country:<2}]  {long_name}"

    # Work out the longest rendered row so we can compute a single centring
    # offset that applies uniformly to every row (separators and choices).
    sample_rows = []
    for code, meta in region_meta.items():
        sample_rows.append(
            ROW_FMT.format(
                code=code,
                country=meta["geolocationCountry"],
                long_name=meta["longName"],
            )
        )
    max_row_width = max(len(r) for r in sample_rows) if sample_rows else 0

    # Try to center in the current terminal; fall back to 80 cols if we can't
    # query it (non-tty, broken terminfo, etc.).
    term_cols = shutil.get_terminal_size(fallback=(80, 24)).columns
    left_pad = max(0, (term_cols - max_row_width) // 2)
    pad = " " * left_pad

    choices: list = []
    group_order = [label for label, _ in _REGION_GROUP_ORDER] + ["Other"]
    for label in group_order:
        codes = sorted(buckets.get(label, []))
        if not codes:
            continue
        # Separator — also centered for visual consistency
        sep_text = f"── {label} ──"
        sep_pad = max(0, (term_cols - len(sep_text)) // 2)
        choices.append(Separator(" " * sep_pad + sep_text))
        for code in codes:
            meta = region_meta[code]
            row = ROW_FMT.format(
                code=code,
                country=meta["geolocationCountry"],
                long_name=meta["longName"],
            )
            choices.append(Choice(title=pad + row, value=code))
    return choices


_ONTAP_OPTIONS_CACHE: dict = {}


def _fsx_region_probe(*, region: str, aws_profile: str | None) -> dict:
    if region not in _ONTAP_OPTIONS_CACHE:
        _ONTAP_OPTIONS_CACHE[region] = fsx_pricing.get_fsx_deployment_options_by_region(
            region=region, profile=aws_profile
        )
    return _ONTAP_OPTIONS_CACHE[region]


def _show_ontap_availability(*, region: str, probe: dict) -> None:
    _options = probe.get(region, {}).get("ONTAP", [])
    _available = set(fsx_pricing.ontap_deployment_choices(_options))

    _table = Table(
        title=_("FSx/ONTAP availability in {region}").format(region=region),
        show_header=True,
        header_style="bold #ffcc00",
    )
    _table.add_column(_("Deployment type"))
    _table.add_column(_("Family"))
    _table.add_column(_("Generation"), justify="right")
    _table.add_column(_("Available in region"))

    for _name, _spec in fsx_pricing.FSX_ONTAP_BUILDABLE.items():
        if not probe:
            _status = _("unverified")
        else:
            _status = _("yes") if _name in _available else _("no")
        _table.add_row(
            _name,
            _("Multi-AZ") if _spec["multi_az"] else _("Single-AZ"),
            str(_spec["generation"]),
            _status,
        )

    console.print(_table)

    if not probe:
        console.print(_("Pricing API unavailable; availability unverified"))
        return

    _targets = _ontap_auto_targets(_options)
    _lines = []
    if _targets[fsx_pricing.AUTO_DEPLOYMENT_TYPE]:
        _lines.append(
            _("AUTO/AUTO-MAZ resolves to {deployment_type}").format(
                deployment_type=_targets[fsx_pricing.AUTO_DEPLOYMENT_TYPE]
            )
        )
    else:
        _lines.append(_("No Multi-AZ type in {region}").format(region=region))
    if _targets[fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE]:
        _lines.append(
            _("AUTO-SAZ resolves to {deployment_type}").format(
                deployment_type=_targets[fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE]
            )
        )
    else:
        _lines.append(_("No Single-AZ type in {region}").format(region=region))
    console.print(" | ".join(_lines))


def _ontap_auto_targets(options) -> dict:
    _maz = fsx_pricing.ontap_deployment_preference(options, multi_az=True)
    _saz = fsx_pricing.ontap_deployment_preference(options, multi_az=False)
    _maz_target = _maz[0] if _maz else None
    return {
        fsx_pricing.AUTO_DEPLOYMENT_TYPE: _maz_target,
        fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE: _maz_target,
        fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE: _saz[0] if _saz else None,
    }


def _ensure_ontap_config(install_properties: dict, mount_point: str) -> dict:
    _config = install_properties.setdefault("Config", {})
    if not _config.get("storage"):
        _config["storage"] = {}
    _fs = _config["storage"].setdefault(mount_point, {})
    return _fs.setdefault("fsx_ontap", {})


def _new_filesystem_provider_choices() -> list:
    return [Choice(title=e.value, value=e.value) for e in FilesystemProvider]


def _ensure_openzfs_config(install_properties: dict, mount_point: str) -> dict:
    _config = install_properties.setdefault("Config", {})
    if not _config.get("storage"):
        _config["storage"] = {}
    _fs = _config["storage"].setdefault(mount_point, {})
    return _fs.setdefault("fsx_openzfs", {})


def _openzfs_auto_targets(options) -> dict:
    _maz = fsx_pricing.openzfs_deployment_preference(options, multi_az=True)
    _saz = fsx_pricing.openzfs_deployment_preference(options, multi_az=False)
    _maz_target = _maz[0] if _maz else None
    return {
        fsx_pricing.AUTO_DEPLOYMENT_TYPE: _maz_target,
        fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE: _maz_target,
        fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE: _saz[0] if _saz else None,
    }


def _ask_openzfs_deployment_type(
    *,
    install_properties: dict,
    mount_point: str,
    region: str,
    aws_profile: str | None = None,
) -> str:
    _openzfs_config = _ensure_openzfs_config(install_properties, mount_point)
    _configured = str(
        _openzfs_config.get("deployment_type")
        or fsx_pricing.OPENZFS_DEFAULT_DEPLOYMENT_TYPE
    ).upper()

    _probe = _fsx_region_probe(region=region, aws_profile=aws_profile)
    _options = _probe.get(region, {}).get("OpenZFS", [])
    _targets = _openzfs_auto_targets(_options)

    _labels = {
        "SINGLE_AZ_1": _("Single-AZ 1"),
        "SINGLE_AZ_HA_1": _("Single-AZ HA 1"),
        "SINGLE_AZ_2": _("Single-AZ 2"),
        "SINGLE_AZ_HA_2": _("Single-AZ HA 2"),
        "MULTI_AZ_1": _("Multi-AZ 1"),
    }

    def _type_choice(_name: str) -> Choice:
        return Choice(title=f"{_name} ({_labels[_name]})", value=_name)

    _choices: list = []
    if _probe:
        _maz_target = _targets[fsx_pricing.AUTO_DEPLOYMENT_TYPE]
        _saz_target = _targets[fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE]
        if _maz_target:
            _choices.append(
                Choice(
                    title=_("AUTO (recommended: {deployment_type})").format(
                        deployment_type=_maz_target
                    ),
                    value=fsx_pricing.AUTO_DEPLOYMENT_TYPE,
                )
            )
            _choices.append(
                Choice(
                    title=_("AUTO-MAZ (Multi-AZ required)"),
                    value=fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
                )
            )
        if _saz_target:
            _choices.append(
                Choice(
                    title=_("AUTO-SAZ (single AZ: {deployment_type})").format(
                        deployment_type=_saz_target
                    ),
                    value=fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE,
                )
            )
        _available = fsx_pricing.openzfs_deployment_choices(_options)
        _choices.extend(_type_choice(_name) for _name in _available)

        _offered = {choice.value for choice in _choices}
        if _configured in fsx_pricing.AUTO_DEPLOYMENT_TYPES:
            if _configured not in _offered:
                _choices.append(
                    Choice(
                        title=_("{deployment_type} (not offered in {region})").format(
                            deployment_type=_configured, region=region
                        ),
                        value=_configured,
                    )
                )
            _default = _configured
        elif _configured in _offered:
            _default = _configured
        else:
            _choices.append(
                Choice(
                    title=_("{deployment_type} (not offered in {region})").format(
                        deployment_type=_configured, region=region
                    ),
                    value=_configured,
                )
            )
            _default = _choices[0].value

        _lines = []
        if _maz_target:
            _lines.append(
                _("AUTO/AUTO-MAZ resolves to {deployment_type}").format(
                    deployment_type=_maz_target
                )
            )
        else:
            _lines.append(_("No Multi-AZ type in {region}").format(region=region))
        if _saz_target:
            _lines.append(
                _("AUTO-SAZ resolves to {deployment_type}").format(
                    deployment_type=_saz_target
                )
            )
        else:
            _lines.append(_("No Single-AZ type in {region}").format(region=region))
        console.print(" | ".join(_lines))
    else:
        _choices.append(
            Choice(
                title=_("AUTO (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.OPENZFS_FALLBACK_MULTI_AZ
                ),
                value=fsx_pricing.AUTO_DEPLOYMENT_TYPE,
            )
        )
        _choices.append(
            Choice(
                title=_("AUTO-MAZ (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.OPENZFS_FALLBACK_MULTI_AZ
                ),
                value=fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
            )
        )
        _choices.append(
            Choice(
                title=_("AUTO-SAZ (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.OPENZFS_FALLBACK_SINGLE_AZ
                ),
                value=fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE,
            )
        )
        _choices.extend(
            _type_choice(_name) for _name in fsx_pricing.OPENZFS_DEPLOYMENT_TYPES
        )
        _default = (
            _configured
            if _configured
            in {
                *fsx_pricing.AUTO_DEPLOYMENT_TYPES,
                *fsx_pricing.OPENZFS_DEPLOYMENT_TYPES,
            }
            else fsx_pricing.OPENZFS_DEFAULT_DEPLOYMENT_TYPE
        )
        console.print(_("OpenZFS auto uses Pricing; explicit types unverified"))

    _answer = questionary.select(
        _(
            "Deployment type for the new FSx/OpenZFS filesystem for "
            "/{mount_point} in {region}:"
        ).format(mount_point=mount_point, region=region),
        choices=_choices,
        default=_default,
        style=constants.EDH_STYLE,
    ).unsafe_ask()

    _openzfs_config["deployment_type"] = _answer
    logger.debug(
        f"User specified FSx/OpenZFS deployment type for /{mount_point}: {_answer}"
    )

    if _answer in fsx_pricing.AUTO_DEPLOYMENT_TYPES:
        _target = _targets[_answer]
        if _target:
            _selection = _("{choice} (resolves to {deployment_type} in {region})").format(
                choice=_answer, deployment_type=_target, region=region
            )
        elif not _probe:
            _fallback = (
                fsx_pricing.OPENZFS_FALLBACK_SINGLE_AZ
                if _answer == fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE
                else fsx_pricing.OPENZFS_FALLBACK_MULTI_AZ
            )
            _selection = _("{choice} (unverified: {deployment_type})").format(
                choice=_answer, deployment_type=_fallback
            )
        else:
            _selection = _("{choice} (no matching type in {region})").format(
                choice=_answer, region=region
            )
    else:
        _selection = _answer

    console.print(f"[#00cc66]/{mount_point}: {_selection}[/]")
    return _answer


def _ask_ontap_deployment_type(
    *,
    install_properties: dict,
    mount_point: str,
    region: str,
    aws_profile: str | None,
) -> str:
    _ontap_config = _ensure_ontap_config(install_properties, mount_point)
    _configured = str(
        _ontap_config.get("deployment_type") or fsx_pricing.AUTO_DEPLOYMENT_TYPE
    ).upper()

    _probe = _fsx_region_probe(region=region, aws_profile=aws_profile)
    _options = _probe.get(region, {}).get("ONTAP", [])
    _available = fsx_pricing.ontap_deployment_choices(_options)
    _targets = _ontap_auto_targets(_options)

    def _type_choice(_name: str) -> Choice:
        _spec = fsx_pricing.FSX_ONTAP_BUILDABLE[_name]
        _family = _("Multi-AZ") if _spec["multi_az"] else _("Single-AZ")
        return Choice(
            title=f"{_name} ({_family}, generation {_spec['generation']})",
            value=_name,
        )

    _choices: list = []
    if _probe:
        _maz_target = _targets[fsx_pricing.AUTO_DEPLOYMENT_TYPE]
        _saz_target = _targets[fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE]
        if _maz_target:
            _choices.append(
                Choice(
                    title=_("AUTO (recommended: {deployment_type})").format(
                        deployment_type=_maz_target
                    ),
                    value=fsx_pricing.AUTO_DEPLOYMENT_TYPE,
                )
            )
            _choices.append(
                Choice(
                    title=_("AUTO-MAZ (Multi-AZ required)"),
                    value=fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
                )
            )
        if _saz_target:
            _choices.append(
                Choice(
                    title=_("AUTO-SAZ (single AZ: {deployment_type})").format(
                        deployment_type=_saz_target
                    ),
                    value=fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE,
                )
            )
        _choices.extend(_type_choice(_name) for _name in _available)

        _offered = {choice.value for choice in _choices}
        if _configured in fsx_pricing.AUTO_DEPLOYMENT_TYPES:
            if _configured not in _offered:
                _choices.append(
                    Choice(
                        title=_("{deployment_type} (not offered in {region})").format(
                            deployment_type=_configured, region=region
                        ),
                        value=_configured,
                    )
                )
            _default = _configured
        elif _configured in _offered:
            _default = _configured
        else:
            _choices.append(
                Choice(
                    title=_("{deployment_type} (not offered in {region})").format(
                        deployment_type=_configured, region=region
                    ),
                    value=_configured,
                )
            )
            _default = _choices[0].value
    else:
        _choices.append(
            Choice(
                title=_("AUTO (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.ONTAP_FALLBACK_MULTI_AZ
                ),
                value=fsx_pricing.AUTO_DEPLOYMENT_TYPE,
            )
        )
        _choices.append(
            Choice(
                title=_("AUTO-MAZ (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.ONTAP_FALLBACK_MULTI_AZ
                ),
                value=fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
            )
        )
        _choices.append(
            Choice(
                title=_("AUTO-SAZ (Pricing unavailable: {deployment_type})").format(
                    deployment_type=fsx_pricing.ONTAP_FALLBACK_SINGLE_AZ
                ),
                value=fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE,
            )
        )
        _choices.extend(
            _type_choice(_name) for _name in fsx_pricing.FSX_ONTAP_BUILDABLE
        )
        _default = (
            _configured
            if _configured
            in {
                fsx_pricing.AUTO_DEPLOYMENT_TYPE,
                fsx_pricing.AUTO_MAZ_DEPLOYMENT_TYPE,
                fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE,
                *fsx_pricing.FSX_ONTAP_BUILDABLE,
            }
            else fsx_pricing.AUTO_DEPLOYMENT_TYPE
        )

    _show_ontap_availability(region=region, probe=_probe)

    _answer = questionary.select(
        _(
            "Deployment type for the new FSx/ONTAP filesystem for "
            "/{mount_point} in {region}:"
        ).format(mount_point=mount_point, region=region),
        choices=_choices,
        default=_default,
        style=constants.EDH_STYLE,
    ).unsafe_ask()

    _ontap_config["deployment_type"] = _answer
    logger.debug(
        f"User specified FSx/ONTAP deployment type for /{mount_point}: {_answer}"
    )

    if _answer in fsx_pricing.AUTO_DEPLOYMENT_TYPES:
        _target = _targets[_answer]
        if _target:
            _selection = _("{choice} (resolves to {deployment_type} in {region})").format(
                choice=_answer, deployment_type=_target, region=region
            )
        elif not _probe:
            _fallback = (
                fsx_pricing.ONTAP_FALLBACK_SINGLE_AZ
                if _answer == fsx_pricing.AUTO_SAZ_DEPLOYMENT_TYPE
                else fsx_pricing.ONTAP_FALLBACK_MULTI_AZ
            )
            _selection = _("{choice} (unverified: {deployment_type})").format(
                choice=_answer, deployment_type=_fallback
            )
        else:
            _selection = _("{choice} (no matching type in {region})").format(
                choice=_answer, region=region
            )
    else:
        _selection = _answer

    console.print(f"[#00cc66]/{mount_point}: {_selection}[/]")
    return _answer


def _pick_s3_bucket(region: str, aws_profile: str | None) -> str | None:
    """Optional '?' affordance for the S3 bucket prompt: list the buckets the
    account owns (grouped by region, install region first) and return the
    selected name. Returns None to fall back to manual entry -- on cancel, an
    empty account, or any AWS error -- so the convenience feature never blocks
    the install."""
    try:
        with spinner("Listing S3 buckets you own ..."):
            _s3 = build_boto3_client(
                service_name="s3", region_name=region, aws_profile=aws_profile
            )
            _buckets = bucket_picker.list_owned_buckets(_s3)
    except Exception as _err:  # noqa: BLE001 - convenience feature must never hard-fail
        logger.error(
            f"Could not list S3 buckets ({_err}); enter the bucket name manually."
        )
        return None

    if not _buckets:
        logger.warning(
            "No S3 buckets found in this account; enter the bucket name manually."
        )
        return None

    try:
        return questionary.select(
            _("Select an S3 bucket ({count} found; type to filter):").format(
                count=len(_buckets)
            ),
            choices=bucket_picker.build_bucket_choices(_buckets, region),
            use_search_filter=True,
            use_jk_keys=False,
            style=constants.EDH_STYLE,
        ).unsafe_ask()
    except KeyboardInterrupt:
        # Cancelling the picker returns to manual entry rather than aborting the
        # whole install; the manual text prompt still aborts on Ctrl-C as usual.
        return None


def _print_filesystem_table(
    filesystems: list, region: str, vpc_id: str, claimed: dict = None
) -> None:
    """Render discovered filesystems as a rich Table before selection.

    Rows are never removed between prompts so a row number means the same
    filesystem for the whole wizard. Anything already chosen is marked in the
    "Mounted as" column rather than dropped.
    """

    claimed = claimed or {}
    _table = Table(
        show_header=True, header_style="bold #ffcc00", expand=True, padding=(0, 1)
    )
    _table.add_column("#", style="#a0aec0", justify="right")
    if claimed:
        _table.add_column("Mounted as", style="#ffcc00")
    _table.add_column("Filesystem ID", style="#4db8ff")
    _table.add_column("Type", style="#ffcc00")
    _table.add_column("Name", style="#e8eef7")
    _table.add_column("Size", style="#00cc66", justify="right")
    _table.add_column("Mount target", style="#e8eef7")
    _table.add_column("Features", style="#a0aec0")
    for _index, _fs in enumerate(filesystems, start=1):
        _row = [str(_index)]
        if claimed:
            _row.append(f"/{claimed[_fs['id']]}" if _fs["id"] in claimed else "")
        _row.extend(
            [
                _fs["id"],
                _fs["fs_type"],
                _fs["name"],
                _fs["size"],
                _fs["dns_name"],
                _fs["features"],
            ]
        )
        _table.add_row(*_row)
    console.print()
    console.print(
        Panel(
            _table,
            title=f"[bold #4db8ff]Existing filesystems in {region}/{vpc_id}[/]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


def _print_opensearch_table(domains: list, region: str, vpc_id: str) -> None:
    """Render discovered OpenSearch domains as a rich Table before selection."""

    _table = Table(
        show_header=True, header_style="bold #ffcc00", expand=True, padding=(0, 1)
    )
    _table.add_column("#", style="#a0aec0", justify="right")
    _table.add_column("Domain", style="#4db8ff")
    _table.add_column("Engine", style="#ffcc00")
    _table.add_column("Version", style="#e8eef7")
    _table.add_column("Endpoint", style="#00cc66")
    for _index, _domain in enumerate(domains, start=1):
        _table.add_row(
            str(_index),
            _domain["name"],
            _domain["engine"],
            _domain["version"],
            _domain["endpoint"],
        )
    console.print()
    console.print(
        Panel(
            _table,
            title=f"[bold #4db8ff]Existing OpenSearch domains in {region}/{vpc_id}[/]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


def _ip_family(cidr: str) -> str:
    """Label a client entry as IPv4/IPv6 for display, tolerating junk input.

    Validation of these values happens in InstallParameters; this is display
    only, so an unparseable entry gets a marker rather than raising and taking
    the whole wizard down at render time.
    """
    try:
        return f"IPv{ipaddress.ip_network(cidr, strict=False).version}"
    except ValueError:
        return "?"


def _print_client_ip_table(
    client_ips: list[str],
    cluster_id: str | None = None,
    auto_mpl: bool = True,
    prefix_list_id: str | None = None,
    prefix_list_id_ipv6: str | None = None,
) -> None:
    """Render everything that will be granted ingress, before asking about
    deployment mode.

    Two reasons this is a table and not prompt text. First, the client IPs used
    to be interpolated into the deployment-mode questionary prompt, which tied
    that prompt's width to how many addresses the operator has -- an IPv4 plus an
    IPv6 CIDR ran past the terminal edge, and questionary truncates rather than
    wrapping. Second, and more importantly, the prompt implied the client IPs
    became raw security-group CIDR rules. Under the default
    Config.feature_flags.Networking.AutoManagedPrefixList they do not: EDH
    creates its OWN managed prefix lists named "<cluster_id>-Clients-IP_V4" /
    "-IP_V6" and adds the client IPs as entries, then points the security groups
    at those lists. Naming the destination lets the operator find the list in the
    console afterwards, which is where they will go to add a colleague.

    An externally supplied --prefix-list-id is a SECOND, independent grant. It
    gets its own row, because a table that claims to show everything with ingress
    while silently omitting an attached prefix list is worse than no table.
    """

    _table = Table(
        show_header=True, header_style="bold #ffcc00", expand=True, padding=(0, 1)
    )
    _table.add_column("#", style="#a0aec0", justify="right")
    _table.add_column("Family", style="#ffcc00")
    # overflow="fold" rather than the default ellipsis: on a narrow terminal rich
    # would otherwise clip a CIDR mid-address ("2600:1700:16e0:991f::…"), losing
    # the exact value this table exists to show. Folding keeps every character.
    _table.add_column("Authorized source", style="#4db8ff", overflow="fold")
    _table.add_column("Granted via", style="#e8eef7", overflow="fold")

    def _granted_via(af: str) -> str:
        """Where an entry lands: an EDH-created MPL, or a plain CIDR rule."""
        if not auto_mpl:
            return "Security group CIDR rule"
        _af_suffix = "IP_V6" if af == "IPv6" else "IP_V4"
        _name = (
            f"{cluster_id}-Clients-{_af_suffix}"
            if cluster_id
            else f"Clients-{_af_suffix}"
        )
        return f"EDH-managed prefix list [#a0aec0]{_name}[/]"

    _row_number = 0
    for _cidr in client_ips:
        _row_number += 1
        _af = _ip_family(_cidr)
        _table.add_row(str(_row_number), _af, _cidr, _granted_via(_af))

    if not client_ips:
        # Never leave the prompt's "listed above" pointing at an empty panel.
        _table.add_row("-", "[#ff5555]none[/]", "[#ff5555](none specified)[/]", "-")

    # An operator-supplied prefix list is an additional, independent grant --
    # its contents are not ours to enumerate, so show the list itself.
    for _pl_id, _pl_af in (
        (prefix_list_id, "IPv4"),
        (prefix_list_id_ipv6, "IPv6"),
    ):
        if not _pl_id:
            continue
        _row_number += 1
        _table.add_row(
            str(_row_number),
            _pl_af,
            _pl_id,
            "Your existing prefix list [#a0aec0](--prefix-list-id)[/]",
        )

    # Ports are identical for every row, so they belong in the note rather than
    # in a column that repeats itself and steals width from the CIDRs.
    _ports_note = "Ingress is limited to TCP 443 and 22. "
    if auto_mpl:
        _note = (
            f"[#a0aec0]{_ports_note}"
            "EDH creates the prefix lists above and adds your IPs to them as entries. "
            "To change who has access after install, edit the prefix list rather than the security groups. "
            "If the deploy identity cannot create prefix lists, EDH falls back to writing direct CIDR rules.[/]"
        )
    else:
        _note = (
            f"[#a0aec0]{_ports_note}"
            "Config.feature_flags.Networking.AutoManagedPrefixList is disabled, so these are "
            "written as direct security group CIDR rules instead of managed prefix lists.[/]"
        )

    console.print()
    console.print(
        Panel(
            # Group rather than Panel(subtitle=...): rich truncates a subtitle to
            # the panel width, which would clip this note exactly the way the
            # original prompt clipped the client IPs.
            Group(_table, "", _note),
            title="[bold #4db8ff]Authorized client access — only these sources can reach EDH[/]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


def _wrap_prompt(message: str, margin: int = 2, min_width: int = 40) -> str:
    """Hard-wrap a questionary prompt message to the terminal width.

    Wrap per physical line so intentional "\\n" breaks survive, and re-apply
    each line's own leading whitespace to its continuations (plus two spaces) so
    the indented option bullets keep their shape instead of collapsing to the
    left margin. Long tokens -- CIDRs, URLs, ARNs -- are never split, since a
    broken URL is worse than a slightly over-long line.
    """
    width = max(
        min_width, shutil.get_terminal_size(fallback=(80, 24)).columns - margin
    )
    wrapped: list[str] = []
    for line in message.split("\n"):
        if not line.strip():
            wrapped.append(line)
            continue
        indent = line[: len(line) - len(line.lstrip())]
        wrapped.extend(
            textwrap.wrap(
                # Strip first: textwrap adds initial_indent ON TOP of any
                # leading whitespace still in the text, which would double the
                # indent of every already-indented bullet.
                line.lstrip(),
                width=width,
                initial_indent=indent,
                subsequent_indent=indent + "  ",
                break_long_words=False,
                break_on_hyphens=False,
            )
            # textwrap.wrap returns [] for whitespace-only input; keep the line.
            or [line]
        )
    return "\n".join(wrapped)


def _prompt_row_number(prompt: str, row_count: int) -> int:
    """Ask for a 1-based row number from the table just printed.

    A single-line prompt is used deliberately: questionary.select renders its own
    full-height list, which would push the reference table off screen and force
    the operator to choose without the detail the table exists to provide.
    """

    def _validate(value: str) -> bool | str:
        _value = value.strip()
        if not _value.isdigit():
            return _("Enter a row number from the table above")
        if not 1 <= int(_value) <= row_count:
            return _("Enter a row number between 1 and {row_count}").format(
                row_count=row_count
            )
        return True

    _answer = questionary.text(
        prompt,
        validate=_validate,
        style=constants.EDH_STYLE,
    ).unsafe_ask()
    return int(_answer.strip())


_TERMINAL_COLOR_RE = re.compile(r"^rgb:[0-9a-fA-F]{1,4}/[0-9a-fA-F]{1,4}/[0-9a-fA-F]{1,4}$")


def _query_terminal_background() -> str | None:
    """
    Return the terminal's current background colour ("rgb:RRRR/GGGG/BBBB") so it can be
    restored on exit, or None when it is unknown. Uses EDH_ORIGINAL_BG from edh_installer.sh
    when present, otherwise asks the terminal itself (OSC 11 ;? query, 0.5s timeout). Only a
    well-formed colour is returned, so nothing arbitrary is ever replayed to the terminal.
    """
    _from_env = os.environ.get("EDH_ORIGINAL_BG", "")
    if _TERMINAL_COLOR_RE.match(_from_env):
        return _from_env
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    try:
        import select
        import termios
        import tty

        _fd = sys.stdin.fileno()
        _saved = termios.tcgetattr(_fd)
        try:
            tty.setcbreak(_fd)  # no echo / line buffering while reading the reply
            sys.stdout.write("\033]11;?\007")
            sys.stdout.flush()
            _reply = b""
            _deadline = time.time() + 0.5
            while time.time() < _deadline and not _reply.endswith((b"\007", b"\033\\")):
                if not select.select([_fd], [], [], max(0.0, _deadline - time.time()))[0]:
                    break
                _reply += os.read(_fd, 64)
        finally:
            termios.tcsetattr(_fd, termios.TCSADRAIN, _saved)
        _color = (
            _reply.decode("ascii", "ignore").split("]11;", 1)[-1].rstrip("\007").rstrip("\\").rstrip("\033")
        )
        return _color if _TERMINAL_COLOR_RE.match(_color) else None
    except Exception:
        return None


if __name__ == "__main__":
    parser = build_arg_parser()
    args = parser.parse_args()
    _install_directory = os.path.dirname(os.path.realpath(__file__))
    os.chdir(path=_install_directory)

    console.clear()

    # Remember the current terminal background before changing it, so it can be restored.
    # edh_installer.sh already queried it (EDH_ORIGINAL_BG); query it here when run directly.
    _original_background = _query_terminal_background()

    # Set a dark background for better visibility
    sys.stdout.write("\033]11;#1a1b26\033\\")
    sys.stdout.flush()

    # Restore the terminal background whatever way the installer ends: success, sys.exit(),
    # unhandled exception or Ctrl+C all run atexit handlers. SIGTERM / SIGHUP would kill the
    # process without them, so turn those into a normal exit. The saved colour is set back
    # explicitly because some terminals (e.g. macOS Terminal.app) ignore OSC 111 ("reset to
    # default background"), which is still sent for terminals where the query failed.
    # edh_installer.sh also restores it from an EXIT trap for crashes atexit cannot catch.
    def _reset_terminal_background():
        try:
            if _original_background:
                sys.stdout.write(f"\033]11;{_original_background}\007")
            sys.stdout.write("\033]111\033\\")
            sys.stdout.flush()
        except Exception:
            pass

    atexit.register(_reset_terminal_background)
    for _signal_name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, _signal_name):
            signal.signal(
                getattr(signal, _signal_name),
                lambda signum, frame: sys.exit(128 + signum),
            )

    # Check if AWS_PROFILE or AWS_DEFAULT_PROFILE exist
    # If environment variable and --profile are  not set, we will use the default profile in .aws/credentials
    _aws_profile = os.environ.get(
        "AWS_PROFILE", os.environ.get("AWS_DEFAULT_PROFILE", None)
    )
    if args.profile:
        if _aws_profile:
            logger.warning(
                f"Using AWS profile sourced from CLI: {args.profile} but also found default profile: {_aws_profile}"
            )
        _aws_profile = args.profile
    # Registered before the first AWS call so callers that take no profile
    # argument use it too.
    boto3_wrapper.set_default_profile(_aws_profile)

    # must be called before the banner as we display the IAM role/user ARN used to launch the installer
    with spinner("Fetching AWS STS caller identity ..."):
        _sts_caller_identity = get_sts_info(aws_profile=_aws_profile)

    # Config layers, lowest precedence first. Resolved before the banner so the
    # banner names every file that will be read, not just the base.
    _config_paths: list = resolve_config_paths(
        explicit_paths=args.config,
        default_config_path=args.default_config,
    )
    _config_display: str = " + ".join(_config_paths)

    # Print banner
    show_banner(config_path=_config_display)

    # Phase 7 installer target. Verified here because the workstation is the only
    # place installer/** exists -- and before the deploy, so a forked or tampered
    # installer tree is caught before it builds a cluster rather than after.
    # Advisory only: failure to produce a diagnostic must never block an install.
    report_installer_tree_integrity(
        release_root=os.path.join(_install_directory, "..", "..", "..")
    )

    with spinner("Building Lambda dependency ..."):
        build_lambda_dependency(install_directory=_install_directory)

    with spinner("Fetching install properties ..."):
        _get_install_properties = get_install_properties(paths=_config_paths)

    with spinner("Checking Configuration overrides ..."):
        if args.override:
            overrides: list = [item for sublist in args.override for item in sublist]
            _get_install_properties = override_keys(
                keys_to_override=overrides,
                install_properties=_get_install_properties,
            )

    # --ipv6 enables the IPv6 address-family feature flag for the whole install (dual-stack)
    if args.ipv6:
        _get_install_properties.setdefault("Config", {}).setdefault(
            "feature_flags", {}
        ).setdefault("Networking", {})["EnableIPv6"] = True
        logger.debug(
            "--ipv6 set: enabling Config.feature_flags.Networking.EnableIPv6"
        )

    # Read the effective flag, not args.ipv6: EnableIPv6 can also come from the
    # config file or --override, and the IPv6 client prompt has to follow it.
    _ipv6_enabled: bool = bool(
        _get_install_properties.get("Config", {})
        .get("feature_flags", {})
        .get("Networking", {})
        .get("EnableIPv6", False)
    )

    # Without the address-family these ranges reach no rule and no prefix list.
    if args.client_ipv6 and not _ipv6_enabled:
        logger.error(
            "--client-ipv6 requires the IPv6 address-family. Re-run with --ipv6, or set "
            "Config.feature_flags.Networking.EnableIPv6 to true in your config file."
        )
        sys.exit(1)

    _os_domain_create = (args.os_domain or "").strip().lower() == "create"
    _os_domain_arg = None if _os_domain_create else args.os_domain

    install_parameters = {
        "deployment_mode": args.deployment_mode,
        "skip_config_message": args.skip_config_message,
        "email_address": args.email_address,
        "base_os": args.base_os,
        "bucket": args.bucket,
        "ssh_keypair": args.ssh_keypair,
        "cluster_name": args.name,
        "cluster_id": args.name,
        "region": args.region,
        # The CDK app runs as its own process and would otherwise resolve
        # credentials from the ambient environment.
        "aws_profile": _aws_profile,
        # or None: the cdk context line filters on `is not None`, so an empty
        # list would be passed as the literal "[]".
        "client_ip": normalize_cidr_input(args.client_ip) or None,
        "vpc_id": args.vpc_id,
        "vpc_cidr": args.vpc_cidr,
        "partition": _sts_caller_identity.get("Partition"),
        "account_id": _sts_caller_identity.get("Account"),
        "public_subnets": args.public_subnets,
        "private_subnets": args.private_subnets,
        "fs_apps_provider": args.fs_apps_provider,
        "fs_apps": args.fs_apps,
        "fs_data_provider": args.fs_data_provider,
        "fs_data": args.fs_data,
        "create_es_service_role": False,
        "os_domain": _os_domain_arg,
        # CDK reads os_endpoint, not os_domain, so --os-domain has to seed both
        # or the requested domain is silently ignored and a new one is created.
        # os_endpoint must stay scheme-less: cdk_construct builds the Dashboards
        # URL as f"https://{os_endpoint}/..." without checking for a scheme.
        "os_endpoint": (
            urlparse(_os_domain_arg).netloc or _os_domain_arg if _os_domain_arg else None
        ),
        "prefix_list_id": None,
        "prefix_list_id_ipv6": None,
        "client_ipv6": normalize_cidr_input(args.client_ipv6) or None,
        "tls_certificate": args.tls_certificate,
    }

    try:
        # We need to get the default region for the user’s partition before we can build the clients to get the list of regions to show in the prompt, so we will build a temporary client here with the default region to get the list of regions, then re-build the clients after the user selects their region
        default_region = get_default_region(
            sts_partition=install_parameters["partition"]
        )
        client_ec2 = build_boto3_client(
            service_name="ec2", region_name=default_region, aws_profile=_aws_profile
        )
        client_ssm = build_boto3_client(
            service_name="ssm", region_name=default_region, aws_profile=_aws_profile
        )

        # Fetching  all AMIs
        # note: 999-my-ami-defaults.yaml will override any AMI values for the region specified in the config file if present, this allows us to have custom AMI values for certain regions without having to maintain a full RegionMap.d file
        with spinner("Fetching all AMIs from `region_map.d` folder ..."):
            try:
                _region_map = get_ami_mapping()

                if _region_map is None:
                    logger.error("No AMI entries found in `region_map.d`. Exiting...")
                    sys.exit(1)
                else:
                    # Merge RegionMap to the install properties
                    _get_install_properties = {
                        **_get_install_properties,
                        "RegionMap": _region_map,
                    }

                logger.debug(f"AMI map: {_region_map}")
            except Exception as err:
                logger.error(f"Error loading the AMI map: {err}")
                sys.exit(1)

        # Display Config Message disclaimer
        if not install_parameters.get("skip_config_message"):
            _config_choice = questionary.select(
                _(
                    "EDH will create AWS resources using the default parameters specified in {config_file}.\n"
                    "Make sure you have read, reviewed and updated them (if needed). Continue?"
                ).format(config_file=_config_display),
                choices=[
                    _("Continue"),
                    _("Abort"),
                ],
                default=_("Continue"),
                style=constants.EDH_STYLE,
            ).unsafe_ask()
            if _config_choice == _("Abort"):
                console.print(_("[yellow]Aborted by user.[/yellow]"))
                sys.exit(0)
        # End of config message disclaimer

        # Begin Region
        if not install_parameters.get("region"):
            try:
                with spinner("Fetching available AWS regions for your AWS account ..."):
                    region_codes = [
                        r["RegionName"]
                        for r in client_ec2.describe_regions(AllRegions=False).get(
                            "Regions", []
                        )
                    ]
                    region_meta = _fetch_region_metadata(client_ssm, region_codes)
            except Exception as err:
                logger.error(f"Error fetching AWS regions: {err}")
                sys.exit(1)

            if not region_meta:
                logger.error("No AWS regions available to select. Exiting...")
                sys.exit(1)

            install_parameters["region"] = questionary.select(
                _("Select the region where you want to deploy your EDH cluster:"),
                instruction=_(
                    "(Your data will reside in the region you select. "
                    "Country code [CC] is shown to help with data-residency.)"
                ),
                choices=_build_region_choices(region_meta),
                use_search_filter=True,
                use_jk_keys=False,
                default=default_region,
                style=constants.EDH_STYLE,
            ).unsafe_ask()
        # End Region

        # At this point we have the region, we will re-build the clients with the correct region for validation and later use
        logger.debug(
            f"User selected region: {install_parameters['region']}, creating clients with this region for validation and use in CDK deployment"
        )

        with spinner("Building boto3 clients ..."):
            import time as _time  # local alias; avoids shadowing any top-level time import

            _boto_build_t0 = _time.monotonic()
            logger.debug(
                f"boto3 client build: starting batch of 11 clients "
                f"(SOCA_BOTO3_SHARED_SESSION="
                f"{os.environ.get('SOCA_BOTO3_SHARED_SESSION', 'on')})"
            )
            client_ec2 = build_boto3_client(
                service_name="ec2",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_ssm = build_boto3_client(
                service_name="ssm",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_sts = build_boto3_client(
                service_name="sts",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_s3_resource = build_boto3_client(
                service_name="s3",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
                resource=True,
            )
            client_s3 = build_boto3_client(
                service_name="s3",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_efs = build_boto3_client(
                service_name="efs",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_fsx = build_boto3_client(
                service_name="fsx",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            # "es" is the OpenSearch Service control-plane client; it exposes
            # list_domain_names / describe_elasticsearch_domain for re-use discovery.
            client_es = build_boto3_client(
                service_name="es",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_cloudformation = build_boto3_client(
                service_name="cloudformation",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_iam = build_boto3_client(
                service_name="iam",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_kms = build_boto3_client(
                service_name="kms",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_secretsmanager = build_boto3_client(
                service_name="secretsmanager",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            client_acm = build_boto3_client(
                service_name="acm",
                region_name=install_parameters["region"],
                aws_profile=_aws_profile,
            )
            _boto_build_elapsed = _time.monotonic() - _boto_build_t0
            logger.debug(
                f"boto3 client build: completed batch of 11 clients in "
                f"{_boto_build_elapsed:.2f}s "
                f"(avg {_boto_build_elapsed * 100:.0f}ms/client)"
            )

        logger.debug(
            "Re-built boto3 clients with user-selected region for validation and use in CDK deployment"
        )

        if args.prefix_list_id:
            with spinner(message=_("Validating EC2 Prefix List ID ... ")):
                _pl_info = check_prefix_list(
                    ec2_client=client_ec2, prefix_list_id=args.prefix_list_id
                )
                # note: check_prefix_list() already verify if the Address family is either IPv4 or IPv6 and exit otherwise.
                if _pl_info.get("AddressFamily") == "IPv4":
                    install_parameters["prefix_list_id"] = args.prefix_list_id
                elif _pl_info.get("AddressFamily") == "IPv6":
                    install_parameters["prefix_list_id_ipv6"] = args.prefix_list_id

        # Performing KMS key alias check to pre-generate service default KMS key Aliases if needed
        with spinner("Performing KMS key alias check ..."):
            kms_prepare_account_aliases(client=client_kms)

        if args.skip_cmk_checks:
            logger.warning(
                "Skipping Customer Managed KMS Key policy validation checks as per user request. Make sure you have the right permissions set on your KMS keys to avoid deployment failure. See documentation https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/encryption-everywhere-with-kms/"
            )
        else:
            with spinner("Checking Customer Managed KMS Key permissions ..."):
                _kms_keys = extract_kms_keys(_get_install_properties)
                # example output
                # [{'path': 'Config.storage.kms_key_id', 'value': 'arn:aws:kms:eu-west-1:redacted:key/redacted'}, {'path': 'Config.login_node.volume_kms_key_id', 'value': 'alias/aws/ebs'},
                # {'path': 'Config.controller.volume_kms_key_id', 'value': 'arn:aws:kms:eu-west-1:redacted:key/redacted'}]
                if _kms_keys:
                    for kms_key in _kms_keys:
                        if not kms_key["value"].startswith("alias/"):
                            logger.info(
                                f"Verifying permissions for KMS Key referenced at {kms_key['path']}: {kms_key['value']}"
                            )
                            if not check_kms_key_principals(
                                kms_client=client_kms,
                                key_id=kms_key["value"],
                                account_id=install_parameters["account_id"],
                                require_cloudwatch=(
                                    True
                                    if "logging.kms_key_id" in kms_key["path"]
                                    or kms_key["path"] == "Config.kms_key_id"
                                    else False
                                ),
                            ):
                                logger.error(
                                    f"KMS Key {kms_key['value']} referenced at {kms_key['path']} does not have the required permissions. Please update the KMS key policy to include the required permissions and try again. See documentation https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/encryption-everywhere-with-kms/"
                                )
                                sys.exit(1)

        # Verify if we have the default Service Linked Role for OpenSearch. EDH will create it if needed
        with spinner("Validating OpenSearch SLR ..."):
            try:
                logger.debug(f"Validating OpenSearch SLR")
                _iam_paginator = client_iam.get_paginator("list_roles")
                _iam_iter = _iam_paginator.paginate(
                    PathPrefix="/aws-service-role/opensearchservice.amazonaws.com"
                )
                for _page in _iam_iter:
                    logger.debug(f"Processing Role page: {_page}")
                    if not _page.get("Roles", []):
                        install_parameters["create_es_service_role"] = True
                        break

            except ClientError as err:
                logger.error(
                    f"Unable to determine if you have a ServiceLinked Role created on your account for OpenSearch. Verify your IAM permissions: {err} "
                )
                sys.exit(1)

        if not install_parameters.get("cluster_name"):
            with spinner(message=_("Checking which names are available")):
                _taken_stack_names = InstallParameters.list_taken_stack_names(
                    install_parameters["region"]
                )

            _cluster_name_rules = inline_validate_with(
                InstallParameters, "cluster_name"
            )

            def _validate_cluster_suffix(value: str):
                # The prompt collects the suffix, so the model's rules run against
                # the full name it becomes. The taken-name test is here rather than
                # after the prompt returns so its message lands under the field.
                _full_name = f"edh-{value.lower()}"
                _rules = _cluster_name_rules(_full_name)
                if _rules is not True:
                    return _rules
                if _full_name in _taken_stack_names:
                    return _("{name} already exists in {region}").format(
                        name=_full_name, region=install_parameters["region"]
                    )
                return True

            while True:
                _cluster_suffix = questionary.text(
                    _(
                        "Please provide your EDH environment name (edh- is automatically added as a prefix):"
                    ),
                    instruction="edh-",
                    validate=_validate_cluster_suffix,
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
                install_parameters["cluster_name"] = f"edh-{_cluster_suffix.lower()}"
                install_parameters["cluster_id"] = f"edh-{_cluster_suffix.lower()}"
                try:
                    # The listing is empty for a region it cannot read, so the
                    # authoritative check still runs and re-asks rather than
                    # failing at model construction with the answers discarded.
                    with spinner(
                        message=_("Checking if name is available on Cloudformation")
                    ):
                        InstallParameters._validate_cluster_name_unique(
                            cluster_name=install_parameters["cluster_name"],
                            region=install_parameters["region"],
                        )
                    break
                except ValueError as _err:
                    logger.error(str(_err))
            logger.debug(
                f"User specified cluster name: {install_parameters['cluster_name']}"
            )
        else:
            # automatically add `edh-` prefix when custom --name is specified via CLI
            # 15 char max size will still be validated automatically later via model
            if not install_parameters.get("cluster_name").startswith("edh-"):
                install_parameters["cluster_name"] = (
                    f"edh-{install_parameters.get('cluster_name').lower()}"
                )
                install_parameters["cluster_id"] = install_parameters.get(
                    "cluster_name"
                )

                logger.warning(
                    f"Specified --name does not start with edh-. Cluster name will be {install_parameters['cluster_name']}"
                )

        # Email precedence: CLI --email (already in email_address) > Config.email
        # from the config file (CI/CD / unattended) > interactive prompt.
        if not install_parameters.get("email_address"):
            _config_email = _get_install_properties.get("Config", {}).get("email")
            if _config_email:
                if isinstance(_config_email, str):
                    _config_email = [_config_email]
                _email_check = inline_validate_with(InstallParameters, "email_address")(
                    _config_email
                )
                if _email_check is not True:
                    logger.error(f"Config.email: {_email_check}")
                    sys.exit(1)
                install_parameters["email_address"] = _config_email
                logger.debug(
                    f"Using Config.email from config file (skipping prompt): {_config_email}"
                )
            else:
                install_parameters["email_address"] = [
                    questionary.text(
                        _("Email address for cluster notifications:"),
                        validate=lambda val: inline_validate_with(
                            InstallParameters, "email_address"
                        )([val]),
                        style=constants.EDH_STYLE,
                    ).unsafe_ask()
                ]
                logger.debug(
                    f"User specified email address: {install_parameters['email_address']}"
                )
        # Mirror the resolved list into Config.email so it lands in the Config/SSM
        # tree for downstream consumers (e.g. tls_certs.acme.email
        # defaults to email[0]).
        _get_install_properties.setdefault("Config", {})["email"] = install_parameters[
            "email_address"
        ]

        # Cert resolution: 3 modes
        #   1. install_parameters["tls_certificate"] is an ARN (str
        #      starting with "arn:") -> use it as-is, no prompt.
        #   2. install_parameters["tls_certificate"] == TLS_CERTIFICATE_AUTO
        #      -> headless auto-create path (matches "create" prompt choice).
        #   3. install_parameters["tls_certificate"] is falsy -> show
        #      the interactive prompt.
        TLS_CERTIFICATE_AUTO = "auto"
        _cert_initial = install_parameters.get("tls_certificate")
        _cert_is_auto = _cert_initial == TLS_CERTIFICATE_AUTO
        if _cert_is_auto:
            # Clear the sentinel so the create-path code below sets the real ARN.
            install_parameters["tls_certificate"] = None

        # Set by the prompt below when it runs. None means nothing was asked --
        # either an ARN was passed, or the config already decided.
        _webui_choice = None

        # Resolve the config BEFORE deciding whether to ask. Without this the
        # prompt ran whenever no ARN was passed, so an overlay that set
        # tls_certs.web_ui.provider was asked about anyway and then overwritten
        # by the answer -- the reverse of the documented CLI > config > prompt
        # order, and silent, because the operator's file simply had no effect.
        _webui_tls_cert = ensure_config_path(
            _get_install_properties, "Config", "tls_certs", "web_ui"
        )
        _webui_preset = resolve_web_ui_cert_selection(config=_webui_tls_cert)
        if _webui_preset["error"]:
            logger.error(_webui_preset["error"])
            sys.exit(1)

        if not install_parameters.get("tls_certificate"):
            if _cert_is_auto:
                _cert_choice = "create"
                logger.info(
                    "TLS: --tls-certificate auto -> using EDH default self-signed cert "
                    "(create-if-missing). Self-signed; not for production."
                )
            elif not _webui_preset["needs_prompt"]:
                _cert_choice = web_ui_choice_to_config(_webui_preset["provider"])[
                    "listener_default"
                ]
                logger.info(
                    "TLS: web UI certificate provider "
                    f"'{_webui_preset['provider']}' comes from the config file, so "
                    "the question is skipped. EDH self-signs the listener now and "
                    "attaches the real certificate after the deploy."
                )
            elif not sys.stdin.isatty():
                _cert_choice = "create"
                logger.info("TLS: web UI certificate: self-signed (no terminal to ask)")
            else:
                # ONE question for the web UI certificate, covering both what the
                # listener is given at stack creation and what EDH keeps renewing
                # afterwards. Those are two mechanisms but one decision, and
                # asking them separately produced two prompts a few screens apart
                # that both read as "what certificate does the web UI serve?".
                _webui_choice = questionary.select(
                    _(
                        "How would you like to configure the web UI certificate? "
                        "(can be changed after install)"
                    ),
                    choices=[
                        Choice(
                            title=_title,
                            value=_value,
                            description=_description,
                            disabled=_disabled,
                        )
                        for _title, _value, _description, _disabled in web_ui_cert_choice_rows(
                            create_help=_(
                                "Self-signed certificate in AWS Certificate Manager "
                                "(ACM). Browsers show a warning."
                            ),
                            existing_help=_(
                                "An issued ACM certificate. Does not need to be "
                                "exportable."
                            ),
                            letsencrypt_help=_(
                                "Needs a public hostname in a Route53 hosted zone in "
                                "this account."
                            ),
                        )
                    ],
                    style=constants.EDH_STYLE,
                    default=WEB_UI_CHOICE_CREATE,
                ).unsafe_ask()
                # 'letsencrypt' and 'byo' still need a certificate at stack
                # creation, because a listener cannot be created without one.
                # Both therefore resolve the EDH self-signed default here and
                # have the real certificate attached after the deploy.
                _cert_choice = web_ui_choice_to_config(_webui_choice)[
                    "listener_default"
                ]
            if _cert_choice == "existing":
                with spinner("Fetching ACM certificates ..."):
                    _acm_certs = list_acm_certificates(acm_client=client_acm)

                if not _acm_certs:
                    logger.error(
                        f"No issued certificates found in ACM for region {install_parameters['region']}."
                    )
                    sys.exit(1)

                _cert_domain_w = max(len(c["domain_name"]) for c in _acm_certs)
                install_parameters["tls_certificate"] = questionary.select(
                    _("Select the ACM certificate to use:"),
                    choices=[
                        Choice(
                            title=f"{c['domain_name']:<{_cert_domain_w}}  {c['certificate_arn']}",
                            value=c["certificate_arn"],
                        )
                        for c in _acm_certs
                    ],
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
            else:
                with spinner("Checking for existing EDH default certificate ..."):
                    _acm_certs = list_acm_certificates(acm_client=client_acm)

                _existing_default = next(
                    (
                        c
                        for c in _acm_certs
                        if c["domain_name"] == "EDH.DEFAULT.CREATE.YOUR.OWN.CERTIFICATE"
                    ),
                    None,
                )

                if _existing_default:
                    install_parameters["tls_certificate"] = _existing_default[
                        "certificate_arn"
                    ]
                    # Say WHY this is being used, because after choosing
                    # letsencrypt or byo it otherwise reads as the choice having
                    # been ignored. The listener cannot be created without a
                    # certificate, so this one holds the place until the real one
                    # is attached.
                    if _webui_choice in {
                        WEB_UI_CHOICE_LETSENCRYPT,
                        WEB_UI_CHOICE_BYO,
                    }:
                        logger.info(
                            "Using the EDH self-signed certificate as the listener's "
                            "starting certificate: "
                            f"{_existing_default['certificate_arn']}. Your chosen "
                            "certificate is attached after the deploy, so the web UI "
                            "warns in the browser until then."
                        )
                    else:
                        logger.info(
                            f"Using existing EDH default certificate: {_existing_default['certificate_arn']}"
                        )
                else:
                    with spinner(
                        "Creating self-signed certificate and uploading it to ACM ..."
                    ):
                        _new_cert_arn = (
                            create_self_signed_certificate_and_upload_to_acm(
                                acm_client=client_acm
                            )
                        )

                    with spinner("Waiting for certificate to be in ISSUED state ..."):
                        for _attempt in range(30):
                            _acm_certs = list_acm_certificates(
                                acm_client=client_acm, certificate_arn=_new_cert_arn
                            )
                            if _acm_certs:
                                break
                            time.sleep(2)
                        else:
                            logger.error(
                                "Certificate did not reach ISSUED state within 60 seconds."
                            )
                            sys.exit(1)

                    install_parameters["tls_certificate"] = _new_cert_arn

            logger.debug(
                f"User selected ACM certificate: {install_parameters['tls_certificate']}"
            )

        # What EDH manages for the web UI from here on. A prompt answer wins; with
        # no prompt the config preset resolved above stands.
        if _webui_choice is not None:
            _webui_map = web_ui_choice_to_config(_webui_choice)
            _webui_provider = _webui_map["provider"]
            _webui_source = "prompt"
            _webui_hostname = str(_webui_tls_cert.get("hostname") or "")
            if _webui_map["needs_hostname"]:
                _webui_hostname = questionary.text(
                    _("What hostname will users open the web UI on?"),
                    default=_webui_hostname,
                    validate=dcv_hostname_prompt_validator(),
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
        else:
            _webui_provider = _webui_preset["provider"]
            _webui_hostname = _webui_preset["hostname"]
            _webui_source = _webui_preset["source"]

        if _webui_provider != WebUiCertProvider.EXISTING.value:
            try:
                _webui_hostname = validate_stream_hostname(_webui_hostname)
            except ValueError as _exc:
                logger.error(
                    f"web UI certificate provider is '{_webui_provider}' (from "
                    f"{_webui_source}) and needs a hostname: {_exc}. Set "
                    "Config.tls_certs.web_ui.hostname."
                )
                sys.exit(1)
            _webui_tls_cert["hostname"] = _webui_hostname
        _webui_tls_cert["provider"] = _webui_provider
        logger.debug(
            f"web UI certificate: provider={_webui_provider} (from {_webui_source}) "
            f"hostname={_webui_hostname!r}"
        )

        # ----------------------------------------------- DCV gateway certificate
        # Configured separately from the ALB certificate above because the two have
        # different requirements: an ALB consumes an ACM ARN and never sees a private
        # key, while the gateway needs the key material ON THE HOST and therefore an
        # EXPORTABLE certificate. One certificate can serve both, which is what the
        # "same as the web UI" choice expresses.
        #
        # Precedence matches the email prompt above: CLI flag > config file >
        # interactive prompt. A config file that still carries the self_signed default
        # counts as "not configured" and prompts, so the prompt is reachable without
        # deleting keys from default_config.yml; an explicit
        # --dcv-cert-provider self_signed skips it.
        _dcv_tls_cert = ensure_config_path(
            _get_install_properties, "Config", "tls_certs", "dcv_gateway"
        )
        # The precedence decision itself is install_model.resolve_dcv_cert_selection()
        # so it is unit-tested without a TTY, the same reason base_os_choice_rows()
        # exists. Only the prompts and the AWS lookups live here.
        _dcv = resolve_dcv_cert_selection(
            provider_cli=args.dcv_cert_provider,
            hostname_cli=args.dcv_stream_hostname,
            acm_arn_cli=args.dcv_acm_certificate_arn,
            config=_dcv_tls_cert,
        )
        if _dcv["error"]:
            logger.error(_dcv["error"])
            sys.exit(1)

        _dcv_provider = _dcv["provider"]
        _dcv_hostname = _dcv["hostname"]
        _dcv_cert_arn = _dcv["acm_certificate_arn"]
        _dcv_reuse_webui = _dcv["reuse_webui"]
        _dcv_provider_source = _dcv["source"]
        if _dcv["needs_prompt"] and not sys.stdin.isatty():
            _dcv["needs_prompt"] = False
            _dcv_provider = DcvCertProvider.SELF_SIGNED.value
            logger.info(
                f"DCV gateway certificate: {_dcv_provider} (no terminal to ask)"
            )

        # The web UI certificate's own details, needed to decide whether it can be
        # reused. Read once, whether the reuse came from the prompt or from
        # --dcv-acm-certificate-arn same.
        _dcv_webui_cert = None
        _dcv_webui_arn = install_parameters.get("tls_certificate")
        if _dcv["needs_prompt"] or _dcv_reuse_webui:
            if _dcv_webui_arn:
                with spinner(
                    "Checking whether the web UI certificate can also serve DCV ..."
                ):
                    _dcv_webui_lookup = list_acm_certificates(
                        acm_client=client_acm, certificate_arn=_dcv_webui_arn
                    )
                _dcv_webui_cert = (
                    _dcv_webui_lookup[0] if _dcv_webui_lookup else None
                )

        if _dcv["needs_prompt"]:
            _dcv_choice = questionary.select(
                _(
                    "How would you like to configure the DCV streaming gateway "
                    "certificate? (can be changed after install)"
                ),
                choices=[
                    Choice(
                        title=_title,
                        value=_value,
                        description=_description,
                        disabled=_disabled,
                    )
                    for _title, _value, _description, _disabled in dcv_cert_choice_rows(
                        webui_cert=_dcv_webui_cert,
                        self_signed_help=_(
                            "Browsers show a warning."
                        ),
                        reuse_help=_(
                            "Must be exportable and cover the DCV hostname."
                        ),
                        acm_help=_(
                            "Must be exportable. Renewed by ACM."
                        ),
                        acm_acme_help=_(
                            "Private key stays on the gateway. Needs a public "
                            "hostname and a one-time DNS validation record."
                        ),
                        letsencrypt_help=_(
                            "Needs a public hostname in a Route53 hosted zone in "
                            "this account."
                        ),
                        reuse_blocked_help=_("Cannot be reused: {reasons}"),
                        # questionary does no wrapping of its own; same margin the
                        # base OS prompt uses.
                        width=shutil.get_terminal_size(fallback=(80, 24)).columns - 2,
                    )
                ],
                default=DcvCertProvider.SELF_SIGNED.value,
                style=constants.EDH_STYLE,
            ).unsafe_ask()

            if _dcv_choice == DCV_CERT_REUSE_WEBUI:
                # Not a provider: reuse IS the acm provider, pointed at the ALB's ARN.
                _dcv_reuse_webui = True
                _dcv_provider = DcvCertProvider.ACM.value
            else:
                _dcv_provider = _dcv_choice

            if _dcv_provider != DcvCertProvider.SELF_SIGNED.value:
                _dcv_hostname = questionary.text(
                    _("Hostname browsers will use for DCV streaming:"),
                    default=_dcv_hostname,
                    validate=dcv_hostname_prompt_validator(
                        reuse_cert=_dcv_webui_cert if _dcv_reuse_webui else None
                    ),
                    style=constants.EDH_STYLE,
                ).unsafe_ask()

            # The config file may already name the ARN, in which case there is
            # nothing to pick. resolve_dcv_cert_selection() only reads it when the
            # provider also came from the config or the CLI.
            if _dcv_provider == DcvCertProvider.ACM.value and not _dcv_reuse_webui:
                _dcv_cert_arn = _dcv_cert_arn or str(
                    _dcv_tls_cert.get("acm_certificate_arn") or ""
                ).strip()

            if (
                _dcv_provider == DcvCertProvider.ACM.value
                and not _dcv_reuse_webui
                and not _dcv_cert_arn
            ):
                with spinner("Fetching ACM certificates ..."):
                    _dcv_acm_certs = list_acm_certificates(acm_client=client_acm)
                # EVERY issued certificate is listed, with the ineligible ones
                # carrying their reason. A filtered list would make a certificate the
                # operator can see in the console look like an EDH bug rather than a
                # property of the certificate -- and export cannot be switched on
                # afterwards, so the reason is the actionable part.
                _dcv_acm_rows = [
                    (_cert, acm_cert_dcv_blockers(_cert, hostname=_dcv_hostname))
                    for _cert in _dcv_acm_certs
                ]
                _dcv_domain_w = max(
                    [len(_cert["domain_name"]) for _cert, _ in _dcv_acm_rows] or [0]
                )
                _dcv_cert_arn = questionary.select(
                    _("Select the exportable ACM certificate for the DCV gateway:"),
                    choices=[
                        Choice(
                            title=(
                                f"{_cert['domain_name']:<{_dcv_domain_w}}  "
                                f"{_cert['certificate_arn']}"
                            ),
                            value=_cert["certificate_arn"],
                            disabled="; ".join(_blockers) if _blockers else None,
                        )
                        for _cert, _blockers in _dcv_acm_rows
                    ]
                    + [
                        Choice(
                            title=_(
                                "Set it after the install with "
                                "`edhctl cert set --from-acm`"
                            ),
                            value="",
                        )
                    ],
                    style=constants.EDH_STYLE,
                ).unsafe_ask()

        # Every non-self_signed provider needs the hostname: it is the name the
        # certificate must cover and the name the gateway validates the served
        # certificate against. Failing here is the whole point of collecting it --
        # the alternative is a successful deploy whose gateway rejects its own
        # certificate at first boot.
        if _dcv_provider != DcvCertProvider.SELF_SIGNED.value:
            try:
                _dcv_hostname = validate_stream_hostname(_dcv_hostname)
            except ValueError as _exc:
                logger.error(
                    f"DCV certificate provider {_dcv_provider!r} (from "
                    f"{_dcv_provider_source}) needs a streaming hostname: {_exc}. "
                    "Set --dcv-stream-hostname or "
                    "Config.tls_certs.dcv_gateway.hostname."
                )
                sys.exit(1)

        if _dcv_provider == DcvCertProvider.ACM.value:
            if _dcv_reuse_webui:
                if not _dcv_webui_arn:
                    logger.error(
                        "Cannot reuse the web UI certificate: none was selected."
                    )
                    sys.exit(1)
                _dcv_cert_arn = _dcv_webui_arn

            if _dcv_cert_arn:
                # Measure the certificate now. Export cannot be enabled after
                # issuance, so a blocked certificate needs a different one -- telling
                # the operator at deploy time is the only useful moment.
                _dcv_candidate = (
                    _dcv_webui_cert
                    if (_dcv_webui_cert or {}).get("certificate_arn") == _dcv_cert_arn
                    else None
                )
                if _dcv_candidate is None:
                    with spinner("Validating the DCV ACM certificate ..."):
                        _dcv_lookup = list_acm_certificates(
                            acm_client=client_acm, certificate_arn=_dcv_cert_arn
                        )
                    _dcv_candidate = _dcv_lookup[0] if _dcv_lookup else None
                if _dcv_candidate is None:
                    logger.error(
                        f"{_dcv_cert_arn} was not found as an ISSUED certificate in "
                        f"{install_parameters['region']}."
                    )
                    sys.exit(1)
                _dcv_blockers = acm_cert_dcv_blockers(
                    _dcv_candidate, hostname=_dcv_hostname
                )
                if _dcv_blockers:
                    logger.error(
                        f"{_dcv_cert_arn} cannot serve the DCV gateway because "
                        f"{'; and '.join(_dcv_blockers)}."
                    )
                    sys.exit(1)
            else:
                # Deferred ARN. Supported on purpose (the cert can be set after
                # deploy with `edhctl cert set --from-acm`), so this is a notice, not
                # an error.
                logger.info(
                    "DCV certificate provider is acm with no ARN yet. The gateway "
                    "serves self-signed until you run `edhctl cert set --target "
                    "dcv-gateway --from-acm <arn> --now`. The certificate must be "
                    f"tagged edh:ClusterId={install_parameters['cluster_id']} to "
                    "authorize this cluster to export it."
                )
            _dcv_tls_cert["acm_certificate_arn"] = _dcv_cert_arn

        _dcv_tls_cert["provider"] = _dcv_provider
        _dcv_tls_cert["hostname"] = _dcv_hostname

        logger.debug(
            f"DCV gateway certificate: provider={_dcv_provider} (from "
            f"{_dcv_provider_source}) hostname={_dcv_hostname!r} "
            f"arn={_dcv_cert_arn!r}"
        )

        # --------------------------------------- how many ACME certificates
        # Asked last, because it is only meaningful once the targets are known
        # use ACME, and only asked at all when at least one does. With a single
        # ACME target the shared row is disabled: one certificate naming one host
        # is what discrete already produces.
        _acme_targets = []
        if _webui_provider == WebUiCertProvider.LETSENCRYPT.value:
            _acme_targets.append(("web UI", _webui_hostname))
        if _dcv_provider == DcvCertProvider.LETSENCRYPT.value:
            _acme_targets.append(("DCV gateway", _dcv_hostname))

        _acme_cfg = ensure_config_path(
            _get_install_properties, "Config", "tls_certs", "acme"
        )
        if _acme_targets:
            _mode_configured = str(_acme_cfg.get("mode") or "").strip().lower()
            if _mode_configured and _mode_configured != AcmeMode.DISCRETE.value:
                _acme_mode = _mode_configured
                logger.debug(f"ACME mode from config: {_acme_mode}")
            elif not sys.stdin.isatty():
                _acme_mode = _mode_configured or AcmeMode.DISCRETE.value
                logger.info(f"ACME mode: {_acme_mode} (no terminal to ask)")
            else:
                _acme_mode = questionary.select(
                    _("How many certificates should be obtained?"),
                    choices=[
                        Choice(
                            title=_title,
                            value=_value,
                            description=_description,
                            disabled=_disabled,
                        )
                        for _title, _value, _description, _disabled in acme_mode_choice_rows(
                            acme_target_count=len(_acme_targets),
                            discrete_help=_(
                                "The private key found on one host authenticates that "
                                "host and nothing else. Recommended."
                            ),
                            shared_help=_(
                                "One issuance instead of several, but the same private "
                                "key exists everywhere it is served."
                            ),
                            wildcard_help=_(
                                "Covers any name in the domain, including hosts "
                                "unrelated to this cluster, so a leaked key reaches "
                                "further than the cluster does."
                            ),
                            shared_needs_two=_("only one endpoint uses Let's Encrypt"),
                        )
                    ],
                    default=AcmeMode.DISCRETE.value,
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
            try:
                _acme_planned = acme_requested_names(
                    _acme_mode, [_h for _n, _h in _acme_targets]
                )
            except ValueError as _exc:
                logger.error(str(_exc))
                sys.exit(1)
            _acme_cfg["mode"] = _acme_mode
            logger.debug(
                f"ACME mode '{_acme_mode}' will request {_acme_planned} for "
                f"{[_n for _n, _h in _acme_targets]}"
            )

        # --------------------------------------- what was actually resolved
        # When the config answers the certificate questions there are no prompts
        # to show the operator what was chosen, and two of the three decisions
        # were only at debug level -- so a config-driven run told you almost
        # nothing. This prints the resolved plan whenever any target is managed,
        # which is the confirmation the skipped questions would have given.
        _plan_rows = []
        if _webui_provider != WebUiCertProvider.EXISTING.value:
            _plan_rows.append(("web UI (ALB)", _webui_provider, _webui_hostname))
        if _dcv_provider != DcvCertProvider.SELF_SIGNED.value:
            _plan_rows.append(
                ("DCV gateway (host)", _dcv_provider, _dcv_hostname)
            )

        if _plan_rows:
            _plan_lines = []
            _w = max(len(_r[0]) for _r in _plan_rows)
            for _label, _prov, _host in _plan_rows:
                _plan_lines.append(
                    f"  [bold #e8eef7]{_label:<{_w}}[/]  {_prov:<12} {_host}"
                )
            if _acme_targets:
                _plan_lines += [
                    "",
                    f"  ACME mode: {_acme_mode}",
                ]
                for _cert in _acme_planned:
                    _plan_lines.append(
                        f"  Will request: [bold #e8eef7]{', '.join(_cert)}[/]"
                    )
                if "staging" in str(_acme_cfg.get("directory_url") or ""):
                    _plan_lines += [
                        "",
                        "  Directory: Let's Encrypt STAGING. The certificate is real but",
                        "  its issuing root is untrusted, so browsers still warn.",
                    ]
            console.print(
                Panel(
                    "\n".join(_plan_lines),
                    border_style="cyan",
                    title="[bold #e8eef7]Certificate plan[/]",
                    padding=(1, 2),
                )
            )

        # --------------------------------------- the DNS records EDH will not create
        # One panel for every name, rather than one per target. Nothing in EDH
        # creates these records and neither load balancer exists until the stack
        # is deployed, so the end of the questions is the only place saying it
        # helps.
        _dns_rows = []
        if _webui_provider != WebUiCertProvider.EXISTING.value:
            _dns_rows.append((_webui_hostname, "cluster ALB"))
        if _dcv_provider != DcvCertProvider.SELF_SIGNED.value:
            _dns_rows.append((_dcv_hostname, "DCV frontend NLB"))

        if _dns_rows:
            _dns_lines = []
            for _name, _dest in _dns_rows:
                _dns_lines.append(
                    f"  [bold #e8eef7]{_name}[/] must resolve to the {_dest}."
                )
            _dns_lines += [
                "",
                "  EDH does NOT create these records. After the install, add a Route53",
                "  alias (or a CNAME) for each name. `edhctl cert list-targets` reports",
                "  the load balancer each one needs.",
                "",
                "  The certificate is served either way, but until a name resolves",
                "  nobody reaches it.",
            ]
            if _acme_targets:
                _dns_lines += [
                    "",
                    "  Let's Encrypt issuance itself does not need these records: DNS-01",
                    "  uses a TXT record in the hosted zone, so a certificate can be",
                    "  obtained before you add them.",
                ]
            if _dcv_provider == DcvCertProvider.ACM_ACME.value:
                _dns_lines += [
                    "",
                    "  ACM's ACME endpoint also needs a one-time validation CNAME for the",
                    "  DCV hostname. The last screen of the install shows it; ACM",
                    "  validates for up to 72 hours and the renewer issues after that.",
                ]
            console.print(
                Panel(
                    "\n".join(_dns_lines),
                    border_style="yellow",
                    title="[bold #e8eef7]DNS records you still have to create[/]",
                    padding=(1, 2),
                )
            )

        if not install_parameters.get("base_os"):
            # Rows are built by install_model.base_os_choice_rows() so the same logic is
            # unit-tested without a TTY. `value` stays the bare base_os token, which is
            # what --base-os and `qsub -l base_os=` take; the token is kept visible in
            # the title so whoever picks from this list knows what to type later.
            _base_os_choices = [
                Choice(title=_title, value=_value, description=_description)
                for _title, _value, _description in base_os_choice_rows(
                    preview_tag=_("PREVIEW"),
                    preview_help=_(
                        "Preview release. Not for production use."
                    ),
                    substitution_help=_(
                        "Unsupported roles run on another OS: {substitutions}."
                    ),
                    include_preview=args.preview,
                    # questionary does not wrap descriptions; the same margin
                    # _wrap_prompt() uses is applied here.
                    width=shutil.get_terminal_size(fallback=(80, 24)).columns - 2,
                )
            ]

            install_parameters["base_os"] = questionary.select(
                _(
                    "Select the default operating system for your EDH cluster (this can be changed post deployment):"
                ),
                choices=_base_os_choices,
                default="amazonlinux2023",
                style=constants.EDH_STYLE,
            ).unsafe_ask()
            logger.debug(f"User specified base OS: {install_parameters['base_os']}")

        _base_os_architectures: list = [
            _arch
            for _arch, _oses in (
                _region_map.get(install_parameters["region"]) or {}
            ).items()
            if (_oses or {}).get(install_parameters["base_os"])
        ]
        if not _base_os_architectures:
            logger.error(
                f"Base OS {install_parameters['base_os']} is not available for region {install_parameters['region']}. Exiting..."
            )
            sys.exit(1)
        logger.debug(
            f"Base OS {install_parameters['base_os']} available on architectures: {_base_os_architectures}"
        )

        # Gate A: probe each infrastructure role's AMI against its configured
        # instance types before any resource exists. describe_instance_types
        # cannot see a vendor restriction or the AMI's root snapshot floor, so
        # without this the first signal is a full stack rollback.
        if args.skip_ami_checks:
            install_parameters["skip_ami_checks"] = "true"
            logger.warning(
                "Skipping AMI launch checks as per user request. An AMI that restricts "
                "instance types, or whose root snapshot exceeds the configured volume "
                "size, fails at instance creation and rolls the stack back."
            )
        else:
            with spinner("Checking AMIs against the configured instance types ..."):
                _ami_rejections = preflight_ami_launch_checks(
                    client_ec2=client_ec2,
                    install_properties=_get_install_properties,
                    region=install_parameters["region"],
                    base_os=install_parameters["base_os"],
                    region_map=_region_map,
                )
            if _ami_rejections:
                resolve_ami_launch_rejections(
                    client_ec2=client_ec2,
                    rejections=_ami_rejections,
                    install_properties=_get_install_properties,
                )

        if not install_parameters.get("client_ip"):
            with spinner("Detecting your IPv4 address ..."):
                try:
                    detected_ip = detect_customer_ip(address_family="ipv4")
                    logger.debug(f"Detected customer IPv4 address: {detected_ip}")
                except Exception as err:
                    logger.error(f"Error detecting customer IPv4 address: {err}")
                    detected_ip = ""

            install_parameters["client_ip"] = normalize_cidr_input(
                questionary.text(
                    _wrap_prompt(
                        _(
                            "Client IPv4 CIDR(s) authorized to access EDH on TCP ports 443/22. Separate several with a comma or a space (this can be changed post-install):"
                        )
                    ),
                    validate=inline_validate_with(InstallParameters, "client_ip"),
                    style=constants.EDH_STYLE,
                    default=detected_ip,
                ).unsafe_ask()
            )
            logger.debug(f"User specified client IP: {install_parameters['client_ip']}")

        # Dual-stack: detect + prompt a separate IPv6 client range when IPv6 is enabled
        if _ipv6_enabled and not install_parameters.get("client_ipv6"):
            with spinner("Detecting your IPv6 address ..."):
                try:
                    detected_ipv6 = detect_customer_ip(address_family="ipv6")
                    logger.debug(f"Detected customer IPv6 address: {detected_ipv6}")
                except Exception as err:
                    logger.error(f"Error detecting customer IPv6 address: {err}")
                    detected_ipv6 = ""

            install_parameters["client_ipv6"] = normalize_cidr_input(
                questionary.text(
                    _wrap_prompt(
                        _(
                            "Client IPv6 CIDR(s) authorized to access EDH on TCP ports 443/22. Separate several with a comma or a space (this can be changed post-install):"
                        )
                    ),
                    validate=inline_validate_with(InstallParameters, "client_ipv6"),
                    style=constants.EDH_STYLE,
                    default=detected_ipv6,
                ).unsafe_ask()
            )
            logger.debug(
                f"User specified client IPv6: {install_parameters['client_ipv6']}"
            )

        if not install_parameters.get("deployment_mode"):
            # Show every ingress grant as a table rather than inlining the client
            # IPs in the prompt: the list is operator-dependent (unpredictable
            # prompt width) and the prompt cannot express WHERE the IPs land.
            # See _print_client_ip_table.
            _print_client_ip_table(
                client_ips=(install_parameters.get("client_ip") or [])
                + (install_parameters.get("client_ipv6") or []),
                cluster_id=install_parameters.get("cluster_id"),
                auto_mpl=bool(
                    _get_install_properties.get("Config", {})
                    .get("feature_flags", {})
                    .get("Networking", {})
                    .get("AutoManagedPrefixList", True)
                ),
                prefix_list_id=install_parameters.get("prefix_list_id"),
                prefix_list_id_ipv6=install_parameters.get("prefix_list_id_ipv6"),
            )
            install_parameters["deployment_mode"] = questionary.select(
                _wrap_prompt(
                    _(
                        "How should EDH be deployed?\n"
                        "  Public: Load balancers are placed in public subnets, with ingress restricted to the authorized sources listed above (this can be changed post-install).\n"
                        "  Private: Load balancers are placed in private subnets. Requires a VPN or Direct Connect for access."
                    )
                ),
                choices=[
                    Choice(
                        title=_(
                            "Public (Recommended) - Internet-facing load balancers, access restricted by firewall rules"
                        ),
                        value="public",
                    ),
                    Choice(
                        title=_(
                            "Private - Internal load balancers, requires VPN/Direct Connect. Not internet routable."
                        ),
                        value="private",
                    ),
                ],
                style=constants.EDH_STYLE,
                default="public",
            ).unsafe_ask()

        if not install_parameters.get("ssh_keypair"):
            with spinner("Fetching available SSH key pairs ..."):
                try:
                    _available_keypairs = InstallParameters._list_ssh_keypairs(
                        install_parameters["region"]
                    )
                except ValueError as e:
                    logger.error(str(e))
                    sys.exit(1)

                if not _available_keypairs:
                    logger.error(
                        f"No SSH key pairs found in {install_parameters['region']}. Create one first."
                    )
                    sys.exit(1)

            # Fixed-width columns keep values aligned across entries.
            # Widest key name sets column 1; key type is 3 chars; date is 10.
            _kp_name_w = max(len(kp["name"]) for kp in _available_keypairs)
            install_parameters["ssh_keypair"] = questionary.select(
                _("Choose the SSH keypair to use: "),
                choices=[
                    Choice(
                        title=f"{kp['name']:<{_kp_name_w}}  {kp['type']:<8}  {kp['created']}",
                        value=kp["name"],
                    )
                    for kp in _available_keypairs
                ],
                style=constants.EDH_STYLE,
            ).unsafe_ask()
            logger.debug(
                f"User specified SSH keypair: {install_parameters['ssh_keypair']}"
            )

        if not install_parameters.get("bucket"):
            # Accept the '?' picker sentinel through the field validator, then
            # branch on it. A real name still gets full pydantic format
            # validation here and the HeadBucket ownership check below; '?' can
            # never be a valid bucket name so there is no collision.
            _bucket_field_validate = inline_validate_with(InstallParameters, "bucket")

            def _bucket_or_list(value: str):
                if (value or "").strip() == "?":
                    return True
                return _bucket_field_validate(value)

            while True:
                _bucket_answer = questionary.text(
                    _wrap_prompt(
                        _(
                            "Enter the name of an S3 bucket that the application will use to store cluster data (or type '?' to list buckets you own):"
                        )
                    ),
                    validate=_bucket_or_list,
                    style=constants.EDH_STYLE,
                ).unsafe_ask()
                _bucket_answer = (_bucket_answer or "").strip()
                if _bucket_answer == "?":
                    _picked = _pick_s3_bucket(
                        region=install_parameters["region"],
                        aws_profile=_aws_profile,
                    )
                    if not _picked:
                        continue
                    _bucket_answer = _picked
                with spinner("Checking S3 Bucket permissions ..."):
                    try:
                        InstallParameters._validate_s3_bucket(_bucket_answer)
                        install_parameters["bucket"] = _bucket_answer
                        break
                    except ValueError as e:
                        logger.error(str(e))
            logger.debug(f"User specified S3 bucket: {install_parameters['bucket']}")

        if install_parameters.get("vpc_id") and install_parameters.get("vpc_cidr"):
            logger.error(
                "Both vpc_id and vpc_cidr are provided. Please provide only one of them."
            )
            sys.exit(1)

        # A private deployment places every entry point in a private subnet, so
        # no public subnet is selected or consumed and public_subnets is left
        # empty. Public deployments still need both lists.
        if install_parameters.get("vpc_id"):
            _subnets_error = supplied_subnets_error(
                deployment_mode=install_parameters.get("deployment_mode"),
                public_subnets=install_parameters.get("public_subnets"),
                private_subnets=install_parameters.get("private_subnets"),
            )
            if _subnets_error:
                logger.error(_subnets_error)
                sys.exit(1)

            if is_private_deployment(
                deployment_mode=install_parameters.get("deployment_mode")
            ):
                # Normalized rather than left unset: the CDK layer iterates this
                # list on the existing-VPC path (helpers/network.py) and None is
                # not iterable.
                install_parameters["public_subnets"] = (
                    install_parameters.get("public_subnets") or []
                )

        # CLI-supplied subnets need to match the format the interactive
        # picker stores ("<subnet-id>,<az>"). Bare IDs get enriched; entries
        # the user pre-formatted as "<id>,<az>" get validated against the
        # actual AZ in EC2 (mismatch errors fast, not cryptically at CFN
        # time). One DescribeSubnets call per VPC handles both.
        if install_parameters.get("vpc_id") and (
            install_parameters.get("public_subnets")
            or install_parameters.get("private_subnets")
        ):
            with spinner(
                f"Resolving AZs for CLI-supplied subnets in {install_parameters['vpc_id']} ..."
            ):
                try:
                    _vpc_subnets = InstallParameters._list_subnets(
                        region=install_parameters["region"],
                        vpc_id=install_parameters["vpc_id"],
                    )
                except ValueError as _e:
                    logger.error(f"Failed to look up subnets for AZ enrichment: {_e}")
                    sys.exit(1)
            _id_to_az = {s["subnet_id"]: s["az"] for s in _vpc_subnets}

            for _key in ("public_subnets", "private_subnets"):
                _items = install_parameters.get(_key) or []
                _enriched = []
                for _sn in _items:
                    _flag = f"--{_key.replace('_', '-')}"
                    if "," in _sn:
                        _id, _, _claimed_az = _sn.partition(",")
                        _id = _id.strip()
                        _claimed_az = _claimed_az.strip()
                        _real_az = _id_to_az.get(_id)
                        if not _real_az:
                            logger.error(
                                f"{_flag} {_id} not found in VPC "
                                f"{install_parameters['vpc_id']} (region "
                                f"{install_parameters['region']})."
                            )
                            sys.exit(1)
                        if _claimed_az != _real_az:
                            logger.error(
                                f"{_flag} {_id} is in AZ {_real_az}, not {_claimed_az} "
                                f"as supplied. Correct value: {_id},{_real_az}"
                            )
                            sys.exit(1)
                        _enriched.append(f"{_id},{_real_az}")
                    else:
                        _real_az = _id_to_az.get(_sn)
                        if not _real_az:
                            logger.error(
                                f"{_flag} {_sn} not found in VPC "
                                f"{install_parameters['vpc_id']} (region "
                                f"{install_parameters['region']})."
                            )
                            sys.exit(1)
                        _enriched.append(f"{_sn},{_real_az}")
                install_parameters[_key] = _enriched
            logger.debug(
                f"Validated/enriched CLI subnets: "
                f"public={install_parameters['public_subnets']}, "
                f"private={install_parameters['private_subnets']}"
            )

            # No picker runs on this path, so this is the only gate between a
            # supplied IPv4-only subnet and the deployment.
            if _ipv6_enabled:
                _no_ipv6: list = subnets_missing_ipv6(
                    selected_subnets=list(
                        install_parameters.get("public_subnets") or []
                    )
                    + list(install_parameters.get("private_subnets") or []),
                    ipv6_by_subnet_id={
                        s["subnet_id"]: s.get("ipv6_cidrs", []) for s in _vpc_subnets
                    },
                )
                if _no_ipv6:
                    logger.error(
                        f"Config.feature_flags.Networking.EnableIPv6 is set, so every "
                        f"supplied subnet needs an associated IPv6 CIDR. "
                        f"{', '.join(_no_ipv6)} "
                        f"{'does' if len(_no_ipv6) == 1 else 'do'} not. Assign an "
                        f"Amazon-provided IPv6 CIDR to these subnets, supply subnets "
                        f"that have one, or disable EnableIPv6."
                    )
                    sys.exit(1)

        if not install_parameters.get("vpc_id") and not install_parameters.get(
            "vpc_cidr"
        ):
            _vpc_choice = questionary.select(
                _("VPC configuration:"),
                choices=[
                    Choice(title=_("Create a new VPC"), value="new"),
                    Choice(title=_("Use an existing VPC"), value="existing"),
                ],
                style=constants.EDH_STYLE,
            ).unsafe_ask()

            if _vpc_choice == "new":
                with spinner("Fetching existing VPC CIDRs ..."):
                    try:
                        _existing_vpcs = InstallParameters._list_vpcs(
                            install_parameters["region"]
                        )
                        _existing_cidrs = [
                            ipaddress.ip_network(v["cidr"], strict=False)
                            for v in _existing_vpcs
                            if v.get("cidr")
                        ]
                    except ValueError as e:
                        logger.warning(f"Could not fetch existing VPCs: {e}")
                        _existing_cidrs = []

                if _existing_cidrs:
                    _vpc_table = Table(
                        show_header=True,
                        header_style="bold #ffcc00",
                        expand=True,
                        padding=(0, 1),
                    )
                    _vpc_table.add_column("VPC ID", style="#4db8ff")
                    _vpc_table.add_column("CIDR", style="#00cc66")
                    _vpc_table.add_column("Name", style="#e8eef7")
                    for v in _existing_vpcs:
                        if v.get("cidr"):
                            _vpc_table.add_row(
                                v["vpc_id"], v["cidr"], v.get("name", "")
                            )
                    console.print()
                    console.print(
                        Panel(
                            _vpc_table,
                            title=f"[bold #4db8ff]Existing VPCs in {install_parameters['region']}[/]",
                            border_style="cyan",
                            padding=(1, 2),
                        )
                    )

                _base_validate = inline_validate_with(InstallParameters, "vpc_cidr")

                def _validate_cidr_no_overlap(value: str) -> bool | str:
                    result = _base_validate(value)
                    if result is not True:
                        return result
                    new_net = ipaddress.ip_network(value, strict=False)
                    for existing in _existing_cidrs:
                        if new_net.overlaps(existing):
                            return f"CIDR {value} overlaps with existing VPC {existing}"
                    return True

                while True:
                    install_parameters["vpc_cidr"] = questionary.text(
                        _("VPC CIDR block (e.g. 10.0.0.0/16):"),
                        default="10.0.0.0/16",
                        validate=_validate_cidr_no_overlap,
                        style=constants.EDH_STYLE,
                    ).unsafe_ask()
                    break

                logger.debug(
                    f"User specified VPC CIDR: {install_parameters['vpc_cidr']}"
                )
            else:
                with spinner("Fetching VPCs ..."):
                    try:
                        # The IPv6 subnet count costs a region-wide
                        # DescribeSubnets, and only an IPv6 cluster reads it.
                        _available_vpcs = InstallParameters._list_vpcs(
                            install_parameters["region"],
                            count_ipv6_subnets=_ipv6_enabled,
                        )
                    except ValueError as e:
                        logger.error(str(e))
                        sys.exit(1)

                if not _available_vpcs:
                    logger.error(
                        f"No VPCs found in {install_parameters['region']}. Create one first."
                    )
                    sys.exit(1)

                # Fixed-width columns: VPC ID is 21 chars (prefix 'vpc-' + 17),
                # CIDR varies but cap to widest observed, name fills the rest.
                _vpc_id_w = max(len(v["vpc_id"]) for v in _available_vpcs)
                _vpc_cidr_w = max(len(v["cidr"]) for v in _available_vpcs)

                # A private deployment consumes no public subnet, so it only
                # needs the 2 private subnets the pickers below require.
                _private_only: bool = is_private_deployment(
                    deployment_mode=install_parameters.get("deployment_mode")
                )
                _min_subnets, _subnet_requirement = existing_vpc_subnet_requirement(
                    deployment_mode=install_parameters.get("deployment_mode")
                )

                def _vpc_ipv6_label(vpc: dict) -> str:
                    _cidrs = vpc.get("ipv6_cidrs", [])
                    return _cidrs[0] if _cidrs else "no IPv6"

                _vpc_ipv6_w = (
                    max(len(_vpc_ipv6_label(v)) for v in _available_vpcs)
                    if _ipv6_enabled
                    else 0
                )

                # Columns: ID, then both address families together, then name.
                def _vpc_title(vpc: dict) -> str:
                    _columns: list = [
                        f"{vpc['vpc_id']:<{_vpc_id_w}}",
                        f"{vpc['cidr']:<{_vpc_cidr_w}}",
                    ]
                    if _ipv6_enabled:
                        _columns.append(f"{_vpc_ipv6_label(vpc):<{_vpc_ipv6_w}}")
                    if vpc["name"]:
                        _columns.append(vpc["name"])
                    return "  ".join(_columns).rstrip()

                # With IPv6 requested, a VPC whose subnets cannot carry it is
                # shown with the shortfall and cannot be selected. questionary
                # needs at least one selectable choice, so no qualifying VPC at
                # all is the one case that has to stop the install.
                if _ipv6_enabled:
                    _qualifying_vpcs = [
                        v
                        for v in _available_vpcs
                        if not ipv6_shortfall_reason(
                            ipv6_subnet_count=v.get("ipv6_subnets", 0),
                            min_subnets=_min_subnets,
                        )
                    ]
                    if not _qualifying_vpcs:
                        logger.error(
                            f"Config.feature_flags.Networking.EnableIPv6 is set, but no VPC "
                            f"in {install_parameters['region']} has IPv6 CIDRs on enough "
                            f"subnets ({_min_subnets} needed: {_subnet_requirement}). Assign "
                            f"an Amazon-provided IPv6 CIDR to a VPC and its subnets, or "
                            f"disable EnableIPv6."
                        )
                        sys.exit(1)

                # A VPC that passes the picker can still be short on subnets, so
                # the selection is re-asked rather than aborted.
                while True:
                    install_parameters["vpc_id"] = questionary.select(
                        _("Select an existing VPC:"),
                        choices=[
                            Choice(
                                title=_vpc_title(v),
                                value=v["vpc_id"],
                                disabled=(
                                    ipv6_shortfall_reason(
                                        ipv6_subnet_count=v.get("ipv6_subnets", 0),
                                        min_subnets=_min_subnets,
                                    )
                                    or None
                                    if _ipv6_enabled
                                    else None
                                ),
                            )
                            for v in _available_vpcs
                        ],
                        style=constants.EDH_STYLE,
                    ).unsafe_ask()
                    logger.debug(
                        f"User specified VPC ID: {install_parameters['vpc_id']}"
                    )

                    with spinner("Fetching subnets ..."):
                        try:
                            _available_subnets = InstallParameters._list_subnets(
                                install_parameters["region"],
                                install_parameters["vpc_id"],
                            )
                        except ValueError as e:
                            logger.error(str(e))
                            sys.exit(1)

                    if len(_available_subnets) >= _min_subnets:
                        break

                    logger.error(
                        f"VPC {install_parameters['vpc_id']} has only {len(_available_subnets)} subnet(s). "
                        f"At least {_min_subnets} subnets are required ({_subnet_requirement})."
                    )
                    if len(_available_vpcs) < 2:
                        sys.exit(1)
                    logger.info("Select a different VPC, or press Ctrl-C to abort.")

                # Columns: ID, both address families together, then AZ and name.
                # The IPv6 CIDR is shown only when it is required, and a subnet
                # without one cannot be selected.
                _sn_id_w = max(len(s["subnet_id"]) for s in _available_subnets)
                _sn_cidr_w = max(len(s["cidr"]) for s in _available_subnets)
                _sn_az_w = max(len(s["az"]) for s in _available_subnets)

                def _subnet_ipv6_label(subnet: dict) -> str:
                    _cidrs = subnet.get("ipv6_cidrs", [])
                    return _cidrs[0] if _cidrs else "no IPv6"

                _sn_ipv6_w = (
                    max(len(_subnet_ipv6_label(s)) for s in _available_subnets)
                    if _ipv6_enabled
                    else 0
                )

                def _subnet_title(subnet: dict) -> str:
                    _columns: list = [
                        f"{subnet['subnet_id']:<{_sn_id_w}}",
                        f"{subnet['cidr']:<{_sn_cidr_w}}",
                    ]
                    if _ipv6_enabled:
                        _columns.append(f"{_subnet_ipv6_label(subnet):<{_sn_ipv6_w}}")
                    _columns.append(f"{subnet['az']:<{_sn_az_w}}")
                    if subnet["name"]:
                        _columns.append(subnet["name"])
                    return "  ".join(_columns).rstrip()

                _subnet_choices = [
                    Choice(
                        title=_subnet_title(s),
                        value=f"{s['subnet_id']},{s['az']}",
                        disabled=(
                            "no IPv6 CIDR configured"
                            if _ipv6_enabled and not s.get("ipv6_cidrs")
                            else None
                        ),
                    )
                    for s in _available_subnets
                ]

                if _private_only:
                    # Nothing to ask: no public subnet is used, and leaving the
                    # list empty keeps every subnet available to the private
                    # picker below.
                    install_parameters["public_subnets"] = []
                else:
                    while True:
                        install_parameters["public_subnets"] = questionary.checkbox(
                            _("Select at least 2 public subnets:"),
                            choices=_subnet_choices,
                            style=constants.EDH_STYLE,
                        ).unsafe_ask()
                        if len(install_parameters["public_subnets"]) >= 2:
                            break
                        logger.error("You must select at least 2 public subnets.")
                logger.debug(
                    f"User specified public subnets: {install_parameters['public_subnets']}"
                )

                _remaining_choices = [
                    c
                    for c in _subnet_choices
                    if c.value not in install_parameters["public_subnets"]
                ]

                while True:
                    install_parameters["private_subnets"] = questionary.checkbox(
                        _("Select at least 2 private subnets:"),
                        choices=_remaining_choices,
                        style=constants.EDH_STYLE,
                    ).unsafe_ask()
                    if len(install_parameters["private_subnets"]) >= 2:
                        break
                    logger.error("You must select at least 2 private subnets.")
                logger.debug(
                    f"User specified private subnets: {install_parameters['private_subnets']}"
                )

        # /apps and /data are decided independently: either may re-use an
        # existing filesystem while the other is created fresh. Re-use is only
        # offered inside an existing VPC, since the filesystem has to already be
        # reachable from the subnets this cluster will run in.
        _fs_candidates: list = None
        _claimed_fs: dict = {}
        # CIDRs of the subnets the nodes will run in. These are what an operator
        # can pre-authorize on a foreign filesystem, since the cluster's node
        # security groups do not exist until CDK creates them.
        _private_subnet_cidrs: list = []
        if install_parameters.get("vpc_id") and install_parameters.get(
            "private_subnets"
        ):
            _selected_subnet_ids = {
                _s.split(",")[0] for _s in install_parameters["private_subnets"]
            }
            try:
                _private_subnet_cidrs = [
                    _s["cidr"]
                    for _s in InstallParameters._list_subnets(
                        install_parameters["region"], install_parameters["vpc_id"]
                    )
                    if _s["subnet_id"] in _selected_subnet_ids and _s.get("cidr")
                ]
            except Exception as _err:
                logger.debug(f"Unable to resolve private subnet CIDRs: {_err}")
        _mount_point_purpose = {
            "apps": _("where applications will be installed"),
            "data": _("where user data will be stored"),
        }

        for _mount_point in ("apps", "data"):
            _purpose = _mount_point_purpose[_mount_point]
            _reuse_existing = False

            # --fs-<mount> names an existing filesystem; --fs-<mount>-provider alone creates a new one.
            if (
                not install_parameters.get(f"fs_{_mount_point}")
                and not install_parameters.get(f"fs_{_mount_point}_provider")
                and install_parameters.get("vpc_id")
            ):
                _reuse_existing = questionary.select(
                    _("Filesystem for /{mount_point} ({purpose}):").format(
                        mount_point=_mount_point, purpose=_purpose
                    ),
                    choices=[
                        Choice(title=_("Create a new filesystem"), value=False),
                        Choice(
                            title=_("Re-use an existing filesystem in this VPC"),
                            value=True,
                        ),
                    ],
                    style=constants.EDH_STYLE,
                ).unsafe_ask()

            # Re-use means BOTH the mount target and its provider, which is what
            # the interactive path below sets. --fs-<mount> supplies only the
            # first, so derive the second here rather than asking for it.
            if install_parameters.get(f"fs_{_mount_point}") and not (
                install_parameters.get(f"fs_{_mount_point}_provider")
            ):
                if _fs_candidates is None:
                    with spinner("Discovering EFS and FSx filesystems ..."):
                        _fs_discovery = discover_filesystems(
                            efs_client=client_efs,
                            fsx_client=client_fsx,
                            region=install_parameters["region"],
                            vpc_id=install_parameters["vpc_id"],
                        )
                    _fs_candidates = _fs_discovery.get("filesystems", [])
                    for _skipped_fs in _fs_discovery.get("skipped", []):
                        logger.debug(
                            f"Skipped filesystem {_skipped_fs['id']}: {_skipped_fs['reason']}"
                        )
                _named_fs = install_parameters[f"fs_{_mount_point}"]
                _matched_fs = next(
                    (
                        _fs
                        for _fs in (_fs_candidates or [])
                        if _named_fs in (_fs.get("mount_target"), _fs.get("id"))
                    ),
                    None,
                )
                if _matched_fs is None:
                    logger.error(
                        f"--fs-{_mount_point} {_named_fs} is not a re-usable "
                        f"filesystem in {install_parameters['vpc_id']}. Re-run with "
                        "EDH_DEBUG=1 to see why each filesystem was skipped."
                    )
                    sys.exit(1)
                # The node security groups do not exist until this deploy runs,
                # so CIDR is the only thing that can be authorized up front. An
                # unreachable mount is accepted by every check before it and
                # then fails the bootstrap, so refuse it here.
                _named_fs_sgs = get_mount_target_security_groups(
                    efs_client=client_efs,
                    fsx_client=client_fsx,
                    ec2_client=client_ec2,
                    filesystem=_matched_fs,
                )
                if _private_subnet_cidrs:
                    _named_fs_access = check_nfs_cidr_access(
                        ec2_client=client_ec2,
                        security_group_ids=_named_fs_sgs,
                        subnet_cidrs=_private_subnet_cidrs,
                    )
                    if not _named_fs_access["covered"]:
                        logger.error(
                            f"{_matched_fs['id']} does not accept NFS from "
                            f"{','.join(_named_fs_access['uncovered_cidrs'])}. "
                            f"Authorize those ranges on "
                            f"{', '.join(_named_fs_sgs) if _named_fs_sgs else 'its mount target security groups'}"
                            f" and re-run."
                        )
                        sys.exit(1)
                else:
                    logger.warning(
                        f"Could not resolve the private subnet CIDRs, so NFS access "
                        f"to {_matched_fs['id']} was not verified."
                    )
                install_parameters[f"fs_{_mount_point}"] = _matched_fs["mount_target"]
                install_parameters[f"fs_{_mount_point}_provider"] = _matched_fs[
                    "fs_type"
                ]
                _claimed_fs[_matched_fs["id"]] = _mount_point
                console.print(
                    f"[#00cc66]Using existing {_matched_fs['fs_type']} "
                    f"{_matched_fs['id']} for /{_mount_point}[/]"
                )
                continue

            if _reuse_existing:
                # Discover once, then reuse the result for the second mount point.
                if _fs_candidates is None:
                    with spinner("Discovering EFS and FSx filesystems ..."):
                        _fs_discovery = discover_filesystems(
                            efs_client=client_efs,
                            fsx_client=client_fsx,
                            region=install_parameters["region"],
                            vpc_id=install_parameters["vpc_id"],
                        )
                    _fs_candidates = _fs_discovery.get("filesystems", [])
                    for _skipped_fs in _fs_discovery.get("skipped", []):
                        logger.debug(
                            f"Skipped filesystem {_skipped_fs['id']}: {_skipped_fs['reason']}"
                        )

                if not _fs_candidates:
                    logger.error(
                        "No re-usable filesystem found in "
                        f"{install_parameters['vpc_id']}. Re-run and choose to create a "
                        "new filesystem, or re-run with EDH_DEBUG=1 to see why each "
                        "filesystem was skipped."
                    )
                    sys.exit(1)

                # Outer loop so "pick a different filesystem" after a failed NFS
                # check returns to the table instead of advancing to the next
                # mount point. The full list is always shown so a row number
                # identifies the same filesystem on every prompt.
                while True:
                    _print_filesystem_table(
                        filesystems=_fs_candidates,
                        region=install_parameters["region"],
                        vpc_id=install_parameters["vpc_id"],
                        claimed=_claimed_fs,
                    )

                    while True:
                        _row = _prompt_row_number(
                            prompt=_(
                                "Row number of the filesystem to mount as /{mount_point}:"
                            ).format(mount_point=_mount_point),
                            row_count=len(_fs_candidates),
                        )
                        _selected_fs = _fs_candidates[_row - 1]
                        _already_used_by = _claimed_fs.get(_selected_fs["id"])
                        if not _already_used_by:
                            break

                        # Sharing one filesystem across both paths works, but every
                        # provider mounts a fixed root (ONTAP mounts a volume), so
                        # both paths resolve to one directory tree.
                        console.print()
                        console.print(
                            Panel(
                                f"[#ffcc00]{_selected_fs['id']}[/] is already mounted as "
                                f"[#ffcc00]/{_already_used_by}[/].\n\n"
                                f"/{_already_used_by} and /{_mount_point} would be the same "
                                "directory tree, sharing capacity and throughput, and a "
                                "single encryption key. Per-path CMK settings under "
                                "Config.storage would no longer apply.",
                                title="[bold #ffcc00]Same filesystem for both mount points[/]",
                                border_style="#ffcc00",
                                padding=(1, 2),
                            )
                        )
                        if questionary.select(
                            _("Mount {fs_id} as /{mount_point} as well?").format(
                                fs_id=_selected_fs["id"], mount_point=_mount_point
                            ),
                            choices=[
                                Choice(title=_("Pick a different filesystem"), value=False),
                                Choice(
                                    title=_("Yes, share this filesystem"), value=True
                                ),
                            ],
                            style=constants.EDH_STYLE,
                        ).unsafe_ask():
                            break

                    # NFS authorization. CIDR is the only mechanism the operator
                    # can pre-authorize: the cluster's node security groups are
                    # created by CDK during this deploy, so they cannot be
                    # referenced here, and EDH does not modify groups it does not
                    # own. Validate against the selected private subnets and let
                    # the operator fix it and re-check without restarting.
                    _fs_sgs = get_mount_target_security_groups(
                        efs_client=client_efs,
                        fsx_client=client_fsx,
                        ec2_client=client_ec2,
                        filesystem=_selected_fs,
                    )
                    _accepted = True
                    while True:
                        _access = check_nfs_cidr_access(
                            ec2_client=client_ec2,
                            security_group_ids=_fs_sgs,
                            subnet_cidrs=_private_subnet_cidrs,
                        )
                        _sg_label = ", ".join(_fs_sgs) if _fs_sgs else "unknown"
                        if _access["covered"]:
                            console.print(
                                f"[#00cc66]NFS access verified: {_sg_label} admits "
                                f"TCP 2049 from the selected private subnets[/]"
                            )
                            break

                        console.print()
                        console.print(
                            Panel(
                                f"[#4db8ff]{_selected_fs['id']}[/] is guarded by "
                                f"[#ffcc00]{_sg_label}[/], which does not admit NFS "
                                "(TCP 2049) from:\n\n    "
                                + "\n    ".join(_access["uncovered_cidrs"])
                                + (
                                    "\n\nCurrently permitted: "
                                    + ", ".join(_access["permitted_cidrs"])
                                    if _access["permitted_cidrs"]
                                    else "\n\nNo TCP 2049 CIDR ingress found."
                                )
                                + (
                                    f"\n\nRule lookup failed: {_access['error']}"
                                    if _access["error"]
                                    else ""
                                ),
                                title="[bold #ffcc00]NFS access not authorized[/]",
                                border_style="#ffcc00",
                                padding=(1, 2),
                            )
                        )
                        if _fs_sgs and _access["uncovered_cidrs"]:
                            console.print(
                                "\n[#a0aec0]Add the rule, then choose Re-check:[/]"
                            )
                            for _sg_id in _fs_sgs:
                                for _cidr in _access["uncovered_cidrs"]:
                                    # soft_wrap keeps the command on one logical
                                    # line so it stays copy-pasteable.
                                    console.print(
                                        "[#e8eef7]aws ec2 authorize-security-group-ingress"
                                        f" --group-id {_sg_id} --protocol tcp --port 2049"
                                        f" --cidr {_cidr} --region "
                                        f"{install_parameters['region']}[/]",
                                        soft_wrap=True,
                                    )
                            console.print()

                        _nfs_choice = questionary.select(
                            _("NFS access for /{mount_point}:").format(
                                mount_point=_mount_point
                            ),
                            choices=[
                                Choice(title=_("Re-check now"), value="recheck"),
                                Choice(
                                    title=_("Pick a different filesystem"),
                                    value="reselect",
                                ),
                                Choice(
                                    title=_("Continue anyway, deployment may fail"),
                                    value="override",
                                ),
                            ],
                            style=constants.EDH_STYLE,
                        ).unsafe_ask()

                        if _nfs_choice == "recheck":
                            continue
                        if _nfs_choice == "override":
                            logger.warning(
                                f"Operator overrode unauthorized NFS access for "
                                f"/{_mount_point} on {_selected_fs['id']} ({_sg_label}); "
                                f"uncovered: {','.join(_access['uncovered_cidrs'])}"
                            )
                            break
                        _accepted = False
                        break

                    if _accepted:
                        break

                _claimed_fs[_selected_fs["id"]] = _mount_point

                # mount_target is provider-correct: a DNS name for efs/lustre/
                # openzfs (reduced on-host with cut -d'.' -f1) and a bare
                # fsvol- volume ID for fsx_ontap, which describe-volumes needs.
                install_parameters[f"fs_{_mount_point}"] = _selected_fs["mount_target"]
                install_parameters[f"fs_{_mount_point}_provider"] = _selected_fs[
                    "fs_type"
                ]
                console.print(
                    f"[#00cc66]Using existing {_selected_fs['fs_type']} "
                    f"{_selected_fs['id']} for /{_mount_point}[/]"
                )
                logger.debug(
                    f"User selected {_selected_fs['id']} "
                    f"({_selected_fs['fs_type']}) for /{_mount_point}"
                )
                continue

            _provider_was_prompted: bool = False
            if not install_parameters.get(f"fs_{_mount_point}_provider"):
                install_parameters[f"fs_{_mount_point}_provider"] = (
                    questionary.select(
                        _(
                            "Select the filesystem provider for /{mount_point} ({purpose}):"
                        ).format(mount_point=_mount_point, purpose=_purpose),
                        choices=_new_filesystem_provider_choices(),
                        style=constants.EDH_STYLE,
                    ).unsafe_ask()
                )
                _provider_was_prompted = True
                logger.debug(
                    f"User specified filesystem provider for /{_mount_point}: "
                    f"{install_parameters[f'fs_{_mount_point}_provider']}"
                )

            if (
                _provider_was_prompted
                and install_parameters.get(f"fs_{_mount_point}_provider") == "fsx_ontap"
                and not install_parameters.get(f"fs_{_mount_point}")
            ):
                _ask_ontap_deployment_type(
                    install_properties=_get_install_properties,
                    mount_point=_mount_point,
                    region=install_parameters["region"],
                    aws_profile=_aws_profile,
                )

            if (
                _provider_was_prompted
                and install_parameters.get(f"fs_{_mount_point}_provider")
                == "fsx_openzfs"
                and not install_parameters.get(f"fs_{_mount_point}")
            ):
                _ask_openzfs_deployment_type(
                    install_properties=_get_install_properties,
                    mount_point=_mount_point,
                    region=install_parameters["region"],
                    aws_profile=_aws_profile,
                )

        # A storage volume's NetBIOS name becomes a computer object in the
        # directory and has to be unique across it. Asked only where the SVM
        # will join a directory EDH does not own: where EDH creates the
        # directory nothing else can hold the name, and where no realm join
        # happens there is no name to claim.
        #
        # Asked here rather than earlier because it only applies to a volume the
        # operator chose fsx_ontap for, and that choice is made just above.
        _ds_provider = (
            _get_install_properties.get("Config", {})
            .get("directoryservice", {})
            .get("provider", "")
        )
        if directory_domain_helper.svm_needs_netbios_name(_ds_provider):
            # Reach into the real nested dict rather than a copy. Written as
            # `.get("Config", {}).get("storage", {}) or {}`, a missing, None or
            # empty storage section yields a fresh detached dict, so the name
            # the operator types below lands on a throwaway and never reaches
            # the properties that get serialized to CDK -- the override is
            # silently discarded and the derived default ships instead.
            #
            # A bare setdefault chain is not enough either: storage can be
            # None, and None.setdefault raises.
            _config = _get_install_properties.setdefault("Config", {})
            if not _config.get("storage"):
                _config["storage"] = {}
            _storage_config = _config["storage"]
            for _ontap_mount_point in _mount_point_purpose:
                if (
                    install_parameters.get(f"fs_{_ontap_mount_point}_provider")
                    != "fsx_ontap"
                ):
                    continue
                # A reused filesystem already has a joined SVM; only a volume
                # EDH creates needs a name. The reuse path sets fs_<mount>.
                if install_parameters.get(f"fs_{_ontap_mount_point}"):
                    continue
                _fs = _storage_config.setdefault(_ontap_mount_point, {})
                _ontap = _fs.setdefault("fsx_ontap", {})
                # Pre-fill with whatever would actually be used: an explicit
                # config value if there is one, otherwise the derived default.
                # A configured value is shown rather than skipped, because a
                # config shared between clusters is how two of them end up
                # claiming the same name.
                _prefill = _ontap.get(
                    "netbios_name"
                ) or directory_domain_helper.default_svm_netbios_name(
                    cluster_id=install_parameters["cluster_id"],
                    fs_key=_ontap_mount_point,
                )
                _ontap["netbios_name"] = (
                    questionary.text(
                        _wrap_prompt(
                            _(
                                "NetBIOS (short) computer name for the /{mount_point} volume "
                                "in Active Directory. Maximum {maximum} characters, letters, "
                                "digits and hyphen only -- the short name, not the fully "
                                "qualified domain name. It must not already exist in "
                                "{domain_hint}. Press Enter to accept, or type a different "
                                "name:"
                            ).format(
                                mount_point=_ontap_mount_point,
                                maximum=directory_domain_helper.NETBIOS_MAX_LENGTH,
                                domain_hint=(
                                    _get_install_properties.get("Config", {})
                                    .get("directoryservice", {})
                                    .get("domain_name")
                                    # Names the kind of directory rather than
                                    # saying "your directory". Accurate by
                                    # construction: svm_needs_netbios_name
                                    # only admits existing_active_directory.
                                    # Two words short of context is also two
                                    # words short of being translatable -- the
                                    # bare noun came back as "my directory",
                                    # "your list" and "your roster".
                                    or _("your Active Directory domain")
                                ),
                            )
                        ),
                        default=_prefill,
                        validate=lambda v: (
                            directory_domain_helper.validate_svm_netbios_name(v) or True
                        ),
                        style=constants.EDH_STYLE,
                    )
                    .unsafe_ask()
                    .strip()
                    .upper()
                )
                logger.debug(
                    f"storage.{_ontap_mount_point}.fsx_ontap.netbios_name set to "
                    f"{_ontap['netbios_name']}"
                )

        # Analytics back-end: re-use an existing VPC-attached OpenSearch domain
        # instead of provisioning a new one. CDK keys off os_endpoint.
        if (
            install_parameters.get("vpc_id")
            and not install_parameters.get("os_endpoint")
            and not _os_domain_create
            and not (sys.stdin.isatty() and sys.stdout.isatty())
        ):
            logger.error(
                "No terminal to ask about OpenSearch. Pass --os-domain create or --os-domain <endpoint URL>."
            )
            sys.exit(1)

        if (
            install_parameters.get("vpc_id")
            and not install_parameters.get("os_endpoint")
            and not _os_domain_create
        ):
            _reuse_opensearch = questionary.select(
                _("Analytics back-end (OpenSearch):"),
                choices=[
                    Choice(title=_("Create a new OpenSearch domain"), value=False),
                    Choice(
                        title=_("Re-use an existing OpenSearch domain in this VPC"),
                        value=True,
                    ),
                ],
                style=constants.EDH_STYLE,
            ).unsafe_ask()

            if _reuse_opensearch:
                with spinner("Discovering OpenSearch domains ..."):
                    _os_discovery = discover_opensearch_domains(
                        es_client=client_es,
                        vpc_id=install_parameters["vpc_id"],
                    )

                _available_domains = _os_discovery.get("domains", [])
                for _skipped_domain in _os_discovery.get("skipped", []):
                    logger.debug(
                        f"Skipped OpenSearch domain {_skipped_domain['name']}: "
                        f"{_skipped_domain['reason']}"
                    )

                if not _available_domains:
                    logger.error(
                        "No re-usable VPC-attached OpenSearch domains found in "
                        f"{install_parameters['vpc_id']}. Re-run and choose to create a "
                        "new domain, or re-run with EDH_DEBUG=1 to see why each domain "
                        "was skipped."
                    )
                    sys.exit(1)

                _print_opensearch_table(
                    domains=_available_domains,
                    region=install_parameters["region"],
                    vpc_id=install_parameters["vpc_id"],
                )

                _row = _prompt_row_number(
                    prompt=_("Row number of the OpenSearch domain to re-use:"),
                    row_count=len(_available_domains),
                )
                _selected_endpoint = _available_domains[_row - 1]["endpoint"]

                # os_endpoint is the key CDK reads, and it prepends the scheme
                # itself. os_domain is typed HttpUrl, so it needs one here.
                install_parameters["os_endpoint"] = _selected_endpoint
                install_parameters["os_domain"] = f"https://{_selected_endpoint}"
                logger.debug(f"User selected OpenSearch endpoint: {_selected_endpoint}")

        # Validate the parameters
        try:
            logger.debug(install_parameters)
            with spinner("Validating parameters ..."):
                params = InstallParameters(
                    create_es_service_role=install_parameters.get(
                        "create_es_service_role"
                    ),
                    partition=install_parameters.get("partition"),
                    region=install_parameters.get("region"),
                    base_os=install_parameters.get("base_os"),
                    cluster_name=install_parameters.get("cluster_name"),
                    email_address=install_parameters.get("email_address"),
                    bucket=install_parameters.get("bucket"),
                    ssh_keypair=install_parameters.get("ssh_keypair"),
                    vpc_cidr=install_parameters.get("vpc_cidr"),
                    vpc_id=install_parameters.get("vpc_id"),
                    client_ip=install_parameters.get("client_ip"),
                    client_ipv6=install_parameters.get("client_ipv6"),
                    fs_apps_provider=install_parameters.get("fs_apps_provider"),
                    fs_data_provider=install_parameters.get("fs_data_provider"),
                    public_subnet_ids=install_parameters.get("public_subnets"),
                    private_subnet_ids=install_parameters.get("private_subnets"),
                    os_domain=install_parameters.get("os_domain"),
                    tls_certificate=install_parameters.get("tls_certificate"),
                )
                console.print(
                    "\n[#00cc66]:white_check_mark: Parameters validated, continuing installation ... [/]\n"
                )

        except ValidationError as err:
            # Cluster-name collision: surface a clean, actionable message + the
            # existing edh-* stack names, not the raw pydantic errors.pydantic.dev dump.
            if "already exists in" in str(err):
                _region = install_parameters.get("region")
                logger.error(
                    f"A CloudFormation stack named {install_parameters.get('cluster_name')!r} "
                    f"already exists in {_region}. Choose a different --cluster-name."
                )
                try:
                    _existing = InstallParameters.list_existing_cluster_stacks(_region)
                    if _existing:
                        logger.error(
                            "Existing EDH cluster stacks in this region: "
                            + ", ".join(_existing)
                        )
                except Exception:
                    pass
                sys.exit(1)
            logger.error(f"Parameter validation error: {err}")
            sys.exit(1)

        _mirror_cfg = (
            _get_install_properties.get("Config", {})
            .get("services", {})
            .get("resources_mirroring", {})
        )
        if not _mirror_cfg:
            logger.error("resources_mirroring section not found in config file.")
            sys.exit(1)

        _mirror_method = _mirror_cfg.get("method")
        # only print the message if the mirroring is enabled and the method is default
        if _mirror_method not in [
            "cloud-no-vpc",
            "cloud-in-vpc-nat",
            "install-host",
            "ask",
        ]:
            logger.error(
                f"Invalid resources_mirroring.method '{_mirror_method}' in config file. "
                f"Valid values are: cloud-no-vpc, cloud-in-vpc-nat, install-host, ask. "
            )
            sys.exit(1)
        if _mirror_cfg.get("enabled") is True:
            if _mirror_method == "ask":
                _mirror_choice = questionary.select(
                    _wrap_prompt(
                        _(
                            "EDH download required external resources (Python, DCV, EFA, GPU drivers, etc.) from trusted sources such as python.org, github.com, nodejs.org, efa-installer.amazonaws.com.\n"
                            "  You can mirror these resources to your own in-account S3 bucket so EDH nodes download from S3 instead of the internet.\n"
                            "  This is recommended for reliability and faster provisioning.\n"
                            "  All external resources can be found on {config_file}, section 'Parameters'.\n"
                            "  How would you like to handle external resources (7GB+)?"
                        ).format(config_file=_config_display)
                    ),
                    choices=[
                        Choice(
                            title=_(
                                "Mirror resources to S3 automatically via Lambda (running in EDH VPC) at install time (Recommended)"
                            ),
                            value="cloud-in-vpc-nat",
                        ),
                        Choice(
                            title=_(
                                "Mirror resources to S3 automatically via Lambda (not running in VPC) at install time"
                            ),
                            value="cloud-no-vpc",
                        ),
                        Choice(
                            title=_(
                                "Mirror resources to S3 via this host (download+upload) before deploying EDH"
                            ),
                            value="install-host",
                        ),
                        Choice(
                            title=_(
                                "No S3 Mirroring (EDH nodes will download from the internet directly)"
                            ),
                            value="skip",
                        ),
                    ],
                    style=constants.EDH_STYLE,
                    default="cloud-in-vpc-nat",
                ).unsafe_ask()
                if _mirror_choice == "skip":
                    _get_install_properties["Config"]["services"][
                        "resources_mirroring"
                    ]["enabled"] = False
                else:
                    _get_install_properties["Config"]["services"][
                        "resources_mirroring"
                    ]["method"] = _mirror_choice

            if (
                _get_install_properties["Config"]["services"]["resources_mirroring"][
                    "method"
                ]
                == "install-host"
            ):
                # download+upload via this host now and
                # rewrite the Parameters section in-place to the S3 mirror (pre-deploy).
                _get_install_properties["Parameters"] = resources_mirroring(
                    parameters=_get_install_properties.get("Parameters", {}),
                    s3_bucket=install_parameters.get("bucket"),
                    cluster_name=install_parameters.get("cluster_name"),
                    s3_client=client_s3,
                    spinner=spinner,
                )
            else:
                # Cloud path (D9-D16, Model C): generate the manifest, seed it to S3,
                # and let CDK deploy the SFN/Lambda mirror executor which runs at
                # install via the custom-resource trigger. The executor is the SOLE
                # writer of the mirrored SSM keys, so we exclude them from BulkSSMWriter.
                _cluster = install_parameters.get("cluster_name")
                _bucket = install_parameters.get("bucket")
                from helpers.installer.manifest_generator import (
                    generate_manifest,
                    write_manifest_to_s3,
                )

                try:
                    _loc = client_s3.get_bucket_location(
                        Bucket=install_parameters.get("bucket")
                    ).get("LocationConstraint")
                    _bucket_region = _loc or "us-east-1"
                except Exception as _err:
                    logger.warning(
                        f"Could not probe region for s3://{install_parameters.get("bucket")}: {_err}; "
                        f"falling back to install region."
                    )
                    _bucket_region = install_parameters["region"]

                _mirror_s3 = build_boto3_client(
                    service_name="s3",
                    region_name=_bucket_region,
                    aws_profile=_aws_profile,
                )
                with spinner(message=_("Generating resource mirror manifest ...")):
                    _items = generate_manifest(
                        parameters=_get_install_properties.get("Parameters", {}),
                        cluster_name=_cluster,
                        ssm_prefix=f"/edh/{_cluster}",
                        mirror_s3_sources=_mirror_cfg.get(
                            "mirror_s3_sources", True
                        ),
                        mirror_gpu_nvidia=_mirror_cfg.get(
                            "mirror_gpu_nvidia", True
                        ),
                        mirror_gpu_amd=_mirror_cfg.get("mirror_gpu_amd", False),
                        s3_client=_mirror_s3,
                    )
                    write_manifest_to_s3(
                        _items,
                        _mirror_s3,
                        _bucket,
                        f"{_cluster}/resources_mirroring/manifest.json",
                    )
                # Model C: keys the mirror executor will own (exclude from BulkSSMWriter).
                _excluded = sorted(
                    {it["config_key"] for it in _items if it.get("config_key")}
                )
                _mirror_cfg["excluded_ssm_keys"] = _excluded
                _mirror_cfg["bucket_region"] = _bucket_region
                _get_install_properties.setdefault("Config", {}).setdefault(
                    "services", {}
                )["resources_mirroring"] = _mirror_cfg
                logger.info(
                    f"Resource mirror ({_mirror_method}): seeded manifest "
                    f"({len(_items)} items) to s3://{_bucket}/{_cluster}/"
                    f"resources_mirroring/manifest.json; excluded {len(_excluded)} "
                    f"SSM keys from BulkSSMWriter; bucket_region={_bucket_region}"
                )
        else:
            _rm_cfg = (
                _get_install_properties.setdefault("Config", {})
                .setdefault("services", {})
                .setdefault("resources_mirroring", {})
            )
            _rm_cfg["enabled"] = False
            logger.info(
                "Resource mirror: Skip selected; setting "
                "Config.services.resources_mirroring.enabled=false "
                "(no manifest seeded, so the cloud trigger is not deployed)."
            )

        # Prepare CDK input
        # Convert some input with special characters to base64 as we will invoke CDK via the CLI
        install_parameters["client_ip"] = base64.b64encode(
            str(install_parameters["client_ip"]).encode("utf-8")
        ).decode("utf-8")
        if install_parameters.get("client_ipv6"):
            install_parameters["client_ipv6"] = base64.b64encode(
                str(install_parameters["client_ipv6"]).encode("utf-8")
            ).decode("utf-8")
        install_parameters["email_address"] = base64.b64encode(
            str(install_parameters["email_address"]).encode("utf-8")
        ).decode("utf-8")
        install_parameters["install_properties"] = base64.b64encode(
            json.dumps(_get_install_properties).encode("utf-8")
        ).decode("utf-8")

        if install_parameters["public_subnets"] is not None:
            install_parameters["public_subnets"] = base64.b64encode(
                json.dumps(install_parameters["public_subnets"]).encode("utf-8")
            ).decode("utf-8")

        if install_parameters["private_subnets"] is not None:
            install_parameters["private_subnets"] = base64.b64encode(
                json.dumps(install_parameters["private_subnets"]).encode("utf-8")
            ).decode("utf-8")

        logger.debug(
            f"Install Parameters sent to CDK: {json.dumps(install_parameters, indent=2, default=str)}"
        )

        # Begin CDK installation
        _cdk_common_args: str = (
            f"--output cdk.out/{install_parameters['cluster_id']}/{install_parameters['region']}"
        )

        _cdk_table = Table(
            show_header=False,
            expand=True,
            padding=(0, 1),
        )
        _cdk_table.add_column("Setting", style="bold #8a9bb8", no_wrap=True)
        _cdk_table.add_column("Value", style="#e8eef7")

        _cdk_table.add_row(
            "CDK Output Directory",
            f"cdk.out/{install_parameters["cluster_name"]}/{install_parameters['region']}",
        )

        if args.cdk_cloudformation_execution_policies:
            for _policy in args.cdk_cloudformation_execution_policies:
                _cdk_common_args += f" --cloudformation-execution-policies {_policy}"
            _cdk_table.add_row(
                "Execution Policies", ", ".join(args.cdk_cloudformation_execution_policies)
            )

        if args.cdk_role_arn:
            _cdk_common_args += f" --role-arn {args.cdk_role_arn}"
            _cdk_table.add_row("Role ARN", args.cdk_role_arn)

        if args.cdk_bootstrap_kms_key_id:
            _cdk_common_args += (
                f" --bootstrap-kms-key-id {args.cdk_bootstrap_kms_key_id}"
            )
            _cdk_table.add_row("Bootstrap KMS Key", args.cdk_bootstrap_kms_key_id)

        if args.cdk_custom_permissions_boundary:
            _cdk_common_args += (
                f" --custom-permissions-boundary {args.cdk_custom_permissions_boundary}"
            )
            _cdk_table.add_row(
                "Permissions Boundary", args.cdk_custom_permissions_boundary
            )

        # --termination-protection is bootstrap-only (cdk deploy rejects it); app-stack
        # protection comes from the Stack construct. Bootstrapping an environment that is
        # already bootstrapped is an UpdateStack on CDKToolkit, so passing this flag
        # changes the setting on a toolkit stack EDH does not own. Applied by
        # build_bootstrap_command below.
        if args.cdk_no_termination_protection:
            _cdk_table.add_row("Termination Protection", "[#ff6b6b]Disabled[/]")
        else:
            _cdk_table.add_row("Termination Protection", "[#00cc66]Enabled[/]")

        if args.cdk_debug:
            _cdk_common_args += " --debug -v -v -v"
            _cdk_table.add_row("Debug Mode", "[#00cc66]Enabled[/]")

        if args.cdk_profile:
            _cdk_common_args += f" --profile {args.cdk_profile}"
            _cdk_table.add_row("Profile", args.cdk_profile)

        if args.cdk_no_strict:
            _cdk_table.add_row("Strict Mode", "[#ff6b6b]Disabled[/]")
        else:
            _cdk_common_args += " --strict"
            _cdk_table.add_row("Strict Mode", "[#00cc66]Enabled[/]")

        if args.cdk_cmd in ["create", "update"]:
            cdk_cmd = "deploy"
        else:
            cdk_cmd = args.cdk_cmd

        # CDK deployment method only applies to deploy operations. Default
        # is 'direct' (no ChangeSet) -- faster and avoids the known
        # ChangeSet-progress-bar denominator artifact for stacks with
        # >100 resources. SOCA references existing AWS resources via
        # synth-time lookups (Vpc.from_lookup etc.), which are unaffected
        # by the deploy method. Override with --cdk-method change-set if
        # you need a CFN change set audit record, want to preview
        # replacement risk, or are using cdk deploy --import-existing-resources.
        if cdk_cmd == "deploy":
            _cdk_common_args += f" --method {args.cdk_method}"
            _cdk_table.add_row(
                "Deployment Method",
                f"[#00cc66]{args.cdk_method}[/]"
                + (" [dim](no ChangeSet)[/]" if args.cdk_method == "direct" else ""),
            )

        console.print()
        console.print(
            Panel(
                _cdk_table,
                title="[bold #e8eef7]AWS Cloud Development Kit (CDK) Settings[/]",
                border_style="cyan",
                padding=(1, 2),
            )
        )
        console.print()

        cmd = f"cdk {cdk_cmd} {_cdk_common_args} -c {' -c '.join('{}={}'.format(key,val) for (key,val) in install_parameters.items() if val is not None)} --require-approval never"
        cmd_bootstrap = build_bootstrap_command(
            common_args=_cdk_common_args,
            context=f"-c {' -c '.join('{}={}'.format(key, val) for (key, val) in install_parameters.items() if val is not None)}",
            account_id=install_parameters["account_id"],
            region=install_parameters["region"],
            termination_protection=not args.cdk_no_termination_protection,
        )
        # _cdk_common_args carries the global CDK options (--profile, --output,
        # --role-arn, --strict, --debug), so the teardown must include it: it is the
        # only invocation of the destroy path, and without it a teardown requested
        # with --cdk-profile would run under the default credentials. The CLI warns
        # and ignores the bootstrap-only options the string may also hold.
        cmd_destroy = f"cdk destroy {install_parameters['cluster_id']} {_cdk_common_args} -c {' -c '.join('{}={}'.format(key, val) for (key, val) in install_parameters.items() if val is not None)} --require-approval never"

        # --cdk-cmd bootstrap and --cdk-cmd destroy both run the one command their
        # own path needs, rather than a second differently-shaped one. Set before the
        # history write so the log records the command that actually runs.
        if cdk_cmd == "bootstrap":
            cmd = cmd_bootstrap
        elif cdk_cmd == "destroy":
            cmd = cmd_destroy

        # Log command in history book
        with open("installer_history.txt", "a+") as f:
            f.write(f"""\n==== [{datetime.datetime.now(datetime.UTC)}] ====
    {cmd}
    {str(install_parameters)}
    =============================""")

        # Bootstrap on deploy only, and only when the environment is not already at
        # a version this app accepts. synth/ls/destroy must not mutate CDKToolkit.
        if cdk_cmd == "deploy":
            _upload_directory = f"{_install_directory}/../upload_to_s3/{install_parameters['cluster_id']}/{install_parameters['region']}/"

            # Remove any bootstrap payload left behind by an earlier run of this
            # cluster_id/region, so the guard below reports on THIS run. The
            # directory is written while the CDK app executes and survives a run
            # that ends after it: a crash mid-render leaves a partial tree, and a
            # successful run leaves a complete one, because cdk deploy synthesizes
            # again after upload_objects() has already moved and removed it. Either
            # one makes the guard read "already synthesized" and ship the earlier
            # run's scripts, which is silent when the tree is complete and produces
            # a node whose bootstrap cannot run when it is not.
            if os.path.isdir(_upload_directory):
                logger.debug(
                    f"Removing bootstrap payload from an earlier run: "
                    f"{_upload_directory}"
                )
                try:
                    shutil.rmtree(_upload_directory)
                except OSError as _e:
                    logger.error(
                        f"Unable to remove {_upload_directory} left by an earlier "
                        f"run: {_e}. Delete it and re-run the installer."
                    )
                    sys.exit(1)

            _bootstrap_ok, _bootstrap_version = cdk_bootstrap_is_current(
                ssm_client=client_ssm
            )
            _detected = (
                _bootstrap_version if _bootstrap_version is not None else "unknown"
            )

            if _bootstrap_ok:
                logger.info(
                    f"CDK environment already bootstrapped at version "
                    f"{_bootstrap_version}, skipping bootstrap"
                )
            elif args.cdk_skip_bootstrap:
                logger.warning(
                    f"Bootstrap skipped by --cdk-skip-bootstrap, detected version "
                    f"{_detected}. Deployment fails if the environment is below "
                    f"version {CDK_BOOTSTRAP_MIN_VERSION}."
                )
            else:
                logger.debug(
                    f"Bootstrapping CDK environment, detected version {_detected}, "
                    f"required {CDK_BOOTSTRAP_MIN_VERSION}"
                )
                with spinner(message=_("Bootstrapping CDK environment ...")):
                    stream_subprocess(console=console, command=cmd_bootstrap)

            # upload_objects() below ships the bootstrap scripts the CDK app renders into
            # upload_to_s3/<cluster_id>/<region>/ at synth time. cdk bootstrap used to
            # synthesize the app as a side effect; when it is skipped, synth explicitly
            # (read-only, CDKToolkit untouched) so the files exist before the upload.
            if not os.path.isdir(_upload_directory):
                # Drop deploy/bootstrap-only options that cdk synth rejects
                _synth_args = re.sub(
                    r" --(method|cloudformation-execution-policies|bootstrap-kms-key-id|custom-permissions-boundary) \S+",
                    "",
                    _cdk_common_args,
                )
                cmd_synth = f"cdk synth {_synth_args} -c {' -c '.join('{}={}'.format(key,val) for (key,val) in install_parameters.items() if val is not None)} --quiet"
                with spinner(message=_("Synthesizing CDK application ...")):
                    stream_subprocess(console=console, command=cmd_synth)

            # Neither branch above can leave a usable payload behind silently:
            # stream_subprocess exits on a non-zero return code, so a CDK app that
            # raises never reaches this point. An app that renders nothing and still
            # exits 0 does, and upload_objects() would then raise FileNotFoundError
            # from os.listdir() or ship an empty prefix. Fail here with the path
            # instead.
            if not os.path.isdir(_upload_directory) or not os.listdir(
                _upload_directory
            ):
                logger.error(
                    f"No node bootstrap payload was generated in {_upload_directory}. "
                    f"The nodes cannot boot without it. Re-run with --cdk-debug for "
                    f"the CDK output."
                )
                sys.exit(1)

        # Increase SSM Throughput if needed (https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-throughput.html)
        # Settings will be restored if needed post deployment
        disable_ssm_high_throughput_post_install: bool = False

        # Upload required assets to customer S3 account
        if cdk_cmd == "deploy":
            with spinner(
                message=f"Uploading required S3 objects to {install_parameters['bucket']}"
            ):
                upload_objects(
                    s3_client=client_s3_resource,
                    install_directory=_install_directory,
                    bucket=install_parameters["bucket"],
                    cluster_id=install_parameters["cluster_id"],
                    region=install_parameters["region"],
                )

            with spinner(message=_("Enabling SSM High Throughput mode ...")):
                _check_ssm_high_throughput = client_ssm.get_service_setting(
                    SettingId="/ssm/parameter-store/high-throughput-enabled"
                )

                if (
                    _check_ssm_high_throughput.get("ServiceSetting").get("SettingValue")
                    == "false"
                ):
                    logger.warning(
                        "Temporarily enabling /ssm/parameter-store/high-throughput-enabled for EDH deployment"
                    )
                    # try/catch
                    # Validate the update
                    client_ssm.update_service_setting(
                        SettingId="/ssm/parameter-store/high-throughput-enabled",
                        SettingValue="true",
                    )
                    disable_ssm_high_throughput_post_install = True

        # Then launch the actual EDH installer
        console.print()
        console.print(
            Panel(
                "Starting EDH Deployment, launching CDK ... ",
                border_style="cyan",
                style="bold #e8eef7",
            )
        )
        console.print()
        launch_installer = os.system(cmd)  # nosec

        if cdk_cmd == "deploy":
            # Optional - Re-enable SSM default
            if disable_ssm_high_throughput_post_install:
                logger.warning(
                    "Restoring /ssm/parameter-store/high-throughput-enabled to its previous value post-deployment"
                )
                try:
                    client_ssm.update_service_setting(
                        SettingId="/ssm/parameter-store/high-throughput-enabled",
                        SettingValue="false",
                    )
                except Exception as e:
                    logger.error(
                        f"Unable to restore /ssm/parameter-store/high-throughput-enabled setting to false. Error: {e}"
                    )

            if int(launch_installer) == 0:
                # EDH is installed. We will now wait until EDH is fully configured (when the ELB returns HTTP 200)
                console.print()
                console.print(
                    Panel(
                        "🎉 [bold green]EDH was deployed successfully on your AWS account! Please allow up to 30 minutes for EDH to be fully configured and accessible.[/bold green]",
                        border_style="green",
                        padding=(1, 2),
                    )
                )
                console.print()

                # An existing directory supplies its own accounts, so EDH creates
                # no default admin and no EDHAdminUser secret. Resolved once; the
                # closing panel below reads the same flag.
                _edh_creates_default_admin: bool = _get_install_properties.get(
                    "Config", {}
                ).get("directoryservice", {}).get("provider", "") not in [
                    "existing_openldap",
                    "existing_active_directory",
                ]

                if _edh_creates_default_admin:
                    with spinner(
                        message=_(
                            "Retrieving EDH Admin credentials from AWS Secrets Manager ..."
                        )
                    ):
                        _get_admin_password = retrieve_secret_value(
                            secretsmanager_client=client_secretsmanager,
                            secret_id=f"/edh/{install_parameters['cluster_id']}/EDHAdminUser",
                        )

                    info_table = Table(show_header=False, box=None, padding=(0, 2))
                    info_table.add_column(style="#8a9bb8", no_wrap=True)
                    info_table.add_column(style="#e8eef7")
                    info_table.add_row(
                        "Default Username",
                        _get_admin_password.get("username"),
                    )
                    info_table.add_row(
                        "Default Password",
                        _get_admin_password.get("password"),
                    )
                    console.print(
                        Panel(
                            info_table,
                            title="[bold #e8eef7]EDH Default Admin Credentials[/]",
                            border_style="cyan",
                            padding=(1, 4),
                        )
                    )
                    console.print()
                    console.print(
                        Panel(
                            "⏳ [bold #ffcc00]EDH is not ready yet.[/bold #ffcc00]\n\n"
                            "The deployment is still being configured in the background. Please note this can take up to 30 minutes, depending on your EDH configuration and services enabled.\n"
                            "Please wait until the process below confirms that EDH is fully ready before attempting to log in.",
                            border_style="#ffcc00",
                            padding=(1, 2),
                        )
                    )
                    console.print()

                else:
                    logger.info(
                        f"[bold #ffcc00]Using an existing Active Directory or OpenLDAP. Use an existing user to log in."
                    )

                # Post-install resource mirror report (cloud mirror path only).
                # Rendered here -- right after the admin-credentials section and
                # BEFORE the readiness/endpoint-probe loop -- so the mirror summary
                # is visible immediately rather than gated behind the ~30 min probe.
                # Placed at the new-admin/existing-AD convergence so it shows on both.
                if (
                    _mirror_cfg.get("enabled") is True
                    and _mirror_cfg.get("method") != "install-host"
                ):
                    try:
                        from helpers.installer.mirror_report import (
                            render_mirror_report,
                        )

                        render_mirror_report(
                            mirror_bucket=install_parameters.get("bucket"),
                            prefix=f"{install_parameters.get('cluster_name')}/resources_mirroring/",
                            region=(
                                _mirror_cfg.get("bucket_region")
                                or install_parameters["region"]
                            ),
                            console=console,
                        )
                    except Exception as _rep_err:
                        logger.warning(f"Mirror report skipped: {_rep_err}")

                try:
                    check_cfn = client_cloudformation.describe_stacks(
                        StackName=install_parameters["cluster_id"]
                    )
                    if args.format == "json":
                        with open(
                            f"{install_parameters['cluster_id']}.output", "w"
                        ) as outfile:
                            json.dump(check_cfn["Stacks"][0]["Outputs"], outfile)

                    for output in check_cfn["Stacks"][0]["Outputs"]:
                        if output["OutputKey"] == "WebUserInterface":
                            _edh_endpoint_url = output["OutputValue"]
                            # Run a first check to determine if client IP provided by the customer is valid
                            try:
                                get(
                                    f"{output['OutputValue']}", verify=False, timeout=35
                                )  # nosec
                            except Timeout:
                                # We cannot log the IP here as it is now a b64-list by this point and it may get large
                                # Or we are in MPL mode. So we just tell the user to go to the console to fix the issue.
                                logger.warning(
                                    f"Unable to connect to the EDH endpoint URL {_edh_endpoint_url}. Maybe your IP is not valid/has changed (maybe you are behind a proxy?). If that's the case please go to AWS console and authorize your real IP address on the ALB and NLB Security Groups / Prefix-Lists to access EDH"
                                )
                                sys.exit(1)
                            except ConnectionError as e:
                                logger.warning(
                                    f"Encountered ConnectionError. Unable to connect to the EDH endpoint URL {_edh_endpoint_url}. Error: {e} "
                                )
                                sys.exit(1)
                            except ConnectionRefusedError as e:
                                logger.warning(
                                    f"Encountered ConnectionRefusedError. Unable to connect to the EDH endpoint URL {_edh_endpoint_url}. Error: {e} "
                                )
                                sys.exit(1)

                            soca_check_loop = 0
                            if install_parameters["vpc_id"]:
                                # EDH deployment is shorter when using existing resources, so we increase the timeout
                                max_check_loop = 15
                            else:
                                max_check_loop = 10
                            # print(f"DEBUG - Starting Endpoint check loop - MaxCheckLoop: {max_check_loop}")

                            with spinner(
                                message=_(
                                    "Waiting for EDH to be fully configured, this can take up to 30 minutes ..."
                                )
                            ):
                                # Inline check helper: any transient network
                                # error during the wait (Timeout, ConnectionError,
                                # ConnectionRefusedError) is treated as "not
                                # ready yet" -- we sleep and retry instead of
                                # crashing the installer. Bootstrap intentionally
                                # restarts uwsgi several times during 03_setup;
                                # a 15s read timeout during one of those restarts
                                # is normal, not fatal.
                                def _endpoint_ready(_url: str) -> bool:
                                    try:
                                        return (
                                            get(
                                                _url, verify=False, timeout=15
                                            ).status_code
                                            == 200
                                        )  # nosec
                                    except (
                                        Timeout,
                                        ConnectionError,
                                        ConnectionRefusedError,
                                    ) as _err:
                                        logger.info(
                                            f"⏳ Transient {type(_err).__name__} polling {_url} -- treating as not ready, will retry."
                                        )
                                        return False
                                    except Exception as _err:
                                        logger.warning(
                                            f"Unexpected error polling {_url}: {_err} -- treating as not ready, will retry."
                                        )
                                        return False

                                while (
                                    not _endpoint_ready(_edh_endpoint_url)
                                    and soca_check_loop <= max_check_loop
                                ):
                                    logger.info(
                                        "⏳  EDH environment not ready yet, waiting for bootstrap sequence to complete. Checking again in 300 seconds ... "
                                    )
                                    time.sleep(300)
                                    soca_check_loop += 1
                                    if soca_check_loop >= max_check_loop:
                                        logger.warning(
                                            f"Could not determine if EDH is ready after {max_check_loop*2} minutes. Connect to the system via SSM and check the logs. "
                                        )
                                        sys.exit(1)

                            # The wait and the credential lines both apply only
                            # when EDH created the admin: an existing directory
                            # has no such user to wait for or report.
                            if _edh_creates_default_admin:
                                # at this point EDH Web UI is fully operational, however the user creation will happen within the next 20 to 40 seconds.
                                # Adding extra delay to be sure the user is created and customer can click and login.
                                with spinner(
                                    message=_(
                                        "Waiting for EDH Admin user to be created ..."
                                    )
                                ):
                                    logger.info(
                                        "⏳  EDH environment not ready yet, waiting for default EDH Admin user to be created. Checking again in 120 seconds ... "
                                    )
                                    time.sleep(120)
                                _edh_login_lines = (
                                    f"\n"
                                    f"👤 Username:    [bold white]{_get_admin_password.get('username')}[/]\n"
                                    f"🔑 Password:    [bold white]{_get_admin_password.get('password')}[/]\n"
                                )
                            else:
                                _edh_login_lines = _(
                                    "\nSign in with an account from your existing directory.\n"
                                    "EDH does not create a default admin when you bring your own.\n"
                                )
                            console.print("\n")
                            console.print(
                                Panel(
                                    f"[bold green]✅ Your EDH environment is ready![/]\n"
                                    f"\n"
                                    f"🌐 Login URL:   [bold underline #4db8ff]{_edh_endpoint_url}[/]\n"
                                    f"{_edh_login_lines}",
                                    title="[bold #e8eef7]🚀 EDH Deployment Complete[/]",
                                    border_style="#00cc66",
                                    padding=(1, 4),
                                )
                            )

                            # Repeat the DNS reminder HERE. It is also printed with
                            # the certificate questions, but that is thousands of
                            # lines and tens of minutes earlier -- by the time the
                            # deploy finishes it has scrolled away, and this is the
                            # first moment the load balancers actually exist to
                            # point a record at. A reminder nobody can still see is
                            # not a reminder.
                            _final_dns = []
                            if _webui_provider != WebUiCertProvider.EXISTING.value:
                                _final_dns.append(
                                    (_webui_hostname, "the cluster ALB above")
                                )
                            if _dcv_provider != DcvCertProvider.SELF_SIGNED.value:
                                _final_dns.append(
                                    (
                                        _dcv_hostname,
                                        "the DCV frontend NLB "
                                        "(`edhctl cert list-targets` reports it)",
                                    )
                                )
                            if _final_dns:
                                console.print(
                                    Panel(
                                        "\n".join(
                                            [
                                                f"  [bold #e8eef7]{_n}[/] must resolve to {_d}"
                                                for _n, _d in _final_dns
                                            ]
                                            + [
                                                "",
                                                "  Create these now: a Route53 alias (or CNAME) for each.",
                                                "  EDH does not create them, and the certificate is already",
                                                "  attached -- these records are what let a browser reach it.",
                                            ]
                                        ),
                                        title="[bold #e8eef7]DNS records to create now[/]",
                                        border_style="yellow",
                                        padding=(1, 2),
                                    )
                                )

                            # ACM's ACME endpoint needs its own persistent CNAME
                            # before it will issue. The controller creates the
                            # domain validation at boot and publishes the record
                            # to SSM, so read it back here while the operator is
                            # still on the screen.
                            if _dcv_provider == DcvCertProvider.ACM_ACME.value:
                                _dv_name = ""
                                _dv_value = ""
                                try:
                                    _dv_name = client_ssm.get_parameter(
                                        Name=(
                                            f"/edh/{install_parameters['cluster_id']}"
                                            "/tls_certs/dcv_gateway/"
                                            "aws_validation_cname_name"
                                        )
                                    )["Parameter"]["Value"]
                                    _dv_value = client_ssm.get_parameter(
                                        Name=(
                                            f"/edh/{install_parameters['cluster_id']}"
                                            "/tls_certs/dcv_gateway/"
                                            "aws_validation_cname_value"
                                        )
                                    )["Parameter"]["Value"]
                                except Exception as _dv_err:
                                    logger.warning(
                                        f"ACM ACME validation record not available yet: {_dv_err}"
                                    )
                                if _dv_name:
                                    console.print(
                                        Panel(
                                            "\n".join(
                                                [
                                                    "  ACM will not issue the DCV certificate until this",
                                                    "  CNAME exists. Create it once and leave it in place:",
                                                    "",
                                                    f"  [bold #e8eef7]{_dv_name}[/]",
                                                    f"  CNAME to [bold #e8eef7]{_dv_value}[/]",
                                                    "",
                                                    "  ACM validates for up to 72 hours. The renewer picks the",
                                                    "  certificate up on its next daily run.",
                                                ]
                                            ),
                                            title="[bold #e8eef7]ACM domain validation record[/]",
                                            border_style="yellow",
                                            padding=(1, 2),
                                        )
                                    )
                                else:
                                    console.print(
                                        Panel(
                                            "  The ACM ACME setup has not published a validation "
                                            "record yet.\n"
                                            "  On the controller, run `edhctl cert acm-setup "
                                            "--target dcv-gateway`.\n"
                                            "  It prints the CNAME to create.",
                                            title="[bold #e8eef7]ACM domain validation record[/]",
                                            border_style="yellow",
                                            padding=(1, 2),
                                        )
                                    )

                except ValidationError:
                    logger.error(
                        f"{install_parameters['cluster_id']} is not a valid cloudformation stack"
                    )
                except ClientError as err:
                    logger.error(
                        f"Unable to retrieve {install_parameters['cluster_id']} stack outputs, probably due to a permission error (your IAM account do not have permission to run cloudformation:Describe*. Log in to AWS console to view your stack connection endpoints"
                    )
            else:
                # Everything above this branch is success reporting, so without
                # the exit a failed deploy prints nothing and still returns 0.
                # The SSM restore above has already run.
                logger.error(f"cdk {cdk_cmd} failed")
                sys.exit(1)

        elif args.cdk_cmd == "destroy":
            # cmd IS cmd_destroy here, so the teardown has already run once above.
            # It used to run again from this branch, which is why its status could
            # not be checked: the second invocation could fail precisely because
            # the first one succeeded and the stack was already gone.
            if int(launch_installer) != 0:
                logger.error(f"cdk {cdk_cmd} failed")
                sys.exit(1)
        else:
            # bootstrap, synth, ls. Nothing runs after this branch, so without a
            # check the exit status of cmd is discarded and a failed cdk run still
            # exits 0. deploy and destroy carry the same check in their own
            # branches above.
            if int(launch_installer) != 0:
                logger.error(f"cdk {cdk_cmd} failed")
                sys.exit(1)
            # console.print(params.model_dump_json(indent=2))

    except KeyboardInterrupt:
        console.print("\n" + _("[red] Installation cancelled.[/red]"))

    except Exception as err:
        tb = traceback.extract_tb(err.__traceback__)[-1]
        logger.error(f"{err} ({tb.filename}:{tb.lineno} in {tb.name})")
        sys.exit(1)
