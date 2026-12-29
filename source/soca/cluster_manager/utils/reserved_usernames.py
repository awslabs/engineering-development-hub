# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging

from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

RESERVED_USERNAMES_CONFIG_KEY = "/configuration/UserDirectory/reserved_usernames"
BLOCK_RESERVED_USERNAMES_CONFIG_KEY = (
    "/configuration/UserDirectory/block_reserved_usernames"
)

RESERVED_USERNAMES = frozenset(
    {
        # POSIX system accounts
        "root",
        "bin",
        "daemon",
        "adm",
        "sys",
        "sync",
        "shutdown",
        "halt",
        "mail",
        "news",
        "uucp",
        "operator",
        "games",
        "man",
        "lp",
        "ftp",
        "nobody",
        "nfsnobody",
        # Service accounts on the node images
        "dbus",
        "messagebus",
        "sshd",
        "systemd-coredump",
        "systemd-network",
        "systemd-oom",
        "systemd-resolve",
        "systemd-timesync",
        "polkitd",
        "rpc",
        "rpcuser",
        "chrony",
        "ntp",
        "tss",
        "tcpdump",
        "dnsmasq",
        "unbound",
        "saslauth",
        "sssd",
        "syslog",
        "postfix",
        "apache",
        "nginx",
        "www-data",
        "mysql",
        "proxy",
        "backup",
        "list",
        "irc",
        "gnats",
        "uuidd",
        "dcv",
        "dcvsmagent",
        "slurm",
        "munge",
        # Cloud default users
        "ec2-user",
        "ec2-instance-connect",
        "ssm-user",
        "ubuntu",
        "centos",
        "rocky",
        "almalinux",
        "fedora",
        "cloud-user",
        # Windows built-in accounts
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "system",
        "localsystem",
        "networkservice",
        "localservice",
        "anonymous",
    }
)


def _reserved_usernames_blocked() -> bool:
    _blocking = SocaConfig(key=BLOCK_RESERVED_USERNAMES_CONFIG_KEY).get_value(
        default=True, return_as=bool, allow_unknown_key=True
    )
    # Only an explicit false stops blocking.
    return not (_blocking.get("success") is True and _blocking.get("message") is False)


def _effective_reserved_usernames() -> frozenset:
    _configured = SocaConfig(key=RESERVED_USERNAMES_CONFIG_KEY).get_value(
        default=None, return_as=list, allow_unknown_key=True
    )
    if _configured.get("success") is not True:
        return RESERVED_USERNAMES
    _values = _configured.get("message")
    if not Validators.is_list(value=_values):
        logger.warning(
            "%s is not a list, falling back to the shipped reserved names",
            RESERVED_USERNAMES_CONFIG_KEY,
        )
        return RESERVED_USERNAMES
    return frozenset(
        _v.strip().lower()
        for _v in _values
        if Validators.is_string_not_empty(value=_v)
    )


def check_username_not_reserved(username: str) -> SocaResponse:
    """Refuse a name that collides with a local account on an EDH node.

    block_reserved_usernames turns the check off, reserved_usernames holds the
    names.
    """
    _candidate = (
        username.strip().lower() if Validators.is_string(value=username) else ""
    )
    if not Validators.is_string_not_empty(value=_candidate):
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper="No username supplied to check against the reserved names"
        )
    if not _reserved_usernames_blocked():
        return SocaResponse(success=True, message=username)
    if _candidate in _effective_reserved_usernames():
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=(
                f"{username} is reserved: it names a local account on EDH nodes. "
                f"Edit {RESERVED_USERNAMES_CONFIG_KEY} to change the list."
            )
        )
    return SocaResponse(success=True, message=username)
