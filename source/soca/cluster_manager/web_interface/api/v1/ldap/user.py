######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################

import hashlib
import os
import re
import stat
import pwd
import json
from base64 import b64encode as encode
from email.utils import parseaddr
import config
from flask_restful import Resource, reqparse
import logging
from flask import request
from flask_babel import gettext as _
from decorators import private_api, admin_api, feature_flag, directory_writable
import sys
import shutil
from datetime import datetime, timezone
from utils.identity_provider_client import (
    SocaIdentityProviderClient,
    authentication_group_filter,
    resolve_user_dn,
)
from api.v1.ldap.sudo import admin_group_dns
import struct
from utils.reserved_usernames import check_username_not_reserved
from utils.subprocess_client import SocaSubprocessClient, subprocess_message_as_dict
from utils.http_client import SocaHttpClient
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators
from utils.cast import SocaCastEngine
from utils.ssh_public_keys import read_user_public_keys
from utils.token_service import revoke_all_user_tokens
from models import db, ApiKeys
import grp

logger = logging.getLogger("soca_logger")
import time


def _resolve_windows_home_unc(user: str) -> tuple[str | None, str]:
    """
    Build the UNC path for a user's Windows home.

    Returns (unc, reason). ``unc`` is None when no path could be built; the
    caller treats the reasons differently:

      ok                -- derived from the fsx_ontap filesystem backing the home
      template          -- taken from windows_home_unc_template
      bad_template      -- windows_home_unc_template is set but not a UNC
      config_unreadable -- the FileSystems config could not be read
      no_ontap_home     -- no fsx_ontap filesystem backs the UNIX home. Expected
                           on an EFS-only cluster, so the caller logs it at info.
      ontap_incomplete  -- smb_dns or cifs_share_name is missing. A real gap:
                           smb_dns is published after the SVM's domain join.

    AD defines homeDirectory as the WINDOWS home folder. The UNIX home belongs
    in unixHomeDirectory, which SSSD's ad provider and ONTAP's LDAP schemas
    read, so homeDirectory never affects a POSIX login.
    """
    from utils.config import SocaConfig

    _template = config.Config.DIRECTORY_WINDOWS_HOME_UNC_TEMPLATE
    if _template:
        # A UNC always starts with two backslashes. Anything else is not a
        # template -- most importantly the literal string "None", which is what
        # an unset value becomes if it is ever written to SSM via str(None).
        if not str(_template).startswith("\\\\"):
            return None, "bad_template"
        return str(_template).replace("{username}", user), "template"

    _home = str(config.Config.USER_HOME).rstrip("/")
    _prefix = "/configuration/FileSystems/"
    _tree_read = SocaConfig(key=_prefix).get_value(return_as=dict)
    if not _tree_read.success:
        return None, "config_unreadable"
    _flat = _tree_read.message or {}
    if not Validators.is_dict(_flat):
        return None, "config_unreadable"

    _tree = {}
    for _key, _value in _flat.items():
        _parts = str(_key).split(_prefix, 1)[-1].strip("/").split("/")
        if Validators.is_list_length_not_equal_of(_parts, 2):
            continue
        _tree.setdefault(_parts[0], {})[_parts[1]] = _value

    _reason = "no_ontap_home"
    for _entry in _tree.values():
        if _entry.get("provider") != "fsx_ontap":
            continue
        _mount_path = str(_entry.get("mount_path", "")).rstrip("/")
        if not _mount_path or not _home.startswith(_mount_path + "/"):
            continue
        _smb_dns = _entry.get("smb_dns")
        _share = _entry.get("cifs_share_name")
        if not _smb_dns or not _share:
            # This filesystem does back the home, so the cluster DOES want a
            # Windows home -- it just is not fully provisioned yet.
            _reason = "ontap_incomplete"
            continue
        _relative = _home[len(_mount_path) + 1 :].replace("/", "\\")
        return f"\\\\{_smb_dns}\\{_share}\\{_relative}\\{user}", "ok"

    return None, _reason


def populate_ssh_keys(username: str, user_path: str) -> bool:
    """
    Generate SSH keypairs and store them in the user's home directory
    """
    logger.info(f"Generating SSH keypairs for {username=} / {user_path=}")

    if not username:
        logger.error("populate_ssh_keys Missing username")
        return False

    if not user_path:
        logger.error("populate_ssh_keys Missing user_path")
        return False

    # Create the .ssh directory for the user
    _ssh_path_str: str = f"{user_path}/.ssh"

    # The SSH keys to generate from ssh-keygen
    # This is done as a dict so you can modify the per-key args if desired
    _ssh_key_dict: dict = {
        # Adjust the generated key types for your specific environment based on the security threats and policy
        "rsa": {
            "command": f"su {username} -c 'ssh-keygen -t rsa -b 4096 -f {_ssh_path_str}/id_rsa -N \""
            "\" '",
        },
        "ed25519": {
            "command": f"su {username} -c 'ssh-keygen -t ed25519 -f {_ssh_path_str}/id_ed25519 -N \""
            "\" '",
        },
        # "dsa":  {
        #     "command": f"su {username} -c 'ssh-keygen -t dsa -f {_ssh_path_str}/id_dsa -N \"""\" '",
        # },
        # "ecdsa": {
        #     "command": f"su {username} -c 'ssh-keygen -t ecdsa -f {_ssh_path_str}/id_ecdsa -N \"""\" '",
        # },
    }

    logger.debug(f"{_ssh_key_dict}")

    _ssh_keys_generated: int = 0
    for _ssh_key_type, _ssh_keygen_data in _ssh_key_dict.items():
        logger.info(f"Trying to create SSH key of type {_ssh_key_type}")
        _cmd = _ssh_keygen_data.get("command", "")

        if not _cmd:
            logger.error(f"Missing command for SSH keytype - {_ssh_key_type}")
            continue

        logger.info(f"Generating ssh_key {_ssh_key_type=} via {_cmd=}")
        try:
            _ssh_key_result = SocaSubprocessClient(run_command=_cmd).run()
            if _ssh_key_result.get("message") is False:
                logger.error(
                    f"Unable to generate {_ssh_key_type} - {_ssh_key_result=} because of  {_ssh_key_result.get('message')}"
                )
                continue
            else:
                logger.debug(
                    f"ssh_key_result for type {_ssh_key_type} - {_ssh_key_result=}"
                )
                _ssh_keys_generated += 1

        except Exception as e:
            logger.error(
                f"Unable to generate SSH keypair for keytype {_ssh_key_type} - {e}"
            )
            continue
        finally:
            logger.debug(f"ssh_key_result for type {_ssh_key_type}")

    # Did we generate all the desired keypair types?
    if _ssh_keys_generated == len(_ssh_key_dict):
        logger.info(f"Done generating all ({_ssh_keys_generated}) keypairs for user")
    else:
        logger.warning(
            f"Unable to generate all SSH keypairs - Generated {_ssh_keys_generated} of {len(_ssh_key_dict)} keypairs. Check log for errors"
        )

    return True


def _resolve_owner_ids_with_lookup_retry(
    user: str,
    group=None,
    max_attempts: int = 3,
    delay: float = 2.0,
    telemetry=None,
) -> tuple:
    """
    Resolve (uid, gid) for `user`, retrying on LookupError while sssd catches up.

    Bounded by `max_attempts * delay`, default 6s. Returns (None, None) once exhausted.

    `telemetry`: optional _CreateUserTelemetry for retry-count tracking.
    """
    import time as _time

    for _attempt in range(max_attempts):
        try:
            _passwd = pwd.getpwnam(user)
            _gid = -1
            if group is not None:
                try:
                    _gid = grp.getgrnam(group).gr_gid
                except (KeyError, TypeError):
                    _cast_gid = SocaCastEngine(data=group).cast_as(expected_type=int)
                    _gid = (
                        _cast_gid.get("message")
                        if _cast_gid.get("success") is True
                        else _passwd.pw_gid
                    )
            else:
                _gid = _passwd.pw_gid
            return _passwd.pw_uid, _gid
        except LookupError as _err:
            if telemetry is not None:
                telemetry.incr("chown_retries")
            if _attempt == max_attempts - 1:
                logger.error(
                    "id lookup for %s:%s still failing after %d attempts: %s",
                    user,
                    group,
                    max_attempts,
                    _err,
                )
                return None, None
            logger.warning(
                "id lookup for %s:%s LookupError attempt %d/%d (sssd lag): %s; "
                "retrying in %.1fs",
                user,
                group,
                _attempt + 1,
                max_attempts,
                _err,
                delay,
            )
            _time.sleep(delay)
    return None, None


# ---------------------------------------------------------------------------
# Per-request telemetry -- counts loops/retries + emits structured log line
# and best-effort CloudWatch metrics. Critical for scale validation: lets
# us see "did sssd take 1 poll or 14?" across many users.
# ---------------------------------------------------------------------------
class _CreateUserTelemetry:
    """Accumulates per-create telemetry for one POST /api/ldap/user call.

    Counters tracked:
      sssd_polls       -- # iterations of the visibility loop until success (1..15)
      chown_retries    -- # LookupError retries during create_home chown calls
      sss_cache_rc     -- return code of `sss_cache -E` (0 = OK, None = skipped/error)
      home_dir_status  -- "ok" | "fail" | "skipped"

    Timings (milliseconds since start of post()):
      ad_add_ms, sss_cache_ms, sssd_visible_ms, home_dir_ms, group_add_ms,
      api_key_ms, total_ms
    """

    def __init__(self, username: str):
        self.username = username
        self._t0 = time.monotonic()
        self.counters: dict = {
            "sssd_polls": 0,
            "chown_retries": 0,
            "sss_cache_rc": None,
            "home_dir_status": "skipped",
        }
        self.timings: dict = {}  # name -> elapsed_ms
        self.outcome: str = "ok"  # ok | soft | fail

    def mark(self, name: str) -> None:
        """Record elapsed-since-start in milliseconds for a named milestone."""
        self.timings[name] = int((time.monotonic() - self._t0) * 1000)

    def incr(self, name: str, by: int = 1) -> None:
        self.counters[name] = self.counters.get(name, 0) + by

    def set(self, name: str, value) -> None:
        self.counters[name] = value

    def emit(self, cluster_id: str = "", outcome: str = None) -> None:
        """Final emission -- INFO-level structured log line. Safe to call
        exactly once at end of request. Single-line JSON so CloudWatch
        Logs Insights / `awk` / `jq` can parse it without ceremony."""
        if outcome is not None:
            self.outcome = outcome
        self.mark("total_ms")  # final
        payload = {
            "event": "user_create_telemetry",
            "user": self.username,
            "cluster": cluster_id,
            "outcome": self.outcome,
            "counters": dict(self.counters),
            "timings_ms": dict(self.timings),
        }
        try:
            logger.info(f"[user-create-telemetry] {json.dumps(payload, default=str)}")
        except Exception:
            logger.info(f"[user-create-telemetry] {payload}")


_HOME_DIR_MODE = (
    stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP
)
_SSH_DIR_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR
_USER_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
_DEFAULT_SKEL = [
    "/etc/skel/.bashrc",
    "/etc/skel/.bash_profile",
    "/etc/skel/.bash_logout",
]


def _create_user_file(name: str, dir_fd: int, uid: int, gid: int, content: bytes) -> bool:
    """Create `name` in dir_fd with O_EXCL | O_NOFOLLOW and give it to uid:gid."""
    try:
        _fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            _USER_FILE_MODE,
            dir_fd=dir_fd,
        )
    except OSError as _err:
        logger.warning("Unable to create %s: %s", name, _err)
        return False
    try:
        _written = 0
        while _written < len(content):
            _written += os.write(_fd, content[_written:])
        os.fchown(_fd, uid, gid)
        os.fchmod(_fd, _USER_FILE_MODE)
    except OSError as _err:
        logger.error("Unable to write %s: %s", name, _err)
        return False
    finally:
        os.close(_fd)
    return True


def create_home(username: str, group: str, telemetry=None) -> SocaResponse:
    _home_fd = None
    _ssh_fd = None
    try:
        user_home = config.Config.USER_HOME
        logger.info(
            "Creating new HOME for %s, %s, %s/%s", username, group, user_home, username
        )

        # Create user directory structure
        user_path = f"{user_home}/{username}"

        # Symlink-safe create: refuse a pre-planted symlink at the home path (loose-perm shared mounts).
        logger.info("Creating %s", user_path)
        try:
            os.mkdir(user_path, mode=_HOME_DIR_MODE)
        except FileExistsError:
            if stat.S_ISLNK(os.lstat(user_path).st_mode):
                logger.error("Refusing to provision: %s is a symlink", user_path)
                return SocaError.GENERIC_ERROR(helper=f"{user_path} is a symlink")
        _home_fd = os.open(user_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        os.fchmod(_home_fd, _HOME_DIR_MODE)

        # Held open for the whole call: the user can swap the .ssh name for a symlink.
        logger.info("Creating %s/.ssh", user_path)
        try:
            os.mkdir(".ssh", _SSH_DIR_MODE, dir_fd=_home_fd)
        except FileExistsError:
            pass
        _ssh_fd = os.open(
            ".ssh", os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=_home_fd
        )
        os.fchmod(_ssh_fd, _SSH_DIR_MODE)

        # Adjust file/folder ownership
        try:
            group = grp.getgrnam(group).gr_name
        except KeyError:
            logger.warning(
                "Unable to determine gr_name for %s, trying to get primary group id for %s",
                group,
                username,
            )
            try:
                group = pwd.getpwnam(username).pw_gid
            except Exception as err:
                logger.warning(
                    "Unable to get default group id for %s due to %s", username, err
                )
                # Handle case where group does not exist (e.g when using an external directory) or if SOCA can't determine it
                group = None

        if group is None:
            logger.warning(
                "Unable to detect group name for %s, group membership won't be set. Change it afterwards if needed.",
                username,
            )
        _uid, _gid = _resolve_owner_ids_with_lookup_retry(
            user=username, group=group, telemetry=telemetry
        )
        if _uid is None:
            return SocaError.GENERIC_ERROR(helper=f"Unable to resolve the owner of {user_path}")

        os.fchown(_home_fd, _uid, _gid)
        os.fchown(_ssh_fd, _uid, _gid)

        # Copy default .bash profile
        for _skel in _DEFAULT_SKEL:
            if not os.path.exists(_skel):
                logger.warning(
                    "Unable to copy %s, file does not exist, ignoring ... ", _skel
                )
                continue
            try:
                with open(_skel, "rb") as _skel_file:
                    _skel_content = _skel_file.read()
            except OSError as err:
                logger.warning("Unable to read %s due to %s, ignoring ... ", _skel, err)
                continue
            _create_user_file(
                name=os.path.basename(_skel),
                dir_fd=_home_fd,
                uid=_uid,
                gid=_gid,
                content=_skel_content,
            )

        logger.info("Create SSH keypairs for %s", username)
        if not populate_ssh_keys(username=username, user_path=user_path):
            logger.error("Unable to generate SSH keypairs for user %s", username)
            return SocaError.GENERIC_ERROR(helper=f"Unable to generate SSH keypairs for {username}")

        logger.info("Configuring authorized_keys based on ssh keypairs created")
        # O_NOFOLLOW and the .ssh descriptor: never append through a symlink planted at
        # authorized_keys, and never through a .ssh swapped for a symlink after it was created.
        _ak_fd = os.open(
            "authorized_keys",
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
            dir_fd=_ssh_fd,
        )
        # Keys are read safely (the user's own regular files, never through a symlink) and
        # validated, so a planted ~/.ssh/*.pub symlink cannot copy another file into a file
        # the user can read.
        _public_keys = read_user_public_keys(username=username, home_root=user_home)
        if _public_keys.get("success") is False:
            os.close(_ak_fd)
            logger.error(
                "Unable to read SSH public keys for %s: %s", username, _public_keys.get("message")
            )
            return SocaError.GENERIC_ERROR(helper=f"Unable to read SSH public keys for {username}")
        with os.fdopen(_ak_fd, "a") as authorized_keys_file:
            for _public_key in _public_keys.get("message"):
                authorized_keys_file.write(_public_key + "\n")

        logger.info(
            "Enforcing right permissions for all files within .ssh folder post keypair creation"
        )
        # Entries are user-controlled after ssh-keygen; a planted symlink is skipped.
        for _name in sorted(os.listdir(_ssh_fd)):
            if not Validators.is_path_component(value=_name):
                continue
            try:
                _entry_fd = os.open(
                    _name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=_ssh_fd,
                )
            except OSError as err:
                logger.warning("Skipping .ssh/%s for %s: %s", _name, username, err)
                continue
            try:
                if not stat.S_ISREG(os.fstat(_entry_fd).st_mode):
                    logger.warning(
                        "Skipping .ssh/%s for %s: not a regular file", _name, username
                    )
                    continue
                logger.info("Changing permissions for .ssh/%s", _name)
                os.fchmod(_entry_fd, _USER_FILE_MODE)
                os.fchown(_entry_fd, _uid, _gid)
            finally:
                os.close(_entry_fd)

        return SocaResponse(success=True, message="created")

    except Exception as e:
        exc_type, exc_obj, exc_tb = sys.exc_info()
        fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
        logger.error(
            f"Error while trying to create home directory for  {username}, {exc_type} {fname}, {exc_tb.tb_lineno}"
        )
        return SocaError.GENERIC_ERROR(helper=f"Unable to create the home directory for {username}")

    finally:
        for _fd in (_ssh_fd, _home_fd):
            if _fd is not None:
                try:
                    os.close(_fd)
                except OSError:
                    pass


def adopt_home(username: str, group: str) -> SocaResponse:
    """
    Take ownership of an existing home directory that belongs to root.

    A node-side mkdir can win the race against the first login and leave the
    home owned by root, which the user cannot write to. Refuses anything at
    the path that is not a real directory, and operates on a descriptor opened
    O_NOFOLLOW so the mode and owner cannot be redirected after the check.
    """
    _user_home = f"{config.Config.USER_HOME}/{username}"
    try:
        _lstat = os.lstat(_user_home)
    except FileNotFoundError:
        return SocaResponse(success=True, message="absent")
    except OSError as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to stat {_user_home} for {username} due to {_err}"
        )

    if stat.S_ISLNK(_lstat.st_mode):
        return SocaError.GENERIC_ERROR(
            helper=f"Refusing to adopt {_user_home} for {username}: it is a symlink"
        )
    if not stat.S_ISDIR(_lstat.st_mode):
        return SocaError.GENERIC_ERROR(
            helper=f"Refusing to adopt {_user_home} for {username}: it is not a directory"
        )

    try:
        _passwd = pwd.getpwnam(username)
    except KeyError as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to resolve uid for {username} due to {_err}. Verify sssd."
        )

    try:
        _group_gid = grp.getgrnam(group).gr_gid
    except KeyError:
        _group_gid = _passwd.pw_gid

    try:
        _dir_fd = os.open(_user_home, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    except OSError as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to open {_user_home} for {username} due to {_err}"
        )
    try:
        _current = os.fstat(_dir_fd)
        if _current.st_uid == _passwd.pw_uid and _current.st_gid == _group_gid:
            return SocaResponse(success=True, message="owned")
        logger.warning(
            "Home %s is owned by %s:%s, expected %s:%s; adopting it for %s",
            _user_home,
            _current.st_uid,
            _current.st_gid,
            _passwd.pw_uid,
            _group_gid,
            username,
        )
        os.fchown(_dir_fd, _passwd.pw_uid, _group_gid)
        os.fchmod(
            _dir_fd,
            stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP,
        )
    except OSError as _err:
        return SocaError.GENERIC_ERROR(
            helper=f"Unable to adopt {_user_home} for {username} due to {_err}"
        )
    finally:
        os.close(_dir_fd)

    return SocaResponse(success=True, message="adopted")


def check_ad_authentication_groups(username: str) -> SocaResponse:
    """
    Verify the user is a member of AT LEAST one of /configuration/UserDirectory/ad_authentication_groups.
    Only enforced for existing_active_directory and aws_ds_managed_activedirectory. Returns success=True when no group is configured.
    Nested membership is supported via LDAP_MATCHING_RULE_IN_CHAIN.
    """
    _auth_groups = config.Config.DIRECTORY_AD_AUTHENTICATION_GROUPS
    if config.Config.DIRECTORY_AUTH_PROVIDER not in [
        "existing_active_directory",
        "aws_ds_managed_activedirectory",
    ]:
        return SocaResponse(
            success=True,
            message=f"Authentication group restriction is enforced only for existing_active_directory and aws_ds_managed_activedirectory. Detected {config.Config.DIRECTORY_AUTH_PROVIDER=}.",
        )
    if not _auth_groups:
        return SocaResponse(success=True, message="No authentication group restriction")

    _permitted = [_g for _g in _auth_groups if Validators.is_string_not_empty(value=_g)]

    _soca_identity_client = SocaIdentityProviderClient()
    _soca_identity_client.initialize()
    _soca_identity_client.bind_as_service_account()

    # The admin group is always permitted, so a restriction that omits it
    # cannot lock the administrators out of their own cluster. admins_search_base
    # may be the group itself or a container holding it, and the filter below
    # matches on memberOf, which never names a container, so it is resolved to
    # group DNs first. When it cannot be resolved the configured list still
    # governs on its own; nobody is admitted who was not already permitted.
    _admin_groups = admin_group_dns(identity_client=_soca_identity_client)
    if _admin_groups.success:
        _known = [_g.lower() for _g in _permitted]
        _permitted += [_g for _g in _admin_groups.message if _g.lower() not in _known]
    else:
        logger.warning(
            "Admin groups not resolved from %s, authorizing on ad_authentication_groups alone: %s",
            config.Config.DIRECTORY_ADMIN_SEARCH_BASE,
            _admin_groups.message,
        )

    # Judged after the union so a degenerate list still admits an administrator.
    if not _permitted:
        return SocaResponse(
            success=False,
            message=f"{username} is refused because ad_authentication_groups is set but contains no usable group",
        )

    logger.debug("Checking if %s is a member of any of %s", username, _permitted)

    _filter = authentication_group_filter(groups=_permitted, username=username)
    if not _filter.success:
        return SocaResponse(
            success=False,
            message=f"{username} is refused because the authentication group filter could not be built: {_filter.message}",
        )

    _search_user = _soca_identity_client.search(
        base=config.Config.DIRECTORY_PEOPLE_SEARCH_BASE,
        filter=_filter.message,
        attr_list=["sAMAccountName"],
    )

    if not _search_user.success:
        return SocaResponse(
            success=False,
            message=f"Unable to verify authentication group membership because of {_search_user.message}",
        )

    if not _search_user.message:
        return SocaResponse(
            success=False,
            message=f"{username} is not a member of any authentication group ({_permitted})",
        )

    return SocaResponse(
        success=True, message=f"{username} belongs to an authentication group"
    )


def _detach_user_from_groups(
    identity_client: SocaIdentityProviderClient, user: str
) -> SocaResponse:
    """Remove a user name from every posixGroup and sudoRole that lists it.

    openldap stores membership as the plain name in memberUid and sudoUser, so
    deleting the account leaves those values behind for the next account of the
    same name to inherit. Active Directory keeps member DNs, which the
    directory itself drops when the object goes.
    """
    _escaped = SocaIdentityProviderClient.escape_filter_value(value=user)
    for _base, _object_class, _attribute in (
        (config.Config.DIRECTORY_GROUP_SEARCH_BASE, "posixGroup", "memberUid"),
        (config.Config.DIRECTORY_ADMIN_SEARCH_BASE, "sudoRole", "sudoUser"),
    ):
        if not Validators.is_string_not_empty(value=_base):
            continue
        _listed = identity_client.search(
            base=_base,
            filter=f"(&(objectClass={_object_class})({_attribute}={_escaped}))",
            attr_list=[_attribute],
        )
        if not _listed.success:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"unable to search {_attribute}={user} under {_base} because of {_listed.message}"
            )
        for _dn, _attrs in _listed.message:
            _values = [
                _value
                for _value in (_attrs.get(_attribute) or [])
                if Validators.is_string(value=_value)
                and _value.lower() == user.lower()
            ]
            if not _values:
                continue
            _modify = identity_client.modify(
                dn=_dn,
                mod_list=[
                    (
                        SocaIdentityProviderClient.MOD_DELETE,
                        _attribute,
                        [_value.encode("utf-8") for _value in _values],
                    )
                ],
            )
            if not _modify.success:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"unable to remove {_attribute}={user} from {_dn} because of {_modify.message}"
                )
            logger.info("Removed %s=%s from %s", _attribute, user, _dn)
    return SocaResponse(success=True, message=f"{user} detached from all groups")


class User(Resource):
    @private_api
    def get(self):
        """
        Get user information
        ---
        openapi: 3.1.0
        operationId: getLdapUser
        tags:
          - User Management
        summary: Get user information
        description: Retrieve detailed information for a specific LDAP user by username or DN
        security:
          - socaAuth: []
        parameters:
          - name: user
            in: query
            required: true
            schema:
              type: string
              minLength: 1
              maxLength: 256
              example: "john.doe"
            description: Username or DN of the user to retrieve
        responses:
          '200':
            description: Successfully retrieved user information
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: array
                      items:
                        type: array
                        description: LDAP entry data
                      example: [["cn=john.doe,ou=people,dc=edh-test,dc=internal", {"uid": ["john.doe"]}]]
          '203':
            description: User not found
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "User not found"
          '400':
            description: Missing required parameter
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Missing required parameter: user"
          '500':
            description: Internal server error
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Unable to connect to LDAP server"
        components:
          securitySchemes:
            socaAuth:
              type: apiKey
              in: header
              name: X-EDH-USER
              description: EDH username for authentication
            socaToken:
              type: apiKey
              in: header
              name: X-EDH-TOKEN
              description: EDH authentication token
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="args")
        args = parser.parse_args()
        user = args["user"]
        if user is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        try:

            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                _filter = f"(&(objectClass=person)(uid={SocaIdentityProviderClient.escape_filter_value(value=user)}))"
                _attrs = ["uid"]
            else:
                if config.Config.DIRECTORY_PEOPLE_SEARCH_BASE.lower() in user.lower():
                    _filter = f"(&(objectCategory=person)(objectClass=user)(distinguishedName={SocaIdentityProviderClient.escape_filter_value(value=user)}))"
                else:
                    _filter = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={SocaIdentityProviderClient.escape_filter_value(value=user)}))"
                # memberOf is requested because callers read group membership off
                # this reply (api/v1/user/resources_permissions.py). Without it
                # the key is simply absent and every group-scoped project check
                # silently saw an empty membership list.
                _attrs = ["sAMAccountName", "memberOf"]

            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()
            _search_user = _soca_identity_client.search(
                base=config.Config.DIRECTORY_PEOPLE_SEARCH_BASE,
                filter=_filter,
                attr_list=_attrs,
            )

            if _search_user.success:
                return SocaResponse(
                    success=True, message=_search_user.message
                ).as_flask()
            else:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to find user because of {_search_user.message}"
                ).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()

    @admin_api
    @feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="api")
    @directory_writable(mode="api")
    def post(self):
        """
        Create new user
        ---
        openapi: 3.1.0
        operationId: createLdapUser
        tags:
          - User Management
        summary: Create new user
        description: Create a new LDAP user with home directory, SSH keys, and group membership
        security:
          - socaAuth: []
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - user
                  - password
                  - sudoers
                  - email
                properties:
                  user:
                    type: string
                    description: Username for the new user (alphanumeric, _, -, . allowed, max 31 chars)
                    minLength: 1
                    maxLength: 31
                    pattern: '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$'
                    example: "john.doe"
                  password:
                    type: string
                    description: Password for the new user
                    minLength: 1
                    format: password
                    example: "SecurePass123!"
                  sudoers:
                    type: integer
                    description: Grant sudo permissions (1 = yes, 0 = no)
                    enum: [0, 1]
                    example: 0
                  email:
                    type: string
                    description: Email address for the user
                    format: email
                    example: "john.doe@company.com"
                  shell:
                    type: string
                    description: Login shell for the user
                    default: "/bin/bash"
                    example: "/bin/bash"
                  uid:
                    type: integer
                    description: Linux UID (0 = auto-assign)
                    minimum: 0
                    maximum: 65535
                    default: 0
                    example: 1001
                  gid:
                    type: integer
                    description: Linux GID (0 = auto-assign)
                    minimum: 0
                    maximum: 65535
                    default: 0
                    example: 1001
        responses:
          '200':
            description: User created successfully
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: string
                      example: "User created"
          '203':
            description: User already exists
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Unable to create user, john.doe already exist"
          '400':
            description: Invalid input parameters
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Missing required parameter: user"
          '500':
            description: Internal server error
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Unable to create user due to LDAP error"
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="form")
        parser.add_argument("password", type=str, location="form")
        parser.add_argument("sudoers", type=int, location="form")
        parser.add_argument("email", type=str, location="form")
        parser.add_argument("shell", type=str, location="form")
        # Optional. Written to AD as givenName/sn, which the user typeahead
        # (/api/ldap/users?q=) already searches and displays. Omitted entirely
        # when not supplied: an absent attribute is better than a placeholder.
        parser.add_argument("first_name", type=str, location="form")
        parser.add_argument("last_name", type=str, location="form")
        parser.add_argument(
            "uid", type=int, location="form"
        )  # 0 = no value specified, use default one
        parser.add_argument(
            "gid", type=int, location="form"
        )  # 0 = no value specified, use default one
        args = parser.parse_args()

        if args.get("user", None) is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        if re.match(config.Config.USER_REGEX_PATTERN, args["user"]):
            user = args["user"].lower()
        else:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"User {args['user']} is not valid, must match {config.Config.USER_REGEX_PATTERN} (contains -and start with- only alpha-numerical characters plus _ . - and must be 31 chars max"
            ).as_flask()

        _reserved_check = check_username_not_reserved(username=user)
        if _reserved_check.success is False:
            return _reserved_check.as_flask()

        # Telemetry: tracks loops/retries/timings for scale validation.
        # Cluster id is read here once so the telemetry's CW emission
        # carries the right dimension. Best-effort lookup; if SocaConfig
        # is unavailable we still log the structured line.
        _telemetry = _CreateUserTelemetry(username=user)
        try:
            from utils.config import SocaConfig as _SocaConfig

            _cluster_id = (
                _SocaConfig(key="/configuration/ClusterId")
                .get_value()
                .get("message", "")
                or ""
            )
        except Exception:
            _cluster_id = ""

        password = args["password"]
        sudoers = args["sudoers"]
        email = args["email"]
        uid = args["uid"]
        gid = args["gid"]
        shell = args["shell"]
        first_name = (args.get("first_name") or "").strip()
        last_name = (args.get("last_name") or "").strip()
        group = f"{args['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"

        for _label, _value in (("first_name", first_name), ("last_name", last_name)):
            if _value and not re.match(
                config.Config.DIRECTORY_PERSON_NAME_REGEX, _value
            ):
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"{_label} {_value} is not valid, must match {config.Config.DIRECTORY_PERSON_NAME_REGEX}"
                ).as_flask()

        people_search_base = config.Config.DIRECTORY_PEOPLE_SEARCH_BASE

        if shell is None:
            logger.warning(
                "shell not specified for new user creation, default to /bin/bash"
            )
            shell = "/bin/bash"

        if password is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="password").as_flask()

        if config.Config.DIRECTORY_AUTH_PROVIDER in ["aws_ds_managed_activedirectory"]:
            ds_password_complexity = r"(?=^.{8,64}$)((?=.*\d)(?=.*[A-Z])(?=.*[a-z])|(?=.*\d)(?=.*[^A-Za-z0-9\s])(?=.*[a-z])|(?=.*[^A-Za-z0-9\s])(?=.*[A-Z])(?=.*[a-z])|(?=.*\d)(?=.*[A-Z])(?=.*[^A-Za-z0-9\s]))^.*"
            if not re.search(ds_password_complexity, password):
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"The password must be 8 to 64 characters long and include at least three of the following four types: uppercase letters, lowercase letters, numbers, and special characters."
                ).as_flask()
            if user.lower() in password.lower():
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"The password cannot contain the username."
                ).as_flask()

        if sudoers is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="sudoers").as_flask()

        if email is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="email").as_flask()

        _get_id = SocaHttpClient(
            endpoint="/api/ldap/ids",
            headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
        ).get()
        if _get_id.success:
            current_ldap_ids = _get_id.message
        else:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"/api/ldap/ids returned error: {_get_id.message}"
            ).as_flask()

        # `uid` / `gid` of 0 OR omitted-from-form (None) both mean
        # "auto-assign". Without the None check, an absent uid falls
        # through to the duplicate-check branch, then ships the literal
        # Python None to LDAP as the string "None", which AD rejects with
        # "Invalid syntax" (DSID-0C0913EC, attribute conversion error).
        if uid is None or uid == 0:
            uid = current_ldap_ids["proposed_uid"]
        else:
            if uid in current_ldap_ids["uid_in_use"]:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to create user {user}, UID {uid} already in use"
                ).as_flask()

        if gid is None or gid == 0:
            gid = current_ldap_ids["proposed_gid"]
        else:
            if gid in current_ldap_ids["gid_in_use"]:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to create user {user}, GID {gid} already in use"
                ).as_flask()

        # Note: parseaddr adheres to rfc5322 , which means user@domain is a correct address.
        # You do not necessarily need to add a tld at the end
        if "@" not in parseaddr(email)[1]:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to create user {user}, Invalid email address"
            ).as_flask()

        _non_blocking_errors = []
        try:
            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()

            _is_user_exist = SocaHttpClient(
                endpoint="/api/ldap/user",
                headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
            ).get(params={"user": user})
            if _is_user_exist.get("success"):
                if len(_is_user_exist.get("message")) == 0:
                    pass
                else:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to create user, {user} already exist"
                    ).as_flask()
            else:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to check if user {user} already exist, {_is_user_exist.message}"
                ).as_flask()

            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                _dn_user = f"uid={SocaIdentityProviderClient.escape_dn_value(value=user)},{people_search_base}"
                enc_passwd = bytes(password, "utf-8")
                salt = os.urandom(16)
                sha = hashlib.sha1(enc_passwd)  # nosec
                sha.update(salt)
                digest = sha.digest()
                b64_envelop = encode(digest + salt)
                passwd = "{{SSHA}}{}".format(b64_envelop.decode("utf-8"))
                _attrs = [
                    (
                        "objectClass",
                        [
                            "top".encode("utf-8"),
                            "person".encode("utf-8"),
                            "posixAccount".encode("utf-8"),
                            "shadowAccount".encode("utf-8"),
                            "inetOrgPerson".encode("utf-8"),
                            "organizationalPerson".encode("utf-8"),
                        ],
                    ),
                    ("uid", [str(user).encode("utf-8")]),
                    ("uidNumber", [str(uid).encode("utf-8")]),
                    ("gidNumber", [str(gid).encode("utf-8")]),
                    ("mail", [str(email).encode("utf-8")]),
                    ("cn", [str(user).encode("utf-8")]),
                    # inetOrgPerson requires sn, so it falls back to the
                    # username when no surname was supplied.
                    ("sn", [(last_name or str(user)).encode("utf-8")]),
                    ("loginShell", [str(shell).encode("utf-8")]),
                    (
                        "homeDirectory",
                        (config.Config.USER_HOME + "/" + str(user)).encode("utf-8"),
                    ),
                    ("userPassword", [passwd.encode("utf-8")]),
                ]

                # givenName is optional on inetOrgPerson, so it is written
                # only when supplied.
                if first_name:
                    _attrs.append(("givenName", [first_name.encode("utf-8")]))

            else:
                # note: for MAD/SAD, password management is done via LambDa
                _dn_user = f"cn={SocaIdentityProviderClient.escape_dn_value(value=user)},{config.Config.DIRECTORY_PEOPLE_SEARCH_BASE}"
                _attrs = [
                    (
                        "objectClass",
                        [
                            "top".encode("utf-8"),
                            "person".encode("utf-8"),
                            "user".encode("utf-8"),
                            "organizationalPerson".encode("utf-8"),
                        ],
                    ),
                    ("displayName", [str(user).encode("utf-8")]),
                    ("mail", [str(email).encode("utf-8")]),
                    ("sAMAccountName", [str(user).encode("utf-8")]),
                    (
                        "userPrincipalName",
                        [
                            str(
                                user + "@" + config.Config.DIRECTORY_DOMAIN_NAME
                            ).encode("utf-8")
                        ],
                    ),
                    ("cn", [str(user).encode("utf-8")]),
                    ("uidNumber", [str(uid).encode("utf-8")]),
                    ("uid", [str(user).encode("utf-8")]),
                    ("gidNumber", [str(gid).encode("utf-8")]),
                    ("loginShell", [shell.encode("utf-8")]),
                    (
                        "unixHomeDirectory",
                        (str(config.Config.USER_HOME) + "/" + str(user)).encode(
                            "utf-8"
                        ),
                    ),
                ]

                # givenName / sn are optional and omitted when not supplied.
                # displayName uses the real name when both are present.
                if first_name:
                    _attrs.append(("givenName", [first_name.encode("utf-8")]))
                if last_name:
                    _attrs.append(("sn", [last_name.encode("utf-8")]))
                if first_name and last_name:
                    _attrs = [
                        (
                            ("displayName", [f"{first_name} {last_name}".encode("utf-8")])
                            if _a[0] == "displayName"
                            else _a
                        )
                        for _a in _attrs
                    ]

                _windows_home_drive = config.Config.DIRECTORY_WINDOWS_HOME_DRIVE
                if _windows_home_drive:
                    _windows_home, _windows_home_reason = _resolve_windows_home_unc(
                        user=user
                    )
                    if _windows_home is None:
                        # windows_home_drive has a default, so an EFS-only
                        # cluster reaches here on every user creation. Not a
                        # misconfiguration, so do not log it as one.
                        if _windows_home_reason == "no_ontap_home":
                            logger.info(
                                f"No fsx_ontap filesystem backs {config.Config.USER_HOME}, "
                                f"so there is no Windows share to map {_windows_home_drive} "
                                f"to for {user}. Writing neither homeDirectory nor homeDrive. "
                                f"Set windows_home_unc_template to point at storage EDH did "
                                f"not provision."
                            )
                        else:
                            logger.warning(
                                f"windows_home_drive is {_windows_home_drive} but no UNC could "
                                f"be resolved for {user} ({_windows_home_reason}); set "
                                f"windows_home_unc_template or unset windows_home_drive. "
                                f"Writing neither homeDirectory nor homeDrive."
                            )
                    else:
                        _attrs.append(
                            ("homeDirectory", [_windows_home.encode("utf-8")])
                        )
                        _attrs.append(
                            (
                                "homeDrive",
                                [str(_windows_home_drive).encode("utf-8")],
                            )
                        )

            logger.info(f"About to create new account {user}")

            logger.info("Create group first to prevent GID issue")
            _create_user_group = SocaHttpClient(
                endpoint="/api/ldap/group",
                headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
            ).post(data={"group": f"{group}", "gid": gid})
            if _create_user_group.get("success") is False:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to create group {group} because of {_create_user_group.get('message')}"
                ).as_flask()
            logger.info(f"Group {group} created successfully")

            logger.info(f"About to create actual user")
            _user_create = _soca_identity_client.add(dn=_dn_user, mod_list=_attrs)
            if _user_create.get("success") is False:
                logger.info(
                    f"Unable to create user {_dn_user}, deleting associated group {group}"
                )
                SocaHttpClient(
                    endpoint="/api/ldap/group",
                    headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
                ).delete(data={"group": f"{group}"})
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to create user {user}, because of {_user_create.get('message')}"
                ).as_flask()
            else:
                logger.info(f"User {user} created successfully")
                _telemetry.mark("ad_add_ms")

            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "aws_ds_managed_activedirectory",
            ]:
                logger.info(
                    "Set up Password reset for AWS Directory Service AD provider"
                )

                _pw_reset_request = SocaHttpClient(
                    endpoint="/api/user/reset_password",
                    headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
                ).post(
                    data={
                        "user": user,
                        "password": password,
                        "directory_id": config.Config.DIRECTORY_SERVICE_ID,
                    }
                )
                if _pw_reset_request.get("success") is False:
                    _pw_reset_error = f"Unable to set up password for {user} due to {_pw_reset_request.get('message')}"
                    logger.error(_pw_reset_error)
                    logger.info(
                        f"Rolling back user {user} and group {group} due to password failure"
                    )
                    _del_result = _soca_identity_client.delete(dn=_dn_user)
                    if _del_result.get("success"):
                        logger.info(f"Rolled back AD user {_dn_user}")
                    else:
                        logger.error(
                            f"Failed to rollback user {_dn_user}: {_del_result.get('message')}"
                        )
                    _group_dn = (
                        f"cn={SocaIdentityProviderClient.escape_dn_value(value=group)},{config.Config.DIRECTORY_GROUP_SEARCH_BASE}"
                    )
                    _del_grp_result = _soca_identity_client.delete(dn=_group_dn)
                    if _del_grp_result.get("success"):
                        logger.info(f"Rolled back AD group {_group_dn}")
                    else:
                        logger.error(
                            f"Failed to rollback group {_group_dn}: {_del_grp_result.get('message')}"
                        )
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=_pw_reset_error
                    ).as_flask()

            # Option B: nudge sssd to invalidate its cache so the next
            # getpwnam goes straight to AD instead of returning a stale
            # negative-cache entry. Best-effort -- failure here is fine,
            # we still have the existing 15-attempt poll as a fallback.
            # Tightens typical-case wait from ~5-15s to ~1-3s.
            #
            # Fixed, hard-coded command with no user input. shell=False so the
            # client shlex-splits it into an argv list.
            _sss_flush = SocaSubprocessClient(
                run_command="sudo /usr/sbin/sss_cache -E"
            ).run(timeout=5, shell=False)
            _sss_flush_rc = subprocess_message_as_dict(
                _sss_flush.get("message")
            ).get("returncode")
            if _sss_flush.get("success"):
                logger.info(f"sss_cache -E flush after AD add: rc={_sss_flush_rc}")
            else:
                logger.warning(
                    f"sss_cache -E flush failed (non-fatal): {_sss_flush.get('message')}"
                )
            _telemetry.set("sss_cache_rc", _sss_flush_rc)
            _telemetry.mark("sss_cache_ms")

            # wait until the user is fully accessible from sssd
            _user_is_propagated = False
            # Do not rename to `_` -- that shadows the gettext alias.
            for _sssd_attempt in range(15):
                _telemetry.incr("sssd_polls")
                try:
                    pwd.getpwnam(user)
                    _user_is_propagated = True
                    logger.info(f"{user} created on AD and visible on the system")
                    break
                except KeyError:
                    logger.warning(
                        f"{user} created on AD, but not yet visible on the system , waiting ..."
                    )
                    time.sleep(1)
            _telemetry.mark("sssd_visible_ms")

            if not _user_is_propagated:
                logger.error(
                    f"User {user} created but LDAP did not refresh after 15 seconds. Continuing creation process, permissions can still be configured post-user creation"
                )

            logger.info("Creating Home Directory for user")
            if not create_home(username=user, group=group, telemetry=_telemetry).success:
                _telemetry.set("home_dir_status", "fail")
                _telemetry.mark("home_dir_ms")
                _telemetry.emit(cluster_id=_cluster_id, outcome="soft")
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"User created but could not create {user} home directory."
                ).as_flask()
            _telemetry.set("home_dir_status", "ok")
            _telemetry.mark("home_dir_ms")
            logger.info("Home Directory created successfully")

            if sudoers == 1:
                logger.info(f"Granting Sudo permission to {user}")
                _grant_sudo = SocaHttpClient(
                    endpoint="/api/ldap/sudo",
                    headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
                ).post(data={"user": user})

                if not _grant_sudo.success:
                    _sudo_grant_error = f"Unable to give admin permissions to {user} because of {_grant_sudo.get('message')}"
                    logger.error(_sudo_grant_error)
                    _non_blocking_errors.append(_sudo_grant_error)

                else:
                    logger.info("SUDO Permission granted successfully")
            else:
                logger.info("No SUDO permissions requested for this user")

            logger.info(f"Adding user {user} to group {group}")
            _update_group = SocaHttpClient(
                endpoint="/api/ldap/group",
                headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
            ).put(data={"group": f"{group}", "user": user, "action": "add"})

            if not _update_group.success:
                _grp_update_error = f"Unable to add {user} to {group} because of {_update_group.get('message')}"
                logger.error(_grp_update_error)
                _non_blocking_errors.append(_grp_update_error)
            else:
                logger.info(f"{user} has been added to {group} successfully")
                if config.Config.DIRECTORY_AUTH_PROVIDER in [
                    "aws_ds_managed_activedirectory",
                ]:
                    # Default GroupID point to "Domain Users". We update this to match the group we just have created for the user
                    # Any file created by the user will be owned by <user> : <user_group>
                    _find_group_sid = _soca_identity_client.search(
                        base=config.Config.DIRECTORY_GROUP_SEARCH_BASE,
                        filter=f"(&(objectClass=group)(cn={SocaIdentityProviderClient.escape_filter_value(value=group)}))",
                        attr_list=["objectSid"],
                    )
                    if _find_group_sid.get("success"):
                        _group_sid = _find_group_sid.get("message")[0][1].get(
                            "objectSid"
                        )[0]
                        # Extract the RID from the group SID
                        # The RID is stored in the last 4 bytes of the SID
                        _group_rid = struct.unpack("I", _group_sid[-4:])[0]

                        # Add new primaryGroupID attr for user creation
                        # _attrs.append(("primaryGroupID", [str(_group_rid).encode("utf-8")]))
                        _replace_primary_group_id = _soca_identity_client.modify(
                            _dn_user,
                            [
                                (
                                    SocaIdentityProviderClient.MOD_REPLACE,
                                    "primaryGroupID",
                                    [str(_group_rid).encode("utf-8")],
                                )
                            ],
                        )
                        if _replace_primary_group_id.get("success") is False:
                            _replace_guid_error = f"Unable to set primaryGroupID for user {_dn_user} because of {_replace_primary_group_id.get('message')}"
                            _non_blocking_errors.append(_replace_guid_error)
                            logger.error(_replace_guid_error)
                    else:
                        _find_guid_error = f"Unable to find objectSid for {group} because of {_find_group_sid}"
                        _non_blocking_errors.append(_find_guid_error)
                        logger.error(_find_guid_error)

            if len(_non_blocking_errors) >= 1:
                logger.warning(
                    f"One or more non-blocking errors occurred during user creation: {_non_blocking_errors}"
                )
                _telemetry.emit(cluster_id=_cluster_id, outcome="soft")
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"User created with errors: {_non_blocking_errors}"
                ).as_flask()
            else:
                _telemetry.emit(cluster_id=_cluster_id, outcome="ok")
                return SocaResponse(success=True, message=_("User created")).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            try:
                _telemetry.emit(cluster_id=_cluster_id, outcome="fail")
            except Exception:
                pass
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()

    @admin_api
    @feature_flag(flag_name="USERS_GROUPS_MANAGEMENT", mode="api")
    @directory_writable(mode="api")
    def delete(self):
        """
        Delete user
        ---
        openapi: 3.1.0
        operationId: deleteLdapUser
        tags:
          - User Management
        summary: Delete user
        description: Delete a LDAP user and associated group. Home directory is backed up with timestamp suffix.
        security:
          - socaAuth: []
        requestBody:
          required: true
          content:
            application/x-www-form-urlencoded:
              schema:
                type: object
                required:
                  - user
                properties:
                  user:
                    type: string
                    description: Username of the user to delete
                    minLength: 1
                    maxLength: 31
                    pattern: '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$'
                    example: "john.doe"
        responses:
          '200':
            description: User deleted successfully
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: true
                    message:
                      type: string
                      example: "Deleted user"
          '203':
            description: User not found
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Unable to delete user, john.doe does not seem to exist"
          '400':
            description: Invalid request or self-deletion attempt
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "You cannot request to delete your own account"
          '500':
            description: Internal server error
            content:
              application/json:
                schema:
                  type: object
                  properties:
                    success:
                      type: boolean
                      example: false
                    message:
                      type: string
                      example: "Unable to delete user due to LDAP error"
        """
        parser = reqparse.RequestParser()
        parser.add_argument("user", type=str, location="form")
        args = parser.parse_args()
        user = args["user"]
        if user is None:
            return SocaError.CLIENT_MISSING_PARAMETER(parameter="user").as_flask()

        request_user = request.headers.get("X-EDH-USER")
        if request_user is None:
            return SocaError.CLIENT_MISSING_HEADER(header="X-EDH-USER").as_flask()

        if request_user == user:
            return SocaError.GENERIC_ERROR(
                helper="You cannot request to delete your own account"
            ).as_flask()

        _is_user_exist = SocaHttpClient(
            endpoint="/api/ldap/user",
            headers={"X-EDH-TOKEN": config.Config.API_ROOT_KEY},
        ).get(params={"user": user})

        if _is_user_exist.success:
            if len(_is_user_exist.message) != 1:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to delete user, {user} does not seems to exist"
                ).as_flask()
        else:
            return SocaError.IDENTITY_PROVIDER_ERROR(
                helper=f"Unable to check if user {user} already exist, {_is_user_exist.message}"
            ).as_flask()

        try:
            _soca_identity_client = SocaIdentityProviderClient()
            _soca_identity_client.initialize()
            _soca_identity_client.bind_as_service_account()

            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                group = f"{args['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
                entries_to_delete = [
                    f"uid={SocaIdentityProviderClient.escape_dn_value(value=user)},{config.Config.DIRECTORY_PEOPLE_SEARCH_BASE}",
                    f"cn={SocaIdentityProviderClient.escape_dn_value(value=group)},{config.Config.DIRECTORY_GROUP_SEARCH_BASE}",
                    f"cn={SocaIdentityProviderClient.escape_dn_value(value=user)},{config.Config.DIRECTORY_ADMIN_SEARCH_BASE}",
                ]
            else:
                group = f"{args['user']}{config.Config.DIRECTORY_GROUP_NAME_SUFFIX}"
                # The user's REAL DN. The per-user group below is one EDH
                # created itself, so its DN is still safe to compose.
                _resolved_dn = resolve_user_dn(user=user)
                if not _resolved_dn.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to delete {user} because its directory entry could not be resolved: {_resolved_dn.message}"
                    ).as_flask()
                entries_to_delete = [
                    _resolved_dn.message,
                    f"cn={SocaIdentityProviderClient.escape_dn_value(value=group)},{config.Config.DIRECTORY_GROUP_SEARCH_BASE}",
                ]

            today = datetime.now(timezone.utc).strftime("%s")
            user_home = config.Config.USER_HOME + "/" + user
            backup_folder = config.Config.USER_HOME + "/" + user + "_" + today
            logger.info(f"Creating backup home folder for {user} -> {backup_folder}")
            try:
                shutil.move(user_home, backup_folder)
                os.chmod(backup_folder, 0o700)
            except Exception as err:
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"Unable to create backup home folder for {user} due to {err}. Verify if {user_home} exists. Backup folder to be created: {backup_folder}"
                ).as_flask()

            if config.Config.DIRECTORY_AUTH_PROVIDER in [
                "openldap",
                "existing_openldap",
            ]:
                # memberUid and sudoUser hold a plain user name, so nothing in
                # the directory drops them when the account goes. A later
                # account with the same name would inherit every one of them.
                _detach = _detach_user_from_groups(
                    identity_client=_soca_identity_client, user=user
                )
                if not _detach.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to delete {user} because its group memberships could not be removed: {_detach.message}"
                    ).as_flask()

            for entry in entries_to_delete:
                _delete_attempt = _soca_identity_client.delete(dn=entry)
                # note: ldap.NO_SUCH_OBJECT will always return success=True.
                # success=False only if the DELETE command was not able to delete an existing object for whatever reasons
                if not _delete_attempt.success:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"Unable to delete {entry} because of {_delete_attempt.message}"
                    ).as_flask()

            # Revoke every credential the deleted user held: API tokens (scoped
            # and web-session) and any legacy API key issued before
            # MY_API_KEY_MANAGEMENT was disabled. Done in the DB directly
            # because /api/user/api_key sits behind that feature flag.
            try:
                _revoked_tokens = revoke_all_user_tokens(user=user)
                if _revoked_tokens.success is not True:
                    return SocaError.IDENTITY_PROVIDER_ERROR(
                        helper=f"User {user} deleted but unable to revoke API tokens because of {_revoked_tokens.message}."
                    ).as_flask()
                for _legacy_key in ApiKeys.query.filter_by(
                    user=user, is_active=True
                ).all():
                    _legacy_key.is_active = False
                    _legacy_key.deactivated_on = datetime.now(timezone.utc)
                db.session.commit()
            except Exception as _revoke_err:
                db.session.rollback()
                return SocaError.IDENTITY_PROVIDER_ERROR(
                    helper=f"User {user} deleted but unable to revoke API tokens/keys because of {_revoke_err}."
                ).as_flask()

            # Best-effort: drop the deleted user's stored preferences so a
            # future username reuse cannot inherit them (decision #7, primary
            # cleanup). The LDAP delete has already succeeded at this point, so
            # a prefs-store hiccup must NOT fail the user delete -- the
            # reconciliation sweep is the backstop for any miss here.
            try:
                from utils import user_pref_store as _user_prefs

                _user_prefs.clear_all(user)
            except Exception as _pref_err:
                logger.warning(
                    f"user delete: failed to clear preferences for {user}: {_pref_err}"
                )

            return SocaResponse(success=True, message=_("Deleted user")).as_flask()

        except Exception as err:
            exc_type, exc_obj, exc_tb = sys.exc_info()
            fname = os.path.split(exc_tb.tb_frame.f_code.co_filename)[1]
            return SocaError.GENERIC_ERROR(
                helper=f"{err}, {exc_type}, {fname}, {exc_tb.tb_lineno}"
            ).as_flask()
