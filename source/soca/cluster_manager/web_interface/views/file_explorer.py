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

import logging
import time

import config
import zipfile
from decorators import login_required, feature_flag
from flask import (
    render_template,
    request,
    redirect,
    session,
    flash,
    Blueprint,
    send_file,
    after_this_request,
    Response,
)
from flask_babel import gettext as _
import errno
import fcntl
import io
import math
import os
import stat
import tempfile
import base64
import secrets
import shutil
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, MultiFernet, InvalidToken
import json
import pwd
from collections import OrderedDict
from flask import Flask
from urllib.parse import quote
from werkzeug.utils import secure_filename
from cachetools import TTLCache
from datetime import datetime, timezone
from utils.config import SocaConfig
from utils.cast import SocaCastEngine
from utils.http_client import SocaHttpClient
from utils.response import SocaResponse
from utils.user_filesystems_acls import check_user_permission, Permissions
from utils.validators import Validators
import pathlib

logger = logging.getLogger("soca_logger")
file_explorer = Blueprint("file_explorer", __name__, template_folder="templates")
app = Flask(__name__)

# Set up caching
with app.app_context():
    cache = TTLCache(
        maxsize=10000, ttl=config.Config.DEFAULT_CACHE_TIME
    )  # default is 120 seconds

CACHE_FOLDER_CONTENT_PREFIX = "file_explorer_folder_content_"


def _cluster_id() -> str:
    """ClusterId from SocaConfig, guarded on .success per the client-wrapper contract."""
    _cfg = SocaConfig(key="/configuration/ClusterId").get_value()
    return _cfg.get("message", "unknown") if _cfg.get("success") else "unknown"


def change_ownership(file_path: str, dir_fd=None) -> dict:
    """Atomically chown+chmod via fd to eliminate TOCTOU symlink races.

    With dir_fd set, file_path is an entry name relative to that descriptor.
    """
    if not file_path:
        return {"success": False, "message": "Invalid file path"}

    user_info = pwd.getpwnam(session["user"])
    uid = user_info.pw_uid
    gid = user_info.pw_gid

    # O_NOFOLLOW rejects symlinks; O_NONBLOCK prevents a FIFO from blocking the open.
    try:
        if dir_fd is None:
            fd = os.open(file_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        else:
            fd = os.open(
                file_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd
            )
    except OSError as err:
        if err.errno == errno.ELOOP:
            logger.warning("change_ownership: refusing to follow symlink at %s", file_path)
            return {"success": False, "message": "Refusing to follow symlink"}
        logger.warning("change_ownership: cannot open %s: %s", file_path, err)
        return {"success": False, "message": "File not found"}

    try:
        _st = os.fstat(fd)
        if not (stat.S_ISREG(_st.st_mode) or stat.S_ISDIR(_st.st_mode)):
            logger.warning(
                "change_ownership: refusing non-regular/non-dir file at %s", file_path
            )
            return {"success": False, "message": "Refusing to operate on special file"}
        os.fchown(fd, uid, gid)
        _desired_mode = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP
        if stat.S_ISDIR(_st.st_mode):
            _desired_mode |= stat.S_IXUSR | stat.S_IXGRP
        os.fchmod(fd, _desired_mode)
    finally:
        os.close(fd)

    return {"success": True, "message": "Permission updated correctly"}


def _claim_created_directory(folder_name: str, dir_fd: int, user: str) -> dict:
    """chown+chmod a just-created directory through its own descriptor.

    Refuses anything that is not still the empty directory mkdir made, so a
    replaced entry is never chowned to the caller.
    """
    try:
        _user_info = pwd.getpwnam(user)
    except KeyError:
        logger.error("_claim_created_directory: unknown user %s", user)
        return {"success": False, "message": "Unknown user", "remove_stale": True}

    try:
        _fd = os.open(
            folder_name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY,
            dir_fd=dir_fd,
        )
    except OSError as err:
        logger.warning(
            "_claim_created_directory: cannot open %s: %s", folder_name, err
        )
        return {
            "success": False,
            "message": "The new directory could not be opened",
            "remove_stale": False,
        }

    try:
        _st = os.fstat(_fd)
        if _st.st_uid != os.geteuid() or _st.st_nlink != 2:
            logger.warning(
                "_claim_created_directory: %s is no longer the directory just created",
                folder_name,
            )
            return {
                "success": False,
                "message": "The new directory was replaced",
                "remove_stale": False,
            }
        os.fchown(_fd, _user_info.pw_uid, _user_info.pw_gid)
        os.fchmod(_fd, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    except OSError as err:
        logger.error(
            "_claim_created_directory: cannot set ownership on %s: %s",
            folder_name,
            err,
        )
        return {
            "success": False,
            "message": "Ownership could not be set",
            "remove_stale": True,
        }
    finally:
        os.close(_fd)

    return {"success": True, "message": "Permission updated correctly"}


def _is_restricted_path(real_path: str) -> bool:
    """True if real_path (already resolved) is under one of config.Config.PATH_TO_RESTRICT.

    The configured home tree is never restricted: unix_home_root may sit under a
    system directory, and blocking its parent would block every user's home.
    Access to it is still decided by check_user_permission.
    """
    _path = pathlib.Path(real_path)
    _home_root = pathlib.Path(config.Config.USER_HOME).resolve()
    if _home_root != pathlib.Path("/") and _path.is_relative_to(_home_root):
        return False
    return any(
        _path.is_relative_to(pathlib.Path(_restricted).resolve())
        for _restricted in config.Config.PATH_TO_RESTRICT
    )


_INODE_PROBE_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK

# O_PATH reaches a directory without read permission on it, so a drop-box mode
# such as 0733 still probes. fstat and faccessat accept an O_PATH descriptor.
_O_PATH = getattr(os, "O_PATH", 0)
_INODE_PROBE_DIR_FLAGS_NO_READ = (
    (_O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW) if _O_PATH else _INODE_PROBE_DIR_FLAGS
)


def _requested_access_mask(permissions: Permissions) -> int:
    """os.access() mask for the permissions a caller asked for."""
    _mask = 0
    if permissions & Permissions.READ:
        _mask |= os.R_OK
    if permissions & Permissions.WRITE:
        _mask |= os.W_OK
    return _mask


def _inode_probe_dir_flags(permissions: Permissions) -> int:
    """Directory probe flags, demanding read only when read was requested."""
    if permissions & Permissions.READ:
        return _INODE_PROBE_DIR_FLAGS
    if not _requested_access_mask(permissions=permissions):
        return _INODE_PROBE_DIR_FLAGS
    return _INODE_PROBE_DIR_FLAGS_NO_READ


def _user_holds_opened_inode(
    fd: int, user: str, open_flags: int, required_access: int = 0
) -> bool:
    """True when the user's own open of what `fd` holds reaches that same inode.

    check_user_permission decides by name, and a name can be renamed onto another inode between
    that decision and this process using its descriptor. The descriptor names its own current
    location, the user opens that with the access it needs, and the inode it reaches must be the
    one `fd` holds.
    """
    from utils.user_filesystems_acls import open_path_as_user

    try:
        _st = os.fstat(fd)
        _current_path = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as err:
        logger.warning("Unable to inspect descriptor %s: %s", fd, err)
        return False

    _probe = open_path_as_user(
        path=_current_path,
        user=user,
        open_flags=open_flags,
        required_access=required_access,
    )
    if _probe.get("success") is not True:
        return False
    _seen = _probe.get("message")
    return _seen["st_dev"] == _st.st_dev and _seen["st_ino"] == _st.st_ino


def _open_authorized_file(
    file_path: str, user: str, permissions: Permissions = Permissions.READ
) -> dict:
    """
    Open file_path (this process runs as root) and authorize what was actually opened.

    permissions selects the access: Permissions.READ opens O_RDONLY, Permissions.WRITE opens
    O_WRONLY. In both cases the file must already exist (no O_CREAT); a write caller truncates
    via os.ftruncate(fd, 0) after this returns. The opened inode is authorized for exactly that
    permission, so a write caller is never handed a file the user may only read, nor the parent
    directory in place of the file.

    A path-based check before the open can be raced: a symlink can be swapped into the last
    component or any parent directory between the check and the open. So:
      1. open with O_NOFOLLOW (refuse a symlink as the last component) and O_NONBLOCK (no FIFO block),
      2. require a regular file,
      3. read the real location of the opened file from /proc/self/fd and authorize THAT path:
         it must not be under PATH_TO_RESTRICT and `user` must hold `permissions` on it,
      4. confirm the user's own open of that name reaches the inode this process holds.

    Returns {"success": True, "fd": int, "stat": os.stat_result, "real_path": str} (caller closes fd)
    or {"success": False, "message": str}.
    """
    _access_flag = os.O_WRONLY if permissions == Permissions.WRITE else os.O_RDONLY
    try:
        _fd = os.open(file_path, _access_flag | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as err:
        if err.errno == errno.ELOOP:
            logger.warning("Refusing to follow symlink at %s", file_path)
            return {"success": False, "message": _("Refusing to follow symlink")}
        logger.warning("Unable to open %s: %s", file_path, err)
        return {"success": False, "message": _("Unable to read file. Did you remove it?")}

    _denied = {
        "success": False,
        "message": _("You are not authorized to download this file or this file is no longer available on the filesystem"),
    }
    try:
        _st = os.fstat(_fd)
        _real_path = os.readlink(f"/proc/self/fd/{_fd}")
    except OSError as err:
        os.close(_fd)
        logger.warning("Unable to inspect %s: %s", file_path, err)
        return _denied

    if not stat.S_ISREG(_st.st_mode):
        os.close(_fd)
        logger.warning("Refusing non-regular file at %s", file_path)
        return _denied
    if _is_restricted_path(_real_path):
        os.close(_fd)
        logger.warning("Refusing %s: resolves to restricted path %s", file_path, _real_path)
        return _denied
    # `is not True`: anything other than an explicit True (False, an error tuple) is a denial.
    if (
        check_user_permission(
            path=_real_path,
            permissions=permissions,
            user=user,
            paths_to_restrict=config.Config.PATH_TO_RESTRICT,
        )
        is not True
    ):
        os.close(_fd)
        return _denied
    if not _user_holds_opened_inode(
        fd=_fd,
        user=user,
        open_flags=_access_flag | os.O_NOFOLLOW | os.O_NONBLOCK,
    ):
        os.close(_fd)
        logger.warning("Refusing %s: the user cannot open the file that was opened", file_path)
        return _denied

    return {"success": True, "fd": _fd, "stat": _st, "real_path": _real_path}


def _write_archive(archive_name: str, file_paths: list, user: str) -> dict:
    """
    Build a ZIP of file_paths. Each file is opened and authorized with _open_authorized_file and
    streamed from that fd, so the archive contains exactly what was authorized (zipfile.write()
    would re-open the path and follow symlinks). Entries are stored under their base name only,
    never as absolute controller paths. Enforces config.Config.MAX_ARCHIVE_SIZE.
    """
    _total_size = 0
    _used_names = set()
    _chunk = 1024 * 1024
    with zipfile.ZipFile(archive_name, "w", zipfile.ZIP_DEFLATED) as _zipf:
        for _file_path in file_paths:
            _opened = _open_authorized_file(file_path=_file_path, user=user)
            if not _opened["success"]:
                return {"success": False, "message": _opened["message"]}

            _st = _opened["stat"]
            with io.FileIO(_opened["fd"], closefd=True) as _src:
                _total_size += _st.st_size
                if _total_size > config.Config.MAX_ARCHIVE_SIZE:
                    return {
                        "success": False,
                        "message": _("Sorry, the maximum archive size is {:.2f} MB. To avoid this issue, you can create a smaller archive, download files individually, use SFTP or edit the maximum archive size authorized.").format(
                            config.Config.MAX_ARCHIVE_SIZE / 1024 / 1024
                        ),
                    }

                # Base name only; de-duplicate files with the same name from different folders.
                _base = os.path.basename(_file_path)
                _arcname, _n = _base, 1
                while _arcname in _used_names:
                    _stem, _ext = os.path.splitext(_base)
                    _arcname, _n = f"{_stem}_{_n}{_ext}", _n + 1
                _used_names.add(_arcname)

                # ZIP timestamps cannot predate 1980.
                _zinfo = zipfile.ZipInfo(
                    _arcname, date_time=time.localtime(max(_st.st_mtime, 315532800))[:6]
                )
                _zinfo.compress_type = zipfile.ZIP_DEFLATED
                _zinfo.external_attr = (_st.st_mode & 0xFFFF) << 16

                # Copy at most the size seen at open time, so a file growing mid-copy cannot
                # push the archive past MAX_ARCHIVE_SIZE.
                _remaining = _st.st_size
                with _zipf.open(_zinfo, "w", force_zip64=True) as _dst:
                    while _remaining > 0:
                        _buf = _src.read(min(_chunk, _remaining))
                        if not _buf:
                            break
                        _dst.write(_buf)
                        _remaining -= len(_buf)

    return {"success": True, "message": ""}


# --- Upload helpers ---------------------------------------------------------------------------
# uwsgi runs as root, so every write into a user-chosen directory must not be redirectable by a
# symlink, whether it is planted in advance or swapped into the path between check and write:
#   - open the target directory once and authorize where it really is (/proc/self/fd),
#   - create files RELATIVE TO THAT DIRECTORY FD with O_CREAT|O_EXCL|O_NOFOLLOW, from a
#     secure_filename() name only (no string concatenation of paths),
#   - give new files to the user (fchown/fchmod on the fd) before any content is written,
#   - replace an existing file only via rename() of a fresh temp file, and only if the existing
#     entry is a regular file owned by the uploader (root ignores the sticky bit and group perms).

_UPLOAD_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP


def _open_authorized_dir(path: str, user: str, permissions: Permissions) -> dict:
    """Open a directory and authorize its real location for `user` and `permissions`.

    Returns {"success": True, "dir_fd": int, "real_dir": str} (caller closes dir_fd) or
    {"success": False}.
    """
    if not path:
        return {"success": False}
    try:
        _dir_fd = os.open(os.path.realpath(path), os.O_RDONLY | os.O_DIRECTORY)
    except OSError as err:
        logger.warning("Unable to open directory %s: %s", path, err)
        return {"success": False}
    try:
        _real_dir = os.readlink(f"/proc/self/fd/{_dir_fd}")
    except OSError as err:
        os.close(_dir_fd)
        logger.warning("Unable to resolve directory %s: %s", path, err)
        return {"success": False}

    if _is_restricted_path(real_path=_real_dir):
        os.close(_dir_fd)
        logger.warning("Refusing %s: resolves to restricted path %s", path, _real_dir)
        return {"success": False}
    if (
        check_user_permission(
            path=_real_dir,
            permissions=permissions,
            user=user,
            paths_to_restrict=config.Config.PATH_TO_RESTRICT,
        )
        is not True
    ):
        os.close(_dir_fd)
        return {"success": False}
    if not _user_holds_opened_inode(
        fd=_dir_fd,
        user=user,
        open_flags=_inode_probe_dir_flags(permissions=permissions),
        required_access=_requested_access_mask(permissions=permissions),
    ):
        os.close(_dir_fd)
        logger.warning(
            "Refusing %s: the user cannot open the directory that was opened", path
        )
        return {"success": False}
    return {"success": True, "dir_fd": _dir_fd, "real_dir": _real_dir}


def _open_authorized_upload_dir(path: str, user: str) -> dict:
    """
    Open the upload target directory and authorize where it really is: not under
    PATH_TO_RESTRICT and writable by `user`.
    Returns {"success": True, "dir_fd": int, "real_dir": str} (caller closes dir_fd) or
    {"success": False, "message": str}.
    """
    _opened = _open_authorized_dir(
        path=path, user=user, permissions=Permissions.WRITE
    )
    if not _opened["success"]:
        return {
            "success": False,
            "message": _("You are not authorized to upload in this location. If you recently changed the permissions, please allow up to 10 minutes for sync"),
        }
    return _opened


def _create_user_file(dir_fd: int, name: str, user: str) -> int:
    """
    Create `name` in dir_fd (O_EXCL: never an existing file or symlink) and give it to `user`
    before anything is written. On failure nothing is left behind. Returns a writable fd.
    """
    _uinfo = pwd.getpwnam(user)
    _fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        os.fchown(_fd, _uinfo.pw_uid, _uinfo.pw_gid)
        os.fchmod(_fd, _UPLOAD_FILE_MODE)
    except OSError:
        os.close(_fd)
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    return _fd


def _can_replace(dir_fd: int, name: str, user: str) -> bool:
    """`name` in dir_fd may be (re)placed: absent, or a regular file owned by `user`."""
    try:
        _st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        _uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return False
    return stat.S_ISREG(_st.st_mode) and _st.st_uid == _uid


def _replace_into(dir_fd: int, src_name: str, dst_name: str, user: str) -> dict:
    """
    rename(src_name -> dst_name) inside dir_fd if dst_name may be replaced. rename() replaces a
    symlink itself, never its target. On refusal or failure src_name is removed.
    """
    def _refuse(reason) -> dict:
        logger.warning("Refusing to replace %s: %s", dst_name, reason)
        try:
            os.unlink(src_name, dir_fd=dir_fd)
        except OSError:
            pass
        return {
            "success": False,
            "message": _("A file or folder with this name already exists and you are not its owner"),
            "status": 409,
        }

    if not _can_replace(dir_fd, dst_name, user):
        return _refuse("existing entry is not a regular file owned by the user")
    try:
        os.replace(src_name, dst_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except OSError as err:
        return _refuse(err)
    return {"success": True, "message": ""}


def _save_upload(dir_fd: int, name: str, user: str, write_content) -> dict:
    """
    Write a new file `name` in dir_fd: content goes to a fresh user-owned temp file
    (write_content(fileobj) fills it), which is then renamed over `name` via _replace_into.
    Returns {"success": True, "size": int} or {"success": False, "message": str}.
    """
    if not _can_replace(dir_fd, name, user):
        return {
            "success": False,
            "message": _("A file or folder with this name already exists and you are not its owner"),
            "status": 409,
        }
    _tmp_name = f".{name}.edh-upload-{secrets.token_hex(8)}"
    try:
        _fd = _create_user_file(dir_fd, _tmp_name, user)
    except (OSError, KeyError) as err:
        logger.error("Unable to create upload file %s: %s", _tmp_name, err)
        return {"success": False, "message": _("Unable to save the uploaded file"), "status": 500}
    try:
        with os.fdopen(_fd, "wb") as _out:
            write_content(_out)
            _size = _out.tell()
    except Exception as err:
        logger.error("Unable to write upload file %s: %s", _tmp_name, err)
        try:
            os.unlink(_tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        return {"success": False, "message": _("Unable to save the uploaded file"), "status": 500}
    _replaced = _replace_into(dir_fd, _tmp_name, name, user)
    if not _replaced["success"]:
        return _replaced
    return {"success": True, "size": _size}


def _sticky_delete_allowed(
    dir_fd: int, entry_stat: os.stat_result, user: str, real_dir: str, name: str
) -> bool:
    """Apply the kernel's sticky-directory rule, which root is exempt from.

    In a directory carrying S_ISVTX only the entry's owner or the directory's owner may
    remove an entry, whatever its write bits. entry_stat is an lstat, so a symlink is
    decided on its own ownership and never on its target's permissions.
    """
    try:
        _dir_st = os.fstat(dir_fd)
    except OSError as err:
        logger.warning("Unable to stat directory %s: %s", real_dir, err)
        return False
    if not _dir_st.st_mode & stat.S_ISVTX:
        return True
    try:
        _uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        logger.warning("Unknown user %s", user)
        return False
    if entry_stat.st_uid == _uid or _dir_st.st_uid == _uid:
        return True
    logger.warning("Refusing to delete %s in sticky directory %s", name, real_dir)
    return False


def _remove_authorized_entry(path: str, user: str) -> dict:
    """Unlink `path` by name inside an authorized descriptor for its directory.

    Returns {"success": bool, "message": str, "real_dir": str}.
    """
    _denied = {
        "success": False,
        "message": _("You do not have the permission to delete this file or folder. If you recently changed the permissions, please allow up to 10 minutes for sync."),
    }
    if not path or not Validators.is_path_component(value=path.rstrip("/").split("/")[-1]):
        return _denied

    _name = path.rstrip("/").split("/")[-1]
    _dir = _open_authorized_dir(
        path="/".join(path.rstrip("/").split("/")[:-1]) or "/",
        user=user,
        permissions=Permissions.WRITE,
    )
    if not _dir["success"]:
        return _denied

    _dir_fd = _dir["dir_fd"]
    _real_dir = _dir["real_dir"]
    try:
        if (
            check_user_permission(
                path=f"{_real_dir.rstrip('/')}/{_name}",
                permissions=Permissions.WRITE,
                user=user,
                paths_to_restrict=config.Config.PATH_TO_RESTRICT,
            )
            is not True
        ):
            return _denied
        try:
            _st = os.stat(_name, dir_fd=_dir_fd, follow_symlinks=False)
        except OSError as err:
            logger.warning("Unable to stat %s in %s: %s", _name, _real_dir, err)
            return {"success": False, "message": _("Unable to delete this file. Did you remove it?")}

        if not _sticky_delete_allowed(
            dir_fd=_dir_fd, entry_stat=_st, user=user, real_dir=_real_dir, name=_name
        ):
            return _denied

        if stat.S_ISDIR(_st.st_mode):
            _child_fd = os.open(
                _name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=_dir_fd
            )
            try:
                _entries = [_e for _e in os.listdir(_child_fd) if not _e.startswith(".")]
            finally:
                os.close(_child_fd)
            if _entries:
                return {
                    "success": False,
                    "message": _("The folder {folder} is not empty and cannot be removed.").format(folder=path),
                }
            os.rmdir(_name, dir_fd=_dir_fd)
            return {"success": True, "message": _("Folder removed."), "real_dir": _real_dir}

        if not (stat.S_ISREG(_st.st_mode) or stat.S_ISLNK(_st.st_mode)):
            logger.warning("Refusing to delete %s in %s: not a regular file", _name, _real_dir)
            return _denied
        os.unlink(_name, dir_fd=_dir_fd)
        return {"success": True, "message": _("File removed"), "real_dir": _real_dir}
    finally:
        os.close(_dir_fd)


def _folder_cache_key(real_dir: str, user: str) -> str:
    """Cache key for a listing: the directory the fd really was, plus who it was listed for."""
    return f"{CACHE_FOLDER_CONTENT_PREFIX}{user}|{real_dir}"


def _invalidate_folder_cache(*paths) -> None:
    """Drop cached listings of these folders, for every user and every spelling of the name."""
    _targets = set()
    for _p in paths:
        if not _p:
            continue
        _targets.update({_p, _p.rstrip("/") or "/"})
    if not _targets:
        return
    for _key in list(cache.keys()):
        if not _key.startswith(CACHE_FOLDER_CONTENT_PREFIX):
            continue
        if _key.split("|", 1)[-1] in _targets:
            cache.pop(_key, None)


def _entry_type(mode: int) -> str:
    """Listing type of a directory entry, from the entry's own mode, never a link target's."""
    if stat.S_ISLNK(mode):
        return "link"
    return "folder" if stat.S_ISDIR(mode) else "file"


def convert_size(size_bytes):
    if size_bytes == 0:
        return "0B"
    if size_bytes <= 1000:
        return f"{size_bytes}B"
    size_name = ("B", "KB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB")
    i = int(math.floor(math.log(size_bytes, 1024)))
    p = math.pow(1024, i)
    s = round(size_bytes / p, 2)
    return "%s %s" % (s, size_name[i])


def _token_cipher():
    """MultiFernet from the SM encryption ring: encrypts with current, decrypts across current+previous (rotation-safe)."""
    _cur, _prev = config.Config._SESSION_ENCRYPTION_KEYS
    return MultiFernet([Fernet(_cur)] + ([Fernet(_prev)] if _prev else []))


def encrypt(file_path, file_size):
    try:
        cipher_suite = _token_cipher()
        payload = {
            "file_owner": session["user"],
            "file_path": file_path,
            "file_size": file_size,
        }
        encrypted_text = cipher_suite.encrypt(json.dumps(payload).encode("utf-8"))
        return {"success": True, "message": encrypted_text.decode()}
    except Exception as _err:
        return {"success": False, "message": "UNABLE_TO_GENERATE_TOKEN"}


def decrypt(encrypted_text):
    try:
        cipher_suite = _token_cipher()
        decrypted_text = cipher_suite.decrypt(encrypted_text.encode())
        return {"success": True, "message": decrypted_text}
    except InvalidToken:
        return {"success": False, "message": "Invalid Token"}
    except InvalidSignature:
        return {"success": False, "message": "Invalid Signature"}
    except Exception as _err:
        return {"success": False, "message": str(_err)}


def demote(user_uid, user_gid):
    def set_ids():
        os.setgid(user_gid)
        os.setuid(user_uid)

    return set_ids


def resolve_file(uid):
    """
    Shared UID -> file resolver used by anything that accepts a
    file_explorer encrypted UID (tail, editor, future callers).

    Steps:
      1. Decrypt the UID and parse file_path / file_owner.
      2. Verify the current session user matches file_owner (anti-forgery).
      3. Check POSIX read permission via check_user_permission().
      4. Verify the path is a regular file that exists.
      5. stat() for size.

    Does NOT enforce any size cap -- callers apply their own limit on the
    returned `size` field since different features have different caps
    (tail rejects >1 GB, editor rejects >1 MB, etc.).

    Returns (info, None) on success where info is
    {"path": str, "size": int, "owner": str},
    or (None, error_message) on failure. Error messages are user-facing
    and deliberately non-disambiguating so we don't leak whether the
    failure was "wrong user" vs "no permission" vs "doesn't exist".
    """
    if not uid:
        return None, _("Missing file identifier")

    decrypted = decrypt(uid)
    if not decrypted.get("success"):
        return None, _("Invalid file identifier")

    try:
        file_info = json.loads(decrypted["message"])
    except (TypeError, ValueError):
        return None, _("Malformed file identifier")

    file_path = file_info.get("file_path", "")
    file_owner = file_info.get("file_owner", "")

    current_user = session.get("user")
    if not current_user or current_user != file_owner:
        logger.warning(
            "resolve_file: user '%s' attempted to access file owned by '%s'",
            current_user, file_owner,
        )
        return None, _("You are not authorized to access this file")

    # `is not True`: anything other than an explicit True (False, an error tuple) is a denial.
    if check_user_permission(
        path=file_path,
        permissions=Permissions.READ,
        user=current_user,
        paths_to_restrict=config.Config.PATH_TO_RESTRICT,
    ) is not True:
        return None, _("You do not have permission to read this file")

    if not os.path.isfile(file_path):
        return None, _("File does not exist or is not a regular file")

    try:
        file_size = os.path.getsize(file_path)
    except OSError as err:
        logger.warning("resolve_file: stat() failed on %s: %s", file_path, err)
        return None, _("Unable to stat file")

    return {"path": file_path, "size": file_size, "owner": file_owner}, None


def open_authorized_uid(uid, permissions: Permissions = Permissions.READ) -> SocaResponse:
    """Resolve a file_explorer encrypted UID to an authorized open descriptor.

    On success the message carries "fd" (caller closes it), "stat", "real_path", "path",
    "size" and "owner"; on failure it is the user-facing reason.
    """
    _info, _err = resolve_file(uid=uid)
    if _err:
        return SocaResponse(success=False, message=_err)

    _opened = _open_authorized_file(
        file_path=_info["path"], user=_info["owner"], permissions=permissions
    )
    if not _opened["success"]:
        return SocaResponse(success=False, message=_opened["message"])

    _info["fd"] = _opened["fd"]
    _info["stat"] = _opened["stat"]
    _info["real_path"] = _opened["real_path"]
    _info["size"] = _opened["stat"].st_size
    return SocaResponse(success=True, message=_info)


def _transfer_engine():
    """Active file transfer engine: 'v1' (Dropzone + native download) or 'v2' (Uppy/tus + parallel). Runtime-flippable via /configuration/FileBrowser/TransferEngine."""
    _v = (
        SocaConfig(key="/configuration/FileBrowser/TransferEngine")
        .get_value(default="v1", allow_unknown_key=True)
        .get("message")
    )
    return "v2" if _v == "v2" else "v1"


@file_explorer.route("/file_explorer", methods=["GET"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def index():
    try:
        path = request.args.get("path")
        path = path or f"{config.Config.USER_HOME}/{session.get('user')}"

        timestamp = datetime.now(timezone.utc).strftime("%s")
        ts = request.args.get("ts", None)

        if ts is None:
            # Echo the requested path back unresolved: resolving it here runs as root and
            # would hand back a symlink target before anything authorizes the caller.
            return redirect(f"/file_explorer?path={quote(path)}&ts={timestamp}")

        filesystem = {}
        breadcrumb = {}

        # Open the directory once and list THAT descriptor: a check followed by os.scandir(path)
        # looks the name up again, and a symlink swapped in meanwhile sends the root process
        # somewhere else.
        _user = session.get("user", "")
        _listing = _open_authorized_dir(
            path=str(path), user=_user, permissions=Permissions.READ
        )
        if not _listing["success"]:
            if path == f"{config.Config.USER_HOME}/{session['user']}":
                flash(_("EDH cannot access your home directory. Please ask an admin to set your folder ACLs to 750"))
                return redirect("/")
            else:
                flash(_(
                    "You are not authorized to access this location and/or this path is restricted by the Administrator. If you recently changed the permissions, please allow up to 10 minutes for sync."),
                    "error",
                )
                return redirect("/file_explorer")

        # The authorized descriptor names where the request landed, so the resolved path is
        # only used once the caller holds it.
        path = _listing["real_dir"]

        # Build breadcrumb
        count = 1
        for level in str(path).split("/"):
            if level == "":
                breadcrumb["/"] = "root"
            else:
                breadcrumb["/".join(str(path).split("/")[:count])] = level

            count += 1

        # Retrieve files/folders
        _cache_key = _folder_cache_key(real_dir=_listing["real_dir"], user=_user)
        try:
            if _cache_key not in cache.keys():
                is_cached = False
                logger.debug("Cache miss for %s", path)
                try:
                    for entry in os.scandir(_listing["dir_fd"]):
                        if not entry.name.startswith("."):
                            try:
                                # lstat only: a link target is never stat'd by this process.
                                _st = entry.stat(follow_symlinks=False)
                                filesystem[entry.name] = {
                                    "path": f"{path}/{entry.name}",
                                    "uid": encrypt(
                                        file_path=f"{path}/{entry.name}",
                                        file_size=_st.st_size,
                                    )["message"],
                                    "type": _entry_type(mode=_st.st_mode),
                                    "st_size": convert_size(size_bytes=_st.st_size),
                                    "st_size_default": _st.st_size,
                                    "st_mtime": _st.st_mtime,
                                }
                            except Exception as err:
                                # most likely symbolic link pointing to wrong location
                                flash(_("{entry.name} returned an error and cannot be displayed: {err}"))
                    cache[_cache_key] = filesystem

                except OSError as err:
                    if err.errno == errno.EPERM:
                        flash(_(
                            "Sorry we could not access this location due to a permission error. If you recently changed the permissions, please allow up to 10 minutes for sync."),
                            "error",
                        )
                    elif err.errno == errno.ENOENT:
                        flash(_("Could not locate the directory. Did you delete it ?"), "error")
                    else:
                        flash(_("Could not locate the directory: ") + str(err), "error")
                    return redirect("/file_explorer")
                except Exception as err:
                    logger.error("Unable to access directory due to %s", err)
                    flash(_("Could not locate the directory: ") + str(err), "error")
                    return redirect("/file_explorer")
            else:
                logger.debug("Cache hit for %s", path)
                is_cached = True
                filesystem = cache[_cache_key]
        finally:
            os.close(_listing["dir_fd"])

        get_all_uid = [
            file_info["uid"]
            for file_info in filesystem.values()
            if file_info["type"] == "file"
        ]

        _login_nodes_endpoint = (
        SocaConfig(key="/configuration/NLBLoadBalancerDNSName")
        .get_value()
        .get("message")
    )

        _path_cast = SocaCastEngine(path).cast_as(str)
        _path_str = _path_cast.get("message") if _path_cast.get("success") is True else ""

        return render_template(
            "file_explorer.html",
            filesystem=OrderedDict(
                sorted(filesystem.items(), key=lambda t: t[0].lower())
            ),
            get_all_uid=base64.b64encode(",".join(get_all_uid).encode()).decode(),
            get_all_uid_count=len(get_all_uid),
            breadcrumb=breadcrumb,
            max_upload_size=config.Config.MAX_UPLOAD_FILE,
            max_upload_timeout=config.Config.MAX_UPLOAD_TIMEOUT,
            max_online_preview=config.Config.MAX_SIZE_ONLINE_PREVIEW,
            default_cache_time=config.Config.DEFAULT_CACHE_TIME,
            path=_path_str,
            page="file_explorer",
            is_cached=is_cached,
            timestamp=timestamp,
            login_nodes_endpoint=_login_nodes_endpoint,
            user=session.get("user", ""),
            user_token=session.get("api_key", ""),
            transfer_engine=_transfer_engine(),
        )
    except Exception as err:
        flash(_("Error, this path probably does not exist. ") + str(err), "error")
        logger.error(err)
        return redirect("/file_explorer")


@file_explorer.route("/file_explorer/browse", methods=["GET"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="api")
def browse():
    """
    JSON directory listing used by the job submission file picker (static/js/edh_workflow_file_picker.js).
    Same access rules as index(): the directory must pass check_user_permission (user ACLs +
    PATH_TO_RESTRICT). Hidden entries are skipped. Returns paths only, never file content.
    """
    _user = session.get("user", "")
    _home = f"{config.Config.USER_HOME}/{_user}"
    try:
        _path = pathlib.Path(request.args.get("path") or _home).resolve()
    except Exception as err:
        logger.error(f"Unable to resolve file picker path due to {err}")
        return {"success": False, "message": _("Invalid path")}, 400

    # Listed through the descriptor that was authorized, never by name again.
    _listing = _open_authorized_dir(
        path=str(_path), user=_user, permissions=Permissions.READ
    )
    if not _listing["success"]:
        return {
            "success": False,
            "message": _(
                "You are not authorized to access this location and/or this path is restricted by the Administrator."
            ),
        }, 403

    _entries = []
    try:
        for entry in os.scandir(_listing["dir_fd"]):
            if entry.name.startswith("."):
                continue
            try:
                # lstat only: a link target is never stat'd by this process.
                _st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            _entries.append(
                {
                    "name": entry.name,
                    "path": f"{_path}/{entry.name}" if str(_path) != "/" else f"/{entry.name}",
                    "type": _entry_type(mode=_st.st_mode),
                }
            )
    except OSError as err:
        logger.error(f"Unable to list {_path} for file picker due to {err}")
        return {"success": False, "message": _("Could not list this directory")}, 400
    finally:
        os.close(_listing["dir_fd"])

    _entries.sort(key=lambda e: (e["type"] != "folder", e["name"].lower()))

    # Simple pagination (folders first, then files, alphabetical) so large folders do not
    # return thousands of entries at once. page is 1-based; out-of-range values are clamped.
    try:
        _page_size = min(max(int(request.args.get("page_size", 100)), 1), 500)
        _page = max(int(request.args.get("page", 1)), 1)
    except ValueError:
        return {"success": False, "message": _("page and page_size must be integers")}, 400
    _total = len(_entries)
    _pages = max(math.ceil(_total / _page_size), 1)
    _page = min(_page, _pages)
    _start = (_page - 1) * _page_size

    return {
        "success": True,
        "message": {
            "path": str(_path),
            "parent": str(_path.parent) if _path != _path.parent else None,
            "home": _home,
            "entries": _entries[_start : _start + _page_size],
            "page": _page,
            "pages": _pages,
            "page_size": _page_size,
            "total": _total,
        },
    }, 200


@file_explorer.route("/file_explorer/download", methods=["GET"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def download():
    uid = request.args.get("uid", None)
    if uid is None:
        return redirect("/file_explorer")
    allow_download = config.Config.ALLOW_DOWNLOAD_FROM_PORTAL
    if allow_download is not True:
        flash(_("Download file is disabled. Please contact your cluster administrator"))
        return redirect("/file_explorer")

    files_to_download = uid.split(",")
    if len(files_to_download) == 1:
        file_information = decrypt(files_to_download[0])
        if file_information["success"] is True:
            file_info = json.loads(file_information["message"])
            if (
                check_user_permission(
                    path=file_info.get("file_path", ""),
                    permissions=Permissions.READ,
                    user=session.get("user", None),
                    paths_to_restrict=config.Config.PATH_TO_RESTRICT,
                )
                is not True
            ):
                flash(_("You are not authorized to download this file or this file is no longer available on the filesystem"))
                return redirect("/file_explorer")

            current_user = session["user"]
            if current_user == file_info["file_owner"]:
                # Open first, then authorize the file actually opened (closes the check->open race).
                _path = file_info.get("file_path", "")
                _opened = _open_authorized_file(file_path=_path, user=current_user)
                if not _opened["success"]:
                    flash(_opened["message"], "error")
                    return redirect("/file_explorer")
                _fobj = io.FileIO(_opened["fd"], closefd=True)
                return send_file(
                    _fobj,
                    as_attachment=True,
                    download_name=_path.split("/")[-1],
                    conditional=True,
                )
            else:
                flash(_("You do not have the permission to download this file"), "error")
                return redirect("/file_explorer")

        else:
            flash(_("Unable to download ") + file_information.get("message"), "error")
            return redirect("/file_explorer")
    else:
        valid_file_path = []
        total_size = 0
        total_files = 0
        for file_to_download in files_to_download:
            file_information = decrypt(file_to_download)
            if file_information["success"] is True:
                file_info = json.loads(file_information["message"])
                if (
                    check_user_permission(
                        path=file_info["file_path"],
                        permissions=Permissions.READ,
                        user=session.get("user", None),
                        paths_to_restrict=config.Config.PATH_TO_RESTRICT,
                    )
                    is not True
                ):
                    flash(_("You are not authorized to download this file or this file is no longer available on the filesystem"))
                    return redirect("/file_explorer")

                current_user = session["user"]
                if current_user == file_info["file_owner"]:
                    valid_file_path.append(file_info["file_path"])
                    total_size = total_size + file_info["file_size"]
                    total_files = total_files + 1

        if total_size > config.Config.MAX_ARCHIVE_SIZE:
            flash(
                _("Sorry, the maximum archive size is {max_size:.2f} MB. Your archive was {actual_size:.2f} MB. To avoid this issue, you can create a smaller archive, download files individually, use SFTP or edit the maximum archive size authorized.").format(
                    max_size=config.Config.MAX_ARCHIVE_SIZE / 1024 / 1024,
                    actual_size=total_size / 1024 / 1024,
                ),
                "error",
            )
            return redirect("/file_explorer")

        # Limit HTTP payload size
        if total_files > 45:
            flash(_(
                f"Sorry, you cannot download more than 45 files in a single call. Your archive contained {total_files} files"),
                "error",
            )
            return redirect("/file_explorer")

        if valid_file_path.__len__() == 0:
            return redirect("/file_explorer")

        ts = datetime.now(timezone.utc).strftime("%s")
        _zip_dir = os.path.join(_get_zip_staging_dir(), _cluster_id(), session['user'])
        os.makedirs(_zip_dir, mode=0o700, exist_ok=True)
        _fd, archive_name = tempfile.mkstemp(
            suffix=".zip", prefix=f"EDH_Download_{ts}_", dir=_zip_dir
        )
        os.close(_fd)

        logger.info("About to create archive %s with files %s", archive_name, valid_file_path)
        try:
            _archive = _write_archive(
                archive_name=archive_name, file_paths=valid_file_path, user=session["user"]
            )
        except Exception as err:
            logger.error("Unable to create archive due to: %s", err)
            _archive = {
                "success": False,
                "message": _("Unable to generate download link. Check the logs for more information"),
            }
        if not _archive["success"]:
            try:
                os.remove(archive_name)
            except OSError:
                pass
            flash(_archive["message"], "error")
            return redirect("/file_explorer")
        logger.info("Archive created")

        if os.path.exists(archive_name):
            @after_this_request
            def _cleanup_zip(response):
                try:
                    os.remove(archive_name)
                except OSError:
                    pass
                return response
            return send_file(
                archive_name,
                mimetype="zip",
                download_name=archive_name.split("/")[-1],
                as_attachment=True,
            )
        else:
            flash(_("Unable to locate the download archive, please try again"), "error")
            logger.error("Unable to locate " + str(archive_name))
            return redirect("/file_explorer")


@file_explorer.route("/file_explorer/download_all", methods=["GET"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def download_all():
    path = request.args.get("path", "")
    if not path:
        return redirect("/file_explorer")
    allow_download = config.Config.ALLOW_DOWNLOAD_FROM_PORTAL
    if allow_download is not True:
        flash(_(" Download file is disabled. Please contact your EDH cluster administrator"))
        return redirect("/file_explorer")

    _user = session["user"]
    # Authorize the directory itself (as index() and browse() do) and list THAT descriptor, so a
    # name swapped in after the check cannot redirect the root process.
    _listing = _open_authorized_dir(path=path, user=_user, permissions=Permissions.READ)
    if not _listing["success"]:
        flash(_("You are not authorized to access this directory"), "error")
        return redirect("/file_explorer")
    _real_dir = _listing["real_dir"]

    # Regular files only. Symlinks are skipped: their target may be outside the browsable area.
    # Each file is authorized again when it is opened (see _write_archive).
    valid_file_path = []
    total_size = 0
    try:
        for entry in os.scandir(_listing["dir_fd"]):
            if entry.name.startswith("."):
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                if entry.is_symlink():
                    logger.info("download_all: skipping symlink %s", entry.name)
                continue
            valid_file_path.append(os.path.join(_real_dir, entry.name))
            total_size += entry.stat(follow_symlinks=False).st_size
    except OSError as err:
        if err.errno in (errno.EPERM, errno.EACCES):
            flash(_(
                "Sorry we could not access this location due to a permission error. If you recently changed the permissions, please allow up to 10 minutes for sync."),
                "error",
            )
        elif err.errno == errno.ENOENT:
            flash(_("Could not locate the directory. Did you delete it ?"), "error")
        else:
            flash(_("Could not locate the directory: ") + str(err), "error")
        return redirect("/file_explorer")
    finally:
        os.close(_listing["dir_fd"])

    if total_size > config.Config.MAX_ARCHIVE_SIZE:
        flash(_(
            "Sorry, the maximum archive size is {:.2f} MB. Your archive was {:.2f} MB. To avoid this issue, you can create a smaller archive, download files individually, use SFTP or edit the maximum archive size authorized.").format(
                config.Config.MAX_ARCHIVE_SIZE / 1024 / 1024, total_size / 1024 / 1024
            ),
            "error",
        )
        return redirect("/file_explorer")

    if valid_file_path.__len__() == 0:
        return redirect("/file_explorer")

    ts = datetime.now(timezone.utc).strftime("%s")
    _zip_dir = os.path.join(_get_zip_staging_dir(), _cluster_id(), _user)
    os.makedirs(_zip_dir, mode=0o700, exist_ok=True)
    _fd, archive_name = tempfile.mkstemp(
        suffix=".zip", prefix=f"EDH_Download_{ts}_", dir=_zip_dir
    )
    os.close(_fd)

    logger.info("About to create archive %s with files %s", archive_name, valid_file_path)
    try:
        _archive = _write_archive(archive_name=archive_name, file_paths=valid_file_path, user=_user)
    except Exception as err:
        logger.error("Unable to create archive due to: %s", err)
        _archive = {
            "success": False,
            "message": _("Unable to generate download link. Check the logs for more information"),
        }
    if not _archive["success"]:
        try:
            os.remove(archive_name)
        except OSError:
            pass
        flash(_archive["message"], "error")
        return redirect("/file_explorer")
    logger.info("Archive created")

    if os.path.exists(archive_name):
        @after_this_request
        def _cleanup_zip(response):
            try:
                os.remove(archive_name)
            except OSError:
                pass
            return response
        return send_file(
            archive_name,
            mimetype="zip",
            download_name=archive_name.split("/")[-1],
            as_attachment=True,
        )
    else:
        flash(_("Unable to locate the download archive, please try again"), "error")
        logger.error("Unable to locate %s", archive_name)
        return redirect("/file_explorer")


@file_explorer.route("/file_explorer/upload", methods=["POST"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def upload():
    path = request.form.get("path", "")
    file_list = request.files.getlist("file")
    if not path:
        return redirect("/file_explorer")
    if not file_list:
        return redirect("/file_explorer")

    _user = session.get("user", "")
    # Authorize where the directory really is, then write relative to that directory fd only
    # (see the upload helpers): no symlink, planted or raced, can redirect the root write.
    _target = _open_authorized_upload_dir(path=path, user=_user)
    if not _target["success"]:
        flash(_target["message"])
        return "Unauthorized", 401
    try:
        for file in file_list:
            _name = secure_filename(file.filename or "")
            if not _name:
                return _("Invalid file name"), 400
            _saved = _save_upload(
                dir_fd=_target["dir_fd"],
                name=_name,
                user=_user,
                write_content=lambda _out, _src=file.stream: shutil.copyfileobj(_src, _out, 4 * 1024 * 1024),
            )
            if not _saved["success"]:
                return _saved["message"], _saved.get("status", 500)
    finally:
        os.close(_target["dir_fd"])
        _invalidate_folder_cache(path, _target["real_dir"])
    return "Success", 200


# --- Resumable upload: Flask-native tus 1.0.0 subset (creation extension) ---
TUS_RESUMABLE = "1.0.0"
TUS_EXTENSIONS = "creation,concatenation,termination"

# A partial staging name carries its declared Upload-Length, so the reservation it holds against
# the per-user cap lives and dies with the file itself.
_PART_PREFIX = ".edh-upload-"
_PART_SUFFIX = ".part"
_STAGING_LOCK_NAME = ".edh-upload.lock"
_STAGING_LOCK_ATTEMPTS = 50
_STAGING_LOCK_WAIT = 0.02

# Default staging paths (used when SocaConfig keys are absent or unset)
_DEFAULT_UPLOADS_TMP = str(pathlib.Path(__file__).resolve().parent.parent / "tmp" / "uploads")
_DEFAULT_ZIP_TMP = "tmp/zip_downloads"  # relative to app root, resolved at call time


def _get_staging_dir() -> str:
    """Return the tus partial-upload staging directory (configurable via SocaConfig)."""
    _cfg = SocaConfig(key="/configuration/FileBrowser/StagingDirectory").get_value()
    if _cfg.get("success"):
        _val = (_cfg.get("message") or "").strip()
        if _val:
            return _val
    return _DEFAULT_UPLOADS_TMP


def _get_zip_staging_dir() -> str:
    """Return the zip download staging directory (configurable via SocaConfig)."""
    _cfg = SocaConfig(key="/configuration/FileBrowser/ZipStagingDirectory").get_value()
    if _cfg.get("success"):
        _val = (_cfg.get("message") or "").strip()
        if _val:
            return _val
    # Legacy default: /opt/edh/<cluster>/cluster_manager/web_interface/tmp/zip_downloads
    _cluster = _cluster_id()
    return f"/opt/edh/{_cluster}/cluster_manager/web_interface/{_DEFAULT_ZIP_TMP}"


def _tus_headers(extra=None):
    """Base tus response headers."""
    _h = {"Tus-Resumable": TUS_RESUMABLE, "Cache-Control": "no-store"}
    if extra:
        _h.update(extra)
    return _h


def _tus_encode(payload):
    """Encrypt the upload descriptor into an opaque, URL-safe token."""
    return _token_cipher().encrypt(json.dumps(payload).encode("utf-8")).decode()


def _tus_decode(token):
    """Decrypt an upload token; returns dict or None."""
    try:
        return json.loads(_token_cipher().decrypt(token.encode()).decode("utf-8"))
    except (InvalidToken, InvalidSignature, ValueError, TypeError):
        return None


def _parse_upload_metadata(header_value):
    """Parse tus Upload-Metadata (comma-separated 'key b64value' pairs)."""
    _meta = {}
    if not header_value:
        return _meta
    for _pair in header_value.split(","):
        _parts = _pair.strip().split(" ")
        if not _parts[0]:
            continue
        if len(_parts) > 1:
            try:
                _meta[_parts[0]] = base64.b64decode(_parts[1]).decode("utf-8")
            except Exception:
                _meta[_parts[0]] = ""
        else:
            _meta[_parts[0]] = ""
    return _meta


def _tus_max_upload_bytes() -> int:
    """Largest upload a user may hold, whole-file or summed across their partials."""
    return config.Config.MAX_UPLOAD_FILE * 1024 * 1024


def _tus_staging_owner_uid(info: dict, user: str) -> int:
    """uid a staging entry must carry: the uploader in a target directory, this process for a
    partial in the server staging directory."""
    if info.get("c") == "partial":
        return os.geteuid()
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return -1


def _tus_staging_stat(info: dict, staging: str, dir_fd, user: str):
    """stat the staging entry without following a symlink; it must be a regular file owned by
    its uploader. Returns os.stat_result or None."""
    try:
        if dir_fd is None:
            _st = os.stat(staging, follow_symlinks=False)
        else:
            _st = os.stat(info["p"], dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISREG(_st.st_mode) or _st.st_uid != _tus_staging_owner_uid(
        info=info, user=user
    ):
        logger.warning("tus: refusing staging entry %s", info.get("p"))
        return None
    return _st


def _partial_declared_bytes(name: str) -> int:
    """Upload-Length a partial staging name carries, 0 when it carries none."""
    if not name.startswith(_PART_PREFIX) or not name.endswith(_PART_SUFFIX):
        return 0
    _declared = name.removeprefix(_PART_PREFIX).removesuffix(_PART_SUFFIX).rsplit("-", 1)[-1]
    if not _declared.isdigit():
        return 0
    _cast = SocaCastEngine(data=_declared).cast_as(expected_type=int)
    return _cast.get("message") if _cast.get("success") is True else 0


def _tus_staging_lock(staging_dir: str):
    """Take the per-user staging lock. Returns a held fd (close it to release) or None.

    A caller that does not get it must refuse the request: the cap is only a cap while the
    measure and the reservation cannot interleave with another request's.
    """
    try:
        _fd = os.open(
            os.path.join(staging_dir, _STAGING_LOCK_NAME),
            os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
    except OSError as _err:
        logger.error("tus: cannot open the staging lock in %s: %s", staging_dir, _err)
        return None
    # Non-blocking with a short retry: a blocked syscall freezes the whole gevent worker.
    for _attempt in range(_STAGING_LOCK_ATTEMPTS):
        try:
            fcntl.flock(_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return _fd
        except OSError:
            time.sleep(_STAGING_LOCK_WAIT)
    os.close(_fd)
    logger.error("tus: the staging lock in %s is held elsewhere", staging_dir)
    return None


def _prune_stale_partials(staging_dir: str) -> None:
    """Drop partial staging files older than MAX_UPLOAD_TIMEOUT: an abandoned partial is never
    concatenated and nothing else reclaims it."""
    _max_age = config.Config.MAX_UPLOAD_TIMEOUT / 1000
    _now = time.time()
    try:
        with os.scandir(staging_dir) as _entries:
            for _entry in _entries:
                if _entry.name == _STAGING_LOCK_NAME:
                    continue
                try:
                    _st = _entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(_st.st_mode) and (_now - _st.st_mtime) > _max_age:
                        os.unlink(_entry.path)
                except OSError:
                    continue
    except OSError as _err:
        logger.warning("tus: cannot prune %s: %s", staging_dir, _err)


def _outstanding_partial_bytes(staging_dir: str) -> int:
    """Bytes a user holds in partial staging files: each one counts for what it declared, or
    for what is on disk when that is larger."""
    _total = 0
    try:
        with os.scandir(staging_dir) as _entries:
            for _entry in _entries:
                if _entry.name == _STAGING_LOCK_NAME:
                    continue
                try:
                    _st = _entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(_st.st_mode):
                    _total += max(
                        _st.st_size, _partial_declared_bytes(name=_entry.name)
                    )
    except OSError as _err:
        logger.warning("tus: cannot measure %s: %s", staging_dir, _err)
    return _total


def _tus_concat_final(concat_header):
    """tus concatenation: merge referenced partial uploads (in order) into the final file."""
    _user = session.get("user", "")
    _meta = _parse_upload_metadata(request.headers.get("Upload-Metadata", ""))
    _filename = secure_filename(_meta.get("filename", ""))
    _target_dir = _meta.get("path", "")
    if not _filename or not _target_dir:
        return Response("Missing filename or path", status=400, headers=_tus_headers())
    # Fail fast before touching the partials; the merge re-opens and re-authorizes the directory.
    _probe = _open_authorized_upload_dir(path=_target_dir, user=_user)
    if not _probe["success"]:
        return Response("Forbidden", status=403, headers=_tus_headers())
    os.close(_probe["dir_fd"])

    _spec = concat_header.split(";", 1)[1].strip() if ";" in concat_header else ""
    _urls = [_u for _u in _spec.split() if _u]
    if not _urls:
        return Response("No partial uploads referenced", status=400, headers=_tus_headers())

    # resolve + authorize each partial, in the order the client listed them
    _staging_paths = []
    _total_declared = 0
    for _u in _urls:
        _tok = _u.rstrip("/").split("/")[-1]
        _pi = _tus_decode(_tok)
        if not _pi or _pi.get("o") != _user or _pi.get("c") != "partial":
            return Response("Invalid partial reference", status=400, headers=_tus_headers())
        _sp = os.path.join(_pi["d"], _pi["p"])
        _sp_st = _tus_staging_stat(info=_pi, staging=_sp, dir_fd=None, user=_user)
        if _sp_st is None:
            return Response("Partial not found", status=404, headers=_tus_headers())
        _total_declared += _sp_st.st_size
        _staging_paths.append(_sp)

    if _total_declared > _tus_max_upload_bytes():
        logger.warning("tus concat: %s exceeds the maximum upload size", _user)
        return Response("Upload too large", status=413, headers=_tus_headers())

    def _merge_partials(_out):
        for _sp in _staging_paths:
            with open(_sp, "rb") as _in:
                shutil.copyfileobj(_in, _out, 4 * 1024 * 1024)

    # Written relative to the authorized directory fd (see the upload helpers): never through a
    # symlink, never over a file the user does not own.
    _target = _open_authorized_upload_dir(path=_target_dir, user=_user)
    if not _target["success"]:
        return Response("Forbidden", status=403, headers=_tus_headers())
    try:
        _saved = _save_upload(
            dir_fd=_target["dir_fd"], name=_filename, user=_user, write_content=_merge_partials
        )
    finally:
        os.close(_target["dir_fd"])
    if not _saved["success"]:
        logger.error("tus concat: merge into %s/%s failed: %s", _target_dir, _filename, _saved["message"])
        return Response(_saved["message"], status=_saved.get("status", 500), headers=_tus_headers())
    _total = _saved["size"]

    for _sp in _staging_paths:
        try:
            os.remove(_sp)
        except OSError:
            pass
    _invalidate_folder_cache(_target_dir, _target["real_dir"])

    _fin_token = _tus_encode({"d": _target_dir, "f": _filename, "l": _total, "o": _user, "p": "", "c": "final-done"})
    return Response(status=201, headers=_tus_headers({
        "Location": f"/file_explorer/tus/{_fin_token}",
        "Upload-Offset": str(_total),
    }))


@file_explorer.route("/file_explorer/tus", methods=["POST", "OPTIONS"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def tus_create():
    """tus creation: reserve a staging .part in the target dir, return its token."""
    _max_bytes = config.Config.MAX_UPLOAD_FILE * 1024 * 1024
    if request.method == "OPTIONS":
        return Response(status=204, headers=_tus_headers({
            "Tus-Version": TUS_RESUMABLE,
            "Tus-Extension": TUS_EXTENSIONS,
            "Tus-Max-Size": str(_max_bytes),
        }))

    # tus (resumable/parallel upload) is the v2 transfer engine only. On v1 the
    # UI serves the classic Dropzone POST /file_explorer/upload path instead.
    if _transfer_engine() != "v2":
        return Response("Resumable upload is not enabled on this cluster.", status=403, headers=_tus_headers({}))

    _concat = request.headers.get("Upload-Concat", "")
    if _concat.startswith("final"):
        return _tus_concat_final(_concat)
    _is_partial = _concat.strip() == "partial"

    try:
        _length = int(request.headers.get("Upload-Length", ""))
    except (TypeError, ValueError):
        return Response("Invalid Upload-Length", status=400, headers=_tus_headers())
    if _length < 0 or _length > _max_bytes:
        return Response("Upload too large", status=413, headers=_tus_headers())

    _user = session.get("user", "")
    _part_name = f"{_PART_PREFIX}{secrets.token_hex(8)}{_PART_SUFFIX}"

    # Partial uploads (parallelUploads) carry no filename/path metadata -- that
    # rides on the final concat request. Stage partials in a per-user temp dir;
    # the real write-permission is enforced at concat time against the target.
    if _is_partial:
        _cluster = _cluster_id()
        _uploads_tmp = os.path.join(_get_staging_dir(), _cluster, _user)
        os.makedirs(_uploads_tmp, mode=0o700, exist_ok=True)
        # Partials are root-owned on the controller's own volume, outside any home quota, and
        # only a concat or a client DELETE removes them.
        _lock_fd = _tus_staging_lock(staging_dir=_uploads_tmp)
        if _lock_fd is None:
            return Response("Upload staging is busy", status=503, headers=_tus_headers())
        _part_name = f"{_PART_PREFIX}{secrets.token_hex(8)}-{_length}{_PART_SUFFIX}"
        _staging = os.path.join(_uploads_tmp, _part_name)
        try:
            _prune_stale_partials(staging_dir=_uploads_tmp)
            if _outstanding_partial_bytes(staging_dir=_uploads_tmp) + _length > _max_bytes:
                logger.warning("tus_create: %s is over the outstanding partial upload cap", _user)
                return Response("Too many pending uploads", status=413, headers=_tus_headers())
            try:
                _fd = os.open(
                    _staging,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
                os.close(_fd)
            except OSError as _err:
                logger.error(f"tus_create: cannot create partial staging {_staging}: {_err}")
                return Response("Cannot create upload", status=500, headers=_tus_headers())
        finally:
            os.close(_lock_fd)
        _token = _tus_encode({"d": _uploads_tmp, "f": "", "l": _length, "o": _user, "p": _part_name, "c": "partial"})
        return Response(status=201, headers=_tus_headers({
            "Location": f"/file_explorer/tus/{_token}", "Upload-Offset": "0",
        }))

    # Whole-file (non-parallel) upload: metadata present, stage in the target dir.
    _meta = _parse_upload_metadata(request.headers.get("Upload-Metadata", ""))
    _filename = secure_filename(_meta.get("filename", ""))
    _target_dir = _meta.get("path", "")
    if not _filename or not _target_dir:
        return Response("Missing filename or path", status=400, headers=_tus_headers())
    _target = _open_authorized_upload_dir(path=_target_dir, user=_user)
    if not _target["success"]:
        return Response("Forbidden", status=403, headers=_tus_headers())
    try:
        if not _can_replace(_target["dir_fd"], _filename, _user):
            return Response(
                "A file or folder with this name already exists and you are not its owner",
                status=409,
                headers=_tus_headers(),
            )
        # Staging file created relative to the authorized directory fd, owned by the user.
        os.close(_create_user_file(_target["dir_fd"], _part_name, _user))
    except (OSError, KeyError) as _err:
        logger.error("tus_create: cannot create staging %s in %s: %s", _part_name, _target_dir, _err)
        return Response("Cannot create upload", status=500, headers=_tus_headers())
    finally:
        os.close(_target["dir_fd"])

    _token = _tus_encode({"d": _target_dir, "f": _filename, "l": _length, "o": _user, "p": _part_name, "c": ""})
    return Response(status=201, headers=_tus_headers({
        "Location": f"/file_explorer/tus/{_token}", "Upload-Offset": "0",
    }))


@file_explorer.route("/file_explorer/tus/<token>", methods=["HEAD", "PATCH", "OPTIONS", "DELETE"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def tus_patch(token):
    """tus HEAD (report offset), PATCH (append/finalize), DELETE (terminate)."""
    if request.method == "OPTIONS":
        return Response(status=204, headers=_tus_headers({
            "Tus-Version": TUS_RESUMABLE, "Tus-Extension": TUS_EXTENSIONS,
        }))

    _info = _tus_decode(token)
    if not _info:
        return Response("Invalid upload token", status=404, headers=_tus_headers())
    _user = session.get("user", "")
    if _user != _info.get("o"):
        return Response("Forbidden", status=403, headers=_tus_headers())

    # a completed concatenation target has no staging file; report it complete
    if _info.get("c") == "final-done":
        _len = int(_info["l"])
        return Response(status=(200 if request.method == "HEAD" else 204),
                        headers=_tus_headers({"Upload-Offset": str(_len), "Upload-Length": str(_len)}))

    _staging = os.path.join(_info["d"], _info["p"])
    _length = int(_info["l"])

    # Every method reaches the staging entry through the authorized directory fd. Resolving its
    # name as root follows a symlink the uploader can leave there, and re-authorizing on each
    # chunk keeps a resume from bypassing authz. Partials live in the root-owned server staging
    # dir; their authz is the owner-bound token plus the WRITE check made at concat time.
    _dir_fd = None
    _real_dir = ""
    if _info.get("c") != "partial":
        _target = _open_authorized_upload_dir(path=_info["d"], user=_user)
        if not _target["success"]:
            return Response("Forbidden", status=403, headers=_tus_headers())
        _dir_fd = _target["dir_fd"]
        _real_dir = _target["real_dir"]

    try:
        _staging_st = _tus_staging_stat(
            info=_info, staging=_staging, dir_fd=_dir_fd, user=_user
        )
        _offset = _staging_st.st_size if _staging_st is not None else 0

        if request.method == "DELETE":
            if _staging_st is not None:
                try:
                    if _dir_fd is None:
                        os.unlink(_staging)
                    else:
                        os.unlink(_info["p"], dir_fd=_dir_fd)
                except OSError:
                    pass
            return Response(status=204, headers=_tus_headers())

        if request.method == "HEAD":
            return Response(status=200, headers=_tus_headers({
                "Upload-Offset": str(_offset), "Upload-Length": str(_length),
            }))

        # PATCH
        if request.headers.get("Content-Type", "") != "application/offset+octet-stream":
            return Response("Invalid Content-Type", status=415, headers=_tus_headers())
        try:
            _req_offset = int(request.headers.get("Upload-Offset", ""))
        except (TypeError, ValueError):
            return Response("Invalid Upload-Offset", status=400, headers=_tus_headers())
        if _staging_st is None:
            return Response("Upload not found", status=404, headers=_tus_headers())
        if _req_offset != _offset:
            return Response("Offset conflict", status=409, headers=_tus_headers({"Upload-Offset": str(_offset)}))
        if _dir_fd is None:
            _lock_fd = _tus_staging_lock(staging_dir=_info["d"])
            if _lock_fd is None:
                return Response("Upload staging is busy", status=503, headers=_tus_headers())
            try:
                # This partial holds its own reservation: measure the rest, add what it declared.
                _mine = max(_partial_declared_bytes(name=_info["p"]), _offset)
                _held = _outstanding_partial_bytes(staging_dir=_info["d"]) - _mine
            finally:
                os.close(_lock_fd)
            if _held + _length > _tus_max_upload_bytes():
                logger.warning("tus_patch: %s is over the outstanding partial upload cap", _user)
                return Response("Too many pending uploads", status=413, headers=_tus_headers())

        try:
            return _tus_patch_write(
                _info=_info,
                _staging=_staging,
                _offset=_offset,
                _length=_length,
                _dir_fd=_dir_fd,
                _user=_user,
            )
        finally:
            if _dir_fd is not None:
                _invalidate_folder_cache(_info["d"], _real_dir)
    finally:
        if _dir_fd is not None:
            os.close(_dir_fd)


def _tus_patch_write(_info, _staging, _offset, _length, _dir_fd, _user):
    """Append the PATCH body to the staging file and finalize it once complete.

    Whole-file uploads (_dir_fd set) are opened and renamed relative to the authorized target
    directory fd; partials live in the root-owned server staging dir and are opened by path."""
    _written = _offset
    # O_NONBLOCK: a staging entry replaced by a FIFO would otherwise block this open for ever,
    # and a blocked syscall freezes the whole gevent worker.
    _open_flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        if _dir_fd is not None:
            _fd = os.open(_info["p"], _open_flags, dir_fd=_dir_fd)
        else:
            _fd = os.open(_staging, _open_flags)
    except OSError as _err:
        logger.error("tus_patch: cannot open %s: %s", _staging, _err)
        return Response("Write failed", status=500, headers=_tus_headers({"Upload-Offset": str(_written)}))

    try:
        _fd_st = os.fstat(_fd)
    except OSError as _err:
        os.close(_fd)
        logger.error("tus_patch: cannot inspect %s: %s", _staging, _err)
        return Response("Write failed", status=500, headers=_tus_headers({"Upload-Offset": str(_written)}))
    if not stat.S_ISREG(_fd_st.st_mode) or _fd_st.st_uid != _tus_staging_owner_uid(
        info=_info, user=_user
    ):
        os.close(_fd)
        logger.warning("tus_patch: refusing staging entry %s", _info.get("p"))
        return Response("Upload not found", status=404, headers=_tus_headers())

    try:
        with os.fdopen(_fd, "ab", closefd=True) as _fh:
            while True:
                _chunk = request.stream.read(1024 * 1024)
                if not _chunk:
                    break
                _fh.write(_chunk)
                _written += len(_chunk)
                if _written > _length:
                    break
    except OSError as _err:
        logger.error(f"tus_patch: write failed on {_staging}: {_err}")
        return Response("Write failed", status=500, headers=_tus_headers({"Upload-Offset": str(_written)}))

    # Client sent more than it declared in Upload-Length: reject and discard the
    # staging file so an over-declared body can't be finalized or concatenated.
    if _written > _length:
        try:
            if _dir_fd is not None:
                os.unlink(_info["p"], dir_fd=_dir_fd)
            else:
                os.remove(_staging)
        except OSError:
            pass
        return Response("Upload exceeds declared length", status=413, headers=_tus_headers())

    if _written >= _length and _info.get("c") != "partial":
        # Same-filesystem atomic move inside the authorized directory fd. The staging file was
        # created user-owned, and _replace_into refuses to replace anything the user does not own.
        _final = _replace_into(_dir_fd, _info["p"], _info["f"], _user)
        if not _final["success"]:
            logger.error("tus_patch: finalize refused for %s in %s: %s", _info["f"], _info["d"], _final["message"])
            return Response(_final["message"], status=_final.get("status", 500), headers=_tus_headers())

    return Response(status=204, headers=_tus_headers({"Upload-Offset": str(_written)}))


@file_explorer.route("/file_explorer/create_folder", methods=["POST"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def create():
    if "folder_name" not in request.form.keys() or "path" not in request.form.keys():
        return redirect("/file_explorer")
    folder_name = request.form.get("folder_name", "")
    folder_path = request.form.get("path", "")
    if not folder_path or not folder_name:
        logger.error(f"{folder_path=} or {folder_name=} are not set")
        return redirect("/file_explorer")

    folder_to_create = pathlib.Path(f"{folder_path}/{folder_name}")
    # A name with a separator would make os.mkdir resolve components by name again.
    if not Validators.is_path_component(value=folder_name):
        flash(_("This folder name is not valid, choose a different name"), "error")
        return redirect(f"/file_explorer?path={folder_path}")

    _dir = _open_authorized_dir(
        path=folder_path, user=session.get("user", ""), permissions=Permissions.WRITE
    )
    if not _dir["success"]:
        flash(_(
            "You do not have write permission on this location and/or this path is restricted by the Administrator. If you recently changed the permissions, please allow up to 10 minutes for sync."),
            "error",
        )
        return redirect(f"/file_explorer?path={folder_path}")

    try:
        logger.info("About to create %s in %s", folder_name, _dir["real_dir"])
        access_right = 0o750
        # Through the authorized descriptor, never by path.
        os.mkdir(folder_name, access_right, dir_fd=_dir["dir_fd"])
        _claimed = _claim_created_directory(
            folder_name=folder_name,
            dir_fd=_dir["dir_fd"],
            user=session.get("user", ""),
        )
        if _claimed["success"] is False:
            if _claimed.get("remove_stale") is True:
                try:
                    os.rmdir(folder_name, dir_fd=_dir["dir_fd"])
                except OSError as err:
                    logger.error(
                        "Unable to remove the unowned directory %s: %s",
                        folder_name,
                        err,
                    )
            flash(_("Unable to create this folder, try again."), "error")
            return redirect(f"/file_explorer?path={folder_path}")
        _invalidate_folder_cache(folder_path, _dir["real_dir"])
        flash(_("{folder} created successfully.").format(folder=folder_to_create), "success")
    except OSError as err:
        if err.errno == errno.EEXIST:
            flash(_("This folder already exist, choose a different name"), "error")
        else:
            flash(_(
                f"Unable to create: {folder_to_create}. Check logs for more details.{str(err.errno)}"),
                "error",
            )
            logger.error(f"Unable to create: {folder_to_create}. {str(err.errno)}")

    except Exception as err:
        logger.error(err)
        flash(_(f"Unable to create: {folder_to_create}"), "error")
    finally:
        os.close(_dir["dir_fd"])

    return redirect(f"/file_explorer?path={folder_path}")


# POST (with CSRF token, enforced by CSRFProtect): a state-changing GET could be triggered
# by a link or an image on another site.
@file_explorer.route("/file_explorer/delete", methods=["POST"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def delete():
    uid = request.form.get("uid", "")
    if not uid:
        return redirect("/file_explorer")

    file_information = decrypt(uid)
    if file_information["success"] is not True:
        flash(_("Unable to delete ") + file_information["message"], "error")
        return redirect("/file_explorer")

    file_info = json.loads(file_information["message"])
    _parent_path = "/".join(file_info.get("file_path", "").split("/")[:-1])
    try:
        _removed = _remove_authorized_entry(
            path=file_info.get("file_path", ""), user=session.get("user", "")
        )
    except Exception as err:
        logger.error(err)
        flash(_("Unable to delete this file. Did you remove it?"), "error")
        return redirect("/file_explorer")

    if _removed["success"]:
        _invalidate_folder_cache(_parent_path, _removed.get("real_dir"))
        flash(_removed["message"], "success")
    elif _removed["message"]:
        flash(_removed["message"], "error")
    return redirect("/file_explorer?path=" + _parent_path)


@file_explorer.route("/file_explorer/flush_cache", methods=["POST"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def flush_cache():
    path = request.form["path"]
    if not path:
        return redirect("/file_explorer")
    else:
        _user = session.get("user", "")
        if (
            check_user_permission(
                path=path, permissions=Permissions.READ, user=_user
            )
            is True
        ):
            _cached = _folder_cache_key(real_dir=os.path.realpath(path), user=_user)
            if _cached in cache.keys():
                del cache[_cached]
                flash(_("Cache updated with the latest revision of the folder"), "success")
            else:
                flash(_("This location is not cached"), "error")
    return redirect("/file_explorer?path=" + path)


@file_explorer.route("/editor", methods=["GET"])
@login_required
@feature_flag(flag_name="FILE_BROWSER", mode="view")
def editor():
    uid = request.args.get("uid", "")
    if not uid:
        return redirect("/file_explorer")

    file_information = decrypt(uid)
    if file_information["success"] is True:
        file_info = json.loads(file_information["message"])
        if (
            check_user_permission(
                path=file_info["file_path"],
                permissions=Permissions.WRITE,
                user=session.get("user", ""),
            )
            is False
        ):
            flash(_("You are not authorized to download this file or this file is no longer available on the filesystem"))
            return redirect("/file_explorer")

        _resp = SocaHttpClient(
            endpoint="/api/system/files",
            headers={
                "X-EDH-USER": session["user"],
                "X-EDH-TOKEN": session["api_key"],
            },
        ).get(params={"file": file_info["file_path"]})
        if not _resp.get("success"):
            # i18n: message is a dynamic API response -- translate at the API layer
            flash(_resp.get("message"))
            return redirect(
                "/file_explorer?path=" + "/".join(file_info["file_path"].split("/")[:-1])
            )
        else:
            file_data = _resp.get("message")

        known_extensions = {
            "c": "c",
            "cpp": "cpp",
            "csv": "csv",
            "html": "html",
            "java": "java",
            "js": "javascript",
            "json": "json",
            "md": "markdown",
            "php": "php",
            "pl": "perl",
            "ps": "powershell",
            "py": "python",
            "rb": "ruby",
            "scala": "scala",
            "sh": "shell",
            "bash": "bash",
            "ts": "typescript",
            "sql": "sql",
            "yaml": "yaml",
            "yml": "yaml",
        }

        if file_info["file_path"].split(".")[-1] in known_extensions.keys():
            file_syntax = known_extensions[file_info["file_path"].split(".")[-1]]
        else:
            file_syntax = "text"

        # get size of file
        return render_template(
            "editor.html",
            page="editor",
            file_to_edit=file_info["file_path"],
            file_data=file_data.split("\n"),
            file_syntax=file_syntax,
            api_key=session["api_key"],
        )
    else:
        flash(_(
            "Unable to access the file. Please try again:  ") + str(file_information),
            "error",
        )
        return redirect("/file_explorer")
