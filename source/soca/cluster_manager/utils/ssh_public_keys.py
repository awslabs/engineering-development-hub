# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Read a user's SSH public keys (~/.ssh/*.pub) safely from a root process.

Users fully control their home directory, so a "*.pub" file may be a symlink to a file they
cannot read (another user's private key, controller secrets), a hard link, a FIFO, a huge file,
or a single line carrying shell syntax that a template later pastes into a root script. This
module only returns keys that are:

  - regular files, opened without following symlinks, inside a ~/.ssh that is itself not a
    symlink and owned by the user,
  - owned by the user (a hard link to someone else's file keeps that file's owner),
  - at most _MAX_KEY_FILE_BYTES,
  - exactly one valid OpenSSH public key line: a key type this cluster accepts, a base64
    blob that decodes and whose embedded type matches, and an optional comment limited to
    [A-Za-z0-9@._+-].

Each key is returned rebuilt from its validated parts ("<type> <base64> [comment]"), so the
result contains no shell metacharacters even when a template uses it unquoted.
"""

import base64
import binascii
import errno
import logging
import os
import pwd
import re
import stat
from typing import Optional

from utils.config import SocaConfig
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Public key types this cluster accepts. ssh-mldsa44-ed25519 is the hybrid
# ML-DSA 44 + Ed25519 signature scheme OpenSSH enables by default in 10.6
# (2026-10-06). The ssh-mldsa44-ed25519@openssh.com name used by the 10.4
# experimental preview is deliberately absent: OpenSSH 10.6 requires keys
# generated under it to be regenerated.
#
# Override on a running cluster with:
#   edhctl config set --key /configuration/Security/ssh_public_key_allowed_types
# An absent config key means this list, so the default has a single source.
SSH_PUBLIC_KEY_TYPES = frozenset(
    {
        "ssh-rsa",
        "ssh-dss",
        "ssh-ed25519",
        "ssh-mldsa44-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)

_ALLOWED_TYPES_KEY = "/configuration/Security/ssh_public_key_allowed_types"
_ENFORCEMENT_KEY = "/configuration/Security/ssh_public_key_enforcement"

# reject refuses a key whose type is not in the accepted list, which is what
# this module has always done. warn keeps the key and logs it, so a narrowed
# list can be watched on a running cluster before it starts turning away keys
# that work today.
_ENFORCEMENT_REJECT = "reject"
_ENFORCEMENT_WARN = "warn"
_ENFORCEMENT_DEFAULT = _ENFORCEMENT_REJECT

_MAX_KEY_FILE_BYTES = 16 * 1024  # an RSA 16384-bit public key is ~2.8 KB
_MAX_KEYS = 20
_COMMENT_PATTERN = re.compile(r"^[A-Za-z0-9@._+-]{1,128}$")

# A key type is field 1 of an authorized_keys line, the same position that
# carries per-key OPTIONS when it is not a key type. Options are separated by
# ',' and carry payloads after '=' ('command="..."'), so the type is held to a
# charset with neither. This applies whatever the enforcement mode is: under
# warn, and when the accepted list comes from config, the type is no longer
# covered by a fixed set of known-good names.
_KEY_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(@[A-Za-z0-9.-]{1,64})?$")


def _key_type_policy() -> tuple:
    """Return (accepted key types, enforcement mode) for this cluster.

    Read per call rather than at module scope so that importing this module
    does not page SSM.
    """
    _allowed = SSH_PUBLIC_KEY_TYPES
    # An unset key answers success=False with a sentinel message, so the flag
    # decides whether there is a value at all.
    _read = SocaConfig(key=_ALLOWED_TYPES_KEY).get_value(
        default=None, return_as=list, allow_unknown_key=True
    )
    _configured = _read.get("message") if _read.get("success") is True else None
    if Validators.is_list(value=_configured):
        _entries = frozenset(
            _entry.strip()
            for _entry in _configured
            if Validators.is_string_not_empty(value=_entry)
            and Validators.is_string_not_empty(value=_entry.strip())
        )
        # An empty configured list falls back to the shipped list. Under an
        # allowlist it would otherwise refuse every key on the cluster.
        if _entries:
            _allowed = _entries

    _mode = _ENFORCEMENT_DEFAULT
    _read_mode = SocaConfig(key=_ENFORCEMENT_KEY).get_value(
        default=None, allow_unknown_key=True
    )
    _configured_mode = (
        _read_mode.get("message") if _read_mode.get("success") is True else None
    )
    if Validators.is_string_not_empty(value=_configured_mode):
        _candidate = _configured_mode.strip().lower()
        if _candidate in (_ENFORCEMENT_REJECT, _ENFORCEMENT_WARN):
            _mode = _candidate

    return _allowed, _mode


def normalize_public_key(content: str, policy: Optional[tuple] = None) -> SocaResponse:
    """
    Validate that content is exactly one OpenSSH public key and return it rebuilt from its
    validated parts as "<type> <base64>[ <comment>]". A comment that does not match
    [A-Za-z0-9@._+-]{1,128} is dropped rather than refused.

    policy is the (accepted key types, enforcement mode) pair from _key_type_policy(), passed
    in by a caller validating several keys so the two config keys behind it are read once
    rather than once per key. Omitted, it is read here.
    """
    if not Validators.is_string(value=content):
        return SocaError.GENERIC_ERROR(helper="public key content must be a string")
    _lines = [_line for _line in content.splitlines() if _line.strip()]
    if not Validators.is_list_length_equal_of(value=_lines, number=1):
        return SocaError.GENERIC_ERROR(helper="a public key file must contain exactly one key line")

    _parts = _lines[0].split()
    if not Validators.is_list_length_greater_equal_than(value=_parts, number=2):
        return SocaError.GENERIC_ERROR(helper="a public key line must be '<type> <base64> [comment]'")
    _key_type, _key_b64 = _parts[0], _parts[1]
    if not _KEY_TYPE_PATTERN.match(_key_type):
        return SocaError.GENERIC_ERROR(helper="unsupported public key type")
    _allowed_types, _enforcement = policy if policy is not None else _key_type_policy()
    if _key_type not in _allowed_types:
        if Validators.is_string_equal(value=_enforcement, other=_ENFORCEMENT_REJECT):
            return SocaError.GENERIC_ERROR(helper="unsupported public key type")
        logger.warning(
            "Accepting SSH public key type %s: it is not in %s and %s is %s",
            _key_type,
            _ALLOWED_TYPES_KEY,
            _ENFORCEMENT_KEY,
            _ENFORCEMENT_WARN,
        )

    try:
        _blob = base64.b64decode(_key_b64, validate=True)
    except (binascii.Error, ValueError):
        return SocaError.GENERIC_ERROR(helper="public key data is not valid base64")
    # SSH wire format: uint32 length + key type name, which must match the declared type.
    if not Validators.is_int_greater_or_equal(value=len(_blob), other=4):
        return SocaError.GENERIC_ERROR(helper="public key data is too short")
    _type_length = int.from_bytes(_blob[:4], "big")
    if _blob[4 : 4 + _type_length] != _key_type.encode("ascii"):
        return SocaError.GENERIC_ERROR(helper="public key data does not match its declared type")

    _normalized = f"{_key_type} {_key_b64}"
    if Validators.is_list_length_greater_than(value=_parts, number=2) and _COMMENT_PATTERN.match(_parts[2]):
        _normalized = f"{_normalized} {_parts[2]}"
    return SocaResponse(success=True, message=_normalized)


def _read_key_file(name: str, dir_fd: int, uid: int) -> SocaResponse:
    """Read one key file relative to dir_fd: regular, not a symlink, owned by uid, size capped."""
    try:
        _fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as err:
        _reason = "is a symlink" if err.errno == errno.ELOOP else f"cannot be opened ({err.strerror})"
        return SocaError.GENERIC_ERROR(helper=f"{name} {_reason}")
    try:
        _st = os.fstat(_fd)
        if not stat.S_ISREG(_st.st_mode):
            return SocaError.GENERIC_ERROR(helper=f"{name} is not a regular file")
        if not Validators.is_int_equal(value=_st.st_uid, other=uid):
            return SocaError.GENERIC_ERROR(helper=f"{name} is not owned by the user")
        if Validators.is_int_greater_than(value=_st.st_size, other=_MAX_KEY_FILE_BYTES):
            return SocaError.GENERIC_ERROR(helper=f"{name} is larger than {_MAX_KEY_FILE_BYTES} bytes")
        _raw = os.read(_fd, _MAX_KEY_FILE_BYTES + 1)
    finally:
        os.close(_fd)
    try:
        return SocaResponse(success=True, message=_raw.decode("utf-8"))
    except UnicodeDecodeError:
        return SocaError.GENERIC_ERROR(helper=f"{name} is not valid UTF-8")


def read_user_public_keys(username: str, home_root: str) -> SocaResponse:
    """
    Return SocaResponse(message=[normalized public key, ...]) for <home_root>/<username>/.ssh/*.pub,
    home_root being the users' home root (e.g. config.Config.USER_HOME). Files that fail any check
    are skipped and logged by name only, never by content. An empty list is a success: the user
    has no usable key.
    """
    # username is a path component: it must not be able to point outside home_root.
    if (
        not Validators.is_string_not_empty(value=username)
        or "/" in username
        or "\0" in username
        or username in (".", "..")
    ):
        return SocaError.GENERIC_ERROR(helper="invalid username")
    try:
        _uid = pwd.getpwnam(username).pw_uid
    except KeyError:
        return SocaError.GENERIC_ERROR(helper=f"user {username} does not exist on this system")

    _ssh_dir = os.path.join(home_root, username, ".ssh")
    try:
        # O_NOFOLLOW: ~/.ssh itself must not be a symlink (e.g. to another user's ~/.ssh).
        _dir_fd = os.open(_ssh_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as err:
        if err.errno == errno.ENOENT:
            logger.info("No %s for %s, no public key to read", _ssh_dir, username)
            return SocaResponse(success=True, message=[])
        return SocaError.GENERIC_ERROR(helper=f"unable to open {_ssh_dir}: {err.strerror}")

    _keys = []
    # Resolved once for the whole directory: a per-key read would page SSM up to
    # 2 * _MAX_KEYS times for one call.
    _policy = _key_type_policy()
    try:
        if not Validators.is_int_equal(value=os.fstat(_dir_fd).st_uid, other=_uid):
            return SocaError.GENERIC_ERROR(helper=f"{_ssh_dir} is not owned by {username}")
        for _name in sorted(os.listdir(_dir_fd)):
            if _name.startswith(".") or not _name.endswith(".pub"):
                continue
            _content = _read_key_file(name=_name, dir_fd=_dir_fd, uid=_uid)
            if _content.get("success") is False:
                logger.warning("Skipping %s/%s: %s", _ssh_dir, _name, _content.get("message"))
                continue
            _key = normalize_public_key(content=_content.get("message"), policy=_policy)
            if _key.get("success") is False:
                logger.warning("Skipping %s/%s: %s", _ssh_dir, _name, _key.get("message"))
                continue
            if _key.get("message") not in _keys:
                _keys.append(_key.get("message"))
            if Validators.is_int_greater_or_equal(value=len(_keys), other=_MAX_KEYS):
                logger.warning("Keeping the first %s public keys of %s", _MAX_KEYS, username)
                break
    finally:
        os.close(_dir_fd)

    logger.info("Read %s valid public key(s) for %s", len(_keys), username)
    return SocaResponse(success=True, message=_keys)
