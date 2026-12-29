# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
import pwd
from fnmatch import fnmatch
from typing import Optional

import click

from commands.common import is_controller_instance, print_output
from commands.ad_computers import (
    _SCOPE_ONELEVEL,
    _SCOPE_SUBTREE,
    _USER_ATTRS,
    _USER_FILTER,
    _bind,
    _config_value,
    _as_text,
    _describe_user,
    _provider,
    _stripped_strings,
)
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.identity_provider_client import (
    SocaIdentityProviderClient,
    authentication_group_filter,
)
from utils.response import SocaResponse
from utils.validators import Validators

AD_PROVIDERS = ("aws_ds_managed_activedirectory", "existing_active_directory")

GATE_DIRECTORY_OBJECT = "directory object"
GATE_ACCOUNT_STATE = "account state"
GATE_POSIX = "posix attributes"
GATE_LOGIN_GROUP = "login group"
GATE_ADMIN_GROUP = "admin group"
GATE_NAME_RESOLUTION = "name resolution"
GATE_HOME_DIRECTORY = "home directory"

# Blocking gates only. Admin membership is reported, never a sign-in failure.
BLOCKING_GATES = (
    GATE_ACCOUNT_STATE,
    GATE_POSIX,
    GATE_LOGIN_GROUP,
    GATE_NAME_RESOLUTION,
)


def _require_active_directory() -> None:
    if not is_controller_instance():
        print_output(
            message="This command must run on the controller: it reads the directory "
            "service-account secret and binds to the directory from inside the "
            "VPC.",
            error=True,
        )
    _detected = _provider()
    if _detected not in AD_PROVIDERS:
        print_output(
            message=f"UserDirectory provider is {_detected}; this command reports on "
            f"the Active Directory sign-in gates.",
            error=True,
        )


def _people_search_base() -> str:
    """Where the login path looks users up. Not the computer OU."""
    _base = _config_value(key="/configuration/UserDirectory/people_search_base")
    if not _base:
        print_output(
            message="/configuration/UserDirectory/people_search_base is unset. "
            "The login path cannot resolve any account without it.",
            error=True,
        )
    return _base


def _admins_search_base() -> Optional[str]:
    return _config_value(key="/configuration/UserDirectory/admins_search_base")


def _unix_home_root() -> str:
    return (
        _config_value(key="/configuration/UserDirectory/unix_home_root")
        or "/data/home"
    ).rstrip("/")


def _authentication_groups() -> list:
    """ad_authentication_groups as a list. An unset or empty key means no
    restriction, which is what the login path treats it as."""
    _raw = _config_value(key="/configuration/UserDirectory/ad_authentication_groups")
    if not _raw:
        return []
    _cast = SocaCastEngine(data=_raw).cast_as(expected_type=list)
    if _cast.success and Validators.is_list(value=_cast.message):
        return _stripped_strings(entries=_cast.message).message
    return [_raw.strip()] if _raw.strip() else []





def _fetch_users(
    client: SocaIdentityProviderClient,
    base: str,
    name: Optional[str] = None,
    scope: int = _SCOPE_SUBTREE,
) -> SocaResponse:
    """User accounts under base, by sAMAccountName when one is given."""
    _filter = _USER_FILTER
    if name:
        _escaped = SocaIdentityProviderClient.escape_filter_value(value=name)
        _filter = f"(&{_USER_FILTER}(sAMAccountName={_escaped}))"
    _result = client.search(
        base=base, scope=scope, filter=_filter, attr_list=_USER_ATTRS
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Directory user search failed under {base}: {_result.message}"
        )
    return SocaResponse(success=True, message=_result.message)


def _members_of(
    client: SocaIdentityProviderClient, base: str, groups: list
) -> SocaResponse:
    """Lower-cased sAMAccountNames matching any group, nesting included.

    One search for the whole group set rather than one per account: the login
    path asks this per user, but the filter is an OR over the same groups, so
    asking it once of the base answers it for everyone.
    """
    _filter = authentication_group_filter(groups=groups)
    if not _filter.success:
        return SocaResponse(success=True, message=set())
    _result = client.search(
        base=base,
        scope=_SCOPE_SUBTREE,
        filter=_filter.message,
        attr_list=["sAMAccountName"],
    )
    if not _result.success:
        return SocaError.IDENTITY_PROVIDER_ERROR(
            helper=f"Group membership search failed under {base}: {_result.message}"
        )
    _names = set()
    for _dn, _attrs in _result.message:
        _value = _attrs.get("sAMAccountName")
        if Validators.is_list_not_empty(value=_value):
            _names.add(_as_text(value=_value[0]).lower())
    return SocaResponse(success=True, message=_names)


def _nss_entry(username: str) -> Optional[dict]:
    """What pwd.getpwnam sees, which is the lookup the login path makes last."""
    try:
        _record = pwd.getpwnam(username)
    except KeyError:
        return None
    return {
        "uid": _record.pw_uid,
        "gid": _record.pw_gid,
        "home": _record.pw_dir,
        "shell": _record.pw_shell,
    }


def _gate(name: str, state: str, detail: str) -> dict:
    return {"gate": name, "state": state, "detail": detail}


def _evaluate(
    row: dict,
    authentication_groups: list,
    permitted: set,
    administrators: set,
    admin_base_configured: bool,
    nss: Optional[dict],
    nss_checked: bool,
    home_root: str,
) -> list:
    """Every gate for one account, in the order the login path applies them."""
    _key = (row.get("name") or "").lower()
    _gates = [
        _gate(
            name=GATE_DIRECTORY_OBJECT, state="PASS", detail=row.get("dn") or ""
        )
    ]

    _uac = row.get("user_account_control") or {}
    _flags = _uac.get("flags") or []
    # AD refuses a simple bind for either of these, so the login path dies at
    # bind_as_user. Lockout is not carried in userAccountControl; it lives in
    # lockoutTime, so it is not read here.
    _blocking_flags = [
        _flag for _flag in ("ACCOUNTDISABLE", "PASSWORD_EXPIRED") if _flag in _flags
    ]
    if _blocking_flags:
        _gates.append(
            _gate(
                name=GATE_ACCOUNT_STATE,
                state="FAIL",
                detail=", ".join(_blocking_flags),
            )
        )
    else:
        _gates.append(
            _gate(
                name=GATE_ACCOUNT_STATE,
                state="PASS",
                detail=f"enabled, userAccountControl={_uac.get('raw')}",
            )
        )

    _uid = row.get("uid_number")
    _gid = row.get("gid_number")
    _posix = f"uidNumber={_uid or 'ABSENT'} gidNumber={_gid or 'ABSENT'}"
    _gates.append(
        _gate(
            name=GATE_POSIX,
            state="PASS" if _uid and _gid else "FAIL",
            detail=_posix,
        )
    )

    if not authentication_groups:
        _gates.append(
            _gate(
                name=GATE_LOGIN_GROUP,
                state="n/a",
                detail="ad_authentication_groups is empty",
            )
        )
    elif _key in permitted:
        _gates.append(
            _gate(
                name=GATE_LOGIN_GROUP,
                state="PASS",
                detail=f"member of one of {len(authentication_groups)} "
                f"permitted group(s)",
            )
        )
    else:
        _gates.append(
            _gate(
                name=GATE_LOGIN_GROUP,
                state="FAIL",
                detail="not in ad_authentication_groups",
            )
        )

    if not admin_base_configured:
        _gates.append(
            _gate(
                name=GATE_ADMIN_GROUP,
                state="n/a",
                detail="admins_search_base is unset",
            )
        )
    elif _key in administrators:
        _gates.append(
            _gate(name=GATE_ADMIN_GROUP, state="yes", detail="administrator")
        )
    else:
        _gates.append(
            _gate(name=GATE_ADMIN_GROUP, state="no", detail="not an administrator")
        )

    if not nss_checked:
        _gates.append(
            _gate(
                name=GATE_NAME_RESOLUTION,
                state="n/a",
                detail="not checked, pass --nss to include it",
            )
        )
    elif nss:
        _gates.append(
            _gate(
                name=GATE_NAME_RESOLUTION,
                state="PASS",
                detail=f"uid={nss['uid']} gid={nss['gid']} home={nss['home']}",
            )
        )
    else:
        _gates.append(
            _gate(
                name=GATE_NAME_RESOLUTION,
                state="FAIL",
                detail="pwd.getpwnam found no entry",
            )
        )

    _home = f"{home_root}/{row.get('name') or ''}"
    if os.path.isdir(_home):
        _gates.append(
            _gate(name=GATE_HOME_DIRECTORY, state="PASS", detail=_home)
        )
    else:
        _gates.append(
            _gate(
                name=GATE_HOME_DIRECTORY,
                state="n/a",
                detail=f"{_home} absent",
            )
        )

    return _gates


def _blocked_reasons(gates: list) -> list:
    return [
        _g["detail"]
        for _g in gates
        if _g["state"] == "FAIL" and _g["gate"] in BLOCKING_GATES
    ]


def _assess(
    rows: list,
    authentication_groups: list,
    permitted: set,
    administrators: set,
    admin_base_configured: bool,
    nss_checked: bool,
    home_root: str,
) -> list:
    """Each described user with its gates, verdict and reasons attached."""
    _assessed = []
    for _row in rows:
        _name = _row.get("name") or ""
        _nss = _nss_entry(username=_name) if nss_checked and _name else None
        _gates = _evaluate(
            row=_row,
            authentication_groups=authentication_groups,
            permitted=permitted,
            administrators=administrators,
            admin_base_configured=admin_base_configured,
            nss=_nss,
            nss_checked=nss_checked,
            home_root=home_root,
        )
        _reasons = _blocked_reasons(gates=_gates)
        _row = dict(_row)
        _row["gates"] = _gates
        _row["nss"] = _nss
        _row["login_allowed"] = (not authentication_groups) or _name.lower() in permitted
        _row["administrator"] = _name.lower() in administrators
        _row["blocked"] = bool(_reasons)
        _row["blocked_reasons"] = _reasons
        _assessed.append(_row)
    _assessed.sort(key=lambda _r: (_r.get("name") or "").lower())
    return _assessed


def _text_table(rows: list) -> str:
    if not rows:
        return "No user objects matched."
    _headers = ["USER", "UID", "GID", "LOGIN", "ADMIN", "STATUS", "WHY"]
    _table = [
        [
            _row.get("name") or "",
            _as_text(value=_row.get("uid_number") or "-"),
            _as_text(value=_row.get("gid_number") or "-"),
            "yes" if _row.get("login_allowed") else "no",
            "yes" if _row.get("administrator") else "no",
            "BLOCKED" if _row.get("blocked") else "OK",
            "; ".join(_row.get("blocked_reasons") or []) or "-",
        ]
        for _row in rows
    ]
    _widths = [
        max(len(_headers[_i]), max(len(_r[_i]) for _r in _table))
        for _i in range(len(_headers))
    ]
    _lines = ["  ".join(_h.ljust(_widths[_i]) for _i, _h in enumerate(_headers))]
    _lines.append("  ".join("-" * _w for _w in _widths))
    for _r in _table:
        _lines.append("  ".join(_c.ljust(_widths[_i]) for _i, _c in enumerate(_r)))
    return "\n".join(_lines)


def _reason_tally(rows: list) -> dict:
    _tally = {}
    for _row in rows:
        for _reason in _row.get("blocked_reasons") or []:
            _tally[_reason] = _tally.get(_reason, 0) + 1
    return _tally


def _gate_lines(row: dict) -> str:
    _lines = [f"account: {row.get('name')}"]
    for _index, _item in enumerate(row.get("gates") or [], start=1):
        _lines.append(
            f"  [{_index}] {_item['state']:<5} {_item['gate']}: {_item['detail']}"
        )
    _reasons = row.get("blocked_reasons") or []
    _lines.append("")
    if _reasons:
        _lines.append(f"VERDICT: cannot sign in, {len(_reasons)} gate(s) failed")
    else:
        _lines.append("VERDICT: can sign in")
    return "\n".join(_lines)


def _collect(client, base, name, pattern, scope, nss_checked) -> list:
    _fetched = _fetch_users(client=client, base=base, name=name, scope=scope)
    if not _fetched.success:
        print_output(message=_fetched.message, error=True)
    _rows = [
        _describe_user(dn=_dn, attrs=_attrs) for _dn, _attrs in _fetched.message
    ]
    if pattern:
        _rows = [_r for _r in _rows if fnmatch(_r.get("name") or "", pattern)]

    _groups = _authentication_groups()
    _permitted = set()
    if _groups:
        _found = _members_of(client=client, base=base, groups=_groups)
        if not _found.success:
            print_output(message=_found.message, error=True)
        _permitted = _found.message

    _admin_base = _admins_search_base()
    _administrators = set()
    if _admin_base:
        # Admin membership is reported, never a sign-in failure, so a failed
        # lookup here reads as "no" rather than ending the command.
        _found = _members_of(client=client, base=base, groups=[_admin_base])
        if _found.success:
            _administrators = _found.message
        else:
            print_output(message=f"admin group unresolved: {_found.message}")

    return _assess(
        rows=_rows,
        authentication_groups=_groups,
        permitted=_permitted,
        administrators=_administrators,
        admin_base_configured=bool(_admin_base),
        nss_checked=nss_checked,
        home_root=_unix_home_root(),
    )


@click.group()
def users():
    """Report directory accounts against the gates EDH applies at sign-in."""
    pass


@users.command(name="list")
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to search. Defaults to people_search_base from "
    "the cluster configuration, which is where the login path looks.",
)
@click.option(
    "--one-level",
    is_flag=True,
    default=False,
    help="Search only the named OU, not its children.",
)
@click.option(
    "--name",
    default=None,
    help="Exact sAMAccountName to match. The value is escaped, so wildcards "
    "match literally rather than globbing. Use --like to glob.",
)
@click.option(
    "--like",
    "pattern",
    default=None,
    help="Glob over usernames (e.g. 'svc-*').",
)
@click.option(
    "--blocked-only",
    is_flag=True,
    default=False,
    help="Only accounts that cannot sign in, with the reason for each.",
)
@click.option(
    "--nss",
    "nss_checked",
    is_flag=True,
    default=False,
    help="Also resolve each account through pwd.getpwnam on this host. Off by "
    "default because it is one lookup per account; without it the name "
    "resolution gate reports n/a rather than a verdict.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def list_users(ctx, ou, one_level, name, pattern, blocked_only, nss_checked, output):
    """
    List directory accounts with a sign-in verdict for each.
    """
    _logger = ctx.obj["logger"]
    _require_active_directory()
    _base = ou or _people_search_base()
    _logger.info(f"Listing user objects under {_base} (name={name}, like={pattern})")

    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _rows = _collect(
        client=_bound.message,
        base=_base,
        name=name,
        pattern=pattern,
        scope=_SCOPE_ONELEVEL if one_level else _SCOPE_SUBTREE,
        nss_checked=nss_checked,
    )
    _blocked = [_r for _r in _rows if _r.get("blocked")]
    if blocked_only:
        _rows = _blocked

    if output == "text":
        print_output(message=_text_table(rows=_rows))
        print_output(message="")
        if blocked_only:
            print_output(message=f"{len(_rows)} blocked")
            for _reason, _count in sorted(
                _reason_tally(rows=_rows).items(), key=lambda _i: (-_i[1], _i[0])
            ):
                print_output(message=f"  {_count:>5}  {_reason}")
        else:
            print_output(
                message=f"{len(_rows)} account(s), {len(_blocked)} blocked"
            )
    else:
        print_output(
            message={
                "search_base": _base,
                "count": len(_rows),
                "blocked_count": len(_blocked),
                "reason_tally": _reason_tally(rows=_blocked),
                "users": _rows,
            },
            output=output,
        )


@users.command(name="show")
@click.argument("user", required=False, default=None)
@click.option(
    "--ou",
    default=None,
    help="Distinguished name to search. Defaults to people_search_base.",
)
@click.option(
    "--like",
    "pattern",
    default=None,
    help="Glob over usernames instead of naming one. Mutually exclusive with USER.",
)
@click.option("--output", default="json", type=click.Choice(["text", "json", "yaml"]))
@click.pass_context
def show_user(ctx, user, pattern, ou, output):
    """
    Show every sign-in gate for one account, or for all of them.

    With no USER, reports every account under the search base. Unlike list,
    this always resolves each account through pwd.getpwnam, because the name
    resolution gate is the one the login path checks last.
    """
    _logger = ctx.obj["logger"]
    if user is not None and pattern is not None:
        print_output(
            message="USER and --like are mutually exclusive.",
            error=True,
        )
    _require_active_directory()
    _base = ou or _people_search_base()
    _logger.info(f"Describing user(s) {user or pattern or '(all)'} under {_base}")

    _bound = _bind()
    if not _bound.success:
        print_output(message=_bound.message, error=True)
    _rows = _collect(
        client=_bound.message,
        base=_base,
        name=user,
        pattern=pattern,
        scope=_SCOPE_SUBTREE,
        nss_checked=True,
    )
    if not _rows:
        print_output(
            message=(
                f"No account named {user} under {_base}. The login path resolves "
                f"accounts from this base, so EDH cannot see it either. Pass --ou "
                f"to search elsewhere."
                if user
                else f"No user objects under {_base}."
            ),
            error=True,
        )

    if output == "text":
        print_output(message="\n\n".join(_gate_lines(row=_r) for _r in _rows))
        return
    if user and Validators.is_list_length_equal_of(value=_rows, number=1):
        _payload = _rows[0]
    else:
        _payload = {
            "search_base": _base,
            "count": len(_rows),
            "blocked_count": sum(1 for _r in _rows if _r.get("blocked")),
            "users": _rows,
        }
    print_output(message=_payload, output=output)
