# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bring an existing cluster database up to the models this version declares.

The web app creates its schema with db.create_all(), which creates missing
TABLES and never touches an existing one. So a release that adds a column to an
existing model gets it on a fresh install and nowhere else: upgraded clusters
keep the old table and every query naming the new column fails.

This command closes that gap for the only change create_all cannot make safely
on its own -- an added column. It is deliberately additive: it never drops a
column, never alters a type, and never widens or narrows a constraint, because
those need a data decision this command has no way to make. Anything beyond an
added column is reported for a human to act on.
"""

import logging
import os
import re
import sys
from pathlib import Path

import click
from psycopg import sql

from commands.common import confirm
from commands.db.common import _echo_json, db_connection

logger = logging.getLogger("soca_logger")


def _model_columns() -> dict:
    """{table_name: {column_name: Column}} as this version's models declare it.

    web_interface is APPENDED to sys.path rather than inserted: it ships its own
    `utils` package, and putting it first shadows cluster_manager/utils, which
    edhctl itself imports.
    """
    _web_interface = (
        Path(__file__).resolve().parents[4] / "web_interface"
    )
    if not _web_interface.is_dir():
        # click.UsageError, not SocaError: this is a CLI, and click renders it
        # as a clean message with exit 2 instead of a traceback. It matches the
        # one raise edhctl already has (commands/logs/aws_lambda.py). SocaError
        # is the web-interface response pattern and has no meaning here.
        raise click.UsageError(
            f"web_interface not found at {_web_interface}. Run edhctl from a "
            f"cluster_manager install where it sits beside tools/edhctl."
        )
    sys.path.append(str(_web_interface))
    # models.py reads neither config nor secrets -- it needs only
    # flask_sqlalchemy -- so importing it here costs nothing and starts no app.
    import models  # noqa: F401
    from extensions import db

    return {
        _table.name: dict(_table.columns.items())
        for _table in db.metadata.sorted_tables
    }


def _live_columns(conn) -> dict:
    """{table_name: {column_name: is_nullable}} as the database has it."""
    with conn.cursor() as _cur:
        _cur.execute(
            """
            SELECT table_name, column_name, is_nullable
            FROM information_schema.columns
            WHERE table_schema = 'public'
            ORDER BY table_name, ordinal_position
            """
        )
        _live = {}
        for _table, _column, _nullable in _cur.fetchall():
            _live.setdefault(_table, {})[_column] = _nullable == "YES"
        return _live


def _addable(column) -> tuple:
    """Whether a missing column can be added to a populated table, and why not.

    ADD COLUMN on a non-empty table needs somewhere for the existing rows to
    land: either NULL, or a server-side default. A NOT NULL column with neither
    is refused rather than attempted, because the ALTER fails on any table that
    already holds a row and a half-applied upgrade is worse than a reported one.
    """
    if column.nullable:
        return True, None
    if column.server_default is not None:
        return True, None
    return (
        False,
        "NOT NULL with no server_default; existing rows have no value to take",
    )


# server_default is spliced into the ALTER as raw SQL, because a DEFAULT clause
# is an expression and not a bindable parameter. That is only safe for forms
# whose text IS valid SQL. Every default the models declare today is "true" or
# "false", but _addable() treats ANY non-null server_default as addable, so a
# model later declared server_default="Unknown" would be planned and then
# produce `DEFAULT Unknown` -- an unquoted identifier that errors or silently
# resolves to something else. An allowlist is the conservative choice here: an
# unrecognised form is reported as blocked, with the value, rather than executed
# and discovered in a half-applied migration.
_SAFE_SERVER_DEFAULTS = (
    re.compile(r"^(?i:true|false|null)$"),            # SQL keywords
    re.compile(r"^-?\d+(\.\d+)?$"),                   # numeric literal
    re.compile(r"^'[^']*'(::[A-Za-z_][\w ]*)?$"),     # quoted literal, opt cast
    re.compile(r"^(?i:now\(\)|current_timestamp|current_date)$"),
)


def _safe_server_default(value: str) -> tuple:
    """Whether this default's text can be spliced into DDL, and why not."""
    _text = (value or "").strip()
    if not _text:
        return False, "server_default is empty, which is not valid SQL"
    for _pattern in _SAFE_SERVER_DEFAULTS:
        if _pattern.match(_text):
            return True, None
    return (
        False,
        f"server_default {_text!r} is not a recognised SQL literal. It would be "
        f"spliced into the ALTER as raw SQL, so it is reported rather than "
        f"executed. Add the column by hand, or extend _SAFE_SERVER_DEFAULTS if "
        f"this form is genuinely safe.",
    )


def _ddl_type(column) -> str:
    from sqlalchemy.dialects import postgresql

    return column.type.compile(dialect=postgresql.dialect())


def _plan(model: dict, live: dict) -> dict:
    """What differs between the models and the database."""
    _add = []
    _blocked = []
    _missing_tables = []
    _extra_columns = []

    for _table, _columns in model.items():
        if _table not in live:
            # create_all handles a missing table on the next web app boot, so
            # this is reported rather than created: doing it here would race
            # the app and duplicate logic that already works.
            _missing_tables.append(_table)
            continue
        for _name, _column in _columns.items():
            if _name in live[_table]:
                continue
            _ok, _why = _addable(_column)
            _entry = {
                "table": _table,
                "column": _name,
                "type": _ddl_type(_column),
                "nullable": bool(_column.nullable),
                "server_default": (
                    str(_column.server_default.arg)
                    if _column.server_default is not None
                    else None
                ),
            }
            if _ok and _entry["server_default"] is not None:
                # Checked on the ENTRY's rendered text, not the Column, because
                # that string is what gets spliced into the DDL.
                _ok, _why = _safe_server_default(_entry["server_default"])
            if _ok:
                _add.append(_entry)
            else:
                _entry["reason"] = _why
                _blocked.append(_entry)

    for _table, _columns in live.items():
        if _table not in model:
            continue
        for _name in _columns:
            if _name not in model[_table]:
                _extra_columns.append({"table": _table, "column": _name})

    return {
        "columns_to_add": _add,
        "columns_blocked": _blocked,
        "tables_missing": sorted(_missing_tables),
        "columns_only_in_database": _extra_columns,
    }


def _apply(conn, columns_to_add: list, applied: list) -> list:
    """Add each missing column, committing as it goes.

    `applied` is passed IN and appended to rather than built locally and
    returned, because each ALTER is committed on its own. A failure partway
    through leaves the earlier columns in the database permanently -- DDL that
    is already committed is not undone by a later rollback -- so the caller
    needs the record of what landed even on the path where this raises.
    """
    for _entry in columns_to_add:
        _stmt = sql.SQL("ALTER TABLE {} ADD COLUMN IF NOT EXISTS {} ").format(
            sql.Identifier(_entry["table"]), sql.Identifier(_entry["column"])
        ) + sql.SQL(_entry["type"])
        if _entry["server_default"] is not None:
            _stmt = _stmt + sql.SQL(" DEFAULT ") + sql.SQL(
                _entry["server_default"]
            )
        if not _entry["nullable"]:
            _stmt = _stmt + sql.SQL(" NOT NULL")
        with conn.cursor() as _cur:
            _cur.execute(_stmt)
        conn.commit()
        applied.append(f"{_entry['table']}.{_entry['column']}")
        logger.info(f"Added column {_entry['table']}.{_entry['column']}")
    return applied


@click.command()
@click.option(
    "--dry-run",
    is_flag=True,
    help="Report the difference and change nothing.",
)
@click.option(
    "--yes",
    "skip_confirmation",
    is_flag=True,
    help="Do not prompt before applying.",
)
@click.option("--output", default="text", type=click.Choice(["text", "json"]))
def upgrade(dry_run, skip_confirmation, output):
    """Add columns this version's models declare that the database is missing."""
    try:
        _model = _model_columns()
    except Exception as err:
        click.echo(f"Error: unable to read the model schema: {err}", err=True)
        sys.exit(1)

    with db_connection() as _conn:
        _live = _live_columns(_conn)
        _result = _plan(model=_model, live=_live)
        _result["dry_run"] = bool(dry_run)
        _result["applied"] = []
        # Always present, so a caller parsing the document can read it without
        # testing for the key.
        _result["confirmation_required"] = False

        if _result["columns_to_add"] and not dry_run:
            if not skip_confirmation:
                if output == "json":
                    # json mode must not prompt. The listing and the prompt
                    # are written to stdout ahead of the document, so stdout
                    # stops being parseable JSON in the one case --output json
                    # is actually useful: when there is something to apply.
                    #
                    # Treating --output json as implied consent would be the
                    # worse fix. It turns a reporting flag into an
                    # unconfirmed schema change against a cluster database,
                    # so a caller asking for a machine-readable report would
                    # get a migration. Report what WOULD be added, say that
                    # consent is missing, change nothing, and exit non-zero so
                    # the caller cannot read "nothing applied" as success.
                    _result["confirmation_required"] = True
                    _echo_json(_result)
                    sys.exit(1)
                click.echo("The following columns will be added:")
                for _entry in _result["columns_to_add"]:
                    click.echo(
                        f"  {_entry['table']}.{_entry['column']} {_entry['type']}"
                    )
                if not confirm("Apply these changes to the cluster database?"):
                    click.echo("Aborted. Nothing was changed.")
                    sys.exit(1)
            try:
                # _result["applied"] is passed in, not assigned from the
                # return value: each ALTER commits on its own, so an
                # assignment here would be skipped on the failure path and
                # report nothing while columns sit committed in the database.
                _apply(_conn, _result["columns_to_add"], _result["applied"])
            except Exception as err:
                # Clears the aborted transaction. It does NOT undo the columns
                # already committed above, so the message must not imply it
                # did -- name them instead, or an operator re-runs blind.
                _conn.rollback()
                click.echo(
                    f"Error: unable to add a column: {err}", err=True
                )
                if _result["applied"]:
                    click.echo(
                        f"Already added and still present: "
                        f"{', '.join(_result['applied'])}. These were "
                        f"committed and are NOT rolled back.",
                        err=True,
                    )
                else:
                    click.echo("No column was added.", err=True)
                if output == "json":
                    _echo_json(_result)
                sys.exit(1)

    if output == "json":
        _echo_json(_result)
        return

    if not _result["columns_to_add"] and not _result["columns_blocked"]:
        click.echo("Database schema matches the models; nothing to add.")
    for _entry in _result["columns_to_add"]:
        _state = "added" if _entry["column"] in [
            _a.split(".", 1)[1] for _a in _result["applied"]
        ] else "would add"
        click.echo(f"{_state}: {_entry['table']}.{_entry['column']} {_entry['type']}")
    for _entry in _result["columns_blocked"]:
        click.echo(
            f"NOT ADDED: {_entry['table']}.{_entry['column']} -- {_entry['reason']}",
            err=True,
        )
    for _table in _result["tables_missing"]:
        click.echo(f"table absent: {_table} (the web app creates it on next boot)")
    for _entry in _result["columns_only_in_database"]:
        click.echo(
            f"only in database: {_entry['table']}.{_entry['column']} "
            f"(left alone; this command never drops a column)"
        )
