# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
edhctl ad otp-join -- operator view of the AD OTP mint ledger.

The authority keeps one ledger row per instance, PK ``MINT#<instance-id>``, in
the OTP response table (``/configuration/UserDirectory/ad_otp_join/
response_table``). A node's first request of a launch arms the row, re-mints are
served only inside the window anchored on that first mint, and a verified join
closes it. ``clear`` deletes the row, so the node's next request is served again.
"""

import logging

import click

from commands.common import (
    confirm,
    is_controller_instance,
    print_output,
)
from utils.aws import boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.config import SocaConfig
from utils.error import SocaError
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

_PK = "caller_id"
_LEDGER_PREFIX = "MINT#"
_TABLE_KEY = "/configuration/UserDirectory/ad_otp_join/response_table"


def _table_name() -> str:
    _resp = SocaConfig(key=_TABLE_KEY).get_value()
    if _resp.get("success") is False or not _resp.get("message"):
        print_output(
            message=f"Unable to resolve {_TABLE_KEY}. OTP join is only configured when "
            f"Config.directoryservice.join_method is odj.",
            error=True,
        )
    return _resp.get("message")


def _ddb():
    _resp = utils_boto3.get_boto(service_name="dynamodb")
    if _resp.get("success") is False:
        SocaError.AWS_API_ERROR(
            service_name="dynamodb",
            helper=f"Failed to get dynamodb client: {_resp.get('message')}",
        )
        return None
    return _resp.get("message")


def _require_instance_id(instance_id: str) -> str:
    _value = (instance_id or "").strip()
    if not Validators.is_string_not_empty(value=_value) or not _value.startswith("i-"):
        print_output(message=f"'{instance_id}' is not an EC2 instance id.", error=True)
    return _value


def _decode_item(item: dict) -> dict:
    _out = {}
    for _k, _v in item.items():
        if "N" in _v:
            _cast = SocaCastEngine(data=_v["N"]).cast_as(expected_type=int)
            _out[_k] = _cast.get("message") if _cast.get("success") else _v["N"]
        elif "S" in _v:
            _out[_k] = _v["S"]
        elif "BOOL" in _v:
            _out[_k] = _v["BOOL"]
    return _out


def _read_ledger(instance_id: str) -> dict:
    """The decoded ledger row, or {} when the node has no row."""
    _client = _ddb()
    if _client is None:
        print_output(message="Failed to connect to DynamoDB.", error=True)
        return {}
    _resp = _client.get_item(
        TableName=_table_name(),
        Key={_PK: {"S": f"{_LEDGER_PREFIX}{instance_id}"}},
        ConsistentRead=True,
    )
    return _decode_item(item=_resp.get("Item") or {})


@click.group(name="otp-join")
def otp_join():
    """AD OTP mint ledger for nodes joining through the authority."""
    pass


@otp_join.command(name="show", short_help="Print a node's mint ledger row.")
@click.argument("instance_id")
@click.option(
    "--output",
    default="json",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output format.",
)
@click.pass_context
def show_ledger(ctx, instance_id, output):
    """Print the mint ledger row for INSTANCE_ID. Reads only."""
    if not is_controller_instance():
        print_output(
            message="This command can only be executed from the SOCA controller host.",
            error=True,
        )
    _instance_id = _require_instance_id(instance_id=instance_id)
    _row = _read_ledger(instance_id=_instance_id)
    if not Validators.is_dict_not_empty(value=_row):
        print_output(
            message=f"No mint ledger row for {_instance_id}; its next join request is "
            f"served."
        )
        return
    _row["armed"] = "closed_at" not in _row
    print_output(message=_row, output=output)


@otp_join.command(
    name="clear",
    short_help="Delete a node's mint ledger row so its next request is served.",
)
@click.argument("instance_id")
@click.option(
    "--yes",
    "skip_prompt",
    is_flag=True,
    default=False,
    help="Skip the interactive confirmation (for scripted use).",
)
@click.pass_context
def clear_ledger(ctx, instance_id, skip_prompt):
    """
    Delete the mint ledger row for INSTANCE_ID.

    The node's next request mints a fresh credential, which RESETS its AD
    machine account password and invalidates the keytab it is using, so a joined
    node has to re-join afterwards.
    """
    if not is_controller_instance():
        print_output(
            message="This command can only be executed from the SOCA controller host.",
            error=True,
        )
    _instance_id = _require_instance_id(instance_id=instance_id)
    _row = _read_ledger(instance_id=_instance_id)
    if not Validators.is_dict_not_empty(value=_row):
        print_output(message=f"No mint ledger row for {_instance_id}. Nothing to clear.")
        return

    print_output(message=f"Mint ledger for {_instance_id}:")
    print_output(message=_row, output="json")

    if not skip_prompt:
        if not confirm(
            prompt=f"\nClear the ledger for {_instance_id}? Its next request resets the "
            f"machine account password and the node must re-join"
        ):
            print_output(message="Aborted. Ledger unchanged.")
            return

    _client = _ddb()
    if _client is None:
        print_output(message="Failed to connect to DynamoDB.", error=True)
        return
    try:
        _client.delete_item(
            TableName=_table_name(),
            Key={_PK: {"S": f"{_LEDGER_PREFIX}{_instance_id}"}},
        )
    except Exception as err:
        _failed = SocaError.AWS_API_ERROR(
            service_name="dynamodb",
            helper=f"Failed to clear the ledger for {_instance_id} due to {err}",
        )
        print_output(message=f"{_failed.message}", error=True)
        return
    logger.info(f"ad otp-join clear: deleted ledger row instance={_instance_id}")
    print_output(message=f"Cleared. The next join request from {_instance_id} is served.")
