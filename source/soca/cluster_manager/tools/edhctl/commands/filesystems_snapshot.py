# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import time

import click

from commands.common import confirm, get_cluster_id, print_output
from utils.aws.fsx_helper import (
    create_snapshot,
    delete_snapshot,
    describe_file_systems,
    describe_snapshots,
)
from utils.config import SocaConfig

logger = logging.getLogger("soca_logger")

_SNAPSHOT_POLL_INTERVAL_SECONDS = 10
_SNAPSHOT_WAIT_TIMEOUT_SECONDS = 600
_SNAPSHOT_PROVIDERS = ("fsx_ontap", "fsx_openzfs")


@click.group()
def snapshot():
    """Manage snapshots of the cluster's FSx volumes."""
    pass


def _resolve_openzfs_root_volume(filesystem_id: str) -> str:
    """The root volume of an OpenZFS file system, which is what snapshots target."""
    _result = describe_file_systems(filesystem_ids=[filesystem_id])
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    _file_systems = _result.get("message", {}).get("FileSystems", [])
    if not _file_systems:
        print_output(
            message=f"FSx filesystem {filesystem_id} not found", error=True
        )

    _root_volume_id = (
        _file_systems[0].get("OpenZFSConfiguration", {}).get("RootVolumeId")
    )
    if not _root_volume_id:
        print_output(
            message=f"FSx filesystem {filesystem_id} has no OpenZFS root volume",
            error=True,
        )
    return _root_volume_id


def _resolve_snapshot_target(filesystem_name: str) -> str:
    """The FSx volume id behind an EDH filesystem, for ONTAP or OpenZFS."""
    _provider = SocaConfig(
        key=f"/configuration/FileSystems/{filesystem_name}/provider"
    ).get_value()
    if not _provider.get("success"):
        print_output(
            message=f"Filesystem {filesystem_name} does not exist", error=True
        )

    _provider_name = _provider.get("message")
    if _provider_name not in _SNAPSHOT_PROVIDERS:
        print_output(
            message=(
                f"Filesystem {filesystem_name} uses provider {_provider_name}, "
                "not fsx_ontap or fsx_openzfs. Snapshots are only supported for "
                "FSx for ONTAP and FSx for OpenZFS filesystems."
            ),
            error=True,
        )

    _mount_target = SocaConfig(
        key=f"/configuration/FileSystems/{filesystem_name}/mount_target"
    ).get_value()
    if not _mount_target.get("success") or not _mount_target.get("message"):
        print_output(
            message=f"Filesystem {filesystem_name} has no mount target", error=True
        )

    if _provider_name == "fsx_openzfs":
        return _resolve_openzfs_root_volume(
            filesystem_id=_mount_target.get("message")
        )
    return _mount_target.get("message")


def _find_snapshot(volume_id: str, snapshot_id: str) -> dict | None:
    """The snapshot if it belongs to this volume, else None."""
    _result = describe_snapshots(volume_id=volume_id)
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    for _snapshot in _result.get("message", []):
        if _snapshot.get("SnapshotId") == snapshot_id:
            return _snapshot
    return None


def _wait_for_snapshot(volume_id: str, snapshot_id: str, timeout: int) -> str:
    """Poll until the snapshot is AVAILABLE, returning its final lifecycle."""
    _deadline = time.time() + timeout
    while time.time() < _deadline:
        _snapshot = _find_snapshot(volume_id=volume_id, snapshot_id=snapshot_id)
        if _snapshot is None:
            return "DELETED"
        _lifecycle = _snapshot.get("Lifecycle")
        if _lifecycle == "AVAILABLE":
            return _lifecycle
        time.sleep(_SNAPSHOT_POLL_INTERVAL_SECONDS)
    return "TIMEOUT"


def _snapshot_row(snapshot: dict) -> dict:
    return {
        "id": snapshot.get("SnapshotId"),
        "name": snapshot.get("Name"),
        "status": snapshot.get("Lifecycle"),
        "created": f"{snapshot.get('CreationTime') or ''}"[:19],
    }


@snapshot.command("create")
@click.option(
    "-n",
    "--filesystem-name",
    required=True,
    help="EDH filesystem backed by FSx for ONTAP or OpenZFS (e.g. data)",
)
@click.option("--name", required=True, help="Snapshot name")
@click.option(
    "--wait/--no-wait",
    default=True,
    help="Wait for the snapshot to become available",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json"]),
    help="Output result as: text, json",
)
def snapshot_create(filesystem_name, name, wait, output):
    """Create a snapshot of an FSx volume (ONTAP or OpenZFS)."""
    _volume_id = _resolve_snapshot_target(filesystem_name=filesystem_name)
    _cluster_id = get_cluster_id()
    _tags = [
        {"Key": "Name", "Value": name},
        {"Key": "edh:ClusterId", "Value": _cluster_id},
    ]

    _result = create_snapshot(volume_id=_volume_id, name=name, tags=_tags)
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    _snapshot = _result.get("message")
    _snapshot_id = _snapshot.get("SnapshotId")
    _status = _snapshot.get("Lifecycle")

    if wait:
        if output == "text":
            click.echo(f"Waiting for snapshot {_snapshot_id} to become available...")
        _status = _wait_for_snapshot(
            volume_id=_volume_id,
            snapshot_id=_snapshot_id,
            timeout=_SNAPSHOT_WAIT_TIMEOUT_SECONDS,
        )
        if _status != "AVAILABLE":
            print_output(
                message=f"Snapshot {_snapshot_id} did not become available: {_status}",
                error=True,
            )

    _payload = {
        "snapshot_id": _snapshot_id,
        "name": name,
        "filesystem": filesystem_name,
        "volume_id": _volume_id,
        "status": _status,
    }
    if output == "json":
        print_output(message=_payload, output="json")
        return

    click.echo(f"Snapshot: {_payload['snapshot_id']}")
    click.echo(f"Name:     {name}")
    click.echo(f"Volume:   {_volume_id}")
    click.echo(f"Status:   {_status}")


def _snapshot_filesystem_names() -> list:
    """Every configured filesystem whose provider supports snapshots."""
    _result = SocaConfig(key="/configuration/FileSystems/").get_value(
        return_as=dict
    )
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    _names = []
    for _key, _value in _result.get("message", {}).items():
        if not _key.endswith("/provider") or _value not in _SNAPSHOT_PROVIDERS:
            continue
        _names.append(_key.split("/")[-2])
    return sorted(_names)


def _snapshot_rows(volume_id: str) -> list:
    _result = describe_snapshots(volume_id=volume_id)
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    _snapshots = sorted(
        _result.get("message", []),
        key=lambda _s: f"{_s.get('CreationTime') or ''}",
    )
    return [_snapshot_row(snapshot=_s) for _s in _snapshots]


def _print_snapshot_rows(rows: list) -> None:
    if not rows:
        click.echo("No snapshots found.")
        return

    click.echo(f"{'Snapshot ID':<30s} {'Name':<25s} {'Created':<20s} {'Status':<12s}")
    click.echo("-" * 89)
    for _row in rows:
        click.echo(
            f"{_row['id'] or '':<30s} {_row['name'] or '':<25s} "
            f"{_row['created']:<20s} {_row['status'] or '':<12s}"
        )
    click.echo(f"\nTotal: {sum(1 for _ in rows)} snapshot(s)")


@snapshot.command("list")
@click.option(
    "-n",
    "--filesystem-name",
    required=False,
    default=None,
    help="EDH filesystem backed by FSx for ONTAP or OpenZFS (e.g. data). Omit to list every snapshot-capable filesystem.",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json"]),
    help="Output result as: text, json",
)
def snapshot_list(filesystem_name, output):
    """List snapshots of one FSx filesystem, or all of them when -n is omitted."""
    if filesystem_name is not None:
        _volume_id = _resolve_snapshot_target(filesystem_name=filesystem_name)
        _rows = _snapshot_rows(volume_id=_volume_id)
        if output == "json":
            print_output(message=_rows, output="json")
            return
        _print_snapshot_rows(rows=_rows)
        return

    _targets = _snapshot_filesystem_names()
    if not _targets:
        print_output(
            message="No FSx for ONTAP or OpenZFS filesystems are configured.",
            error=True,
        )

    _all = []
    for _name in _targets:
        _volume_id = _resolve_snapshot_target(filesystem_name=_name)
        _all.append(
            {
                "filesystem": _name,
                "volume_id": _volume_id,
                "snapshots": _snapshot_rows(volume_id=_volume_id),
            }
        )

    if output == "json":
        print_output(message=_all, output="json")
        return

    for _entry in _all:
        click.echo(f"{_entry['filesystem']} ({_entry['volume_id']})")
        _print_snapshot_rows(rows=_entry["snapshots"])
        click.echo("")


@snapshot.command("delete")
@click.option(
    "-n",
    "--filesystem-name",
    required=True,
    help="EDH filesystem backed by FSx for ONTAP or OpenZFS (e.g. data)",
)
@click.option("--name", "snapshot_id", required=True, help="Snapshot ID to delete")
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip the confirmation prompt",
)
@click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json"]),
    help="Output result as: text, json",
)
def snapshot_delete(filesystem_name, snapshot_id, force, output):
    """Delete a snapshot of an FSx volume (ONTAP or OpenZFS)."""
    _volume_id = _resolve_snapshot_target(filesystem_name=filesystem_name)

    # A SnapshotId alone is not proof of ownership: the role sees every snapshot in the account.
    if _find_snapshot(volume_id=_volume_id, snapshot_id=snapshot_id) is None:
        print_output(
            message=(
                f"Snapshot {snapshot_id} not found on filesystem {filesystem_name}"
            ),
            error=True,
        )

    if force is False:
        if (
            confirm(
                prompt=f"Delete snapshot '{snapshot_id}' from filesystem '{filesystem_name}'?"
            )
            is False
        ):
            print_output(message="Exiting", error=True)

    _result = delete_snapshot(snapshot_id=snapshot_id)
    if not _result.get("success"):
        print_output(message=_result.get("message"), error=True)

    if output == "json":
        print_output(
            message={"deleted": snapshot_id, "filesystem": filesystem_name},
            output="json",
        )
        return

    click.echo(f"Deleted snapshot: {snapshot_id}")