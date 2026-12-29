# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import click
import uuid
import datetime
import ast
from commands.common import (
    print_output,
    is_controller_instance,
    get_cluster_id,
    confirm,
)
from utils.aws.ec2_helper import describe_instances_paginate, describe_instance_types
from utils.datamodels.hpc.shared.job import SocaHpcJob
from utils.datamodels.hpc.scheduler import SocaHpcScheduler
from utils.aws.cloudformation_client import SocaCfnClient
from utils.datamodels.constants import LINUX_BASE_OS_VALUES, SocaLinuxBaseOS
from utils.aws.ec2_helper import describe_images
from utils.aws.odcr_helper import get_reservation_info_soca_capacity_reservation
from utils.datamodels.hpc.shared.job_resources import SocaHpcJobState
from commands.config import get as config_get
from utils.hpc.node_characteristics import (
    EXTERNAL_NODE_RESOURCE,
    is_external_node,
    is_valid_characteristic_value,
    normalize_cpu_arch,
)
from utils.cast import SocaCastEngine
from utils.hpc.scheduler_command_builder import SocaHpcPBSJobCommandBuilder
from utils.subprocess_client import SocaSubprocessClient
from utils.validators import Validators


@click.group()
def nodes():
    """Inspect cluster nodes and manage AlwaysOn capacity."""
    pass


@nodes.command(name="list")
@click.option(
    "--scheduler-identifier",
    help="Find all nodes configured for a specific scheduler identifier. (default to all schedulers configured on your environment)",
)
@click.option(
    "--stack-id",
    help="Find all nodes configured for a static ID",
)
@click.option(
    "--node-lifecycles",
    type=click.Choice(["ondemand", "alwayson"]),
    multiple=True,
    help="Choose to display ondemand and/or alwayson nodes. Show all nodes if not set.",
)
@click.option(
    "--node-types",
    type=click.Choice(
        [
            "controller",
            "login_node",
            "compute_node",
            "target_node",
            "dcv_node",
            "dcv_broker",
            "dcv_gateway",
        ]
    ),
    multiple=True,
    help="Choose to display controller, login_node, compute_node, target_node, dcv_node, dcv_broker and/or dcv_gateway nodes. Show all nodes if not set.",
)
def list_nodes(
    scheduler_identifier,
    stack_id,
    node_lifecycles,
    node_types,
):
    """List running cluster nodes by scheduler, lifecycle or node type."""

    _filters = [
        {"Name": "instance-state-name", "Values": ["pending", "running"]},
        {
            "Name": "tag:edh:ClusterId",
            "Values": [get_cluster_id()],
        },
    ]

    if scheduler_identifier:
        _filters.append(
            {"Name": "tag:edh:SchedulerIdentifier", "Values": [scheduler_identifier]}
        )

    if stack_id:
        _filters.append({"Name": "tag:edh:StackId", "Values": [stack_id]})

    if len(node_lifecycles) == 1:
        if "ondemand" in node_lifecycles:
            _filters.append(
                {"Name": "tag:edh:KeepForever", "Values": ["false", "False", "FALSE"]},
            )
        else:
            _filters.append(
                {
                    "Name": "tag:edh:KeepForever",
                    "Values": ["true", "True", "TRUE"],
                },
            )

    _nodes_type = []

    for _node_type in node_types:
        _nodes_type.append(_node_type)

    if _nodes_type:
        _filters.append(
            {
                "Name": "tag:edh:NodeType",
                "Values": _nodes_type,
            },
        )

    _fetch_instances = describe_instances_paginate(filters=_filters)
    if _fetch_instances.get("success") is False:
        print_output(message=_fetch_instances.get("message"), error=True)
    else:
        print_output(message=_fetch_instances.get("message"), output="json")


@nodes.command()
@click.option(
    "--scheduler-identifier",
    required=True,
    help="Create a new always on for a specific",
)
@click.option(
    "--job-owner",
    required=True,
    help="Job owner for the new always on node(s)",
)
@click.option("--job-queue", required=True, type=str, help="Job Queue")
@click.option(
    "--instance-type", required=True, type=str, help="Instance Type to provision"
)
@click.option(
    "--nodes", type=int, help="Number of nodes to create", required=True, default=1
)
@click.option(
    "--instance-ami", type=str, required=True, help="EC2 Image ID for the node(s)"
)
@click.option(
    "--base-os",
    type=click.Choice(LINUX_BASE_OS_VALUES),
    required=True,
    help="Operating system to use",
)
@click.option(
    "--root-size",
    type=int,
    default=None,
    help="Size of the root partition. Will use the default one configured for your AMI if not set",
)
@click.option(
    "--instance-profile",
    type=str,
    default=None,
    help="IAM Instance Profile for the node(s)",
)
@click.option(
    "--security-groups",
    type=str,
    default=None,
    help="List of Security group ID(s) to assign. Separated by , or +",
)
@click.option(
    "--subnet-ids",
    type=str,
    default=None,
    help="List of Subnet ID(s) to deploy capacity on. Separated by , or +",
)
@click.option(
    "--capacity-reservation-id",
    type=str,
    default=None,
    help="Capacity Reservation ID to use",
)
@click.option(
    "--anonymous-metrics",
    type=bool,
    default=True,
    help="Enable or disable anonymous data tracking",
)
@click.option(
    "--fsx-lustre",
    default=None,
    help="FSx for Lustre association: True for new FSxL or provide fs-id",
)
@click.option(
    "--fsx-lustre-size", type=int, default=None, help="FSx for Lustre size if used"
)
@click.option(
    "--fsx-lustre-deployment-type",
    type=str,
    default=None,
    help="FSx for Lustre deployment type",
)
@click.option(
    "--fsx-lustre-per-unit-throughput",
    type=int,
    default=None,
    help="FSxL throughput per unit",
)
@click.option(
    "--fsx-lustre-storage-type", type=str, default=None, help="FSxL storage type"
)
@click.option(
    "--scratch-iops",
    type=int,
    default=None,
    help="Use io2 for scratch instead of gp3 (IOPS)",
)
@click.option(
    "--scratch-size", type=int, default=None, help="Custom /scratch size in GiB"
)
@click.option("--spot-price", default=None, help="Spot price (float, int, or 'auto')")
@click.option(
    "--spot-allocation-count", type=int, default=None, help="Spot allocation count"
)
@click.option(
    "--spot-allocation-strategy",
    type=click.Choice(["capacity-optimized", "lowest-price", "diversified"]),
    default=None,
    help="Spot allocation strategy",
)
@click.option(
    "--keep-ebs",
    type=bool,
    default=False,
    help="Preserve EBS after capacity deletion",
)
@click.option(
    "--placement-group",
    type=bool,
    default=False,
    help="Enable placement group for the node(s)",
)
@click.option(
    "--efa-support",
    type=bool,
    default=False,
    help="Enable Elastic Fabric Adapter (EFA)",
)
@click.option(
    "--force-ri", type=bool, default=False, help="Require Reserved Instance only"
)
@click.option(
    "--ht-support",
    type=bool,
    default=False,
    help="Enable or disable Hyper-Threading",
)
@click.option(
    "--terminate-when-idle",
    type=int,
    default=0,
    help=(
        "Minutes the node may sit with no jobs on it before it is terminated. "
        "0 keeps it until its stack is deleted"
    ),
)
@click.option(
    "--node-label",
    multiple=True,
    default=(),
    help=(
        "Label this capacity registers as resources_available.node_label, for a "
        "job to request with -l select=1:node_label=<value>. Repeatable. "
        "Matching is case-sensitive exact"
    ),
)
@click.pass_context
def create_alwayson(
    ctx,
    scheduler_identifier,
    job_owner,
    job_queue,
    instance_type,
    nodes,
    instance_ami,
    base_os,
    root_size,
    instance_profile,
    security_groups,
    subnet_ids,
    capacity_reservation_id,
    anonymous_metrics,
    fsx_lustre,
    fsx_lustre_size,
    fsx_lustre_deployment_type,
    fsx_lustre_per_unit_throughput,
    fsx_lustre_storage_type,
    scratch_iops,
    scratch_size,
    spot_price,
    spot_allocation_count,
    spot_allocation_strategy,
    keep_ebs,
    placement_group,
    efa_support,
    force_ri,
    ht_support,
    terminate_when_idle,
    node_label,
):
    """
    Provision AlwaysOn capacity.

    Runs until its stack is deleted, or until it has been idle for
    --terminate-when-idle minutes. Idle termination only applies to AlwaysOn
    capacity: capacity provisioned for a single job is removed when that job
    leaves the queue, so it has nothing to be idle for.
    """
    if terminate_when_idle < 0:
        print_output(
            message="--terminate-when-idle must be 0 or a positive number of minutes",
            error=True,
        )

    # Rejected here rather than at registration: a label qmgr cannot carry would
    # otherwise be dropped on a node already provisioned and billing
    _invalid_labels = [
        _label
        for _label in node_label
        if is_valid_characteristic_value(value=_label).get("success") is False
    ]
    if _invalid_labels:
        print_output(
            message=(
                f"Invalid --node-label value(s) {_invalid_labels}: use letters, "
                f"digits, underscore, dot and hyphen only"
            ),
            error=True,
        )

    # An idle node is reclaimed by terminating its instance, which only sticks
    # on an EC2 Fleet of Type="instant". Spot capacity is built Type="maintain"
    # and would relaunch the instance, so the reaper would churn capacity every
    # few minutes without ever reducing the bill. Refused here rather than
    # silently ignored, so the operator does not believe idle reclaim is armed.
    # Lifting this needs a fleet capacity-reduction path (see the idle reclaim
    # strategy ticket).
    if terminate_when_idle > 0 and spot_price:
        print_output(
            message=(
                "--terminate-when-idle cannot be combined with --spot-price: spot "
                "capacity is provisioned as a maintain fleet, which would replace "
                "each instance the idle reaper terminates. Drop --spot-price, or "
                "drop --terminate-when-idle and delete the stack when you are done"
            ),
            error=True,
        )

    if not is_controller_instance():
        print_output(
            "This command can only be executed from the SOCA controller host",
            error=True,
        )

    if len(instance_type.split("+")) > 1:
        print_output(
            message="You must only specify a single instance type when using create-always-on",
            error=True,
        )

    # getting Scheduler informations
    _prior_echo = ctx.meta.get("echo", True)
    ctx.meta["echo"] = False  # do not print response and return as result instead
    _get_scheduler_info = ctx.invoke(
        config_get, key=f"/configuration/HPC/schedulers/{scheduler_identifier}"
    )
    ctx.meta["echo"] = _prior_echo
    try:
        _scheduler_info = SocaHpcScheduler(**ast.literal_eval(_get_scheduler_info))
    except Exception as err:
        print_output(
            message=f"Unable to get scheduler information for {scheduler_identifier} due to {err}. Verify scheduler identifier name.",
            error=True,
        )

    if not isinstance(_scheduler_info, SocaHpcScheduler):
        print_output(
            message=f"{scheduler_identifier} does not seems to be a valid SocaHpcScheduler. Found {_get_scheduler_info}.",
            error=True,
        )

    _alwayson_uuid = f"alwayson-{uuid.uuid4()}"
    _cluster_id = get_cluster_id()

    # Note: we validate the required parameters for SocaHpcJob.
    # We do not need to use SocaHpcSlurmJob / SocaHpcLSFJob / SocaHpcPBSJob as we just want to validate the overall configuration in order to provision the capacity
    _job = SocaHpcJob.model_construct()
    _job.job_id = _alwayson_uuid
    _job.job_name = _alwayson_uuid
    _job.job_owner = job_owner
    _job.job_queue = job_queue
    _job.instance_types = [instance_type]
    _job.job_queue_time = int(datetime.datetime.now().timestamp())
    _job.job_compute_node = "tbd"
    _job.nodes = nodes
    _job.base_os = SocaLinuxBaseOS(base_os)
    _job.job_state = SocaHpcJobState.QUEUED  # alwayson always QUEUED; enum avoids serialization warning
    _job.job_scheduler_info = _scheduler_info
    _job.job_scheduler_state = "alwayson"
    _job.instance_ami = instance_ami
    _job.instance_profile = instance_profile
    _job.security_groups = (
        [
            s
            for part in security_groups.split(",")
            for s in part.split("+")
            if s  # ignore empty strings
        ]
        if security_groups is not None
        else None
    )
    _job.subnet_ids = (
        [
            s
            for part in subnet_ids.split(",")
            for s in part.split("+")
            if s  # ignore empty strings
        ]
        if subnet_ids is not None
        else None
    )
    _job.capacity_reservation_id = (
        get_reservation_info_soca_capacity_reservation(
            capacity_reservation_id=capacity_reservation_id
        )
        if capacity_reservation_id is not None
        else None
    )
    # Same reason as the --spot-price refusal above, for the other orchestration
    # method that backfills: a capacity-block reservation forces an ASG built
    # MinSize = MaxSize = DesiredCapacity, which replaces any instance the idle
    # reaper terminates. Checked here rather than beside the other guard because
    # the reservation type is only known once it has been described.
    if (
        terminate_when_idle > 0
        and _job.capacity_reservation_id is not None
        and getattr(_job.capacity_reservation_id, "reservation_type", None)
        == "capacity-block"
    ):
        print_output(
            message=(
                "--terminate-when-idle cannot be combined with a capacity-block "
                "reservation: capacity blocks are provisioned through an Auto "
                "Scaling group, which would replace each instance the idle reaper "
                "terminates. Delete the stack when you are done with the block "
                "instead"
            ),
            error=True,
        )

    _job.anonymous_metrics = anonymous_metrics
    _job.fsx_lustre = fsx_lustre
    _job.fsx_lustre_size = fsx_lustre_size
    _job.fsx_lustre_deployment_type = fsx_lustre_deployment_type
    _job.fsx_lustre_per_unit_throughput = fsx_lustre_per_unit_throughput
    _job.fsx_lustre_storage_type = fsx_lustre_storage_type
    _job.scratch_iops = scratch_iops
    _job.scratch_size = scratch_size
    _job.spot_price = spot_price
    _job.spot_allocation_count = spot_allocation_count
    _job.spot_allocation_strategy = spot_allocation_strategy
    _job.keep_ebs = keep_ebs
    _job.placement_group = placement_group
    _job.efa_support = efa_support
    _job.force_ri = force_ri
    _job.ht_support = ht_support

    _get_image = describe_images(image_ids=[instance_ami])
    if _get_image.get("success") is True:
        _image_details = _get_image.get("message")
        _ami_root_size = _image_details["Images"][0].get("BlockDeviceMappings")[0][
            "Ebs"
        ]["VolumeSize"]
    else:
        print_output(
            message=f"Unable to get image details for {instance_ami} due to {_get_image.get('message')}",
            error=True,
        )
    _job.cpus = None
    _get_instance_type = describe_instance_types(instance_types=[instance_type])
    if _get_instance_type.get("success") is True:
        _describe_instance_types = _get_instance_type.get("message")
        for instance_info in _describe_instance_types.get("InstanceTypes"):
            if _job.ht_support is True:
                _job.cpus = instance_info["VCpuInfo"]["DefaultVCpus"]
            else:
                _job.cpus = instance_info["VCpuInfo"]["DefaultCores"]
    else:
        print_output(
            message=f"Unable to get instance type details for {instance_type} due to {_get_instance_type.get('message')}",
            error=True,
        )

    if _job.cpus is None:
        print_output(
            message=f"Unable to calculate cpus for {instance_type}",
            error=True,
        )

    if root_size:
        if root_size < _ami_root_size:
            print_output(
                message=f"Root size ({root_size} GiB) must be greater than {_ami_root_size} GiB",
                error=True,
            )
        else:
            _job.root_size = root_size
    else:
        # root_size not specified, default to the one configured for the AMI
        _job.root_size = _ami_root_size

    # Validating AlwaysOn configuration
    try:
        _job._normalize()
    except Exception as err:
        print_output(
            message=f"Unable to validate job configuration. Received error {err}",
            error=True,
        )

    # Provision Nodes
    _launch_capacity = _job.provision_capacity(
        cluster_id=_cluster_id,
        stack_name=f"{_cluster_id}-{_alwayson_uuid}-{_scheduler_info.identifier}",
        keep_forever=True,
        terminate_when_idle=terminate_when_idle,
        node_labels=list(node_label),
    )

    if _launch_capacity.get("success") is False:
        print_output(
            message=f"Unable to provision capacity due to {_launch_capacity.get('message')}",
            error=True,
        )
    elif terminate_when_idle > 0:
        print_output(
            message=(
                f"Capacity tagged {_alwayson_uuid} has been created. It will be terminated "
                f"automatically after {terminate_when_idle} minute(s) with no jobs running on it, "
                f"or when you delete the associated Cloudformation stack."
            )
        )
    else:
        print_output(
            message=f"Capacity tagged {_alwayson_uuid} has been created. This capacity will run 24/7 until you delete the associated Cloudformation stack."
        )


@nodes.command()
@click.option(
    "--alwayson-identifier",
    default=None,
    help="Filter by AlwaysOn identifier. Show all AlwaysOn capacity if not set.",
    type=str,
)
def list_alwayson(alwayson_identifier):
    """List running AlwaysOn capacity. Show all AlwaysOn capacity if no identifier is set."""
    filters = [
        {"Name": "instance-state-name", "Values": ["pending", "running"]},
        {"Name": "tag:edh:ClusterId", "Values": [get_cluster_id()]},
        {"Name": "tag:edh:KeepForever", "Values": ["True", "true", "TRUE"]},
    ]

    if alwayson_identifier:
        filters.append({"Name": "tag:edh:JobName", "Values": [alwayson_identifier]})

    result = describe_instances_paginate(filters=filters)
    if result.get("success") is False:
        print_output(message=result.get("message"), error=True)

    # One field per value: the output is json, so a caller reads a key instead of
    # a regex over prose.
    grouped_instances = {}
    for instance in result.get("message", []):
        _tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}

        # edh:StackId is the stack tag, and the value `nodes list --stack-id`
        # filters on. The Name tag reads the same here only because the
        # stack-level tag overrides the launch template's own spelling.
        _stack_identifier = _tags.get("edh:StackId")
        if not _stack_identifier:
            continue

        # edh:JobName is what --alwayson-identifier filters on. edh:JobId holds
        # the capacity_key, which spells an array job differently.
        grouped_instances.setdefault(_stack_identifier, []).append(
            {
                "instance_id": instance.get("InstanceId"),
                "private_dns_name": instance.get("PrivateDnsName") or None,
                "alwayson_identifier": _tags.get("edh:JobName"),
            }
        )

    print_output(message=grouped_instances, output="json")


@nodes.command()
@click.option(
    "--alwayson-stack-identifier",
    required=True,
    help="Delete all nodes associated to a specific Cloudformation Stack Identifier",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    type=bool,
    help="Force delete, ignore confirmation message",
)
def delete_alwayson(alwayson_stack_identifier, force):
    """Delete an AlwaysOn capacity stack."""

    if force is False:
        if (
            confirm(
                prompt=f"Do you want to delete AlwaysOn capacity {alwayson_stack_identifier} (add --force to skip this confirmation) ?"
            )
            is False
        ):
            print_output(message="Exiting", error=True)

    _cluster_id = get_cluster_id()
    if alwayson_stack_identifier.startswith(_cluster_id) is False:
        alwayson_stack_identifier = f"{_cluster_id}-{alwayson_stack_identifier}"

    _delete_stack = SocaCfnClient(stack_name=alwayson_stack_identifier).delete_stack(
        ignore_missing_stack=True
    )
    if _delete_stack.get("success") is True:
        print_output(
            message=f"{alwayson_stack_identifier} cloudformation stack will be deleted if it exist. Capacity will be removed shortly"
        )
    else:
        print_output(message=_delete_stack.get("message"), error=True)


def _pbs_command_builder(ctx, scheduler_identifier: str):
    from commands.schedulers import get as scheduler_get

    _existing_config = ctx.invoke(
        scheduler_get,
        scheduler_identifier=f"{scheduler_identifier}",
        output="json",
        return_output=True,
    )
    if not Validators.is_dict(value=_existing_config):
        print_output(
            message=f"Unable to read scheduler {scheduler_identifier}", error=True
        )
    try:
        _scheduler_info = SocaHpcScheduler(**_existing_config)
    except Exception as err:
        print_output(
            message=f"Unable to read scheduler {scheduler_identifier} due to {err}",
            error=True,
        )
    if _scheduler_info.provider not in ("openpbs", "pbspro"):
        print_output(
            message=f"External nodes are a PBS feature, {scheduler_identifier} is {_scheduler_info.provider}",
            error=True,
        )
    return SocaHpcPBSJobCommandBuilder(scheduler_info=_scheduler_info)


def _qmgr(builder, command: str):
    _result = SocaSubprocessClient(
        run_command=builder.qmgr(args=f"-c '{command}'")
    ).run()
    if _result.get("success") is False:
        print_output(message=f"qmgr failed: {_result.get('message')}", error=True)
    return _result.get("message")


def _require_valid(name: str, value: str) -> None:
    if is_valid_characteristic_value(value=value).get("success") is not True:
        print_output(
            message=f"{name} {value!r} is invalid: use letters, digits, underscore, dot and hyphen only",
            error=True,
        )


@nodes.command(name="create-external")
@click.option("--scheduler-identifier", required=True, help="Scheduler to register the node with")
@click.option("--name", "node_name", required=True, help="Scheduler node name")
@click.option("--mom", default=None, help="Host running pbs_mom. Defaults to --name")
@click.option("--cpu-arch", default=None, help="Architecture the node advertises, for example riscv64")
@click.option(
    "--node-label",
    multiple=True,
    default=(),
    help=(
        "Label the node registers as resources_available.node_label, for a "
        "job to request with -l select=1:node_label=<value>. Repeatable. "
        "Matching is case-sensitive exact"
    ),
)
@click.option(
    "--queue",
    default="alwayson",
    show_default=True,
    help="Queue the node serves. It accepts jobs from this queue only",
)
@click.pass_context
def create_external(ctx, scheduler_identifier, node_name, mom, cpu_arch, node_label, queue):
    """Register a node EDH does not provision or manage."""
    if not is_controller_instance():
        print_output(
            "This command can only be executed from the SOCA controller host",
            error=True,
        )

    _mom = mom or node_name
    _require_valid(name="--name", value=node_name)
    _require_valid(name="--mom", value=_mom)
    _arch = None
    if cpu_arch:
        _arch = normalize_cpu_arch(value=cpu_arch).get("message")
        for _element in _arch.split(","):
            _require_valid(name="--cpu-arch", value=_element)
    for _label in node_label:
        _require_valid(name="--node-label", value=_label)
    _require_valid(name="--queue", value=queue)

    _builder = _pbs_command_builder(ctx=ctx, scheduler_identifier=scheduler_identifier)
    _declared = _qmgr(builder=_builder, command="list resource")
    if f"Resource {EXTERNAL_NODE_RESOURCE}" not in (_declared or {}).get("stdout", ""):
        print_output(
            message=f"{EXTERNAL_NODE_RESOURCE} is not declared on {scheduler_identifier}. "
            f"Run edhctl schedulers resources -n {scheduler_identifier} --apply first",
            error=True,
        )

    _attributes = [
        f"Mom={_mom}",
        f"queue={queue}",
        f"resources_available.{EXTERNAL_NODE_RESOURCE}=True",
    ]
    if _arch:
        _attributes.append(f'resources_available.cpu_arch="{_arch}"')
    if node_label:
        _attributes.append(f'resources_available.node_label="{",".join(node_label)}"')
    _qmgr(
        builder=_builder,
        command=f"create node {node_name} {','.join(_attributes)}",
    )
    print_output(
        message=f"Registered external node {node_name} (Mom {_mom}, queue {queue}"
        + (f", cpu_arch {_arch}" if _arch else "")
        + (f", node_label {','.join(node_label)}" if node_label else "")
        + ")"
    )


@nodes.command(name="delete-external")
@click.option("--scheduler-identifier", required=True, help="Scheduler the node is registered with")
@click.option("--name", "node_name", required=True, help="Scheduler node name")
@click.option("--force", is_flag=True, help="Skip confirmation")
@click.pass_context
def delete_external(ctx, scheduler_identifier, node_name, force):
    """Remove a node registered with create-external."""
    if not is_controller_instance():
        print_output(
            "This command can only be executed from the SOCA controller host",
            error=True,
        )

    _require_valid(name="--name", value=node_name)
    _builder = _pbs_command_builder(ctx=ctx, scheduler_identifier=scheduler_identifier)
    _read = SocaSubprocessClient(
        run_command=_builder.pbsnodes(args="-a -F json")
    ).run(non_fatal_rcs=[0, 1])
    if _read.get("success") is False or _read.get("message").get("returncode") != 0:
        print_output(message=f"Node {node_name} is not registered", error=True)
    _parsed = SocaCastEngine(data=_read.get("message").get("stdout")).as_json()
    if _parsed.get("success") is not True:
        print_output(message=f"Unable to read node {node_name}", error=True)
    _node = (_parsed.get("message").get("nodes") or {}).get(node_name)
    if not Validators.is_dict(value=_node):
        print_output(message=f"Node {node_name} is not registered", error=True)
    if not is_external_node(
        resources_available=_node.get("resources_available", {})
    ).get("message"):
        print_output(
            message=f"{node_name} is not an external node; EDH manages it",
            error=True,
        )

    if not force and not confirm(prompt=f"Delete external node {node_name}?"):
        print_output(message="Exiting", error=True)

    _qmgr(builder=_builder, command=f"delete node {node_name}")
    print_output(message=f"Deleted external node {node_name}")
