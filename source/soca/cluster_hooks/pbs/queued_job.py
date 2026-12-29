# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
This hook reject the job if at least one check is failing:

create hook validate_job_submit event="queuejob,modifyjob,movejob"
import hook validate_job_submit application/x-python default /opt/edh/<EDH_CLUSTER_ID>/cluster_hooks/pbs/queued_job.py

Note: If you make any change to this file, you MUST re-execute the import command.
"""
import sys
import sysconfig
import pbs
import traceback
import os

_SYSTEM_REQUESTORS = ("Scheduler", "PBS_Server", "pbs_mom")

e = pbs.event()
_is_modify = e.type == pbs.MODIFYJOB
_is_move = e.type == pbs.MOVEJOB

# The orchestrator rewrites jobs as root through qalter.
if (_is_modify or _is_move) and str(e.requestor) in _SYSTEM_REQUESTORS + ("root",):
    e.accept()
if _is_modify and not str(e.job.Resource_List) and e.job.project is None:
    e.accept()


def pbs_logmsg(message: str, level=pbs.LOG_DEBUG, exit: bool = False):
    if not message:
        sys.exit("Missing message")
    pbs.logmsg(level, message)
    if exit is True:
        sys.exit(1)


# SOCA Python Env (utils etc) rely on env variables under /etc/environment
# We can't source it via pbs hook, so we need to parse and export it manually for the current session

pbs_logmsg(
    message="SOCA QueuedJob Hook Validator: Loading /etc/environment to source all required variables"
)

required_env_variables = ["EDH_CLUSTER_ID", "AWS_DEFAULT_REGION", "SOCA_DEBUG"]
try:
    with open("/etc/environment") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.replace("export", "").replace("EXPORT", "").strip()
            value = value.strip().strip('"').strip("'")
            if key in required_env_variables:
                pbs_logmsg(message=f"Setting up env variable: {key} -> {value}")
                os.environ[key] = value
except FileNotFoundError:
    pbs_logmsg(
        message=f"SOCA QueuedJob Hook Validator: Unable to load /etc/environment, exiting ...",
        exit=True,
    )
except Exception as err:
    pbs_logmsg(
        message=f"SOCA QueuedJob Hook Validator: Unable to load /etc/environment due to {err}, exiting ...",
        exit=True,
    )


pbs_logmsg(message=f"SOCA QueuedJob Hook Validator: Starting Hook")

# Automatically add SOCA_PYTHON/site-packages to sys.path to allow OpenPBS Hooks to load any custom library installed via SOCA_PYTHON (boto3 ...)
site_packages = sysconfig.get_paths().get("purelib", None)
if not site_packages:
    pbs_logmsg(
        message=f"SOCA QueuedJob Hook Validator:  Unable to find site-package for your python env",
        exit=True,
    )

if site_packages not in sys.path:
    sys.path.append(site_packages)

# Add SOCA environment to load SocaHpcHooksValidator
SOCA_CLUSTER_ID = os.environ.get("EDH_CLUSTER_ID", None)
if SOCA_CLUSTER_ID is None:
    pbs_logmsg(
        message=f"SOCA QueuedJob Hook Validator:  Unable to find EDH_CLUSTER_ID env variable",
        exit=True,
    )

if f"/opt/edh/{SOCA_CLUSTER_ID}/cluster_manager" not in sys.path:
    sys.path.append(f"/opt/edh/{SOCA_CLUSTER_ID}/cluster_manager")

#  Import SOCA Utils. Must be done after loading the environment
from utils.hpc.scheduler_hooks import SocaHpcHooksValidator
from utils.config import SocaConfig
from utils.cast import SocaCastEngine
from utils.validators import Validators

_fetch_hook_list = SocaConfig(key="/configuration/HPC/hooks/").get_value()
if _fetch_hook_list.get("success") is False:
    pbs_logmsg(
        message=f"SOCA QueuedJob Hook Validator:  Unable to retrieve /configuration/HPC/hooks from SSM Parameter Store",
        exit=True,
    )

else:
    # raw_hook_list has full key name such as /configuration/HPC/hooks/check_budget
    # hook_list is a dict with key name such as check_budget
    raw_hook_list = _fetch_hook_list.get("message")
    hook_list = {
        key.removeprefix("/configuration/HPC/hooks/"): value
        for key, value in raw_hook_list.items()
    }

pbs_logmsg(message=f"Found Hook list on /configuration/HPC/hooks -> {hook_list}")

# modifyjob: e.job carries only the requested changes, e.job_o the current job.
# movejob: e.job is the whole job, with queue set to the destination.
j = e.job_o if _is_modify else e.job
_changes = e.job if _is_modify else None


def _read(job, name: str):
    try:
        return job.Resource_List[name]
    except Exception:
        return None


def _cast_str(value, what: str) -> str:
    # Through the cast engine rather than a bare str(), as the select resource below
    # already is. An unreadable value rejects the job: every caller of this feeds a
    # guard, so returning a blank would report the job clean without having checked it.
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    if _cast.get("success") is not True:
        pbs_logmsg(
            message=f"SOCA QueuedJob Hook Validator: unable to read {what}, rejecting the job",
        )
        e.reject(
            f"Your job cannot be validated because its {what} could not be read. "
            f"Contact your cluster administrator."
        )
    return _cast.get("message")


def _resource_names(job) -> list:
    # Resource_List.keys() is empty on job_o and on movejob; its text form is not.
    _names = []
    for _pair in _cast_str(value=job.Resource_List, what="resource list").split(","):
        _name = _pair.split("=", 1)[0].strip()
        if _name and _name not in _names and _read(job=job, name=_name) is not None:
            _names.append(_name)
    return _names


def _resource(name: str):
    if _changes is not None and _read(job=_changes, name=name) is not None:
        return _read(job=_changes, name=name)
    return _read(job=j, name=name)


if _is_modify or _is_move:
    job_owner = _cast_str(value=j.Job_Owner, what="job owner").split("@", 1)[0]
else:
    job_owner = str(e.requestor)
job_queue = "normal" if str(j.queue) == "" else str(j.queue)
_project = _changes.project if _changes is not None and _changes.project is not None else j.project
_project_text = None if _project is None else _cast_str(value=_project, what="project")
job_project = (
    None if _project_text is None or _project_text == "_pbs_project_default" else _project_text
)
if _is_modify:
    requested_resources = _resource_names(job=_changes)
elif _is_move:
    requested_resources = _resource_names(job=j)
else:
    requested_resources = j.Resource_List.keys()

# Skip hook for system accounts
if job_owner in _SYSTEM_REQUESTORS:
    e.accept()

# --- Reserved internal resources (unconditional, code-enforced) ---
# stack_id, compute_node and retry_attempt are internal orchestrator bookkeeping,
# written by the dispatcher as root via qalter, never by a user at submission.
# retry_attempt is the provisioning retry counter: a user-supplied value defeats
# the max-retry cap, so the job is re-provisioned without limit. A user who
# sets stack_id on a submitted job can make the root dispatcher delete an
# arbitrary CloudFormation stack: the value is read back as "this job's capacity
# stack" and deleted. This guard is enforced here in code and unconditionally --
# NOT behind the admin-tunable check_restricted_parameters hook -- because the
# impact (arbitrary stack deletion as the controller role) is destructive and
# must not be defeatable by disabling a hook or editing a per-queue restricted
# list. The dispatcher's own qalter writes run as root and are accepted above.
_reserved_internal_resources = {"stack_id", "compute_node", "retry_attempt"}
_illegal_internal_resources = (
    []
    if _is_move
    else sorted(_reserved_internal_resources.intersection(set(requested_resources)))
)
if _illegal_internal_resources:
    e.reject(
        f"Resource(s) {_illegal_internal_resources} are reserved for internal "
        f"cluster use and cannot be set on a job"
    )

# note: Resource_Lists are pbs_resource, no dict. so don't use get()
job_instance_type = _resource(name="instance_types")  # newer and recommended
if job_instance_type is None:
    job_instance_type = _resource(name="instance_type")  # legacy

job_efa_support = _resource(name="efa_support")
job_security_groups = _resource(name="security_groups")
job_instance_profile = _resource(name="instance_profile")
# compute_node and pool travel inside select, not as job-level resources, so
# the guard below reads the select string rather than the resource list.
job_select = None
_job_select_resource = _resource(name="select")
if _job_select_resource is not None:
    # Resource_List["select"] is a PBS object, not a string, so its text form
    # has to be taken. Through the cast engine rather than a bare str(), and a
    # select that has no text form rejects the job: the guard below reads
    # compute_node out of this string, and handing it something unreadable
    # would report the job clean without having checked anything.
    _select_as_text = SocaCastEngine(data=_job_select_resource).cast_as(
        expected_type=str
    )
    if _select_as_text.get("success") is not True:
        pbs_logmsg(
            message=f"SOCA QueuedJob Hook Validator: unable to read the select "
            f"resource for {job_owner}, rejecting the job",
        )
        e.reject(
            "Your job cannot be validated because its select resource could "
            "not be read. Contact your cluster administrator."
        )
    job_select = _select_as_text.get("message")

pbs_logmsg(
    message=f"SOCA QueuedJob Hook Validator: {job_owner} : {job_queue} with {hook_list}",
)

try:
    _hook = SocaHpcHooksValidator(
        job_owner=job_owner, job_queue=job_queue, job_project=job_project
    )

    # -- Validate Queue ACLs ---
    if hook_list.get("check_queue_acls", False):
        _validate_queue_acls = _hook.validate_queue_acls()
        if _validate_queue_acls.get("success") is False:
            e.reject(_validate_queue_acls.get("message"))

    # --- Validate Restricted Parameters ---
    if hook_list.get("check_restricted_parameters", False):
        _validate_restricted_parameters = _hook.validate_restricted_parameters(
            job_parameters=requested_resources
        )
        if _validate_restricted_parameters.get("success") is False:
            e.reject(_validate_restricted_parameters.get("message"))

    # --- Validate the job is not naming the capacity it runs on ---
    # Defaults to ON, unlike the checks above. The others refine what a job may
    # ask for; this one decides whose capacity it runs on, and a key absent
    # from /configuration/HPC/hooks must not silently leave that open.
    if hook_list.get("check_capacity_placement", True):
        _validate_capacity_placement = _hook.validate_capacity_placement(
            job_select=job_select
        )
        if _validate_capacity_placement.get("success") is False:
            e.reject(_validate_capacity_placement.get("message"))

    # --- Validate requested node characteristics ---
    # Defaults to ON: matching is exact, so a typo queues the job against zero
    # nodes instead of failing, and the reject is the only signal the submitter
    # gets.
    if hook_list.get("check_node_characteristics", True):
        _validate_node_characteristics = _hook.validate_node_characteristics(
            job_select=job_select
        )
        if _validate_node_characteristics.get("success") is False:
            e.reject(_validate_node_characteristics.get("message"))
        _normalized = _validate_node_characteristics.get("message")
        if (
            not _is_move
            and Validators.is_dict(value=_normalized)
            and _normalized.get("select")
            and _normalized.get("select") != job_select
        ):
            e.job.Resource_List["select"] = pbs.select(_normalized.get("select"))

    # --- Validate Budget associated to given projects ---
    if hook_list.get("check_budget", False):
        _validate_budget = _hook.validate_project_budget()
        if _validate_budget.get("success") is False:
            e.reject(_validate_budget.get("message"))

    # --- Validate Instance Type ---
    # Runs whether or not the job named an instance type: the check resolves the
    # queue default, so a job that names none is validated against the types it
    # will actually run on rather than being skipped.
    if hook_list.get("check_instance_types", False) is True:
        _validate_instance_types = _hook.validate_instance_types(
            instance_types=job_instance_type,
            efa_support=job_efa_support,
        )
        if _validate_instance_types.get("success") is False:
            e.reject(_validate_instance_types.get("message"))

    # --- Validate Custom Security Groups ---
    if (
        hook_list.get("check_custom_security_groups", False) is True
        and job_security_groups is not None
    ):
        _validate_custom_sgs_roles = _hook.validate_security_groups(
            security_groups=job_security_groups.split("+")
        )
        if _validate_custom_sgs_roles.get("success") is False:
            e.reject(_validate_custom_sgs_roles.get("message"))

    # -- Validate Custom IAM roles ----
    if (
        hook_list.get("check_custom_iam_instance_profile", False) is True
        and job_instance_profile is not None
    ):
        _validate_custom_iam_roles = _hook.validate_iam_instance_profile(
            instance_profile_name=job_instance_profile
        )
        if _validate_custom_iam_roles.get("success") is False:
            e.reject(_validate_custom_iam_roles.get("message"))

    # All validations passed
    e.accept()

except ValueError as err:
    tb = sys.exc_info()[2]
    line_no = tb.tb_lineno
    pbs_logmsg(message=f"SocaHpcHooksValidator ValueError {traceback.format_exc()}")
    # reject is what is being shown to the users
    e.reject(f"SocaHpcHooksValidator returned ValueError at line {line_no}: {err}")

except Exception as err:
    tb = sys.exc_info()[2]
    line_no = tb.tb_lineno
    pbs_logmsg(
        message=f"SocaHpcHooksValidator General Exception {traceback.format_exc()}",
    )
    # reject is what is being shown to the users
    e.reject(
        f"SocaHpcHooksValidator returned General Exception at line {line_no}: {err}"
    )
