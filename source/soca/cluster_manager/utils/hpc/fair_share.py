# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
User fair share for queues configured with queue_mode: "fairshare".

Every dispatcher cycle, each user with jobs in the queue gets a score:

    score = start_score
          - running_job_malus                       per job holding capacity
          - capacity_malus(job)                     per job holding capacity (optional)
          + queued_job_bonus                        per job waiting for capacity
          + min(hours queued * queued_time_bonus_per_hour, queued_time_bonus_max)
                                                    per job waiting for capacity
          + priority_project_bonus                  per job waiting for capacity whose
                                                    project is in priority_projects

A job "holds capacity" when its capacity is being provisioned, is provisioned, or it is
running: the same states the dispatcher counts against max_running_jobs.

Pending jobs are then ordered one at a time: the user with the highest score gets their
oldest pending job dispatched next, and their score is updated as if that job had started
(its queued bonus is removed, the running malus and capacity malus are applied), so one
user cannot take every slot because they had the best score at the start of the cycle.
Within one user, jobs of a priority project go first, so the bump is spent on those jobs.
Ties go to the user whose oldest pending job has waited longest, then to the job that comes
first in scheduler order, so the order is deterministic. Within one user (after priority projects), jobs keep FIFO order.

capacity_malus(job) = nodes * (per_node + per_vcpu * vcpus) * instance_type_multiplier
  - vcpus: vCPUs of the job's instance type (the smallest one when several are allowed),
  - instance_type_multiplier: from instance_type_multipliers, a mapping of fnmatch
    patterns ("p5.*", "g6*") to a factor; the most specific (longest) matching pattern
    wins, 1 when nothing matches.

Nothing here talks to AWS or a scheduler: callers pass the jobs, the current time and an
{instance_type: vcpus} map, so the ordering is fully testable and never fails dispatching.

Example of queue_mapping (to be defined whenever a queue is configured with queue_mode: "fairshare"):

# fairshare: every user starts at start_score. Each job holding capacity (provisioning or running)
    # subtracts running_job_malus (+ the optional capacity_malus), each queued job adds queued_job_bonus
    # plus queued_time_bonus_per_hour for every hour it has waited (capped at queued_time_bonus_max).
    # The highest score is dispatched first. All keys are optional, values shown are the defaults.
    # fair_share:                       # optional, only used when queue_mode is "fairshare". The highest score is dispatched first
    #   start_score: 1000               # score every user starts from at each dispatcher cycle
    #   running_job_malus: 60           # subtracted for each job holding capacity (provisioning, provisioned or running)
    #   queued_job_bonus: 1             # added for each job waiting for capacity
    #   queued_time_bonus_per_hour: 1   # added for each hour a job has been waiting, per waiting job
    #   queued_time_bonus_max: 168      # cap on the waiting-time bonus of one job (168 = one week at 1 per hour)
    #   priority_projects: []           # project names (exact match) whose waiting jobs get priority_project_bonus and go first for their user, e.g. ["tapeout", "urgent"]
    #   priority_project_bonus: 500     # added for each waiting job of a priority project; removed once that job is dispatched
    #   capacity_malus:                 # optional extra malus per job holding capacity: nodes * (per_node + per_vcpu * vCPUs) * multiplier
    #     enabled: false                # true to hold back users holding many or large instances
    #     per_node: 0                   # malus per node held, whatever its size
    #     per_vcpu: 0.5                 # malus per vCPU held (vCPUs of the smallest instance type the job allows)
    #     instance_type_multipliers: {} # factor per instance type pattern, most specific pattern wins, 1 when none matches, e.g. {"p5.*": 4, "g6*": 2}
    
"""

import fnmatch
import heapq
import logging
from typing import Iterable, List, Optional, Tuple

from utils.datamodels.hpc.fair_share import SocaHpcFairShare
from utils.datamodels.hpc.shared.job_resources import (
    SocaHpcJobProvisioningState,
    SocaHpcJobState,
)
from utils.response import SocaResponse
from utils.error import SocaError
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Provisioning states that hold (or are about to hold) capacity. Must match the states the
# dispatcher counts for max_running_jobs / max_provisioned_instances.
CAPACITY_HOLDING_STATES = frozenset(
    {
        SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_IN_PROGRESS,
        SocaHpcJobProvisioningState.COMPUTE_PROVISIONING_COMPLETE,
        SocaHpcJobProvisioningState.RUNNING,
    }
)


def _safe_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def holds_capacity(job) -> bool:
    return getattr(job, "job_provisioning_state", None) in CAPACITY_HOLDING_STATES


def is_pending(job) -> bool:
    """Queued and waiting for capacity: the only jobs whose order fair share decides."""
    return (
        getattr(job, "job_state", None) == SocaHpcJobState.QUEUED
        and getattr(job, "job_provisioning_state", None) == SocaHpcJobProvisioningState.PENDING
    )


def _owner(job) -> str:
    return str(getattr(job, "job_owner", None) or "")


def is_priority_project(job, settings: SocaHpcFairShare) -> bool:
    _project = getattr(job, "job_project", None)
    return bool(_project) and str(_project).strip() in settings.priority_projects


def _instance_multiplier(instance_type: str, settings: SocaHpcFairShare) -> float:
    _matches = [
        (len(_pattern), _pattern)
        for _pattern in settings.capacity_malus.instance_type_multipliers
        if fnmatch.fnmatchcase(instance_type, _pattern)
    ]
    if not _matches:
        return 1.0
    # Most specific pattern wins; the pattern itself breaks ties so the result is stable.
    return settings.capacity_malus.instance_type_multipliers[max(_matches)[1]]


def capacity_malus(job, settings: SocaHpcFairShare, vcpus_by_instance_type: dict) -> float:
    """Malus for the capacity a job holds (or would hold). 0 when the option is disabled."""
    if not settings.capacity_malus.enabled:
        return 0.0
    _nodes = max(_safe_int(value=getattr(job, "nodes", None), default=1), 1)
    _types = [t for t in (getattr(job, "instance_types", None) or []) if t]

    # Smallest known instance type: the same basis node_vcpus uses for capacity sizing.
    _known = sorted(
        (vcpus_by_instance_type[t], t) for t in _types if vcpus_by_instance_type.get(t)
    )
    if _known:
        _vcpus, _instance_type = _known[0]
    else:
        _vcpus = _safe_int(value=getattr(job, "node_vcpus", None), default=0)
        _instance_type = _types[0] if _types else ""
        logger.debug(
            "Fair share: no vCPU count for %s (job %s), using node_vcpus=%s",
            _types,
            getattr(job, "job_id", None),
            _vcpus or "unknown (per_node only)",
        )

    _multiplier = _instance_multiplier(instance_type=_instance_type, settings=settings) if _instance_type else 1.0
    return _nodes * (
        settings.capacity_malus.per_node + settings.capacity_malus.per_vcpu * _vcpus
    ) * _multiplier


def queued_bonus(job, settings: SocaHpcFairShare, now: int) -> float:
    """
    Bonus for one pending job: flat bonus + capped bonus growing with time in queue
    + priority_project_bonus when the job's project is a priority project.
    """
    _queued_since = _safe_int(value=getattr(job, "job_queue_time", None), default=now)
    _hours = max(now - _queued_since, 0) / 3600  # clock skew never gives a negative bonus
    _bonus = settings.queued_job_bonus + min(
        _hours * settings.queued_time_bonus_per_hour, settings.queued_time_bonus_max
    )
    if is_priority_project(job=job, settings=settings):
        _bonus += settings.priority_project_bonus
    return _bonus


def compute_scores(
    jobs: Iterable, settings: SocaHpcFairShare, now: int, vcpus_by_instance_type: dict
) -> dict:
    """{user: score} for every user with at least one job holding capacity or pending."""
    _scores = {}
    for _job in jobs:
        if holds_capacity(job=_job):
            _kind = "holds capacity"
            _delta = -settings.running_job_malus - capacity_malus(
                job=_job, settings=settings, vcpus_by_instance_type=vcpus_by_instance_type
            )
        elif is_pending(job=_job):
            _kind = "priority project, waiting" if is_priority_project(job=_job, settings=settings) else "waiting"
            _delta = queued_bonus(job=_job, settings=settings, now=now)
        else:
            continue
        _user = _owner(job=_job)
        _scores[_user] = _scores.get(_user, settings.start_score) + _delta
        logger.debug(
            "Fair share: job %s (%s) %s: %+.1f -> %s=%.1f",
            getattr(_job, "job_id", None),
            _user or "<unknown>",
            _kind,
            _delta,
            _user or "<unknown>",
            _scores[_user],
        )
    return _scores


def order_jobs(
    jobs: List,
    settings: SocaHpcFairShare,
    now: int,
    vcpus_by_instance_type: Optional[dict] = None,
) -> SocaResponse:
    """
    Order a queue's jobs by user fair share.

    Returns SocaResponse(success=True, message={"jobs": ordered_jobs, "scores": initial_scores})
    where ordered_jobs contains every input job exactly once: jobs that are not pending first,
    in their original order (they are handled by state, not by priority), then pending jobs in
    fair-share order. initial_scores is {user: score} before any job of this cycle is picked.

    Any unexpected error returns a SocaError instead of raising, so the caller can keep its
    original (FIFO) order.
    """
    try:
        _ordered, _scores = _order_jobs(
            jobs=jobs, settings=settings, now=now, vcpus_by_instance_type=vcpus_by_instance_type
        )
    except Exception as err:
        logger.error("Fair share ordering failed: %s", err)
        return SocaError.GENERIC_ERROR(helper=f"Fair share ordering failed: {err}")
    return SocaResponse(success=True, message={"jobs": _ordered, "scores": _scores})


def _order_jobs(
    jobs: List,
    settings: SocaHpcFairShare,
    now: int,
    vcpus_by_instance_type: Optional[dict] = None,
) -> Tuple[List, dict]:
    """(ordered_jobs, initial_scores); see order_jobs()."""
    _vcpus = vcpus_by_instance_type or {}
    _jobs = list(jobs)
    _scores = compute_scores(jobs=_jobs, settings=settings, now=now, vcpus_by_instance_type=_vcpus)

    _not_pending = [j for j in _jobs if not is_pending(job=j)]

    # Per user: priority projects first, then FIFO by queue time, then original position
    # (stable for equal or missing times).
    _pending_by_user = {}
    for _index, _job in enumerate(_jobs):
        if is_pending(job=_job):
            _pending_by_user.setdefault(_owner(job=_job), []).append(
                (
                    0 if is_priority_project(job=_job, settings=settings) else 1,
                    _safe_int(value=getattr(_job, "job_queue_time", None), default=now),
                    _index,
                    _job,
                )
            )
    for _queue in _pending_by_user.values():
        _queue.sort(key=lambda item: (item[0], item[1], item[2]))

    _live = dict(_scores)
    _next = {user: 0 for user in _pending_by_user}

    def _entry(user):
        _, _queued_since, _index, _ = _pending_by_user[user][_next[user]]
        # heapq is a min-heap: highest score first, then longest waiting, then scheduler order.
        return (-_live[user], _queued_since, _index, user)

    _heap = [_entry(user=user) for user in _pending_by_user]
    heapq.heapify(_heap)

    logger.info(
        "Fair share: ordering %s waiting job(s) from %s user(s) (%s priority project job(s)); %s job(s) hold capacity",
        sum(len(_q) for _q in _pending_by_user.values()),
        len(_pending_by_user),
        sum(1 for _q in _pending_by_user.values() for _item in _q if _item[0] == 0),
        sum(1 for _j in _jobs if holds_capacity(job=_j)),
    )

    _ordered_pending = []
    while _heap:
        _, _, _, _user = heapq.heappop(_heap)
        _, _, _, _job = _pending_by_user[_user][_next[_user]]
        _ordered_pending.append(_job)

        # Project the dispatch: the job stops earning its queued bonus and starts costing
        # the running malus (+ capacity malus), so the next pick reflects it.
        _score_before = _live[_user]
        _live[_user] += (
            -queued_bonus(job=_job, settings=settings, now=now)
            - settings.running_job_malus
            - capacity_malus(job=_job, settings=settings, vcpus_by_instance_type=_vcpus)
        )
        logger.debug(
            "Fair share: pick #%s job %s (%s%s), score %.1f -> %.1f",
            len(_ordered_pending),
            getattr(_job, "job_id", None),
            _user or "<unknown>",
            ", priority project" if is_priority_project(job=_job, settings=settings) else "",
            _score_before,
            _live[_user],
        )
        _next[_user] += 1
        # The user still has pending jobs left to pick
        # Compare lengths, not the list: Validators logs its arguments, and logging this list
        # on every pick would make ordering quadratic.
        if Validators.is_int_greater_than(value=len(_pending_by_user[_user]), other=_next[_user]):
            heapq.heappush(_heap, _entry(user=_user))

    return _not_pending + _ordered_pending, _scores
