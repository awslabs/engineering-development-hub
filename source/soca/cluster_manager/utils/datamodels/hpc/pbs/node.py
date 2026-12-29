# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from pydantic import Field
from typing import Literal, Optional
from utils.cast import SocaCastEngine
from utils.datamodels.hpc.shared.scheduler_node_resources import (
    SocaSchedulerNodeResourceModel,
)
from utils.response import SocaResponse
from utils.validators import Validators
import logging

logger = logging.getLogger("soca_logger")


class SocaHpcNodePBS(SocaSchedulerNodeResourceModel):
    # Fields inherited from SocaSchedulerNodeResourceModel
    # job_id: str
    # scheduler_info: SocaHpcScheduler
    # keep_forever: bool
    # terminate_when_idle: int
    # instance_id: str
    # node_state: SocaSchedulerNodeState
    # compute_node: str
    # last_state_change_timestamp: int

    pbs_mom: str
    
    # Optional Fields, specific to PBS, map output of pbsnodes -a -F json
    pbs_port: Optional[int] = None
    pbs_pbs_version: Optional[str] = None
    pbs_ntype: Optional[str] = None
    pbs_state: Optional[str] = None
    pbs_pcpus: Optional[int] = None
    pbs_jobs: Optional[list] = []
    pbs_resources_available: Optional[dict] = Field(default_factory=dict)
    pbs_resources_assigned: Optional[dict] = Field(default_factory=dict)
    pbs_queue: Optional[str] = None
    pbs_resv_enable: Optional[bool] = None
    pbs_sharing: Optional[str] = None
    pbs_license: Optional[str] = None
    pbs_last_state_change_time: Optional[int] = None
    # PBS stamps this when a job stops using the vnode. Measured on 23.06.06:
    # a 45-second job starting at 00:11:15 gave last_state_change_time
    # 00:11:15 and last_used_time 00:12:04, so the first marks the state
    # change and the second marks the END of the work. pbsnodes -F json
    # reports both as epoch ints, which is why this is typed int and not the
    # formatted string that plain pbsnodes -a prints.
    pbs_last_used_time: Optional[int] = None

    def idle_since(self) -> Optional[int]:
        """
        When work last stopped on this node, falling back to its state change.

        last_state_change_timestamp is the wrong clock for shared capacity.
        PBS changes a node's state between "free" and "job-busy", so filling
        the last slot and freeing the first one both stamp it -- but draining
        from one job to none does not, because free to free is not a change.
        A node that ran four jobs and emptied therefore carries a stamp from
        whenever its first slot freed, and is eligible the instant it empties.
        Measured on a live cluster: reclaimed 35 seconds after its last job
        ended under a three-minute timer, and in a second run exactly three
        minutes after it first became free rather than three minutes after
        the work stopped.

        That defeats the point of the timer on a packing queue, which is to
        hold capacity briefly so the next job of that shape reuses it instead
        of paying a cold start.

        None when the node has never run a job AND has no state change, which
        the reaper treats as not reclaimable rather than reclaiming on a
        missing clock.
        """
        if self.pbs_last_used_time:
            return self.pbs_last_used_time
        return self.last_state_change_timestamp

    def free_cpu_slots(self) -> Optional[int]:
        """
        resources_available.ncpus minus resources_assigned.ncpus.

        pbsnodes omits resources_assigned.ncpus on a node running nothing, so
        a missing assigned value means none are taken. A missing AVAILABLE
        value is unknown rather than zero, since without it there is no total
        to subtract from.
        """
        _available = (self.pbs_resources_available or {}).get("ncpus")
        # Absent is unknown and entirely ordinary -- PBS carries vnodes that
        # report no ncpus. Returning before the cast keeps it out of
        # SocaError, whose failure path logs at ERROR with a stack trace once
        # per such node per cycle.
        if _available is None:
            return None
        _cast_available = SocaCastEngine(data=_available).cast_as(
            expected_type=int
        )
        if _cast_available.get("success") is not True:
            return None

        if self.pbs_resources_assigned is None:
            # No dict at all is unknown, the same as in assigned_cpu_slots().
            # An EMPTY dict is different and still means nothing is taken:
            # pbsnodes omits the key on a node running nothing.
            return None

        _cast_assigned = SocaCastEngine(
            data=self.pbs_resources_assigned.get("ncpus", 0)
        ).cast_as(expected_type=int)
        if _cast_assigned.get("success") is not True:
            # Present but unreadable, which is not the same as absent: an
            # absent value casts from the 0 default above and means nothing is
            # taken. Falling back to 0 here would report the node's FULL
            # available count as free, so the ledger would pack a job onto a
            # node that may be entirely busy, the job would be repinned to the
            # shared key, PBS could not place it, and it would sit queued with
            # nothing provisioned. Unknown instead, which matches
            # assigned_cpu_slots() and keeps the node out of the count.
            logger.warning(
                "Unreadable resources_assigned.ncpus on %s (%r), reporting "
                "its free slots as unknown",
                self.instance_id,
                self.pbs_resources_assigned.get("ncpus"),
            )
            return None

        return max(0, _cast_available.get("message") - _cast_assigned.get("message"))

    def assigned_cpu_slots(self) -> Optional[int]:
        """
        resources_assigned.ncpus, which is what "is anything running here?"
        actually asks.

        The scheduler's own state cannot answer it. PBS calls a node "free"
        whenever it has a slot to give, so a shared node running two of its
        four jobs reports free, maps to IDLE, and looked idle to the reaper --
        which then tried to delete it every minute and was refused with
        "Cannot delete busy object". With one job per instance that state
        could not arise: a node was either job-busy or empty.

        pbsnodes omits resources_assigned.ncpus on a node running nothing, so
        an empty dict means none are taken. A missing DICT is unknown, and the
        reaper treats unknown as busy rather than reaping on a guess.
        """
        if self.pbs_resources_assigned is None:
            return None
        _assigned = self.pbs_resources_assigned.get("ncpus", 0)
        # A key present but holding None is unknown, and goes no further: the
        # cast engine's failure path logs at ERROR with a stack trace.
        if _assigned is None:
            return None
        _cast = SocaCastEngine(data=_assigned).cast_as(expected_type=int)
        if _cast.get("success") is not True:
            return None
        return max(0, _cast.get("message"))

    def has_carried_work(self) -> SocaResponse:
        """
        Whether pbs_mom on this node has already accepted a job.

        last_used_time is stamped when work stops on the vnode and pbs_jobs
        lists what it carries now, so either one means the node has taken work.
        """
        if self.pbs_last_used_time:
            return SocaResponse(success=True, message=True)
        return SocaResponse(
            success=True,
            message=Validators.is_list_not_empty(value=self.pbs_jobs),
        )
