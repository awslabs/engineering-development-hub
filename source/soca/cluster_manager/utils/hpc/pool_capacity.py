# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
Free slots on shared capacity, and what one dispatcher cycle has already
committed to it.

Shared capacity for a multiple_jobs queue registers a compute_node key that
every job of the same shape requests, so several jobs can run on one node.
This module answers whether a queued job fits what already exists, or what has
been ordered and is on its way.

The dispatcher walks queued jobs one at a time and decides per job whether to
provision. Reading the scheduler once per job would answer the same question
every time, because nothing it just decided has reached the scheduler yet: a
cycle facing five queued jobs and one free slot would see that slot five times
and provision nothing for four of them. The ledger below is read once per
cycle and debited as each job is placed, so the same slot is offered once.

Capacity that has been ORDERED but has not registered yet counts too, and has
to. A burst of jobs arriving against a cold queue sees no registered nodes at
all, so without this every job in the burst provisions its own instance --
measured at four instances for four one-slot jobs, where one instance holds
four. The EC2 instance exists within seconds of the stack being created, long
before its ~7 minutes of bootstrap finish, and it carries both the shape key
and its own CpuOptions, so its size is a fact to be read rather than a
prediction.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Optional

from utils.cast import SocaCastEngine
from utils.datamodels.hpc.shared.job_resources import SocaHpcJobState
from utils.datamodels.hpc.shared.scheduler_node_resources import (
    SocaSchedulerNodeState,
)
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

import logging

logger = logging.getLogger("soca_logger")


# A node is not counted until its state has held this long. A node that has
# just registered has resources but no pbs_mom contact yet, so its slots are
# advertised before anything can be placed on them. Matches the settling guard
# the legacy orchestrator applied for the same reason.
SETTLE_SECONDS = 60

# How long an ordered-but-unregistered instance keeps counting as capacity on
# its way. Bootstrap measured about 7 minutes on a c6i.2xlarge, so this leaves
# generous headroom; past it the instance is treated as never arriving and the
# jobs waiting on it provision again rather than queueing behind capacity that
# is not coming.
PROVISION_GRACE_SECONDS = 1200

# States whose slots are usable. ACTIVE is included deliberately: a node
# running one job and holding spare cpus is exactly the capacity packing
# exists to reuse. DOWN and OTHER are excluded, as nothing can be placed on
# them.
_USABLE_STATES = frozenset({SocaSchedulerNodeState.IDLE, SocaSchedulerNodeState.ACTIVE})

# A job already holding a claim on shared capacity: queued, so not yet placed
# and not yet reflected in any node's resources_assigned. A RUNNING job is
# excluded because its slots are already missing from the node's free count,
# and subtracting it again would hide capacity that exists.
_CLAIMING_STATES = frozenset({SocaHpcJobState.QUEUED})

# Same shape as the submit hook's pattern, and for the same two reasons: "+"
# separates select chunks, so a value that does not exclude it reads
# "tbd+1" out of "compute_node=tbd+1:ncpus=8" -- bypassing the tbd guard
# below and, for a real pin, producing "shared-xxxx+1", which matches no pool
# so a job's claim is never subtracted. The lookbehind keeps a custom
# resource merely ending in "compute_node" from being read as the pin.
_PIN_RE = re.compile(r"(?<![A-Za-z0-9_])compute_node=([^:+\s]+)")


def pinned_capacity_key(job) -> Optional[str]:
    """
    The shared key a job's PBS select already names, if any.

    A job that has been pointed at shared capacity in an earlier cycle holds a
    claim on it even though nothing is running yet, so its slots are spoken
    for. Returns None for a job carrying the unplaced default, and for
    schedulers whose pin does not live in a PBS select -- which only costs a
    little over-provisioning, the same as before this existed.
    """
    _select = (getattr(job, "pbs_resource_list", None) or {}).get("select")
    if not _select:
        return None
    if not Validators.is_string(value=_select):
        # Searched with a regex, so a non-string would be matched against its
        # repr() and read as "no pin" -- which charges the pool nothing for a
        # job that may well hold a claim on it.
        logger.warning(
            "Not reading a capacity pin off job %s: its select is not a "
            "string (%r)",
            getattr(job, "job_id", "?"),
            _select,
        )
        return None
    _match = _PIN_RE.search(_select)
    if not _match:
        return None
    _key = _match.group(1)
    return None if _key == "tbd" else _key


def expected_slots(soca_node) -> Optional[int]:
    """
    CPU slots an ordered instance will advertise once its scheduler registers.

    CoreCount times ThreadsPerCore from the instance's own CpuOptions, which
    is what the OS -- and therefore pbs_mom -- will see. Measured against a
    live c6i.2xlarge: CpuOptions reported CoreCount 4 and ThreadsPerCore 1,
    and the node registered resources_available.ncpus = 4.

    Deliberately NOT derived from the instance type's DefaultVCpus or
    DefaultCores. That mapping is decided at launch time from ht_support, and
    reading it back from the type would reproduce the decision rather than
    observe it; the same c6i.2xlarge came up with hyperthreading off under a
    queue whose ht_support reads "true". None when CpuOptions is absent or
    unreadable, which keeps the instance out of the count instead of guessing.
    """
    _options = getattr(soca_node, "cpu_options", None) or {}
    _cores = _options.get("CoreCount")
    _threads = _options.get("ThreadsPerCore")
    # Absent is the normal case for an instance EC2 has not filled in yet, and
    # it is not an error: returning early keeps it away from the cast engine,
    # whose failure path logs at ERROR with a stack trace. Only a value that
    # is PRESENT and unreadable reaches the cast below.
    if _cores is None or _threads is None:
        return None
    # Through the cast engine rather than a bare int(): these come off an EC2
    # describe payload, so an unexpected shape must read as unknown rather
    # than raise into the caller.
    _cores_cast = SocaCastEngine(data=_cores).cast_as(expected_type=int)
    _threads_cast = SocaCastEngine(data=_threads).cast_as(expected_type=int)
    if not (
        _cores_cast.get("success") is True
        and _threads_cast.get("success") is True
    ):
        return None
    _slots = _cores_cast.get("message") * _threads_cast.get("message")
    return _slots if _slots > 0 else None



class PoolCapacityLedger:
    """
    Free cpu slots per pool at the start of a dispatcher cycle, debited as
    jobs are placed on them.

    Three inputs, because all three change the answer:

      scheduler_nodes  registered capacity, with its free slots
      inflight_nodes   capacity ordered but not registered yet
      jobs             queued jobs already pinned to a pool, whose slots are
                       spoken for even though nothing is running

    Build one per cycle. Reusing it across cycles would keep serving a stale
    reading; building one per job would defeat its purpose.
    """

    def __init__(
        self,
        scheduler_nodes: list,
        inflight_nodes: Optional[list] = None,
        jobs: Optional[list] = None,
        now_epoch: Optional[int] = None,
        subjob_caps: Optional[dict] = None,
    ):
        # Through the cast engine rather than a bare int(): now_epoch is
        # caller-supplied, and an unreadable one must not raise inside a
        # constructor whose caller treats any failure as "no spare capacity".
        _clock = SocaCastEngine(
            data=(
                datetime.now(timezone.utc).timestamp()
                if now_epoch is None
                else now_epoch
            )
        ).cast_as(expected_type=int)
        self._now = _clock.get("message") if _clock.get("success") is True else 0
        # Free slots PER NODE, not one total per pool. A total cannot answer
        # the only question that decides whether a job may pack: does one
        # node hold the whole chunk? Two 4-slot nodes with 2 slots free each
        # total 4 free slots, and PBS can place no 4-slot chunk on either, so
        # a job sized off the total is repinned to capacity that never
        # accepts it and stays queued with nothing ordered for it.
        self._pool_nodes: dict[str, list[int]] = {}
        # Slots one instance of a given shape provides, learned from any
        # instance of that shape. Without it a cycle cannot tell whether
        # ordering one more instance would cover the jobs still waiting.
        self._slots_per_instance: dict[str, int] = {}
        # Pools this cycle has ordered an instance for whose size it could not
        # predict. See should_wait().
        self._ordered_blind: set[str] = set()
        # Subjobs of an already-pinned array that the pool could not hold this
        # cycle, by job id. See pending_shortfall().
        self._array_shortfall: dict[str, tuple[str, int]] = {}
        # max_running_subjobs per queue name, so an array's reservation matches
        # the concurrency the dispatcher will provision for.
        self._subjob_caps: dict = subjob_caps or {}
        # Instances whose slots reached the count, so their in-flight twin can
        # be skipped. Deliberately not "every registered instance": a node
        # that registered but is still down contributes nothing here and must
        # still be counted as capacity on its way.
        _counted_ids: set = set()

        if _clock.get("success") is not True:
            # Every reading below is relative to the clock: the settle window
            # for a registered node and the provisioning grace for one on
            # order. With no clock there is no way to tell a node that just
            # changed state from one that settled minutes ago, and crediting
            # ordered capacity anyway would report free slots nobody
            # confirmed. So nothing is counted at all: the ledger reports no
            # free slots and every job provisions, which is this module's
            # documented direction for any failure.
            logger.error(
                "Unreadable clock for the pool ledger (%r), reporting no free "
                "capacity this cycle, so every job will provision",
                now_epoch,
            )
            return

        for _node in scheduler_nodes or []:
            # Shared capacity is marked by an idle timer: it is released on
            # that timer rather than when one job finishes. Capacity pinned to
            # a single job carries no timer and must not be offered to others.
            if not getattr(_node, "terminate_when_idle", 0):
                continue
            _pool = getattr(_node, "compute_node", None)
            if not _pool:
                continue
            # Recorded before the usability gates below, because the size of a
            # shape is a property of its hardware and stays true while a node
            # is busy, settling or briefly down.
            self._note_instance_size(
                pool=_pool, slots=self._registered_total_slots(node=_node)
            )
            if _node.node_state not in _USABLE_STATES:
                continue
            # Recorded here, not after the credit below, so that a node which
            # IS usable but whose slots this pass declines to count -- settling,
            # unreadable stamp, unknown free slots -- still suppresses its
            # in-flight twin. Otherwise the in-flight pass credits it at full
            # instance size, which reports a possibly-busy node as entirely
            # free and undoes every gate below. A registered but DOWN node is
            # deliberately not here: it contributes nothing yet and its
            # instance really is still on its way.
            _counted_ids.add(getattr(_node, "instance_id", None))
            # Through the cast engine, not a bare int(): this value comes off a
            # scheduler payload, and a bare int() on an unparseable one raises
            # inside the ledger, whose own except turns the whole thing into an
            # empty ledger -- indistinguishable from a cluster with no spare
            # capacity, so every job provisions. That exact failure already
            # cost this feature one silent regression on 26.8.0.
            #
            # An unreadable stamp counts as "settling" rather than "settled",
            # because the alternative is placing jobs on a node whose slots are
            # advertised before pbs_mom can accept anything.
            # An absent stamp is kept away from the cast engine on purpose:
            # its failure path logs at ERROR with a stack trace, and a node
            # that has not reported one yet is an ordinary cycle, not a fault.
            #
            # Skipped for a node that has already carried work: the window
            # guards a node whose slots are advertised before pbs_mom accepts
            # anything, and PBS re-stamps the state change every time a slot
            # frees, so gating a working node blinds its pool for
            # SETTLE_SECONDS after every job that ends on it.
            if not _node.has_carried_work().get("message"):
                if _node.last_state_change_timestamp is None:
                    logger.debug(
                        "Not counting %s toward pool %s: no "
                        "last_state_change_timestamp yet",
                        _node.instance_id,
                        _pool,
                    )
                    continue
                _changed = SocaCastEngine(
                    data=_node.last_state_change_timestamp
                ).cast_as(expected_type=int)
                if _changed.get("success") is not True:
                    logger.warning(
                        "Not counting %s toward pool %s: unreadable "
                        "last_state_change_timestamp %r",
                        _node.instance_id,
                        _pool,
                        _node.last_state_change_timestamp,
                    )
                    continue
                if self._now - _changed.get("message") < SETTLE_SECONDS:
                    logger.debug(
                        "Not counting %s toward pool %s: its state changed "
                        "less than %ss ago",
                        _node.instance_id,
                        _pool,
                        SETTLE_SECONDS,
                    )
                    continue
            _slots = _node.free_cpu_slots()
            if _slots is None:
                logger.debug(
                    "Not counting %s toward pool %s: free slots unknown",
                    _node.instance_id,
                    _pool,
                )
                continue
            self._credit(pool=_pool, slots=_slots)

        for _node in inflight_nodes or []:
            _pool = getattr(_node, "compute_node_key", None)
            if not _pool:
                continue
            if getattr(_node, "instance_id", None) in _counted_ids:
                # Already counted above, with its real free slots.
                continue
            _slots = expected_slots(soca_node=_node)
            if _slots is None:
                logger.debug(
                    "Not counting ordered instance %s toward pool %s: its "
                    "CpuOptions did not give a slot count",
                    getattr(_node, "instance_id", "?"),
                    _pool,
                )
                continue
            _age = self._age_seconds(node=_node)
            if _age is not None and _age > PROVISION_GRACE_SECONDS:
                logger.warning(
                    "Ordered instance %s for pool %s has not registered after "
                    "%ss, no longer counting it so jobs waiting on it can "
                    "provision instead",
                    getattr(_node, "instance_id", "?"),
                    _pool,
                    _age,
                )
                continue
            self._note_instance_size(pool=_pool, slots=_slots)
            self._credit(pool=_pool, slots=_slots)
            logger.debug(
                "Counting ordered instance %s toward pool %s: %s slot(s) on "
                "the way",
                getattr(_node, "instance_id", "?"),
                _pool,
                _slots,
            )

        # Jobs already pinned to a pool hold a claim on it. Subtracted last so
        # it applies to registered and ordered capacity alike.
        for _job in jobs or []:
            # An array parent leaves QUEUED for BEGUN as soon as its first
            # subjob starts, while the rest keep waiting for a node, so gating
            # on the parent's state alone stops reserving for the ones still
            # queued and the pool reads as free to everyone else.
            _pending = self._array_pending(job=_job)
            if (
                getattr(_job, "job_state", None) not in _CLAIMING_STATES
                and _pending < 1
            ):
                continue
            _pool = pinned_capacity_key(job=_job)
            if not _pool or _pool not in self._pool_nodes:
                continue
            _claim = getattr(_job, "cpus", None)
            if not _claim or _claim <= 0:
                continue
            if _pending > 0:
                # cpus on an array parent is ONE subjob's request, and each
                # subjob is its own chunk the scheduler places on one node, so
                # the claim is charged chunk by chunk rather than as a total.
                # What the pool cannot hold is what the dispatcher must buy.
                _covered = self.take_chunks(
                    pool=_pool, slots=_claim, count=_pending
                ).get("message")
                self._array_shortfall[self._job_key(job=_job)] = (
                    _pool,
                    _pending - _covered,
                )
                logger.debug(
                    "Pool %s covers %s of %s waiting subjob(s) of array %s",
                    _pool,
                    _covered,
                    _pending,
                    getattr(_job, "job_id", "?"),
                )
                continue
            self._debit_claim(pool=_pool, slots=_claim)
            logger.debug(
                "Pool %s owes %s slot(s) to already-pinned queued job %s",
                _pool,
                _claim,
                getattr(_job, "job_id", "?"),
            )

    @staticmethod
    def _job_key(job) -> str:
        """
        The job id in the form the shortfall map is keyed by.

        Empty when it will not cast, which reads as "no shortfall recorded" and
        provisions rather than promising capacity against an unusable key.
        """
        _cast = SocaCastEngine(data=getattr(job, "job_id", "")).cast_as(
            expected_type=str
        )
        if _cast.get("success") is not True:
            return ""
        return _cast.get("message")

    def _array_pending(self, job) -> int:
        """
        Subjobs of `job` that could start now, or 0 when it is not an array.

        Capped by the queue's own max_running_subjobs where the caller supplied
        it, so the slots reserved here match what the dispatcher will size for.
        Reserving the uncapped subjob count would hide capacity from every other
        job that only a capped few subjobs could ever occupy.

        Read through getattr so a caller passing a lighter job object than the
        full model still builds a ledger rather than raising into the empty one.
        """
        if not getattr(job, "is_array", False):
            return 0
        _reader = getattr(job, "array_pending_concurrency", None)
        if not callable(_reader):
            return 0
        _pending = _reader(
            max_running_subjobs=self._subjob_caps.get(
                getattr(job, "job_queue", None)
            )
        ).get("message")
        return _pending if _pending and _pending > 0 else 0

    def pending_shortfall(
        self, job, pool: Optional[str] = None
    ) -> SocaResponse:
        """
        Subjobs of an already-pinned array the pool could not hold this cycle,
        in the message.

        0 means the pool holds everything still waiting, so the caller
        provisions nothing. Anything higher is exactly how many subjobs' worth
        of capacity it must order.

        The pool is recorded with the count and checked here: an array whose
        shape key changed between cycles is still pinned to the OLD pool, and
        its shortfall there says nothing about the new one.
        """
        _entry = self._array_shortfall.get(self._job_key(job=job))
        if not _entry:
            return SocaResponse(success=True, message=0)
        _recorded_pool, _short = _entry
        if pool is not None and _recorded_pool != pool:
            return SocaResponse(success=True, message=0)
        return SocaResponse(success=True, message=_short)

    def _credit(self, pool: str, slots: int) -> None:
        """Record one more node in `pool` with `slots` free on it."""
        self._pool_nodes.setdefault(pool, []).append(max(0, slots))

    def _debit_claim(self, pool: str, slots: int) -> None:
        """
        Charge an already-pinned job's claim to the pool.

        Which node the scheduler will place it on is not known here, so the
        claim is charged to the node that can hold it -- the largest first,
        which is the one the scheduler would have to use. A claim too large
        for any single node is charged across the pool and the remainder
        dropped: it means more is owed than exists, and reporting negative
        free slots would let a later job read room that is not there.
        """
        _nodes = self._pool_nodes.get(pool)
        if not _nodes:
            return
        _nodes.sort(reverse=True)
        _owed = slots
        for _index, _free in enumerate(_nodes):
            if _owed <= 0:
                break
            _taken = min(_free, _owed)
            _nodes[_index] = _free - _taken
            _owed -= _taken

    @staticmethod
    def _registered_total_slots(node) -> Optional[int]:
        """Total, not free: the shape's size, which does not change as it fills."""
        _available = (getattr(node, "pbs_resources_available", None) or {}).get("ncpus")
        # A node that reports no ncpus at all is unknown, not broken, and PBS
        # has such vnodes routinely. Returning before the cast keeps it out of
        # SocaError, whose failure path logs at ERROR with a stack trace --
        # once per such node per dispatcher cycle, every minute.
        if _available is None:
            return None
        _cast = SocaCastEngine(data=_available).cast_as(expected_type=int)
        if _cast.get("success") is not True:
            return None
        _total = _cast.get("message")
        return _total if _total > 0 else None

    def _note_instance_size(self, pool: str, slots: Optional[int]) -> None:
        if not slots:
            return
        # Largest wins. A pool fed by a weighted instance-type list can hold
        # mixed sizes, and over-estimating would under-provision, so this is
        # paired with a re-check on the next cycle rather than trusted blindly.
        if slots > self._slots_per_instance.get(pool, 0):
            self._slots_per_instance[pool] = slots

    def _age_seconds(self, node) -> Optional[int]:
        """
        How long ago this node was launched, or None when that cannot be read.

        launch_time comes off an EC2 describe payload, so both the attribute
        and its value are read defensively: a node without a usable stamp has
        an unknown age, and the caller counts it rather than retiring it on a
        guess.
        """
        _launch = getattr(node, "launch_time", None)
        _stamp = getattr(_launch, "timestamp", None)
        if not callable(_stamp):
            return None
        _cast = SocaCastEngine(data=_stamp()).cast_as(expected_type=int)
        if _cast.get("success") is not True:
            return None
        return self._now - _cast.get("message")

    def free_slots(self, pool: Optional[str]) -> int:
        """Total free slots in the pool, across every node in it."""
        if not pool:
            return 0
        return sum(self._pool_nodes.get(pool, []))

    def largest_free_node(self, pool: Optional[str]) -> int:
        """
        The most slots free on any ONE node in the pool.

        This is what decides whether a single-node job can pack: the
        scheduler places one chunk on one node, so a pool total says nothing
        about whether the job fits anywhere in it.
        """
        if not pool:
            return 0
        _nodes = self._pool_nodes.get(pool)
        return max(_nodes) if _nodes else 0

    def slots_per_instance(self, pool: Optional[str]) -> Optional[int]:
        if not pool:
            return None
        return self._slots_per_instance.get(pool)

    def as_dict(self) -> dict[str, int]:
        return {_pool: sum(_nodes) for _pool, _nodes in self._pool_nodes.items()}

    def already_covered(self, pool: Optional[str], job) -> bool:
        """
        Whether this job's slots are already reserved on `pool`.

        A job pointed at the pool in an earlier cycle had its slots subtracted
        by the claims pass in __init__. Asking it to take() again would charge
        the pool twice for one job, which is how a cold burst still ended up
        with one instance each: every pinned job read the pool as full and
        ordered. Once pinned, a job is covered and must neither take nor
        provision -- the scheduler places it when its node arrives.

        Guarded on the pool being known. If a pool has no capacity on record
        at all, the node it was pinned to is gone, and the job must be free to
        provision again rather than wait on something that no longer exists.
        """
        if not pool:
            return False
        if pinned_capacity_key(job=job) != pool:
            return False
        if (
            pool not in self._pool_nodes
            and self.slots_per_instance(pool=pool) is None
        ):
            logger.warning(
                "Job %s is pinned to pool %s but nothing is registered or on "
                "order for it, so it may provision again",
                getattr(job, "job_id", "?"),
                pool,
            )
            return False
        _short = self.pending_shortfall(job=job, pool=pool).get("message")
        if _short > 0:
            # An array is covered only when nothing is still waiting. A pin
            # alone would short-circuit every later cycle, so the subjobs the
            # pool could not hold would sit queued with nothing ever ordered
            # for them -- the array equivalent of the "Can Never Run" pin.
            logger.info(
                "Array %s is pinned to pool %s but %s subjob(s) do not fit it, "
                "so capacity is ordered for those",
                getattr(job, "job_id", "?"),
                pool,
                _short,
            )
            return False
        return True

    def should_wait(self, pool: Optional[str]) -> bool:
        """
        Whether to leave this job queued rather than provision for it.

        True in exactly one situation: this cycle has already ordered the
        first instance of a shape nobody has seen before, so there is no way
        to know how many slots it will bring. Ordering a second instance now
        would be the four-instances-for-four-jobs case all over again; one
        cycle later that instance exists in EC2, its CpuOptions give its size,
        and the rest of the burst is placed against it or sized properly.

        The wait is bounded by one cycle -- a minute on the shipped cron --
        and only applies to the first wave against a cold pool. Once the size
        is known this returns False and the cycle provisions as many
        instances as the remaining jobs actually need.
        """
        if not pool:
            return False
        if pool not in self._ordered_blind:
            return False
        if self.slots_per_instance(pool=pool) is not None:
            return False
        logger.info(
            "Holding this job for one cycle: pool %s has its first instance on "
            "order and its slot count is not known yet, so provisioning again "
            "now would over-provision the burst",
            pool,
        )
        return True

    def note_provisioned(self, pool: Optional[str], slots_used: int) -> None:
        """
        Record that the caller has just ordered an instance for `pool`.

        Credits the slots that instance will bring, less the slots the job
        that ordered it will occupy, so the rest of this cycle's burst can be
        placed on it instead of ordering more. When the shape's size is not
        known yet nothing is credited and should_wait() holds the rest of the
        wave for one cycle.
        """
        if not pool:
            return
        _size = self.slots_per_instance(pool=pool)
        if _size is None:
            self._ordered_blind.add(pool)
            logger.info(
                "Ordered an instance for pool %s without knowing its slot "
                "count; the rest of this burst waits one cycle",
                pool,
            )
            return
        _spare = _size - (slots_used or 0)
        if _spare <= 0:
            return
        # One more node, not more slots on the existing ones: the spare
        # capacity is on the instance just ordered, and a later job may only
        # pack onto it if the whole chunk fits there.
        self._credit(pool=pool, slots=_spare)
        logger.info(
            "Ordered an instance for pool %s: %s slot(s) on the way, %s spare "
            "after this job, %s free this cycle",
            pool,
            _size,
            _spare,
            self.free_slots(pool=pool),
        )

    def instances_needed(self, pool: Optional[str], slots: int) -> Optional[int]:
        """How many instances `slots` more would take, when the size is known."""
        _size = self.slots_per_instance(pool=pool)
        if not _size or not slots or slots <= 0:
            return None
        return math.ceil(slots / _size)

    def take(self, pool: Optional[str], slots: int, nodes: int = 1) -> bool:
        """
        Reserve `slots` on `pool`, returning whether existing capacity covered
        it.

        True means the caller must NOT provision: the pool has room and the
        scheduler will place the job there. False means it must.

        A job asking for more than one node never takes from the pool. The
        scheduler would have to place its chunks on several nodes at once, and
        reserving them here one node at a time cannot promise that the set is
        still free when the scheduler looks. Treating such a job as covered
        would leave it queued against capacity that does not fit it.

        A SINGLE-node job is charged to ONE node, the smallest that holds the
        whole chunk, never to the pool total. A pool total is what made this
        wrong twice: two 4-slot nodes with 2 slots free each total 4 free
        slots and hold no 4-slot chunk anywhere, so a job sized off the total
        was repinned to capacity the scheduler could never give it and stayed
        queued forever with nothing ordered for it.

        Smallest-that-fits rather than largest, so a small job does not eat
        into the one node still able to take a big one.
        """
        if not pool:
            return False
        if nodes is not None and nodes > 1:
            logger.debug(
                "Not packing a %s-node job onto pool %s: several chunks cannot "
                "be reserved together here",
                nodes,
                pool,
            )
            return False
        if slots is None or slots <= 0:
            return False

        _left = self._place_chunk(pool=pool, slots=slots)
        if _left is None:
            logger.debug(
                "Not packing a %s-slot job onto pool %s: %s free in total but "
                "at most %s on any one node, so no node holds the chunk",
                slots,
                pool,
                self.free_slots(pool=pool),
                self.largest_free_node(pool=pool),
            )
            return False

        logger.info(
            "Pool %s covers %s slot(s) on one existing node, %s left there and "
            "%s free across the pool this cycle",
            pool,
            slots,
            _left,
            self.free_slots(pool=pool),
        )
        return True

    def _place_chunk(self, pool: str, slots: int) -> Optional[int]:
        """
        Charge one chunk of `slots` to the smallest node that holds it whole.

        Returns what is left free on that node, or None when no single node
        holds the chunk. Shared by take() and take_chunks() so the placement
        rule exists once: the pool total is never the answer, because two
        4-slot nodes with 2 free each hold no 4-slot chunk anywhere.
        """
        _nodes = self._pool_nodes.get(pool)
        if not _nodes:
            return None
        _choice = None
        for _index, _free in enumerate(_nodes):
            if _free < slots:
                continue
            if _choice is None or _free < _nodes[_choice]:
                _choice = _index
        if _choice is None:
            return None
        _nodes[_choice] = _nodes[_choice] - slots
        return _nodes[_choice]

    def take_chunks(
        self, pool: Optional[str], slots: int, count: int
    ) -> SocaResponse:
        """
        Reserve up to `count` chunks of `slots` each, with how many the pool
        covered in the message.

        An array's subjobs are independent single-node chunks the scheduler
        places one at a time, so PARTIAL coverage is a real answer: the covered
        ones ride existing capacity and the caller provisions for the rest.
        take() cannot express that, being all-or-nothing for one chunk, and
        calling it per subjob would log once per subjob on every cycle.
        """
        if not pool or not slots or slots <= 0:
            return SocaResponse(success=True, message=0)
        if not count or count < 1:
            return SocaResponse(success=True, message=0)
        _covered = 0
        while _covered < count:
            if self._place_chunk(pool=pool, slots=slots) is None:
                break
            _covered += 1
        if _covered:
            logger.info(
                "Pool %s covers %s of %s chunk(s) of %s slot(s), %s free across "
                "the pool this cycle",
                pool,
                _covered,
                count,
                slots,
                self.free_slots(pool=pool),
            )
        return SocaResponse(success=True, message=_covered)


def _registered_nodes_from(message) -> list:
    """
    The node list out of get_registered_nodes()'s message, either shape.

    Release-tolerant on purpose. Development-era builds return
    {"nodes": [...], "unparseable_nodes": [...]}, while 26.8.0 and earlier
    return a bare list. Reading only the dict shape made ledger_for_scheduler
    raise AttributeError on 26.8.0, which its own except swallowed into an
    empty ledger -- indistinguishable from a cluster with no spare capacity --
    so every job provisioned and packing never saved an instance there.
    """
    if Validators.is_dict(value=message):
        return message.get("nodes") or []
    if Validators.is_list(value=message):
        return message
    return []


def _inflight_nodes_for_scheduler(scheduler_info) -> list:
    """
    Compute instances that exist in EC2 and carry a shape key.

    The same filter set nodes_manager uses for provisioned capacity, narrowed
    to instances tagged with a shape key, so an ordered instance counts from
    the moment EC2 reports it rather than from when its bootstrap finishes
    minutes later. Registered ones are filtered out by the ledger, which has
    their real free slots.

    A failure yields no in-flight capacity, which only costs the
    over-provisioning this function exists to prevent.
    """
    from utils.aws.ec2_helper import describe_instances_as_soca_nodes
    from utils.config import SocaConfig

    _cluster_id = SocaConfig(key="/configuration/ClusterId").get_value().get("message")
    _filters = [
        {"Name": "instance-state-name", "Values": ["pending", "running"]},
        {"Name": "tag:edh:NodeType", "Values": ["compute_node"]},
        {"Name": "tag:edh:ClusterId", "Values": [_cluster_id]},
        # Only shared capacity has one. Capacity provisioned for a single job
        # is not reusable and must not be counted.
        {"Name": "tag-key", "Values": ["edh:ComputeNodeKey"]},
    ]
    _fetch = describe_instances_as_soca_nodes(
        filters=_filters, scheduler_info=scheduler_info
    )
    if _fetch.get("success") is not True:
        logger.warning(
            "Unable to read ordered instances for pool capacity (%s), sizing "
            "this cycle from registered nodes only",
            _fetch.get("message"),
        )
        return []
    return _fetch.get("message") or []


def _all_jobs_for_scheduler(scheduler_info) -> list:
    """
    Every job on the scheduler, for the claims already made against pools.

    Scheduler-wide rather than per queue: two queues can feed one pool, and a
    claim made from the other queue still consumes slots this one would
    otherwise offer. A failure yields no claims, which only over-provisions.
    """
    from utils.hpc.job_fetcher import SocaHpcJobFetcher

    _fetch = SocaHpcJobFetcher(scheduler_info=scheduler_info).get_all_jobs()
    if _fetch.get("success") is not True:
        logger.warning(
            "Unable to read jobs for pool claims (%s), not subtracting any "
            "this cycle",
            _fetch.get("message"),
        )
        return []
    _message = _fetch.get("message")
    if Validators.is_dict(value=_message):
        return _message.get("jobs") or []
    return _message or []


def ledger_for_scheduler(
    scheduler_info,
    jobs: Optional[list] = None,
    subjob_caps: Optional[dict] = None,
) -> SocaResponse:
    """
    One cycle's ledger: registered capacity, capacity on order, and the claims
    already made against both.

    The ledger is in `message`. Every failure is returned as an error rather
    than as an empty ledger, so a caller can tell "nothing is free" from "the
    read did not work" -- but the caller is expected to carry on from an EMPTY
    ledger either way. An empty ledger reports no free slots, so every job
    provisions, which is what the dispatcher did before pools existed. The
    opposite default would hold jobs behind capacity that could not be
    confirmed.

    `jobs` are the jobs whose claims to subtract. When omitted they are
    fetched here, because the dispatcher builds one ledger per scheduler
    before its per-queue loop and a pool can be fed by more than one queue --
    so the claims that matter are the scheduler's, not one queue's.

    The managers are imported here rather than at module scope: they pull in
    the scheduler-sync machinery, and this module is otherwise only
    datamodels.
    """
    from utils.datamodels.hpc.scheduler import SocaHpcSchedulerProvider

    try:
        if scheduler_info.provider in (
            SocaHpcSchedulerProvider.OPENPBS,
            SocaHpcSchedulerProvider.PBSPRO,
        ):
            from utils.hpc.schedulers_managers.pbs import SocaSchedulerPBSNodesManager

            _manager = SocaSchedulerPBSNodesManager(scheduler_info=scheduler_info)
        elif scheduler_info.provider == SocaHpcSchedulerProvider.LSF:
            from utils.hpc.schedulers_managers.lsf import SocaSchedulerLSFNodesManager

            _manager = SocaSchedulerLSFNodesManager(scheduler_info=scheduler_info)
        elif scheduler_info.provider in (
            SocaHpcSchedulerProvider.SLURM,
            SocaHpcSchedulerProvider.AWS_PCS,
        ):
            from utils.hpc.schedulers_managers.slurm import (
                SocaSchedulerSlurmNodesManager,
            )

            _manager = SocaSchedulerSlurmNodesManager(scheduler_info=scheduler_info)
        else:
            return SocaError.GENERIC_ERROR(
                helper=f"No node manager for provider {scheduler_info.provider}, "
                f"treating its pools as full"
            )

        _registered = _manager.get_registered_nodes()
        if _registered.get("success") is not True:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to read registered nodes for pool capacity "
                f"({_registered.get('message')}), treating every pool as full "
                f"this cycle"
            )

        _nodes = _registered_nodes_from(message=_registered.get("message"))
        _inflight = _inflight_nodes_for_scheduler(scheduler_info=scheduler_info)
        if jobs is None:
            jobs = _all_jobs_for_scheduler(scheduler_info=scheduler_info)
        _ledger = PoolCapacityLedger(
            scheduler_nodes=_nodes,
            inflight_nodes=_inflight,
            jobs=jobs,
            subjob_caps=subjob_caps,
        )
        _free = _ledger.as_dict()
        if _free:
            logger.info(
                "Free pool slots this cycle: %s (sizes %s)",
                _free,
                {_p: _ledger.slots_per_instance(pool=_p) for _p in _free},
            )
        return SocaResponse(success=True, message=_ledger)
    except Exception as err:
        # An unhandled failure here is silent in its effect -- the caller
        # carries on from an empty ledger, which looks exactly like a cluster
        # with no spare capacity, so a bug in this function degrades to
        # "provision everything" and nothing downstream complains. That is
        # what hid the release-shape defect above for an entire validation
        # run, so it is returned as an error, which SocaError logs at ERROR.
        return SocaError.GENERIC_ERROR(
            helper=f"Pool capacity read failed ({type(err).__name__}: {err}), "
            f"reporting no free capacity this cycle, so every job will "
            f"provision"
        )
