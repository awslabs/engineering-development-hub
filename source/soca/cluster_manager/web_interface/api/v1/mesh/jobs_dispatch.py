######################################################################################################################
#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.                                                #
#                                                                                                                    #
#  Licensed under the Apache License, Version 2.0 (the "License"). You may not use this file except in compliance    #
#  with the License. A copy of the License is located at                                                             #
#                                                                                                                    #
#      http://www.apache.org/licenses/LICENSE-2.0                                                                    #
#                                                                                                                    #
#  or in the 'license' file accompanying this file. This file is distributed on an 'AS IS' BASIS, WITHOUT WARRANTIES #
#  OR CONDITIONS OF ANY KIND, express or implied. See the License for the specific language governing permissions    #
#  and limitations under the License.                                                                                #
######################################################################################################################

"""
The receiving side of cross-cluster job routing.

  POST /api/v1/mesh/jobs/dispatch          take a routed job, or answer a probe
  GET  /api/v1/mesh/jobs/<job_id>/state     one delegated job's normalized state
  POST /api/v1/mesh/jobs/<job_id>/cancel    cancel a delegated job

The counterpart to `job_routing/dispatch_client.py`, which ships already and is the
only caller these have. Authenticated by `job_auth.authenticate_peer` rather than by
`admin_api`: the caller is a peer cluster's reconciler, not an operator.

The payload rules and the choice of local scheduler are in `_job_intake`, which is
importable without `flask_restful` and therefore testable by calling it. What is
left here is the route layer: authenticate, parse, map an outcome to a status code.

### The probe mode, and why it cannot submit

`mode="probe"` measures the routing path and asks whether a real job would be taken
now. It must never create one, because the origin probes to DECIDE whether to
route, and a probe that queued work would make asking the question change the
answer. So it short-circuits before submit and reports `accepting` instead.

### An absent job is not a finished job, and a failed look is neither

`state` reports `absent` only when the scheduler genuinely has no record. A driver
failure is a failure. The distinction is load-bearing at the other end: the shipped
reconciler reads an absent remote job as completed once it has seen that job
running, and releases the local parked stub on that basis. Answering "absent"
because `qstat` failed would therefore tell the origin cluster that somebody's job
had finished while it may still be running.

### What a peer may act on

`state` and `cancel` take a job id from the caller, so they are bounded by the
delegation ledger: the caller must hold a row saying it had THIS cluster run THAT
job. Without it a mesh member could walk sequential PBS ids and cancel local users'
jobs, and cancel other peers' delegated jobs, because the shared token does not say
which member is calling.

The ledger is a shared table each peer writes its own rows in, so the row is the
caller's claim about itself. The decision is therefore re-made on this cluster's own
record: `_submit` stamps the verified source cluster onto the job, and
`_scheduler_attested` reads that stamp and the job's owner back off the scheduler
before either endpoint acts.

Membership is not sufficient here even though it is sufficient for `dispatch`. A
dispatched job runs as its own submitting user, so what a peer gets from dispatch is
that user's own privileges; cancelling by raw id is a different reach, over work
this peer never submitted and users it is not.

Every refusal is the same sentence, so the answer cannot distinguish a job that
exists from one that does not.

### Where the caller's identity comes from

`authenticate_peer` reports HOW a request authenticated, never WHO sent it. On the
source-address path the sender's own address names it, so `_verified_peer` resolves
that and this handler refuses a request whose claimed `source_cluster_id`
contradicts it. On the bearer path there is no identity to have, the claim stands
alone as correlation, and `verified=False` says so in the log.

`state` and `cancel` therefore require the source-address path. The ledger is keyed
on which peer delegated the job, so a caller this cluster cannot name is a check it
cannot run, and running it against a claim in the request would let any member name
any other. `dispatch` is unaffected and still accepts either path.
"""

from __future__ import annotations

import dataclasses
import logging
import time
from typing import Any, Dict

from flask import request
from flask_restful import Resource, reqparse

from api.v1.mesh._context import (
    MeshContextError,
    mesh_endpoint,
    resolve_mesh_id,
    resolve_self_cluster_id,
)
from api.v1.mesh._job_intake import (
    MODE_PROBE,
    MODE_SUBMIT,
    MODES,
    DriverUnavailable,
    job_spec_from,
    load_local_driver,
)
from api.v1.mesh.job_auth import authenticate_peer
from utils.response import SocaResponse

logger = logging.getLogger("soca_logger")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _parse_request() -> Dict[str, Any]:
    parser = reqparse.RequestParser()
    parser.add_argument("mode", type=str, default=MODE_SUBMIT, location="json")
    # Verifiable only on the source-address path, where the sender's own address
    # names it. On the bearer path the mesh token is shared, so this stays a claim.
    parser.add_argument("source_cluster_id", type=str, default="", location="json")
    parser.add_argument("probe_id", type=str, default="", location="json")
    parser.add_argument("job", type=dict, default=None, location="json")
    return parser.parse_args(strict=False)


# The one auth path that carries an identity. Named here rather than tested by
# string in the handler so the coupling to job_auth's vocabulary is visible.
_IDENTIFIED_AUTH_PATH = "wg_source_ip"


def _verified_peer(auth_path: str):
    """The calling cluster's id when it was authenticated BY its address, else None.

    Resolved from `source_ip_auth` rather than taken from `authenticate_peer`, whose
    result is deliberately an auth path and never an identity. The lookup is cached
    on the address, so asking a second time inside one request costs nothing.

    None on the bearer path, and that is not a failure: every cluster in the mesh
    holds the same token, so there is genuinely nothing to verify a claim against.
    """
    if auth_path != _IDENTIFIED_AUTH_PATH:
        return None
    from api.v1.mesh import source_ip_auth

    try:
        return source_ip_auth.peer_cluster_for_source_ip(request.remote_addr)
    except source_ip_auth.PeerLookupUnavailable:
        # Authentication already succeeded on this path, so the mesh was readable a
        # moment ago. Losing it between the two reads costs the identity, not the
        # request.
        logger.warning(
            "mesh job dispatch: authenticated by source address but the peer could "
            "not be named on a second read"
        )
        return None


# One sentence for every way a job fails the delegation check: not delegated here,
# delegated by a different peer, no such job, or a caller this cluster cannot name.
# Telling them apart would turn the endpoint into a job-existence oracle over
# sequential PBS ids, which is the enumeration step the check exists to stop.
_NOT_DELEGATED_MESSAGE = (
    "this cluster has no record of the calling cluster delegating that job to it"
)


def _delegated_job(job_id: str, auth_path: str):
    """
    The delegation under which the caller had this cluster run `job_id`, or a refusal.

    Returns (delegation, error): exactly one is meaningful, which is the shape
    `job_spec_from` and `authenticate_peer` already use in this package.

    A FAILED evaluation is never a refusal. An unreadable ledger, an unresolvable
    mesh binding and an unknown local cluster id all answer 503, because reporting
    them as "you did not delegate that" states a permanent fact about the caller on
    the strength of a transient fault here.
    """
    peer = _verified_peer(auth_path=auth_path)
    if peer is None:
        logger.warning(
            "mesh job %s: refused; the caller authenticated by %s, which names no "
            "cluster, so the delegation ledger cannot be checked",
            job_id,
            auth_path,
        )
        return None, SocaResponse(
            success=False, message=_NOT_DELEGATED_MESSAGE, status_code=403
        ).as_flask()

    self_cluster_id = resolve_self_cluster_id()
    if not self_cluster_id:
        return None, SocaResponse(
            success=False,
            message=(
                "this cluster cannot resolve its own id, so whether that job was "
                "delegated to it is unknown"
            ),
            status_code=503,
        ).as_flask()

    from job_routing import delegation_store

    try:
        delegation = delegation_store.find_delegated_to(
            mesh_id=resolve_mesh_id(),
            origin_cluster_id=peer,
            remote_cluster_id=self_cluster_id,
            remote_job_id=job_id,
        )
    except MeshContextError as e:
        return None, SocaResponse(
            success=False, message=str(e), status_code=e.status_code
        ).as_flask()
    except delegation_store.DelegationError as e:
        # The class name only, as the submit, state and cancel handlers do: a ledger
        # error can carry a table name and an account id, and this goes to a peer.
        logger.exception("mesh job %s: the delegation ledger could not be read", job_id)
        return None, SocaResponse(
            success=False,
            message=(
                f"could not read the delegation ledger on this cluster: "
                f"{e.__class__.__name__}. This is a failure to check, not a "
                "statement about that job."
            ),
            status_code=503,
        ).as_flask()

    if delegation is None:
        logger.warning("mesh job %s: refused; %s delegated no such job", job_id, peer)
        return None, SocaResponse(
            success=False, message=_NOT_DELEGATED_MESSAGE, status_code=403
        ).as_flask()
    return delegation, None


def _scheduler_attested(*, job_id: str, auth_path: str, driver, delegation):
    """
    The same delegation, re-decided on this cluster's OWN record of the job.

    `_delegated_job` reads the shared delegation ledger, and every peer writes its own
    rows in it, so a row saying "I had you run that job" is the caller's claim about
    itself. This asks the local scheduler instead, which only this cluster writes: the
    source cluster id stamped on the job at submit time has to be the caller, and the
    owner is taken from the scheduler's Job_Owner rather than from the row, so a row
    carrying an empty or borrowed owner cannot decide which account qstat and qdel run
    as. An empty owner used to mean no privilege drop at all, which is root here.

    Returns (delegation, error) with the owner replaced, in the shape `_delegated_job`
    already uses. A failure to read the record is 502 and never a refusal, for the
    reason the ledger failure is not one.
    """
    peer = _verified_peer(auth_path=auth_path)
    if peer is None:
        return None, SocaResponse(
            success=False, message=_NOT_DELEGATED_MESSAGE, status_code=403
        ).as_flask()

    try:
        attestation = driver.mesh_attestation(job_id=job_id)
    except Exception as e:  # noqa: BLE001 - one shape for every local fault
        logger.exception("mesh job %s: the scheduler record could not be read", job_id)
        return None, SocaResponse(
            success=False,
            message=(
                f"could not read this cluster's record of {job_id}: "
                f"{e.__class__.__name__}. This is a failure to look, not a "
                "statement about that job."
            ),
            status_code=502,
        ).as_flask()

    source = (attestation.get("source_cluster_id") or "").strip()
    owner = (attestation.get("owner") or "").strip()

    if not source or source != peer:
        logger.warning(
            "mesh job %s: refused; this cluster recorded its source as %r and the "
            "caller is %s",
            job_id,
            source,
            peer,
        )
        return None, SocaResponse(
            success=False, message=_NOT_DELEGATED_MESSAGE, status_code=403
        ).as_flask()

    if not owner or owner == "root":
        logger.warning(
            "mesh job %s: refused; the scheduler reports its owner as %r, which is "
            "no unprivileged account to act as",
            job_id,
            owner,
        )
        return None, SocaResponse(
            success=False, message=_NOT_DELEGATED_MESSAGE, status_code=403
        ).as_flask()

    return dataclasses.replace(delegation, owner=owner), None


class MeshJobDispatch(Resource):
    """POST /api/v1/mesh/jobs/dispatch"""

    @mesh_endpoint
    def post(self):
        auth_path, error = authenticate_peer()
        if error is not None:
            return error

        received_ms = _now_ms()
        args = _parse_request()
        mode = (args.get("mode") or MODE_SUBMIT).strip()

        if mode not in MODES:
            return SocaResponse(
                success=False,
                message=(
                    f"unknown dispatch mode {mode!r}; this cluster accepts "
                    f"{', '.join(MODES)}. Refused rather than treated as a submit, "
                    "because a caller that believes it probed must not have queued "
                    "work."
                ),
                status_code=400,
            ).as_flask()

        claimed = (args.get("source_cluster_id") or "").strip()
        verified = _verified_peer(auth_path=auth_path)

        # A contradicted claim is refused rather than quietly corrected. The id is
        # what both clusters correlate this job by, so if the origin believes it
        # dispatched as one cluster and this side records another, the two audit
        # trails disagree and nothing says so. Only reachable when the address named
        # a peer, so the bearer path cannot trip it.
        if verified is not None and claimed and claimed != verified:
            logger.warning(
                "mesh job dispatch: refused; the caller's address belongs to %s and "
                "it called itself %r",
                verified,
                claimed,
            )
            return SocaResponse(
                success=False,
                message=(
                    "this request names a source cluster that does not match the "
                    "cluster its address belongs to. Refused rather than attributed "
                    "to either one."
                ),
                status_code=403,
            ).as_flask()

        # The verified id itself, not whether there was one. A caller may send no
        # claim at all, and on the address path that would otherwise leave the line
        # with no identity on it while one was known - the same loss of a fact this
        # change exists to correct, in the opposite direction. None on the bearer
        # path, where `auth` already says why.
        logger.info(
            "mesh job dispatch: mode=%s auth=%s source=%r verified=%r",
            mode,
            auth_path,
            claimed,
            verified,
        )

        if mode == MODE_PROBE:
            return self._probe(args=args, received_ms=received_ms)
        return self._submit(
            args=args, received_ms=received_ms, source_cluster_id=verified
        )

    def _probe(self, args: Dict[str, Any], received_ms: int):
        """
        Answer without touching the queues.

        An unresolvable or failing driver reports `accepting: false` rather than
        failing the request: the origin asked whether work would be taken, and "no"
        is a true and useful answer. The reason travels with it, so an operator on
        the origin side is not left guessing why a peer stopped accepting.
        """
        engine = ""
        accepting = False
        reason = None
        try:
            driver = load_local_driver()
            engine = getattr(driver, "engine_name", "")
            accepting = bool(driver.is_accepting())
        except DriverUnavailable as e:
            reason = str(e)
            logger.warning("mesh job probe: no driver to ask: %s", e)
        except Exception as e:  # noqa: BLE001 - a probe answers, it does not 500
            # The class name only, as the submit, state and cancel handlers do. An
            # is_accepting check reaches the scheduler, so its error can carry a
            # path, a queue name or a host, and this answer goes to another cluster.
            reason = e.__class__.__name__
            logger.exception("mesh job probe: the accepting check failed")

        return SocaResponse(
            success=True,
            message={
                "mode": MODE_PROBE,
                "probe_id": args.get("probe_id") or "",
                "remote_cluster_id": resolve_self_cluster_id(),
                "received_ts": received_ms,
                "ack_ts": _now_ms(),
                "driver_engine": engine,
                "accepting": accepting,
                "not_accepting_reason": reason,
            },
        ).as_flask()

    def _submit(
        self,
        args: Dict[str, Any],
        received_ms: int,
        *,
        source_cluster_id: str | None = None,
    ):
        """
        Take the job.

        `source_cluster_id` is the caller as its own address named it, never the
        claim in the body, and it is stamped on the job so `state` and `cancel` can
        be checked against this cluster's own record of who delegated what. None on
        the bearer path, where the mesh token is shared and names no member: such a
        job is simply one no peer can later read or cancel, which is the same answer
        those two endpoints already give a caller they cannot name.
        """
        spec, why_not = job_spec_from(job=args.get("job"))
        if why_not is not None:
            return SocaResponse(
                success=False, message=why_not, status_code=400
            ).as_flask()

        try:
            driver = load_local_driver()
        except DriverUnavailable as e:
            # 503 rather than 502: nothing downstream failed. This cluster cannot
            # take work at all, so the origin should route elsewhere rather than
            # retry against the same peer.
            return SocaResponse(
                success=False, message=str(e), status_code=503
            ).as_flask()

        try:
            remote_job_id = driver.submit(
                spec=spec, source_cluster_id=source_cluster_id
            )
        except ValueError as e:
            # The driver refuses a spec it cannot emit safely: an environment name
            # that is not a POSIX name, a control character bound for a directive
            # line. That is the caller's payload, so it is a 400 and not a fault
            # here, and the message says which field rather than only that it failed.
            logger.warning("mesh job dispatch: refused a job spec: %s", e)
            return SocaResponse(
                success=False,
                message=f"this job cannot be submitted as sent: {e}",
                status_code=400,
            ).as_flask()
        except Exception as e:  # noqa: BLE001 - one shape for every local fault
            # The class name only. A scheduler error can carry a path, a queue name
            # or a host, and this response goes to another cluster.
            logger.exception("mesh job dispatch: submit failed")
            return SocaResponse(
                success=False,
                message=f"submit failed on this cluster: {e.__class__.__name__}",
                status_code=502,
            ).as_flask()

        logger.info("mesh job dispatch: submitted %s", remote_job_id)
        return SocaResponse(
            success=True,
            message={
                "mode": MODE_SUBMIT,
                "remote_job_id": remote_job_id,
                "remote_cluster_id": resolve_self_cluster_id(),
                "received_ts": received_ms,
                "ack_ts": _now_ms(),
            },
        ).as_flask()


class MeshJobState(Resource):
    """GET /api/v1/mesh/jobs/<job_id>/state"""

    @mesh_endpoint
    def get(self, job_id: str):
        auth_path, error = authenticate_peer()
        if error is not None:
            return error

        delegation, error = _delegated_job(job_id=job_id, auth_path=auth_path)
        if error is not None:
            return error

        try:
            driver = load_local_driver()
        except DriverUnavailable as e:
            return SocaResponse(
                success=False, message=str(e), status_code=503
            ).as_flask()

        delegation, error = _scheduler_attested(
            job_id=job_id, auth_path=auth_path, driver=driver, delegation=delegation
        )
        if error is not None:
            return error

        try:
            # As the job's own owner rather than as this process, which is root in
            # the sidecar, so PBS applies its own access rules to the read too.
            view = driver.get(job_id=job_id, as_user=delegation.owner)
        except Exception as e:  # noqa: BLE001
            # NOT reported as absent. The origin's reconciler reads an absent job as
            # completed once it has seen the job running, and releases the local
            # parked stub on that reading, so answering "absent" because qstat
            # failed would report a running job as finished.
            logger.exception("mesh job state: could not read %s", job_id)
            return SocaResponse(
                success=False,
                message=(
                    f"could not read the state of {job_id} on this cluster: "
                    f"{e.__class__.__name__}. This is a failure to look, not a "
                    "statement that the job is gone."
                ),
                status_code=502,
            ).as_flask()

        return SocaResponse(
            success=True,
            message={
                "job_id": view.job_id,
                "state": view.state.value,
                "queue": view.queue,
                "exit_code": view.exit_code,
                "annotation": view.annotation,
                "absent": False,
            },
        ).as_flask()


class MeshJobCancel(Resource):
    """POST /api/v1/mesh/jobs/<job_id>/cancel"""

    @mesh_endpoint
    def post(self, job_id: str):
        auth_path, error = authenticate_peer()
        if error is not None:
            return error

        delegation, error = _delegated_job(job_id=job_id, auth_path=auth_path)
        if error is not None:
            return error

        try:
            driver = load_local_driver()
        except DriverUnavailable as e:
            return SocaResponse(
                success=False, message=str(e), status_code=503
            ).as_flask()

        delegation, error = _scheduler_attested(
            job_id=job_id, auth_path=auth_path, driver=driver, delegation=delegation
        )
        if error is not None:
            return error

        try:
            # qdel as the job's owner. Root on a PBS server host is a manager and can
            # delete any user's job, so running this as the process would reach past
            # the delegation the caller was authorized under.
            driver.cancel(job_id=job_id, as_user=delegation.owner)
        except Exception as e:  # noqa: BLE001
            logger.warning("mesh job cancel: %s failed: %s", job_id, e)
            return SocaResponse(
                success=False,
                message=f"cancel of {job_id} failed: {e.__class__.__name__}",
                status_code=502,
            ).as_flask()

        logger.info("mesh job cancel: cancelled %s", job_id)
        return SocaResponse(
            success=True, message={"job_id": job_id, "cancelled": True}
        ).as_flask()
