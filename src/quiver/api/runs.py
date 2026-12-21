"""Runs of the baseline playbook (Blueprint §5.2, §8), and the playbook settings schema.

Starting or cancelling a run only records the request: the worker's playbook loop plans each
stage, enqueues its jobs (each gated like any other) and finishes the run.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from quiver.api.auth import DbDep, OperatorDep, require_operator
from quiver.api.engagements import OrmOut, Reason, get_engagement_or_404
from quiver.core.models import (
    EngagementStatus,
    Event,
    Job,
    Run,
    RunStatus,
    RunTrigger,
)
from quiver.worker import reconcile
from quiver.worker.tracks.external.playbook import PLAYBOOK_SETTINGS, STAGES

router = APIRouter(
    prefix="/engagements/{engagement_id}/runs",
    tags=["runs"],
    dependencies=[Depends(require_operator)],
)
settings_router = APIRouter(
    prefix="/playbook-settings", tags=["runs"], dependencies=[Depends(require_operator)]
)


class RunOut(OrmOut):
    id: uuid.UUID
    trigger: RunTrigger
    status: RunStatus
    stage: str | None
    stage_started_at: datetime | None
    started_at: datetime
    finished_at: datetime | None
    cancel_requested_at: datetime | None
    requested_by: uuid.UUID | None
    summary: dict


class RunDetail(RunOut):
    stages: list[str]  # the playbook's stages, in order
    jobs: dict[str, dict[str, int]]  # by playbook stage (or "follow-up"), then job status


class RunDiff(BaseModel):
    """What changed between two completed runs (Blueprint §8)."""

    run_id: uuid.UUID
    against: uuid.UUID | None  # None: there was no completed run before; everything is new
    counts: dict[str, dict[str, int]]
    entities: dict[str, list[dict[str, Any]]]
    relationships: dict[str, list[dict[str, Any]]]
    findings: dict[str, list[dict[str, Any]]]
    truncated: bool  # some list is longer than `limit`; counts are always complete
    data_trust: str = "keys, titles and attributes are reported by tools; target-controlled data"


class RunCancel(BaseModel):
    reason: Reason


async def _run_or_404(db, engagement_id: uuid.UUID, run_id: uuid.UUID) -> Run:
    run = await db.scalar(select(Run).where(Run.id == run_id, Run.engagement_id == engagement_id))
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found")
    return run


async def _detail(db, run: Run) -> RunDetail:
    rows = await db.execute(
        select(Job.requester, Job.status, func.count(Job.id))
        .where(Job.run_id == run.id)
        .group_by(Job.requester, Job.status)
    )
    jobs: dict[str, dict[str, int]] = {}
    for requester, job_status, n in rows:
        stage = (
            requester.removeprefix("playbook:")
            if requester.startswith("playbook:")
            else ("follow-up" if requester.startswith("follow-up:") else "other")
        )
        by_status = jobs.setdefault(stage, {})
        by_status[str(job_status)] = by_status.get(str(job_status), 0) + n
    return RunDetail(**RunOut.model_validate(run).model_dump(), stages=list(STAGES), jobs=jobs)


@router.post("", response_model=RunDetail, status_code=status.HTTP_202_ACCEPTED)
async def start_run(engagement_id: uuid.UUID, db: DbDep, user: OperatorDep):
    """Start a run of the baseline playbook. The engagement must be active, and only one run
    may be in progress at a time."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    if eng.status is not EngagementStatus.ACTIVE:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Engagement is {eng.status}, not active")
    run = Run(
        engagement_id=eng.id,
        trigger=RunTrigger.ON_DEMAND,
        status=RunStatus.RUNNING,
        requested_by=user.id,
        summary={},
    )
    db.add(run)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A run is already in progress for this engagement"
        ) from exc
    db.add(
        Event(
            org_id=user.org_id,
            engagement_id=eng.id,
            user_id=user.id,
            kind="run.started",
            payload={"run_id": str(run.id), "trigger": RunTrigger.ON_DEMAND.value},
        )
    )
    await db.commit()
    await db.refresh(run)
    return await _detail(db, run)


@router.get("", response_model=list[RunOut])
async def list_runs(
    engagement_id: uuid.UUID,
    db: DbDep,
    user: OperatorDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
):
    eng = await get_engagement_or_404(db, user, engagement_id)
    rows = await db.scalars(
        select(Run)
        .where(Run.engagement_id == eng.id)
        .order_by(Run.started_at.desc(), Run.id)
        .limit(limit)
    )
    return list(rows)


@router.get("/{run_id}", response_model=RunDetail)
async def get_run(engagement_id: uuid.UUID, run_id: uuid.UUID, db: DbDep, user: OperatorDep):
    eng = await get_engagement_or_404(db, user, engagement_id)
    return await _detail(db, await _run_or_404(db, eng.id, run_id))


@router.get("/{run_id}/diff", response_model=RunDiff)
async def run_diff(
    engagement_id: uuid.UUID,
    run_id: uuid.UUID,
    db: DbDep,
    user: OperatorDep,
    against: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
):
    """What changed from `against` (default: the previous completed run) to this run: entities
    new, missing (the same check ran and did not see it), reappeared and changed; relationships
    new and missing; findings new, not seen again, reappeared and with a new severity. Items the
    later run did not check again are only counted (`counts.unchecked`)."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    run = await _run_or_404(db, eng.id, run_id)
    if run.status is not RunStatus.COMPLETED:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Run is {run.status}, not completed")
    if against is None:
        base = await reconcile.previous_completed(db, run)
    else:
        base = await _run_or_404(db, eng.id, against)
        if base.status is not RunStatus.COMPLETED:
            raise HTTPException(status.HTTP_409_CONFLICT, f"Run is {base.status}, not completed")
        if base.id == run.id:
            raise HTTPException(status.HTTP_409_CONFLICT, "A run cannot be compared with itself")
    summary = reconcile.summarize(await reconcile.changes_between(db, base, run), limit)
    return RunDiff(run_id=run.id, against=base.id if base is not None else None, **summary)


@router.post("/{run_id}/cancel", response_model=RunDetail, status_code=status.HTTP_202_ACCEPTED)
async def cancel_run(
    engagement_id: uuid.UUID, run_id: uuid.UUID, body: RunCancel, db: DbDep, user: OperatorDep
):
    """Ask the worker to stop the run: its unfinished jobs are cancelled (running ones through
    the executor), then the run ends `cancelled`."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    run = await _run_or_404(db, eng.id, run_id)
    if run.status is not RunStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Run is already {run.status}")
    if run.cancel_requested_at is None:
        run.cancel_requested_at = datetime.now(UTC)
        db.add(
            Event(
                org_id=user.org_id,
                engagement_id=eng.id,
                user_id=user.id,
                kind="run.cancel_requested",
                payload={"run_id": str(run.id), "reason": body.reason},
            )
        )
        await db.commit()
        await db.refresh(run)
    return await _detail(db, run)


@settings_router.get("")
async def playbook_settings_schema() -> dict[str, dict[str, Any]]:
    """What the baseline playbook runs and how far it reaches; values are set with
    PATCH /engagements/{id} `playbook_settings`."""
    return PLAYBOOK_SETTINGS.describe()
