"""Agent runs (Blueprint §7): the operator asks an agent to work on a task.

Requesting a run only records it: the worker starts the session on the bridge, records its
events, and finishes the run. The agent's output (`result`, event payloads) is written by the
model after reading target-controlled data, so responses label it untrusted.
"""

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from quiver.api.auth import DbDep, OperatorDep, SettingsDep, require_operator
from quiver.api.engagements import OrmOut, Reason, get_engagement_or_404
from quiver.core.models import (
    FINAL_AGENT_RUN_STATUSES,
    AgentRun,
    AgentRunStatus,
    EngagementStatus,
    Event,
    Organization,
)
from quiver.worker.tracks.external.roles import ROLES

router = APIRouter(
    prefix="/engagements/{engagement_id}/agent-runs",
    tags=["agents"],
    dependencies=[Depends(require_operator)],
)

UNTRUSTED = "written by the model or returned by tools; may be shaped by target content"


class AgentRunCreate(BaseModel):
    task: str = Field(min_length=3, max_length=4000)
    role: str = "analyst"

    @field_validator("role")
    @classmethod
    def _known_role(cls, role: str) -> str:
        if role not in ROLES:
            raise ValueError(f"unknown role; choose one of: {', '.join(sorted(ROLES))}")
        return role


class AgentRunOut(OrmOut):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    role: str
    task: str
    status: AgentRunStatus
    model: str
    session_id: str | None
    num_turns: int | None
    usage: dict
    cost_usd: Decimal | None
    result: str
    result_trust: str = UNTRUSTED
    error: str
    requested_by: uuid.UUID | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    cancel_requested_at: datetime | None


class AgentRunCancel(BaseModel):
    reason: Reason


class AgentEventOut(OrmOut):
    seq: int
    kind: str
    payload: dict
    created_at: datetime


class AgentEventPage(BaseModel):
    items: list[AgentEventOut]
    next_after: int | None  # pass as `after` for the next page
    data_trust: str = UNTRUSTED


async def _agent_run_or_404(db, engagement_id: uuid.UUID, agent_run_id: uuid.UUID) -> AgentRun:
    run = await db.scalar(
        select(AgentRun).where(AgentRun.id == agent_run_id, AgentRun.engagement_id == engagement_id)
    )
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent run not found")
    return run


@router.post("", response_model=AgentRunOut, status_code=status.HTTP_202_ACCEPTED)
async def request_agent_run(
    engagement_id: uuid.UUID,
    body: AgentRunCreate,
    db: DbDep,
    user: OperatorDep,
    settings: SettingsDep,
):
    """Queue an agent session. The engagement must be active and no kill switch engaged."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    if eng.status is not EngagementStatus.ACTIVE:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Engagement is {eng.status}, not active")
    org = await db.get(Organization, user.org_id)
    if eng.kill_switch_at is not None or (org is not None and org.kill_switch_at is not None):
        raise HTTPException(status.HTTP_409_CONFLICT, "A kill switch is engaged")
    run = AgentRun(
        org_id=user.org_id,
        user_id=user.id,
        engagement_id=eng.id,
        role=body.role,
        task=body.task,
        status=AgentRunStatus.QUEUED,
        model=settings.agent_model,
        usage={},
        requested_by=user.id,
    )
    db.add(run)
    await db.flush()
    db.add(
        Event(
            org_id=user.org_id,
            engagement_id=eng.id,
            user_id=user.id,
            kind="agent_run.requested",
            payload={"agent_run_id": str(run.id), "role": run.role, "task": run.task},
        )
    )
    await db.commit()
    await db.refresh(run)
    return run


@router.get("", response_model=list[AgentRunOut])
async def list_agent_runs(
    engagement_id: uuid.UUID,
    db: DbDep,
    user: OperatorDep,
    status_filter: Annotated[AgentRunStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    eng = await get_engagement_or_404(db, user, engagement_id)
    stmt = select(AgentRun).where(AgentRun.engagement_id == eng.id)
    if status_filter:
        stmt = stmt.where(AgentRun.status == status_filter)
    rows = await db.scalars(
        stmt.order_by(AgentRun.created_at.desc(), AgentRun.id).limit(limit).offset(offset)
    )
    return list(rows)


@router.get("/{agent_run_id}", response_model=AgentRunOut)
async def get_agent_run(
    engagement_id: uuid.UUID, agent_run_id: uuid.UUID, db: DbDep, user: OperatorDep
):
    eng = await get_engagement_or_404(db, user, engagement_id)
    return await _agent_run_or_404(db, eng.id, agent_run_id)


@router.post(
    "/{agent_run_id}/cancel", response_model=AgentRunOut, status_code=status.HTTP_202_ACCEPTED
)
async def cancel_agent_run(
    engagement_id: uuid.UUID,
    agent_run_id: uuid.UUID,
    body: AgentRunCancel,
    db: DbDep,
    user: OperatorDep,
):
    """Ask the worker to stop the session (a queued run never starts)."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    run = await _agent_run_or_404(db, eng.id, agent_run_id)
    if run.status in FINAL_AGENT_RUN_STATUSES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Agent run is already {run.status}")
    if run.cancel_requested_at is None:
        run.cancel_requested_at = datetime.now(UTC)
        db.add(
            Event(
                org_id=user.org_id,
                engagement_id=eng.id,
                user_id=user.id,
                kind="agent_run.cancel_requested",
                payload={"agent_run_id": str(run.id), "reason": body.reason},
            )
        )
        await db.commit()
        await db.refresh(run)
    return run


@router.get("/{agent_run_id}/events", response_model=AgentEventPage)
async def agent_run_events(
    engagement_id: uuid.UUID,
    agent_run_id: uuid.UUID,
    db: DbDep,
    user: OperatorDep,
    after: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
):
    """The session's events in order: requests, messages, tool calls and results."""
    eng = await get_engagement_or_404(db, user, engagement_id)
    run = await _agent_run_or_404(db, eng.id, agent_run_id)
    rows = list(
        await db.scalars(
            select(Event)
            .where(
                Event.engagement_id == eng.id,
                Event.payload["agent_run_id"].astext == str(run.id),
                Event.seq > after,
            )
            .order_by(Event.seq)
            .limit(limit)
        )
    )
    return AgentEventPage(
        items=[AgentEventOut.model_validate(e) for e in rows],
        next_after=rows[-1].seq if len(rows) == limit else None,
    )
