"""Runs agent sessions (Blueprint §7): the loop beside the job scheduler.

Every tick:
1. stop    running sessions whose run was cancelled, whose engagement is no longer active,
           or that a kill switch hit (the session task is cancelled, which closes the bridge
           stream and so stops the CLI);
2. reap    finished session tasks;
3. start   queued runs, up to `agent_concurrency`: a queued run hit by a kill switch, an
           archived engagement, or an operator's cancel is cancelled; a paused engagement's
           runs wait; the others get a per-run MCP token and a session on the runtime.

Each event the runtime reports is written to the event log as `agent.<kind>` (one transaction
per event, so the dashboard sees the session live). Text the model wrote and tool results are
labeled untrusted. The token is revoked when the session ends, however it ends.
"""

import asyncio
import contextlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from quiver.core.agent_protocol import AgentEvent, SessionRequest, clip
from quiver.core.config import Settings
from quiver.core.models import (
    AgentRun,
    AgentRunStatus,
    Engagement,
    EngagementStatus,
    Event,
    Organization,
)
from quiver.worker.agents.mcp_server import QUIVER_TOOLS, TokenRegistry
from quiver.worker.agents.runtime import AgentRuntime
from quiver.worker.tracks.external.roles import ROLES, Role

log = logging.getLogger("quiver.worker.agents")

UNTRUSTED = "written by the model or returned by tools; may be shaped by target content"
UNTRUSTED_KINDS = frozenset({"text", "thinking", "tool_use", "tool_result", "result"})
MAX_RESULT = 32_000


@dataclass
class _Session:
    agent_run_id: uuid.UUID
    task: asyncio.Task
    reason: str | None = None  # why the worker cancelled it


def stop_reason(run: AgentRun, eng: Engagement, org: Organization) -> str | None:
    """Why a running session must stop now, or None."""
    if run.cancel_requested_at is not None:
        return "cancelled by the operator"
    if org.kill_switch_at is not None:
        return "global kill switch engaged"
    if eng.kill_switch_at is not None:
        return "engagement kill switch engaged"
    if eng.status != EngagementStatus.ACTIVE:
        return f"engagement is {eng.status}"
    return None


def start_decision(run: AgentRun, eng: Engagement, org: Organization) -> str | None:
    """For a queued run: None to start it, "wait" to leave it queued, else why it is cancelled."""
    reason = stop_reason(run, eng, org)
    if reason is not None and eng.status == EngagementStatus.PAUSED and reason.endswith("paused"):
        return "wait"  # a cancel or a kill switch still wins over the pause
    return reason


class AgentRunner:
    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        settings: Settings,
        runtime: AgentRuntime,
        registry: TokenRegistry,
        *,
        roles: dict[str, Role] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.sessionmaker = sessionmaker
        self.settings = settings
        self.runtime = runtime
        self.registry = registry
        self.roles = ROLES if roles is None else roles
        self.clock = clock
        self.sessions: dict[uuid.UUID, _Session] = {}

    # --- lifecycle ------------------------------------------------------------------------

    async def run(self, stop: asyncio.Event) -> None:
        await self.recover()
        try:
            while not stop.is_set():
                try:
                    await self.tick()
                except Exception:
                    log.exception("agent runner tick failed")
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), self.settings.scheduler_interval)
        finally:
            await self.shutdown()

    async def recover(self) -> None:
        """Sessions do not survive the worker (step 15 adds resume): mark them failed."""
        async with self.sessionmaker() as db, db.begin():
            rows = await db.scalars(
                select(AgentRun).where(AgentRun.status == AgentRunStatus.RUNNING)
            )
            for run in rows:
                await self._finish(db, run, AgentRunStatus.FAILED, error="worker restarted")

    async def shutdown(self) -> None:
        for session in self.sessions.values():
            session.reason = session.reason or "worker stopped"
            session.task.cancel()
        if self.sessions:
            await asyncio.gather(*(s.task for s in self.sessions.values()), return_exceptions=True)
        await self.reap()

    async def tick(self) -> None:
        await self.stop_sessions()
        await self.reap()
        await self.start_queued()

    async def wait_idle(self) -> None:
        """Wait for every session task to finish (tests)."""
        while self.sessions:
            await asyncio.gather(*(s.task for s in self.sessions.values()), return_exceptions=True)
            await self.reap()

    # --- 1. stop --------------------------------------------------------------------------

    async def stop_sessions(self) -> None:
        if not self.sessions:
            return
        async with self.sessionmaker() as db:
            rows = await db.execute(
                select(AgentRun, Engagement, Organization)
                .join(Engagement, Engagement.id == AgentRun.engagement_id)
                .join(Organization, Organization.id == Engagement.org_id)
                .where(AgentRun.id.in_(list(self.sessions)))
            )
            for run, eng, org in rows:
                reason = stop_reason(run, eng, org)
                session = self.sessions.get(run.id)
                if reason and session and session.reason is None:
                    session.reason = reason
                    session.task.cancel()

    # --- 2. reap --------------------------------------------------------------------------

    async def reap(self) -> None:
        for run_id in [r for r, s in self.sessions.items() if s.task.done()]:
            session = self.sessions.pop(run_id)
            if session.task.cancelled():
                # Cancelled before its body ran, so it could not record its own end.
                self.registry.revoke_run(run_id)
                async with self.sessionmaker() as db, db.begin():
                    run = await db.get(AgentRun, run_id, with_for_update=True)
                    if run is not None and run.status == AgentRunStatus.RUNNING:
                        await self._finish(
                            db, run, AgentRunStatus.CANCELLED, error=session.reason or "cancelled"
                        )

    # --- 3. start -------------------------------------------------------------------------

    async def start_queued(self) -> None:
        free = self.settings.agent_concurrency - len(self.sessions)
        if free <= 0:
            return
        started: list[tuple[AgentRun, Role]] = []
        async with self.sessionmaker() as db, db.begin():
            rows = await db.execute(
                select(AgentRun, Engagement, Organization)
                .join(Engagement, Engagement.id == AgentRun.engagement_id)
                .join(Organization, Organization.id == Engagement.org_id)
                .where(AgentRun.status == AgentRunStatus.QUEUED)
                .order_by(AgentRun.created_at, AgentRun.id)
                .limit(free + 20)
                .with_for_update(of=AgentRun, skip_locked=True)
            )
            for run, eng, org in rows:
                decision = start_decision(run, eng, org)
                if decision == "wait":
                    continue
                if decision is not None:
                    await self._finish(db, run, AgentRunStatus.CANCELLED, error=decision)
                    continue
                role = self.roles.get(run.role)
                if role is None:
                    await self._finish(
                        db, run, AgentRunStatus.FAILED, error=f"unknown role {run.role!r}"
                    )
                    continue
                if not set(role.tools) <= set(QUIVER_TOOLS):
                    extra = ", ".join(sorted(set(role.tools) - set(QUIVER_TOOLS)))
                    await self._finish(
                        db, run, AgentRunStatus.FAILED, error=f"role uses unknown tools: {extra}"
                    )
                    continue
                if len(started) >= free:
                    continue
                run.status = AgentRunStatus.RUNNING
                run.started_at = self.clock()
                run.model = self.settings.agent_model  # the worker's configuration decides
                self._event(db, run, "agent_run.started", {"role": run.role, "model": run.model})
                started.append((run, role))
        for run, role in started:
            token = self.registry.issue(run.id, run.engagement_id)
            request = SessionRequest(
                agent_run_id=run.id,
                system_prompt=role.system_prompt,
                prompt=run.task,
                model=run.model,
                max_turns=self.settings.agent_max_turns,
                timeout=self.settings.agent_timeout,
                mcp_url=self.settings.mcp_url,
                mcp_token=token,
                tools=list(role.tools),
            )
            task = asyncio.create_task(self._session(run.id, request), name=f"agent:{run.id}")
            self.sessions[run.id] = _Session(run.id, task)

    # --- one session ----------------------------------------------------------------------

    async def _session(self, agent_run_id: uuid.UUID, request: SessionRequest) -> None:
        outcome: AgentEvent | None = None
        error = ""
        session_id: str | None = None
        status = AgentRunStatus.FAILED
        try:
            async with asyncio.timeout(self.settings.agent_timeout + 60):
                stream = self.runtime.run(request)
                async with contextlib.aclosing(stream):
                    async for event in stream:
                        session_id = event.session_id or session_id
                        if event.kind == "result":
                            outcome = event
                        elif event.kind == "error":
                            error = event.text or "the runtime reported an error"
                        await self._record(agent_run_id, event)
            if outcome is None:
                error = error or "the session ended without a result"
            elif outcome.is_error:
                error = error or (
                    f"session ended with {outcome.subtype or 'an error'}"
                    + (f" ({outcome.stop_reason})" if outcome.stop_reason else "")
                )
            else:
                status = AgentRunStatus.COMPLETED
        except asyncio.CancelledError:
            session = self.sessions.get(agent_run_id)
            status = AgentRunStatus.CANCELLED
            error = (session.reason if session else None) or "cancelled"
        except TimeoutError:
            error = "session timed out"
        except Exception as exc:  # the runtime failed; recorded, never raised into the loop
            log.warning("agent run %s failed: %s", agent_run_id, exc)
            error = clip(str(exc) or type(exc).__name__, 2000)
        finally:
            self.registry.revoke_run(agent_run_id)
        async with self.sessionmaker() as db, db.begin():
            run = await db.get(AgentRun, agent_run_id, with_for_update=True)
            if run is not None and run.status == AgentRunStatus.RUNNING:
                if session_id:
                    run.session_id = session_id[:100]
                if outcome is not None:
                    run.num_turns = outcome.num_turns
                    run.usage = outcome.usage or {}
                    run.cost_usd = _decimal(outcome.cost_usd)
                    run.result = clip(outcome.text, MAX_RESULT)
                await self._finish(db, run, status, error=error)

    async def _record(self, agent_run_id: uuid.UUID, event: AgentEvent) -> None:
        async with self.sessionmaker() as db, db.begin():
            run = await db.get(AgentRun, agent_run_id)
            if run is None:
                return
            payload = event.model_dump(mode="json", exclude_none=True, exclude={"kind"})
            if not event.is_error:
                payload.pop("is_error", None)
            if event.kind in UNTRUSTED_KINDS:
                payload["data_trust"] = UNTRUSTED
            self._event(db, run, f"agent.{event.kind}", payload)

    async def _finish(
        self, db: AsyncSession, run: AgentRun, status: AgentRunStatus, *, error: str = ""
    ) -> None:
        run.status = status
        run.error = error
        run.finished_at = self.clock()
        self._event(
            db,
            run,
            "agent_run.finished",
            {"status": str(status), "error": error, "num_turns": run.num_turns},
        )

    def _event(self, db: AsyncSession, run: AgentRun, kind: str, payload: dict) -> None:
        db.add(
            Event(
                org_id=run.org_id,
                engagement_id=run.engagement_id,
                kind=kind,
                payload={"agent_run_id": str(run.id), **payload},
            )
        )


def _decimal(value: float | None) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(str(value)).quantize(Decimal("0.000001"))
    except InvalidOperation:
        return None
