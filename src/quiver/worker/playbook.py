"""Driving runs through the baseline playbook (Blueprint §8).

The scheduler's playbook loop calls `advance()` for each running run, one transaction each:

- a run whose cancel was requested, or whose engagement is archived or behind a kill switch,
  has its unfinished jobs cancelled and ends `cancelled` once they are all final;
- a run that has not started plans its first stage;
- otherwise, once every job of the run is final and parsed (follow-up jobs included), the
  next stage with something to do is planned; after the last one the run is reconciled
  (`quiver.worker.reconcile`) and `completed`.

Jobs waiting for approval or a testing window hold their stage: each run covers the same
ground, so runs can be compared. The track's playbook (`tracks.external.playbook`) decides
what each stage submits; jobs are enqueued like any other and gated by the scheduler.
"""

import ipaddress
import logging
import uuid
from collections import defaultdict
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from quiver.core.models import (
    FINAL_JOB_STATUSES,
    Engagement,
    EngagementStatus,
    Entity,
    Event,
    Job,
    Organization,
    ParseStatus,
    Relationship,
    Run,
    RunStatus,
    ScopeEntry,
    ScopeStatus,
)
from quiver.core.policy import ToolRegistry
from quiver.core.scope import ScopeMode
from quiver.worker import queue, reconcile
from quiver.worker.tracks.external.playbook import (
    PLAYBOOK_SETTINGS,
    TLS_PORTS,
    Include,
    OpenPort,
    Snapshot,
    next_stage,
    plan_stage,
)

log = logging.getLogger("quiver.worker")

_TLS_NAMES = {"https", "ssl", "https-alt", "imaps", "pop3s", "smtps", "ldaps", "ftps"}


async def includes(db: AsyncSession, engagement_id: uuid.UUID) -> list[Include]:
    rows = await db.scalars(
        select(ScopeEntry).where(
            ScopeEntry.engagement_id == engagement_id,
            ScopeEntry.removed_at.is_(None),
            ScopeEntry.mode == ScopeMode.INCLUDE,
        )
    )
    return [Include(row.kind, row.value) for row in rows]


async def snapshot(db: AsyncSession, engagement_id: uuid.UUID, run_id: uuid.UUID) -> Snapshot:
    """What the playbook plans from: in-scope names known to the engagement, and what this run
    has seen so far (resolutions, open ports, web roots)."""
    in_scope = (Entity.engagement_id == engagement_id) & (
        Entity.scope_status == ScopeStatus.IN_SCOPE
    )
    domains = await db.scalars(select(Entity.key).where(in_scope, Entity.type == "domain"))

    src, dst = aliased(Entity), aliased(Entity)
    links = await db.execute(
        select(src.key, dst.key)
        .select_from(Relationship)
        .join(src, src.id == Relationship.source_id)
        .join(dst, dst.id == Relationship.target_id)
        .where(
            Relationship.engagement_id == engagement_id,
            Relationship.type == "resolves_to",
            Relationship.last_seen_run_id == run_id,
            src.scope_status == ScopeStatus.IN_SCOPE,
        )
    )
    resolved: dict[str, set[str]] = defaultdict(set)
    for domain_key, host_key in links:
        address = host_key.split(":", 1)[1]
        if ipaddress.ip_address(address).version == 4:
            resolved[domain_key.split(":", 1)[1]].add(address)

    services = await db.execute(
        select(Entity.attributes, Entity.scope_status).where(
            Entity.engagement_id == engagement_id,
            Entity.type == "service",
            Entity.last_seen_run_id == run_id,
        )
    )
    open_ports: dict[str, list[OpenPort]] = defaultdict(list)
    in_scope_addresses = set()
    for attributes, scope_status in services:
        address, port = attributes.get("ip"), attributes.get("port")
        if attributes.get("protocol", "tcp") != "tcp" or not isinstance(port, int):
            continue
        name = str(attributes.get("name") or "").lower()
        tls = (
            attributes.get("tunnel") == "ssl"
            or name in _TLS_NAMES
            or name.startswith("ssl/")
            or port in TLS_PORTS
        )
        open_ports[address].append(OpenPort(port, tls))
        if scope_status is ScopeStatus.IN_SCOPE:
            in_scope_addresses.add(address)

    roots = await db.scalars(
        select(Entity.key).where(
            in_scope, Entity.type == "web_endpoint", Entity.last_seen_run_id == run_id
        )
    )
    web_roots = []
    for key in roots:
        url = key.split(":", 1)[1]
        if url.count("/") == 3 and url.endswith("/"):  # scheme://host:port/
            web_roots.append(url)

    return Snapshot(
        domains=tuple(sorted(k.split(":", 1)[1] for k in domains)),
        resolved={name: tuple(sorted(a)) for name, a in resolved.items()},
        open_ports={a: tuple(sorted(set(p), key=lambda o: o.port)) for a, p in open_ports.items()},
        in_scope_addresses=frozenset(in_scope_addresses),
        web_roots=tuple(sorted(web_roots)),
    )


async def unfinished_jobs(db: AsyncSession, run_id: uuid.UUID) -> int:
    """Jobs of the run that are not final, or final but not yet parsed."""
    return await db.scalar(
        select(func.count(Job.id)).where(
            Job.run_id == run_id,
            Job.status.not_in(FINAL_JOB_STATUSES) | (Job.parse_status == ParseStatus.PENDING),
        )
    )


async def stop_reason(db: AsyncSession, run: Run) -> str | None:
    """Why the run must stop now, if it must."""
    if run.cancel_requested_at is not None:
        return "run cancelled by the operator"
    row = await db.execute(
        select(Engagement.status, Engagement.kill_switch_at, Organization.kill_switch_at)
        .join(Organization, Organization.id == Engagement.org_id)
        .where(Engagement.id == run.engagement_id)
    )
    status, engagement_kill, org_kill = row.one()
    if org_kill is not None or engagement_kill is not None:
        return "kill switch engaged"
    if status is EngagementStatus.ARCHIVED:
        return "engagement archived"
    return None


async def start_next_stage(
    db: AsyncSession, run: Run, registry: ToolRegistry, now: datetime
) -> list[Job]:
    """Plan and enqueue the next stage that has something to do. Returns its jobs; none means
    every stage is done. Notes (caps, skipped stages, refused jobs) go into the run summary."""
    eng = await db.get(Engagement, run.engagement_id)
    settings = PLAYBOOK_SETTINGS.effective(eng.playbook_settings)
    scope = await includes(db, run.engagement_id)
    summary = dict(run.summary or {})
    stages = dict(summary.get("stages") or {})
    stage = next_stage(run.stage)
    while stage is not None:
        plan = plan_stage(stage, scope, await snapshot(db, run.engagement_id, run.id), settings)
        jobs: list[Job] = []
        refused = []
        for planned in plan.jobs:
            try:
                jobs.append(
                    await queue.enqueue(
                        db,
                        engagement_id=run.engagement_id,
                        tool=planned.tool,
                        params=dict(planned.params),
                        requester=f"playbook:{stage}",
                        registry=registry,
                        run_id=run.id,
                    )
                )
            except ValueError as exc:  # a target the tool cannot take; never fatal
                refused.append({"tool": planned.tool, "error": str(exc)[:200]})
        notes = dict(plan.notes)
        if refused:
            notes["refused"] = refused[:20]
        stages[stage] = {"jobs": len(jobs), "notes": notes}
        run.stage = stage
        run.stage_started_at = now
        # A new object each time: an in-place change after an autoflush would go unnoticed.
        run.summary = {**summary, "stages": dict(stages)}
        await event(
            db,
            run,
            "run.stage_started" if jobs else "run.stage_skipped",
            stage=stage,
            jobs=len(jobs),
            notes=notes,
        )
        if jobs:
            return jobs
        stage = next_stage(stage)
    return []


async def job_counts(db: AsyncSession, run_id: uuid.UUID) -> dict[str, dict[str, int]]:
    rows = await db.execute(
        select(Job.tool, Job.status, func.count(Job.id))
        .where(Job.run_id == run_id)
        .group_by(Job.tool, Job.status)
    )
    counts: dict[str, dict[str, int]] = defaultdict(dict)
    for tool, status, n in rows:
        counts[tool][str(status)] = n
    return {tool: dict(sorted(by.items())) for tool, by in sorted(counts.items())}


async def finish(db: AsyncSession, run: Run, status: RunStatus, now: datetime, reason: str) -> None:
    summary = dict(run.summary or {})
    summary["jobs"] = await job_counts(db, run.id)
    if reason:
        summary["reason"] = reason
    if status is RunStatus.COMPLETED:  # a cancelled run covered only part of the ground
        summary["changes"] = await reconcile.reconcile(db, run)
    run.summary = summary
    run.status = status
    run.finished_at = now
    await event(db, run, f"run.{status}", reason=reason, jobs=summary["jobs"])


async def event(db: AsyncSession, run: Run, kind: str, **payload) -> None:
    org_id = await db.scalar(select(Engagement.org_id).where(Engagement.id == run.engagement_id))
    db.add(
        Event(
            org_id=org_id,
            engagement_id=run.engagement_id,
            kind=kind,
            payload={"run_id": str(run.id), **payload},
        )
    )
