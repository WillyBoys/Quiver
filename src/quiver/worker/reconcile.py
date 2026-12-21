"""Reconciliation and the "what changed" diff between two runs (Blueprint §8).

When a run completes, `reconcile()`:
- marks as `missing` every active entity and relationship that the same check looked for again
  in this run and did not see (`tracks.external.coverage`: same tool, same spec, same subject,
  in a succeeded and parsed job). The checks are the ones that saw the item in the run it was
  last seen in. Any later sighting makes it `active` again (`record()`).
- compares the run with the previous completed run of the engagement (`diff()`) and writes a
  compact summary into `Run.summary["changes"]`, plus a `run.reconciled` event.

The diff is built from observations, so each side shows what that run saw: entities `new`,
`missing`, `reappeared`, `changed` (allowlisted attributes only); relationships `new` and
`missing`; findings `new`, `not_seen_again`, `reappeared`, `severity_changed`. Items the later
run did not check again are only counted (`unchecked`). Findings keep their lifecycle status
(step 24). Keys, titles and attributes are target-controlled data.
"""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from quiver.core.models import (
    Engagement,
    Entity,
    EntityStatus,
    Event,
    Finding,
    Job,
    JobStatus,
    Observation,
    ParseStatus,
    Relationship,
    Run,
    RunStatus,
)
from quiver.worker.tracks.external.coverage import FINDING, Check, Coverage, JobInfo, check_for

SUMMARY_LIMIT = 20  # items per list in Run.summary; the diff API returns more

# Entity types and relationships some tool is authoritative for (the rest never go missing).
CHECKED_ENTITY_TYPES = ("host", "service", "web_endpoint")
CHECKED_RELATIONS = ("resolves_to", "exposes", "serves", "presents")

# Attribute changes worth reporting. Others (content lengths, CT counts) change all the time.
CHANGE_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "service": ("name", "product", "version", "tunnel", "tls_version"),
    "web_endpoint": ("status_code", "title", "webserver", "tech", "location", "tls_sha256"),
}

ENTITY_LISTS = ("new", "missing", "reappeared", "changed")
RELATION_LISTS = ("new", "missing")
FINDING_LISTS = ("new", "not_seen_again", "reappeared", "severity_changed")


@dataclass
class EntityView:
    key: str
    type: str
    scope_status: str
    attributes: dict = field(default_factory=dict)  # merged from the run's sightings, in order
    checks: frozenset[Check] = frozenset()
    first_seen_here: bool = False


@dataclass
class RelationView:
    type: str
    source: str
    target: str
    checks: frozenset[Check] = frozenset()
    first_seen_here: bool = False


@dataclass
class FindingView:
    key: str
    issue_type: str
    entity: str
    title: str
    severity: str
    checks: frozenset[Check] = frozenset()
    first_seen_here: bool = False


@dataclass
class RunView:
    """What one run saw, and what it checked."""

    run_id: str | None = None
    entities: dict[str, EntityView] = field(default_factory=dict)
    relations: dict[tuple[str, str, str], RelationView] = field(default_factory=dict)
    findings: dict[str, FindingView] = field(default_factory=dict)
    coverage: Coverage = field(default_factory=Coverage)


# --- the diff (pure) ------------------------------------------------------------------------


def diff(a: RunView | None, b: RunView) -> dict[str, Any]:
    """What changed from run `a` (None: nothing before) to run `b`. Lists are sorted."""
    before = a or RunView()
    out: dict[str, Any] = {
        "entities": {name: [] for name in ENTITY_LISTS},
        "relationships": {name: [] for name in RELATION_LISTS},
        "findings": {name: [] for name in FINDING_LISTS},
        "unchecked": {"entities": 0, "relationships": 0, "findings": 0},
    }
    ents, rels, finds = out["entities"], out["relationships"], out["findings"]

    for key in sorted(b.entities):
        ent = b.entities[key]
        old = before.entities.get(key)
        if old is not None:
            changes = _changes(ent.type, old.attributes, ent.attributes)
            if changes:
                ents["changed"].append({**_entity(ent), "changes": changes})
        elif ent.first_seen_here:
            ents["new"].append(_entity(ent))
        elif a is not None:
            ents["reappeared"].append(_entity(ent))
    for key in sorted(before.entities.keys() - b.entities.keys()):
        old = before.entities[key]
        if b.coverage.covers_any(old.checks):
            ents["missing"].append(_entity(old))
        else:
            out["unchecked"]["entities"] += 1

    for link in sorted(b.relations.keys() - before.relations.keys()):
        rel = b.relations[link]
        if rel.type in CHECKED_RELATIONS and rel.first_seen_here:
            rels["new"].append(_relation(rel))
    for link in sorted(before.relations.keys() - b.relations.keys()):
        old = before.relations[link]
        if old.type not in CHECKED_RELATIONS:
            continue
        if b.coverage.covers_any(old.checks):
            rels["missing"].append(_relation(old))
        else:
            out["unchecked"]["relationships"] += 1

    for key in sorted(b.findings):
        f = b.findings[key]
        old = before.findings.get(key)
        if old is not None:
            if old.severity != f.severity:
                finds["severity_changed"].append(
                    {**_finding(f), "before": old.severity, "after": f.severity}
                )
        elif f.first_seen_here:
            finds["new"].append(_finding(f))
        elif a is not None:
            finds["reappeared"].append(_finding(f))
    for key in sorted(before.findings.keys() - b.findings.keys()):
        old = before.findings[key]
        if b.coverage.covers_any(old.checks):
            finds["not_seen_again"].append(_finding(old))
        else:
            out["unchecked"]["findings"] += 1
    return out


def summarize(changes: dict[str, Any], limit: int) -> dict[str, Any]:
    """Counts for every list, and at most `limit` items of each."""
    counts: dict[str, dict[str, int]] = {}
    shown: dict[str, Any] = {}
    truncated = False
    for group in ("entities", "relationships", "findings"):
        counts[group] = {name: len(items) for name, items in changes[group].items()}
        shown[group] = {name: items[:limit] for name, items in changes[group].items()}
        truncated = truncated or any(len(items) > limit for items in changes[group].values())
    counts["unchecked"] = dict(changes["unchecked"])
    return {"counts": counts, **shown, "truncated": truncated}


def _changes(entity_type: str, old: dict, new: dict) -> dict[str, dict[str, Any]]:
    """Allowlisted attributes whose value changed. A key only one side has is ignored: the tool
    that reports it may simply not have run on that side."""
    out = {}
    for name in CHANGE_ATTRIBUTES.get(entity_type, ()):
        if name in old and name in new and old[name] != new[name]:
            out[name] = {"before": old[name], "after": new[name]}
    return out


def _entity(ent: EntityView) -> dict[str, Any]:
    return {"key": ent.key, "type": ent.type, "scope_status": ent.scope_status}


def _relation(rel: RelationView) -> dict[str, Any]:
    return {"type": rel.type, "source": rel.source, "target": rel.target}


def _finding(f: FindingView) -> dict[str, Any]:
    return {
        "key": f.key,
        "issue_type": f.issue_type,
        "entity": f.entity,
        "title": f.title,
        "severity": f.severity,
    }


# --- loading a run (DB) ---------------------------------------------------------------------


def _job_info(tool: str, params: dict | None, resolutions: dict | None) -> JobInfo:
    return JobInfo(tool, params or {}, resolutions or {})


async def load_view(db: AsyncSession, run: Run) -> RunView:
    """What `run` saw (its observations) and checked (its succeeded, parsed jobs)."""
    jobs: dict[uuid.UUID, JobInfo] = {}
    coverage = Coverage()
    for job_id, tool, params, resolutions, status, parse_status in await db.execute(
        select(Job.id, Job.tool, Job.params, Job.resolutions, Job.status, Job.parse_status).where(
            Job.run_id == run.id
        )
    ):
        info = _job_info(tool, params, resolutions)
        jobs[job_id] = info
        if status is JobStatus.SUCCEEDED and parse_status is ParseStatus.PARSED:
            coverage.add(info)

    view = RunView(run_id=str(run.id), coverage=coverage)
    checks: dict[Any, set[Check]] = defaultdict(set)

    def note(item_id, job_id, kind, key, other=None):
        job = jobs.get(job_id)
        if job is not None:
            check = check_for(job, kind, key, other)
            if check is not None:
                checks[item_id].add(check)

    for key, etype, scope, first_run, attributes, job_id in await db.execute(
        select(
            Entity.key,
            Entity.type,
            Entity.scope_status,
            Entity.first_seen_run_id,
            Observation.attributes,
            Observation.job_id,
        )
        .join(Entity, Entity.id == Observation.entity_id)
        .where(Observation.run_id == run.id)
        .order_by(Observation.observed_at, Observation.id)
    ):
        ent = view.entities.get(key)
        if ent is None:
            ent = view.entities[key] = EntityView(
                key, etype, str(scope), first_seen_here=first_run == run.id
            )
        ent.attributes = {**ent.attributes, **(attributes or {})}
        note(("e", key), job_id, etype, key)

    src, dst = aliased(Entity), aliased(Entity)
    for rtype, source, target, first_run, job_id in await db.execute(
        select(
            Relationship.type, src.key, dst.key, Relationship.first_seen_run_id, Observation.job_id
        )
        .select_from(Observation)
        .join(Relationship, Relationship.id == Observation.relationship_id)
        .join(src, src.id == Relationship.source_id)
        .join(dst, dst.id == Relationship.target_id)
        .where(Observation.run_id == run.id)
    ):
        link = (rtype, source, target)
        if link not in view.relations:
            view.relations[link] = RelationView(
                rtype, source, target, first_seen_here=first_run == run.id
            )
        note(("r", link), job_id, f"rel:{rtype}", source, target)

    ent_alias = aliased(Entity)
    for key, issue, entity_key, first_run, attributes, job_id in await db.execute(
        select(
            Finding.key,
            Finding.issue_type,
            ent_alias.key,
            Finding.first_seen_run_id,
            Observation.attributes,
            Observation.job_id,
        )
        .select_from(Observation)
        .join(Finding, Finding.id == Observation.finding_id)
        .join(ent_alias, ent_alias.id == Finding.entity_id)
        .where(Observation.run_id == run.id)
        .order_by(Observation.observed_at, Observation.id)
    ):
        attributes = attributes or {}
        view.findings[key] = FindingView(
            key,
            issue,
            entity_key,
            str(attributes.get("title", "")),
            str(attributes.get("severity", "")),
            first_seen_here=first_run == run.id,
        )
        note(("f", key), job_id, FINDING, entity_key)

    for key, ent in view.entities.items():
        ent.checks = frozenset(checks[("e", key)])
    for link, rel in view.relations.items():
        rel.checks = frozenset(checks[("r", link)])
    for key, f in view.findings.items():
        f.checks = frozenset(checks[("f", key)])
    return view


async def previous_completed(db: AsyncSession, run: Run) -> Run | None:
    """The engagement's latest completed run that started before `run`."""
    return await db.scalar(
        select(Run)
        .where(
            Run.engagement_id == run.engagement_id,
            Run.status == RunStatus.COMPLETED,
            Run.id != run.id,
            Run.started_at < run.started_at,
        )
        .order_by(Run.started_at.desc(), Run.id.desc())
        .limit(1)
    )


async def changes_between(db: AsyncSession, a: Run | None, b: Run) -> dict[str, Any]:
    return diff(await load_view(db, a) if a is not None else None, await load_view(db, b))


# --- reconciliation (DB) --------------------------------------------------------------------


async def mark_missing(db: AsyncSession, run: Run, coverage: Coverage) -> dict[str, int]:
    """Mark missing every active entity and relationship this run did not see, if the checks
    that saw it in its last-seen run were made again in this one."""
    entity_checks: dict[uuid.UUID, set[Check]] = defaultdict(set)
    for entity_id, key, etype, tool, params, resolutions in await db.execute(
        select(Entity.id, Entity.key, Entity.type, Job.tool, Job.params, Job.resolutions)
        .join(
            Observation,
            (Observation.entity_id == Entity.id) & (Observation.run_id == Entity.last_seen_run_id),
        )
        .join(Job, Job.id == Observation.job_id)
        .where(
            Entity.engagement_id == run.engagement_id,
            Entity.status == EntityStatus.ACTIVE,
            Entity.type.in_(CHECKED_ENTITY_TYPES),
            Entity.last_seen_run_id != run.id,
        )
    ):
        check = check_for(_job_info(tool, params, resolutions), etype, key)
        if check is not None:
            entity_checks[entity_id].add(check)
    gone_entities = sorted(i for i, c in entity_checks.items() if coverage.covers_any(c))

    src, dst = aliased(Entity), aliased(Entity)
    rel_checks: dict[uuid.UUID, set[Check]] = defaultdict(set)
    for rel_id, rtype, source, target, tool, params, resolutions in await db.execute(
        select(
            Relationship.id,
            Relationship.type,
            src.key,
            dst.key,
            Job.tool,
            Job.params,
            Job.resolutions,
        )
        .select_from(Relationship)
        .join(src, src.id == Relationship.source_id)
        .join(dst, dst.id == Relationship.target_id)
        .join(
            Observation,
            (Observation.relationship_id == Relationship.id)
            & (Observation.run_id == Relationship.last_seen_run_id),
        )
        .join(Job, Job.id == Observation.job_id)
        .where(
            Relationship.engagement_id == run.engagement_id,
            Relationship.status == EntityStatus.ACTIVE,
            Relationship.type.in_(CHECKED_RELATIONS),
            Relationship.last_seen_run_id != run.id,
        )
    ):
        check = check_for(_job_info(tool, params, resolutions), f"rel:{rtype}", source, target)
        if check is not None:
            rel_checks[rel_id].add(check)
    gone_relations = sorted(i for i, c in rel_checks.items() if coverage.covers_any(c))

    if gone_entities:
        await db.execute(
            update(Entity).where(Entity.id.in_(gone_entities)).values(status=EntityStatus.MISSING)
        )
    if gone_relations:
        await db.execute(
            update(Relationship)
            .where(Relationship.id.in_(gone_relations))
            .values(status=EntityStatus.MISSING)
        )
    return {"entities": len(gone_entities), "relationships": len(gone_relations)}


async def reconcile(db: AsyncSession, run: Run) -> dict[str, Any]:
    """Reconcile a run that is completing. Returns the summary for `Run.summary["changes"]`."""
    against = await previous_completed(db, run)
    current = await load_view(db, run)
    changes = diff(await load_view(db, against) if against is not None else None, current)
    marked = await mark_missing(db, run, current.coverage)
    summary = {
        "against": str(against.id) if against is not None else None,
        **summarize(changes, SUMMARY_LIMIT),
        "marked_missing": marked,
    }
    org_id = await db.scalar(select(Engagement.org_id).where(Engagement.id == run.engagement_id))
    db.add(
        Event(
            org_id=org_id,
            engagement_id=run.engagement_id,
            kind="run.reconciled",
            payload={
                "run_id": str(run.id),
                "against": summary["against"],
                "counts": summary["counts"],
                "marked_missing": marked,
            },
        )
    )
    return summary
