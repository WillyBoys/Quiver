"""Runs through the baseline playbook (step 13a): the API records a run, the worker's playbook
loop plans each stage from scope and from what this run recorded, waits until every job of the
run is final and parsed, and finishes the run. Jobs are "completed" here by hand (marked
succeeded and parsed, with what their parser would have recorded), so the test is about the
driver, not the tools; test_scheduler_parse.py covers tools end to end."""

import asyncio
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from quiver.core.config import Settings
from quiver.core.db import make_engine, make_sessionmaker
from quiver.core.graph.record import Link, Observed, record
from quiver.core.models import Event, Job, JobStatus, ParseStatus, Run, RunStatus
from quiver.core.policy.providers import ProviderIndex
from quiver.core.policy.resolve import StaticResolver
from quiver.worker.scheduler import Scheduler
from tests.api_helpers import activate


@pytest.fixture
def settings(migrated_db, secret_key_file, tmp_path):
    specs, output = tmp_path / "specs", tmp_path / "output"
    specs.mkdir()
    output.mkdir()
    return Settings(
        database_url=migrated_db,
        secret_key_file=secret_key_file,
        job_spec_dir=specs,
        job_output_dir=output,
    )


@pytest.fixture
def active(client, eng):
    activate(client, eng, "*.example.com", "203.0.113.0/24")
    return eng


def drive(settings) -> int:
    """One pass of the playbook loop."""

    async def go():
        engine = make_engine(settings)
        try:
            scheduler = Scheduler(
                make_sessionmaker(engine),
                settings,
                resolver=StaticResolver({}),
                providers=ProviderIndex({}, {}),
            )
            return await scheduler.playbook()
        finally:
            await engine.dispose()

    return asyncio.run(go())


def start(client, eng):
    resp = client.post(f"/engagements/{eng['id']}/runs")
    assert resp.status_code == 202, resp.text
    return resp.json()


def run_row(run_db, run_id) -> Run:
    async def go(db):
        return await db.get(Run, uuid.UUID(run_id))

    return run_db(go)


def run_jobs(run_db, run_id, *, final=None) -> list[Job]:
    async def go(db):
        rows = await db.scalars(
            select(Job).where(Job.run_id == uuid.UUID(run_id)).order_by(Job.created_at, Job.id)
        )
        jobs = list(rows)
        if final is not None:
            jobs = [j for j in jobs if j.status.final == final]
        return jobs

    return run_db(go)


def planned(run_db, run_id, requester) -> list[tuple[str, dict]]:
    return sorted(
        ((j.tool, j.params) for j in run_jobs(run_db, run_id) if j.requester == requester),
        key=repr,
    )


def complete(run_db, eng, run_id, *, entities=(), links=(), status=JobStatus.SUCCEEDED):
    """Finish every unfinished job of the run and record what their parsers would have."""

    async def go(db):
        rows = await db.scalars(
            select(Job).where(
                Job.run_id == uuid.UUID(run_id),
                Job.status.not_in([s for s in JobStatus if s.final]),
            )
        )
        for job in rows:
            job.status = status
            job.finished_at = datetime.now(UTC)
            job.parse_status = ParseStatus.PARSED
        if entities or links:
            await record(
                db,
                uuid.UUID(eng["id"]),
                source="parser:test",
                entities=list(entities),
                links=list(links),
                run_id=uuid.UUID(run_id),
            )
        await db.commit()

    run_db(go)


def set_job(run_db, run_id, **fields):
    async def go(db):
        job = await db.scalar(
            select(Job).where(Job.run_id == uuid.UUID(run_id)).order_by(Job.id).limit(1)
        )
        for k, v in fields.items():
            setattr(job, k, v)
        await db.commit()

    run_db(go)


def run_events(run_db, run_id) -> list[tuple[str, dict]]:
    async def go(db):
        rows = await db.scalars(select(Event).where(Event.kind.like("run.%")).order_by(Event.seq))
        return [(e.kind, e.payload) for e in rows if e.payload.get("run_id") == run_id]

    return run_db(go)


def dom(name):
    return Observed("domain", {"name": name})


def host(ip):
    return Observed("host", {"ip": ip})


def svc(ip, port, **attrs):
    return Observed("service", {"ip": ip, "port": port, "protocol": "tcp", **attrs})


def web(url, **attrs):
    return Observed("web_endpoint", {"url": url, **attrs})


def walk_to_web(client, eng, settings, run_db, run_id):
    """Drive a run through recon, resolve, scan and probe with a small target."""
    assert drive(settings) == 1
    assert planned(run_db, run_id, "playbook:recon") == [
        ("cert_transparency", {"domain": "example.com", "max_minutes": 10}),
        ("subdomain_enum", {"domain": "example.com", "max_minutes": 10}),
    ]
    complete(run_db, eng, run_id, entities=[dom("www.example.com"), dom("api.example.com")])

    assert drive(settings) == 1
    assert planned(run_db, run_id, "playbook:resolve") == [
        ("dns_resolve", {"hosts": ["api.example.com", "www.example.com"]})
    ]
    complete(
        run_db,
        eng,
        run_id,
        links=[
            Link("resolves_to", dom("www.example.com"), host("203.0.113.10")),
            Link("resolves_to", dom("api.example.com"), host("203.0.113.10")),
        ],
    )

    assert drive(settings) == 1
    scans = planned(run_db, run_id, "playbook:scan")
    assert [(tool, p["targets"]) for tool, p in scans] == [("port_scan", ["203.0.113.0/24"])]
    complete(
        run_db,
        eng,
        run_id,
        entities=[
            svc("203.0.113.10", 80, name="http"),
            svc("203.0.113.10", 443),
            svc("203.0.113.10", 9000, tunnel="ssl"),  # TLS on a port only nmap knows about
        ],
    )

    assert drive(settings) == 1
    probes = planned(run_db, run_id, "playbook:probe")
    assert [(t, p["host"], p["ports"]) for t, p in probes] == [
        ("http_probe", "203.0.113.10", [80, 443, 9000]),
        ("http_probe", "api.example.com", [80, 443, 9000]),
        ("http_probe", "www.example.com", [80, 443, 9000]),
        ("tls_scan", "203.0.113.10", [443, 9000]),
        ("tls_scan", "api.example.com", [443, 9000]),
        ("tls_scan", "www.example.com", [443, 9000]),
    ]
    complete(
        run_db,
        eng,
        run_id,
        entities=[
            web("https://www.example.com:443/", status_code=200),
            web("https://www.example.com:443/login", status_code=200),  # not a root
        ],
    )


def test_a_run_goes_through_every_stage(client, active, settings, run_db):
    run = start(client, active)
    assert run["status"] == "running" and run["stage"] is None
    assert run["stages"] == ["recon", "resolve", "scan", "probe", "web"]
    walk_to_web(client, active, settings, run_db, run["id"])

    assert drive(settings) == 1
    assert planned(run_db, run["id"], "playbook:web") == [
        (
            "nuclei_scan",
            {"url": "https://www.example.com:443/", "profile": "discovery", "rate_limit": 30},
        )
    ]
    complete(run_db, active, run["id"])
    assert drive(settings) == 1

    done = client.get(f"/engagements/{active['id']}/runs/{run['id']}").json()
    assert done["status"] == "completed" and done["finished_at"]
    assert done["jobs"]["probe"] == {"succeeded": 6}
    assert done["summary"]["jobs"]["port_scan"] == {"succeeded": 1}
    assert done["summary"]["stages"]["scan"]["notes"]["address_sets_covered_by_ip_entries"] == 1
    assert done["summary"]["stages"]["web"]["notes"] == {}  # only roots were planned
    kinds = [k for k, _ in run_events(run_db, run["id"])]
    assert kinds == (
        ["run.started"] + ["run.stage_started"] * 5 + ["run.reconciled", "run.completed"]
    )
    # The first run is compared with nothing: everything it saw is new.
    changes = done["summary"]["changes"]
    # 2 names, 1 host, 3 services, 2 URLs
    assert changes["against"] is None and changes["counts"]["entities"]["new"] == 8
    assert drive(settings) == 0  # nothing left to do


def test_jobs_are_tagged_with_their_run_and_stage(client, active, settings, run_db):
    run = start(client, active)
    drive(settings)
    jobs = run_jobs(run_db, run["id"])
    assert {j.requester for j in jobs} == {"playbook:recon"}
    assert all(j.status is JobStatus.SUBMITTED and j.argv for j in jobs)


@pytest.mark.parametrize(
    "fields",
    [
        {"status": JobStatus.AWAITING_APPROVAL},
        {"status": JobStatus.DEFERRED},
        {"status": JobStatus.RUNNING},
        {"status": JobStatus.SUCCEEDED, "parse_status": ParseStatus.PENDING},
    ],
    ids=["approval", "deferred", "running", "parse-pending"],
)
def test_a_stage_waits_for_every_job(client, active, settings, run_db, fields):
    run = start(client, active)
    drive(settings)
    complete(run_db, active, run["id"])
    set_job(run_db, run["id"], **fields)
    assert drive(settings) == 0
    assert run_row(run_db, run["id"]).stage == "recon"
    set_job(run_db, run["id"], status=JobStatus.SUCCEEDED, parse_status=ParseStatus.PARSED)
    assert drive(settings) == 1
    assert run_row(run_db, run["id"]).stage == "scan"  # nothing to resolve: skipped


def test_follow_up_jobs_keep_the_stage_open(client, active, settings, run_db):
    run = start(client, active)
    drive(settings)
    complete(run_db, active, run["id"])

    async def follow_up(db):
        db.add(
            Job(
                engagement_id=uuid.UUID(active["id"]),
                tool="content_discovery",
                params={"url": "https://www.example.com/a/"},
                argv=["x"],
                requester="follow-up:parent",
                status=JobStatus.QUEUED,
                run_id=uuid.UUID(run["id"]),
            )
        )
        await db.commit()

    run_db(follow_up)
    assert drive(settings) == 0
    detail = client.get(f"/engagements/{active['id']}/runs/{run['id']}").json()
    assert detail["jobs"]["follow-up"] == {"queued": 1}


def test_failed_and_denied_jobs_do_not_stop_the_run(client, active, settings, run_db):
    run = start(client, active)
    drive(settings)
    complete(run_db, active, run["id"], status=JobStatus.DENIED)
    assert drive(settings) == 1
    # Nothing recorded, so nothing to resolve; the CIDR is still scanned.
    assert run_row(run_db, run["id"]).stage == "scan"
    skipped = [p for k, p in run_events(run_db, run["id"]) if k == "run.stage_skipped"]
    assert [p["stage"] for p in skipped] == ["resolve"]


def test_empty_stages_are_skipped_to_completion(client, eng, settings, run_db):
    activate(client, eng, "198.51.100.7")  # one address: no recon, nothing to resolve
    run = start(client, eng)
    assert drive(settings) == 1
    assert run_row(run_db, run["id"]).stage == "scan"
    complete(run_db, eng, run["id"])  # nothing open
    assert drive(settings) == 1
    row = run_row(run_db, run["id"])
    assert row.status is RunStatus.COMPLETED
    assert set(row.summary["stages"]) == {"recon", "resolve", "scan", "probe", "web"}
    assert row.summary["stages"]["probe"] == {"jobs": 0, "notes": {}}


def test_cancel_stops_waiting_and_running_jobs(client, active, settings, run_db):
    run = start(client, active)
    drive(settings)
    set_job(run_db, run["id"], status=JobStatus.RUNNING)
    url = f"/engagements/{active['id']}/runs/{run['id']}"
    assert client.post(f"{url}/cancel", json={"reason": "x"}).status_code == 422
    assert client.post(f"{url}/cancel", json={"reason": "wrong target"}).status_code == 202

    assert drive(settings) == 0  # the running job is asked to stop first
    jobs = run_jobs(run_db, run["id"])
    assert sorted(j.status for j in jobs) == [JobStatus.CANCELLED, JobStatus.RUNNING]
    assert next(j for j in jobs if j.status is JobStatus.RUNNING).cancel_requested_at
    assert run_row(run_db, run["id"]).status is RunStatus.RUNNING

    set_job(run_db, run["id"], status=JobStatus.CANCELLED)  # the executor stopped it
    complete(run_db, active, run["id"], status=JobStatus.CANCELLED)
    assert drive(settings) == 1
    row = run_row(run_db, run["id"])
    assert (
        row.status is RunStatus.CANCELLED
        and row.summary["reason"] == "run cancelled by the operator"
    )
    assert client.post(f"{url}/cancel", json={"reason": "again please"}).status_code == 409


def test_kill_switch_cancels_the_run(client, active, settings, run_db):
    run = start(client, active)
    drive(settings)
    resp = client.put(
        f"/engagements/{active['id']}/kill-switch", json={"engaged": True, "reason": "client call"}
    )
    assert resp.status_code == 200
    assert drive(settings) == 1
    row = run_row(run_db, run["id"])
    assert row.status is RunStatus.CANCELLED and row.summary["reason"] == "kill switch engaged"
    assert all(j.status is JobStatus.CANCELLED for j in run_jobs(run_db, run["id"]))


def test_content_discovery_when_enabled(client, active, settings, run_db):
    resp = client.patch(
        f"/engagements/{active['id']}", json={"playbook_settings": {"content_discovery": True}}
    )
    assert resp.status_code == 200
    run = start(client, active)
    walk_to_web(client, active, settings, run_db, run["id"])
    drive(settings)
    tools = [t for t, _ in planned(run_db, run["id"], "playbook:web")]
    assert tools == ["content_discovery", "nuclei_scan"]


def test_a_second_run_plans_the_same_jobs(client, active, settings, run_db):
    first = start(client, active)
    walk_to_web(client, active, settings, run_db, first["id"])
    drive(settings)
    complete(run_db, active, first["id"])
    drive(settings)
    assert run_row(run_db, first["id"]).status is RunStatus.COMPLETED

    second = start(client, active)
    walk_to_web(client, active, settings, run_db, second["id"])  # asserts the same plans
    drive(settings)
    assert planned(run_db, second["id"], "playbook:web") == planned(
        run_db, first["id"], "playbook:web"
    )
