"""Reconciliation and the "what changed" diff (step 13b).

Pure tests build run views by hand; DB tests drive real runs through the playbook loop and
"complete" each job by recording what its parser would have, with the job's id, so the checks
behind each sighting are the jobs' own."""

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from quiver.core.graph.record import FindingIn, Link, Observed, record
from quiver.core.models import (
    Entity,
    EntityStatus,
    Event,
    Job,
    JobStatus,
    ParseStatus,
    Relationship,
)
from quiver.worker.reconcile import (
    EntityView,
    FindingView,
    RelationView,
    RunView,
    diff,
    summarize,
)
from quiver.worker.tracks.external.coverage import Check, Coverage, JobInfo
from tests.api_helpers import activate
from tests.test_playbook_driver import drive, run_row, settings, start  # noqa: F401

IP = "203.0.113.10"
SCAN = Check("port_scan", "--top-ports 100", IP)
SCAN_JOB = JobInfo("port_scan", {"targets": [IP], "top_ports": 100})


def ent(key, etype=None, checks=(), first=False, **attributes):
    return EntityView(
        key, etype or key.split(":", 1)[0], "in_scope", attributes, frozenset(checks), first
    )


def view(*items, jobs=(), rels=(), findings=()):
    return RunView(
        "r",
        {e.key: e for e in items},
        {(r.type, r.source, r.target): r for r in rels},
        {f.key: f for f in findings},
        Coverage(jobs),
    )


# --- pure diff ------------------------------------------------------------------------------


def test_first_run_is_all_new():
    b = view(ent("service:203.0.113.10:80/tcp", first=True), ent("domain:old.example.com"))
    changes = diff(None, b)
    assert [e["key"] for e in changes["entities"]["new"]] == ["service:203.0.113.10:80/tcp"]
    # Seen before (in a run that is not being compared), but there is nothing to compare with.
    assert changes["entities"]["reappeared"] == []


def test_missing_only_when_the_same_check_ran_again():
    svc = ent("service:203.0.113.10:443/tcp", checks=[SCAN])
    a = view(svc, ent("domain:www.example.com"))
    rerun = diff(a, view(jobs=[SCAN_JOB]))
    assert [e["key"] for e in rerun["entities"]["missing"]] == [svc.key]
    assert rerun["unchecked"]["entities"] == 1  # the domain: nothing is authoritative for it

    narrower = JobInfo("port_scan", {"targets": [IP], "top_ports": 10})
    assert diff(a, view(jobs=[narrower]))["entities"]["missing"] == []
    assert diff(a, view())["unchecked"]["entities"] == 2


def test_reappeared_and_changed():
    a = view(
        ent("service:203.0.113.10:80/tcp", product="nginx", version="1.25", extrainfo="x"),
        ent("web_endpoint:http://203.0.113.10:80/", title="Old", content_length=10),
    )
    b = view(
        ent("service:203.0.113.10:80/tcp", product="nginx", version="1.27", extrainfo="y"),
        ent("web_endpoint:http://203.0.113.10:80/", title="New", content_length=99),
        ent("service:203.0.113.10:22/tcp"),  # first seen in an earlier run
    )
    changes = diff(a, b)
    changed = {e["key"]: e["changes"] for e in changes["entities"]["changed"]}
    assert changed == {
        "service:203.0.113.10:80/tcp": {"version": {"before": "1.25", "after": "1.27"}},
        "web_endpoint:http://203.0.113.10:80/": {"title": {"before": "Old", "after": "New"}},
    }
    assert [e["key"] for e in changes["entities"]["reappeared"]] == ["service:203.0.113.10:22/tcp"]


def test_attributes_only_one_side_reports_are_not_changes():
    a = view(ent("service:203.0.113.10:80/tcp", version="1.25"))
    b = view(ent("service:203.0.113.10:80/tcp", product="nginx"))
    assert diff(a, b)["entities"]["changed"] == []


def test_dns_moves_are_relationship_changes():
    check = Check("dns_resolve", "", "www.example.com")
    old = RelationView("resolves_to", "domain:www.example.com", "host:203.0.113.10", {check})
    new = RelationView(
        "resolves_to", "domain:www.example.com", "host:203.0.113.20", first_seen_here=True
    )
    names = RelationView(
        "names", "certificate:" + "a" * 64, "domain:x.example.com", first_seen_here=True
    )
    job = JobInfo("dns_resolve", {"hosts": ["www.example.com"]})
    changes = diff(view(rels=[old]), view(rels=[new, names], jobs=[job]))
    assert changes["relationships"]["missing"] == [
        {"type": "resolves_to", "source": "domain:www.example.com", "target": "host:203.0.113.10"}
    ]
    # `names` is not a checked relationship: never listed.
    assert [r["target"] for r in changes["relationships"]["new"]] == ["host:203.0.113.20"]
    assert diff(view(rels=[old]), view())["unchecked"]["relationships"] == 1


def test_finding_categories():
    nuclei = Check("nuclei_scan", "discovery", "http://203.0.113.10:80/")
    job = JobInfo("nuclei_scan", {"url": "http://203.0.113.10/", "profile": "discovery"})

    def f(key, severity="medium", checks=(nuclei,), first=False):
        return FindingView(
            key,
            key,
            "web_endpoint:http://203.0.113.10:80/x",
            key,
            severity,
            frozenset(checks),
            first,
        )

    a = view(findings=[f("gone"), f("kept"), f("unrun", checks=())])
    b = view(findings=[f("kept", "high"), f("fresh", first=True), f("back")], jobs=[job])
    changes = diff(a, b)["findings"]
    assert [x["key"] for x in changes["not_seen_again"]] == ["gone"]
    assert [x["key"] for x in changes["new"]] == ["fresh"]
    assert [x["key"] for x in changes["reappeared"]] == ["back"]
    assert [(x["key"], x["before"], x["after"]) for x in changes["severity_changed"]] == [
        ("kept", "medium", "high")
    ]
    assert diff(a, b)["unchecked"]["findings"] == 1


def test_summary_counts_everything_and_caps_lists():
    b = view(*(ent(f"domain:n{i}.example.com", first=True) for i in range(30)))
    summary = summarize(diff(None, b), 20)
    assert summary["counts"]["entities"]["new"] == 30
    assert len(summary["entities"]["new"]) == 20 and summary["truncated"]
    assert summary["counts"]["unchecked"] == {"entities": 0, "relationships": 0, "findings": 0}
    assert not summarize(diff(None, b), 30)["truncated"]


# --- through real runs (DB) -----------------------------------------------------------------

SVC80, SVC443 = f"service:{IP}:80/tcp", f"service:{IP}:443/tcp"
HTTP_ROOT, HTTPS_ROOT = f"http://{IP}:80/", f"https://{IP}:443/"
CERT = "a" * 64


@pytest.fixture
def ip_only(client, eng):
    activate(client, eng, "203.0.113.0/24")
    return eng


def finish(run_db, eng, run_id, sightings):
    """Finish every unfinished job of the run: `sightings(job)` returns what its parser would
    record (entities, links, findings), or None for a job that failed."""

    async def go(db):
        jobs = list(
            await db.scalars(
                select(Job)
                .where(
                    Job.run_id == uuid.UUID(run_id),
                    Job.status.not_in([s for s in JobStatus if s.final]),
                )
                .order_by(Job.tool, Job.id)
            )
        )
        for job in jobs:
            seen = sightings(job)
            job.finished_at = datetime.now(UTC)
            if seen is None:
                job.status = JobStatus.FAILED
                continue
            job.status, job.parse_status = JobStatus.SUCCEEDED, ParseStatus.PARSED
            entities, links, findings = seen
            if entities or links or findings:
                await record(
                    db,
                    uuid.UUID(eng["id"]),
                    source=f"parser:{job.tool}",
                    entities=entities,
                    links=links,
                    findings=findings,
                    job_id=job.id,
                    run_id=job.run_id,
                )
        await db.commit()
        return [(j.tool, j.params) for j in jobs]

    return run_db(go)


def svc(port, **attrs):
    return Observed("service", {"ip": IP, "port": port, "protocol": "tcp", **attrs})


def host():
    return Observed("host", {"ip": IP})


def web(url, **attrs):
    return Observed("web_endpoint", {"url": url, **attrs})


def world(*, https=True, version="1.25", title="Old", scan_fails=False):
    """What each tool sees of a lab at 203.0.113.10: nginx on 80 (and 443 with a certificate)."""

    def sightings(job):
        if job.tool == "port_scan":
            if scan_fails:
                return None
            services = [svc(80, product="nginx", version=version)]
            if https:
                services.append(svc(443, product="nginx", version=version))
            return [host(), *services], [Link("exposes", host(), s) for s in services], []
        if job.tool == "http_probe":
            out, links = [], []
            for port in job.params["ports"]:
                url = HTTP_ROOT if port == 80 else HTTPS_ROOT
                out.append(web(url, title=title, status_code=200))
                links.append(Link("serves", svc(port), web(url)))
            return out, links, []
        if job.tool == "tls_scan":
            cert = Observed("certificate", {"sha256": CERT})
            return [cert], [Link("presents", svc(443), cert)], []
        if job.tool == "nuclei_scan":
            url = job.params["url"]
            finding = FindingIn("git-config", web(url + ".git/config"), "Git config", "medium")
            return [], [], [finding] if url == HTTP_ROOT else []
        return [], [], []

    return sightings


def play(client, eng, settings, run_db, sightings):  # noqa: F811
    """One whole run; returns the completed run's id."""
    run = start(client, eng)
    while drive(settings) and run_row(run_db, run["id"]).status == "running":
        finish(run_db, eng, run["id"], sightings)
    assert run_row(run_db, run["id"]).status == "completed"
    return run["id"]


def statuses(run_db, eng):
    async def go(db):
        ents = await db.execute(
            select(Entity.key, Entity.status).where(Entity.engagement_id == uuid.UUID(eng["id"]))
        )
        src = select(Entity.key).where(Entity.id == Relationship.source_id).scalar_subquery()
        dst = select(Entity.key).where(Entity.id == Relationship.target_id).scalar_subquery()
        rels = await db.execute(select(Relationship.type, src, dst, Relationship.status))
        return dict(ents.all()), {(t, s, d): st for t, s, d, st in rels}

    return run_db(go)


def test_a_closed_port_goes_missing_and_comes_back(client, ip_only, settings, run_db):  # noqa: F811
    first = play(client, ip_only, settings, run_db, world())
    second = play(
        client, ip_only, settings, run_db, world(https=False, version="1.27", title="New")
    )

    url = f"/engagements/{ip_only['id']}/runs/{second}"
    changes = client.get(url).json()["summary"]["changes"]
    assert changes["against"] == first
    ents = changes["entities"]
    assert [e["key"] for e in ents["missing"]] == [SVC443]
    assert {e["key"]: e["changes"] for e in ents["changed"]} == {
        SVC80: {"version": {"before": "1.25", "after": "1.27"}},
        f"web_endpoint:{HTTP_ROOT}": {"title": {"before": "Old", "after": "New"}},
    }
    assert changes["relationships"]["missing"] == [
        {"type": "exposes", "source": f"host:{IP}", "target": SVC443}
    ]
    assert [f["entity"] for f in changes["findings"]["not_seen_again"]] == []  # still found
    # Not probed again (443 was closed), so not called gone: the HTTPS root, its certificate,
    # `serves` and `presents`, and the HTTPS finding (none here).
    assert changes["counts"]["unchecked"] == {"entities": 2, "relationships": 2, "findings": 0}
    assert changes["marked_missing"] == {"entities": 1, "relationships": 1}

    ents_now, rels_now = statuses(run_db, ip_only)
    assert ents_now[SVC443] is EntityStatus.MISSING
    assert ents_now[f"web_endpoint:{HTTPS_ROOT}"] is EntityStatus.ACTIVE
    assert rels_now[("exposes", f"host:{IP}", SVC443)] is EntityStatus.MISSING
    assert rels_now[("presents", SVC443, f"certificate:{CERT}")] is EntityStatus.ACTIVE

    page = client.get(f"/engagements/{ip_only['id']}/entities?status=missing").json()
    assert [e["key"] for e in page["items"]] == [SVC443]

    third = play(client, ip_only, settings, run_db, world())
    back = client.get(f"/engagements/{ip_only['id']}/runs/{third}").json()["summary"]["changes"]
    assert [e["key"] for e in back["entities"]["reappeared"]] == [
        f"certificate:{CERT}",
        SVC443,
        f"web_endpoint:{HTTPS_ROOT}",
    ]
    ents_now, rels_now = statuses(run_db, ip_only)
    assert ents_now[SVC443] is EntityStatus.ACTIVE
    assert rels_now[("exposes", f"host:{IP}", SVC443)] is EntityStatus.ACTIVE


def test_a_finding_not_seen_again(client, ip_only, settings, run_db):  # noqa: F811
    play(client, ip_only, settings, run_db, world())
    quiet = world()

    def fixed(job):
        seen = quiet(job)
        return (seen[0], seen[1], []) if job.tool == "nuclei_scan" else seen

    second = play(client, ip_only, settings, run_db, fixed)
    changes = client.get(f"/engagements/{ip_only['id']}/runs/{second}/diff").json()
    assert [(f["issue_type"], f["entity"]) for f in changes["findings"]["not_seen_again"]] == [
        ("git-config", f"web_endpoint:{HTTP_ROOT}.git/config")
    ]
    assert changes["data_trust"]


def test_items_last_seen_runs_ago_still_go_missing(client, ip_only, settings, run_db):  # noqa: F811
    play(client, ip_only, settings, run_db, world())
    # The scan fails: nothing is checked, nothing goes missing.
    second = play(client, ip_only, settings, run_db, world(scan_fails=True))
    assert client.get(f"/engagements/{ip_only['id']}/runs/{second}").json()["summary"]["changes"][
        "marked_missing"
    ] == {"entities": 0, "relationships": 0}
    assert statuses(run_db, ip_only)[0][SVC443] is EntityStatus.ACTIVE
    # The next scan works and 443 is closed: last seen two runs ago, now missing.
    play(client, ip_only, settings, run_db, world(https=False))
    assert statuses(run_db, ip_only)[0][SVC443] is EntityStatus.MISSING


def test_a_cancelled_run_is_not_reconciled(client, ip_only, settings, run_db):  # noqa: F811
    play(client, ip_only, settings, run_db, world())
    run = start(client, ip_only)
    drive(settings)  # scan stage
    url = f"/engagements/{ip_only['id']}/runs/{run['id']}"
    assert client.post(f"{url}/cancel", json={"reason": "operator test"}).status_code == 202
    drive(settings)
    done = client.get(url).json()
    assert done["status"] == "cancelled" and "changes" not in done["summary"]
    assert statuses(run_db, ip_only)[0][SVC443] is EntityStatus.ACTIVE

    async def kinds(db):
        rows = await db.scalars(select(Event).where(Event.kind == "run.reconciled"))
        return [e.payload["run_id"] for e in rows]

    assert run["id"] not in run_db(kinds)
    assert client.get(f"{url}/diff").status_code == 409


def test_diff_api(client, ip_only, settings, run_db):  # noqa: F811
    first = play(client, ip_only, settings, run_db, world())
    second = play(client, ip_only, settings, run_db, world(https=False))
    base = f"/engagements/{ip_only['id']}/runs"

    body = client.get(f"{base}/{first}/diff").json()
    assert body["against"] is None and body["counts"]["entities"]["new"] > 0

    body = client.get(f"{base}/{second}/diff").json()
    assert body["against"] == first and body["counts"]["entities"]["missing"] == 1

    # An explicit baseline, here a later run: what run 1 saw beyond run 2 was first seen in
    # run 1, so it is new rather than reappeared; nothing run 2 saw is missing from run 1.
    body = client.get(f"{base}/{first}/diff", params={"against": second}).json()
    assert body["against"] == second
    assert SVC443 in [e["key"] for e in body["entities"]["new"]]
    assert body["counts"]["entities"]["reappeared"] == body["counts"]["entities"]["missing"] == 0

    small = client.get(f"{base}/{first}/diff", params={"limit": 1}).json()
    assert len(small["entities"]["new"]) == 1 and small["truncated"]

    assert client.get(f"{base}/{first}/diff", params={"against": first}).status_code == 409
    assert client.get(f"{base}/{uuid.uuid4()}/diff").status_code == 404
    assert (
        client.get(f"{base}/{first}/diff", params={"against": str(uuid.uuid4())}).status_code == 404
    )
    other = client.post("/engagements", json={"name": "Other"}).json()
    assert client.get(f"/engagements/{other['id']}/runs/{first}/diff").status_code == 404


def test_url_only_scope_gets_no_suggestion_for_the_address(client, eng, run_db):
    """Content discovery under a URL-only scope entry used to record a host-level service, whose
    address was out of scope and so became a scope suggestion (open since step 12c)."""
    from quiver.worker.tracks.external.parsers import ffuf
    from tests.test_parsers_external import FFUF, WWW_LAB, fixture

    activate(client, eng, FFUF["url"])
    parsed = ffuf.parse(fixture("ffuf", "lab"), FFUF, resolutions=WWW_LAB)

    async def go(db):
        await record(
            db,
            uuid.UUID(eng["id"]),
            source="parser:ffuf",
            entities=list(parsed.entities),
            links=list(parsed.links),
        )
        await db.commit()

    run_db(go)
    values = [s["value"] for s in client.get(f"/engagements/{eng['id']}/suggestions").json()]
    assert "203.0.113.10" not in values
    assert "evil.example.org" in values  # the off-site redirect is still worth a look
