"""Run API and playbook settings (step 13a). The worker side is in test_playbook_driver.py."""

import uuid

from sqlalchemy import select

from quiver.core.models import Event
from tests.api_helpers import activate


def test_a_run_needs_an_active_engagement(client, eng):
    resp = client.post(f"/engagements/{eng['id']}/runs")
    assert resp.status_code == 409 and "draft" in resp.json()["detail"]


def test_one_run_at_a_time(client, eng):
    activate(client, eng, "203.0.113.0/24")
    url = f"/engagements/{eng['id']}/runs"
    first = client.post(url)
    assert first.status_code == 202
    body = first.json()
    assert body["status"] == "running" and body["trigger"] == "on_demand"
    assert body["requested_by"] and body["jobs"] == {}
    assert client.post(url).status_code == 409
    listed = client.get(url).json()
    assert [r["id"] for r in listed] == [body["id"]]
    assert client.get(f"{url}/{body['id']}").json()["id"] == body["id"]


def test_runs_of_another_engagement_are_not_found(client, eng):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(f"/engagements/{eng['id']}/runs").json()
    other = client.post("/engagements", json={"name": "Other"}).json()
    assert client.get(f"/engagements/{other['id']}/runs/{run['id']}").status_code == 404
    assert client.get(f"/engagements/{eng['id']}/runs/{uuid.uuid4()}").status_code == 404
    resp = client.post(
        f"/engagements/{other['id']}/runs/{run['id']}/cancel", json={"reason": "not mine"}
    )
    assert resp.status_code == 404


def test_cancel_is_recorded_once(client, eng, run_db):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(f"/engagements/{eng['id']}/runs").json()
    url = f"/engagements/{eng['id']}/runs/{run['id']}/cancel"
    first = client.post(url, json={"reason": "client asked"}).json()
    again = client.post(url, json={"reason": "client asked twice"}).json()
    assert first["cancel_requested_at"] == again["cancel_requested_at"]

    async def go(db):
        rows = await db.scalars(select(Event).where(Event.kind.like("run.%")).order_by(Event.seq))
        return [(e.kind, e.payload.get("reason")) for e in rows]

    assert run_db(go) == [("run.started", None), ("run.cancel_requested", "client asked")]


def test_playbook_settings(client, eng, run_db):
    url = f"/engagements/{eng['id']}"
    defaults = client.get(url).json()["playbook_settings"]
    assert defaults["nuclei"] is True and defaults["content_discovery"] is False
    assert defaults["max_names"] == 1000

    resp = client.patch(
        url, json={"playbook_settings": {"content_discovery": True, "max_names": 50}}
    )
    assert resp.status_code == 200
    effective = resp.json()["playbook_settings"]
    assert effective["content_discovery"] is True and effective["max_names"] == 50
    assert effective["nuclei"] is True
    # Unchanged values make no event.
    client.patch(url, json={"playbook_settings": {"content_discovery": True, "max_names": 50}})

    for bad in ({"max_names": 0}, {"nuclei": "yes"}, {"exploit": True}):
        assert client.patch(url, json={"playbook_settings": bad}).status_code == 422

    async def go(db):
        rows = await db.scalars(
            select(Event).where(Event.kind == "engagement.playbook_settings_changed")
        )
        return [e.payload for e in rows]

    assert run_db(go) == [{"before": {}, "after": {"content_discovery": True, "max_names": 50}}]


def test_playbook_settings_schema(client):
    schema = client.get("/playbook-settings").json()
    assert set(schema) == {
        "nuclei",
        "content_discovery",
        "max_names",
        "max_scan_groups",
        "max_scan_networks",
        "max_web_hosts",
        "max_web_roots",
    }
    assert schema["max_names"]["maximum"] == 10_000
    assert schema["content_discovery"]["default"] is False


def test_jobs_can_be_listed_by_run(client, eng, run_db):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(f"/engagements/{eng['id']}/runs").json()
    url = f"/engagements/{eng['id']}/jobs"
    client.post(url, json={"tool": "port_scan", "params": {"targets": ["203.0.113.5"]}})

    async def tag(db):
        from quiver.core.models import Job

        job = await db.scalar(select(Job))
        job.run_id = uuid.UUID(run["id"])
        await db.commit()

    run_db(tag)
    client.post(url, json={"tool": "port_scan", "params": {"targets": ["203.0.113.6"]}})
    assert len(client.get(url).json()) == 2
    [job] = client.get(url, params={"run_id": run["id"]}).json()
    assert job["run_id"] == run["id"] and job["params"]["targets"] == ["203.0.113.5"]
