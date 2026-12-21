"""Agent runs API (step 14). The worker side is in test_agent_runner.py."""

import uuid

import pytest
from sqlalchemy import select, update

from quiver.core.models import AgentRun, AgentRunStatus, Engagement, Event
from tests.api_helpers import activate


def url(eng, path=""):
    return f"/engagements/{eng['id']}/agent-runs{path}"


def test_a_run_needs_an_active_engagement(client, eng):
    resp = client.post(url(eng), json={"task": "List the hosts."})
    assert resp.status_code == 409 and "draft" in resp.json()["detail"]


@pytest.mark.parametrize("scope", ["engagement", "global"])
def test_no_runs_under_a_kill_switch(client, eng, scope):
    activate(client, eng, "203.0.113.0/24")
    target = f"/engagements/{eng['id']}/kill-switch" if scope == "engagement" else "/kill-switch"
    assert client.put(target, json={"engaged": True, "reason": "incident"}).status_code == 200
    resp = client.post(url(eng), json={"task": "List the hosts."})
    assert resp.status_code == 409 and "kill switch" in resp.json()["detail"]


@pytest.mark.parametrize(
    "body",
    [{"task": "hi"}, {"task": "x" * 4001}, {"task": "List hosts", "role": "root"}, {}],
)
def test_request_is_validated(client, eng, body):
    activate(client, eng, "203.0.113.0/24")
    assert client.post(url(eng), json=body).status_code == 422


def test_request_list_get(client, eng, settings):
    activate(client, eng, "203.0.113.0/24")
    resp = client.post(url(eng), json={"task": "Which web servers are in scope?"})
    assert resp.status_code == 202
    run = resp.json()
    assert run["status"] == "queued" and run["role"] == "analyst"
    assert run["model"] == settings.agent_model and run["requested_by"]
    assert run["result_trust"].startswith("written by the model")
    assert [r["id"] for r in client.get(url(eng)).json()] == [run["id"]]
    assert client.get(url(eng), params={"status": "completed"}).json() == []
    assert client.get(url(eng, f"/{run['id']}")).json()["task"] == run["task"]


def test_other_engagements_and_unknown_ids_are_not_found(client, eng):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(url(eng), json={"task": "List the hosts."}).json()
    other = client.post("/engagements", json={"name": "Other"}).json()
    assert client.get(url(other, f"/{run['id']}")).status_code == 404
    assert client.get(url(other, f"/{run['id']}/events")).status_code == 404
    assert client.get(url(eng, f"/{uuid.uuid4()}")).status_code == 404
    resp = client.post(url(other, f"/{run['id']}/cancel"), json={"reason": "not mine"})
    assert resp.status_code == 404


def test_cancel_once_and_not_after_the_end(client, eng, run_db):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(url(eng), json={"task": "List the hosts."}).json()
    cancel = url(eng, f"/{run['id']}/cancel")
    first = client.post(cancel, json={"reason": "wrong task"}).json()
    again = client.post(cancel, json={"reason": "wrong task again"}).json()
    assert (
        first["cancel_requested_at"]
        and first["cancel_requested_at"] == again["cancel_requested_at"]
    )

    async def finish(db):
        await db.execute(
            update(AgentRun)
            .where(AgentRun.id == uuid.UUID(run["id"]))
            .values(status=AgentRunStatus.CANCELLED)
        )
        await db.commit()

    run_db(finish)
    resp = client.post(cancel, json={"reason": "late"})
    assert resp.status_code == 409 and "cancelled" in resp.json()["detail"]


def test_events_are_this_runs_in_order_and_paged(client, eng, run_db):
    activate(client, eng, "203.0.113.0/24")
    run = client.post(url(eng), json={"task": "List the hosts."}).json()
    other = client.post(url(eng), json={"task": "Something else"}).json()
    client.post(url(eng, f"/{run['id']}/cancel"), json={"reason": "stop it"})

    async def add(db):
        org_id = await db.scalar(select(Engagement.org_id).where(Engagement.id == eng_id))
        for i in range(3):
            db.add(
                Event(
                    org_id=org_id,
                    engagement_id=eng_id,
                    kind="agent.text",
                    payload={"agent_run_id": run["id"], "text": f"part {i}"},
                )
            )
        await db.commit()

    eng_id = uuid.UUID(eng["id"])
    run_db(add)
    page = client.get(url(eng, f"/{run['id']}/events")).json()
    kinds = [e["kind"] for e in page["items"]]
    assert kinds == [
        "agent_run.requested",
        "agent_run.cancel_requested",
        "agent.text",
        "agent.text",
        "agent.text",
    ]
    assert page["next_after"] is None and page["data_trust"].startswith("written by the model")
    first = client.get(url(eng, f"/{run['id']}/events"), params={"limit": 2}).json()
    assert len(first["items"]) == 2 and first["next_after"] == first["items"][1]["seq"]
    rest = client.get(
        url(eng, f"/{run['id']}/events"), params={"after": first["next_after"]}
    ).json()
    assert [e["kind"] for e in rest["items"]] == kinds[2:]
    others = client.get(url(eng, f"/{other['id']}/events")).json()["items"]
    assert [e["kind"] for e in others] == ["agent_run.requested"]
