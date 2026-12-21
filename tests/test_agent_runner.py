"""The worker's agent runner (step 14), end to end without the bridge: a fake runtime plays
the session and calls the real MCP server with the run's token."""

import asyncio
import socket
import uuid
from datetime import UTC, datetime

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import create_async_engine

from quiver.core.agent_protocol import AgentEvent, SessionRequest
from quiver.core.config import Settings
from quiver.core.db import make_sessionmaker
from quiver.core.graph.record import Observed, record
from quiver.core.models import (
    AgentRun,
    AgentRunStatus,
    Engagement,
    EngagementStatus,
    Event,
    Organization,
)
from quiver.worker.agents.bridge_client import BridgeError
from quiver.worker.agents.mcp_server import TokenRegistry, build_app
from quiver.worker.agents.runner import UNTRUSTED, AgentRunner
from quiver.worker.tracks.external.roles import Role
from tests.api_helpers import activate


class FakeRuntime:
    """Plays a session. mode: ok | is_error | raises | no_result | block."""

    def __init__(self, mode="ok"):
        self.mode = mode
        self.requests: list[SessionRequest] = []
        self.closed = asyncio.Event()
        self.started = asyncio.Event()

    async def run(self, request):
        self.requests.append(request)
        try:
            self.started.set()
            yield AgentEvent(kind="started", session_id="sess-1", model=request.model)
            if self.mode == "raises":
                raise BridgeError("bridge refused the session (503): not configured")
            if self.mode == "block":
                await asyncio.Event().wait()
            http = httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {request.mcp_token.get_secret_value()}"}
            )
            async with Client(streamable_http_client(request.mcp_url, http_client=http)) as mcp:
                result = await mcp.call_tool("query_assets", {"type": "domain"})
            yield AgentEvent(
                kind="tool_use", name="mcp__quiver__query_assets", tool_use_id="t1", input={}
            )
            yield AgentEvent(kind="tool_result", tool_use_id="t1", text=result.content[0].text)
            yield AgentEvent(kind="text", text="One domain: www.example.com.")
            if self.mode == "no_result":
                return
            yield AgentEvent(
                kind="result",
                subtype="error_max_turns" if self.mode == "is_error" else "success",
                is_error=self.mode == "is_error",
                session_id="sess-1",
                num_turns=2,
                cost_usd=0.0421,
                usage={"input_tokens": 100, "output_tokens": 50},
                text="One domain: www.example.com.",
            )
        finally:
            self.closed.set()


@pytest.fixture
def active(client, eng, run_db):
    activate(client, eng, "*.example.com")

    async def go(db):
        await record(
            db,
            uuid.UUID(eng["id"]),
            source="parser:test",
            entities=[Observed("domain", {"name": "www.example.com"})],
        )
        await db.commit()

    run_db(go)
    return eng


def request_run(client, eng, task="Which domains are in scope?"):
    resp = client.post(f"/engagements/{eng['id']}/agent-runs", json={"task": task})
    assert resp.status_code == 202, resp.text
    return uuid.UUID(resp.json()["id"])


class Harness:
    def __init__(self, database_url, runtime, roles=None, **settings):
        self.database_url = database_url
        self.runtime = runtime
        self.roles = roles
        self.settings = settings
        self.registry = TokenRegistry()

    async def __aenter__(self):
        self.engine = create_async_engine(self.database_url)
        self.sm = make_sessionmaker(self.engine)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        app = build_app(self.sm, self.registry, allowed_hosts=[f"127.0.0.1:{port}"])
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        )
        self.task = asyncio.create_task(self.server.serve())
        while not self.server.started:
            await asyncio.sleep(0.01)
        settings = Settings(
            database_url=self.database_url,
            mcp_url=f"http://127.0.0.1:{port}/mcp",
            agent_model="claude-test-1",
            **self.settings,
        )
        self.runner = AgentRunner(self.sm, settings, self.runtime, self.registry, roles=self.roles)
        return self

    async def __aexit__(self, *exc):
        await self.runner.shutdown()
        self.server.should_exit = True
        await self.task
        await self.engine.dispose()

    async def run(self, agent_run_id) -> AgentRun:
        async with self.sm() as db:
            return await db.get(AgentRun, agent_run_id)

    async def events(self, agent_run_id) -> list[Event]:
        async with self.sm() as db:
            rows = await db.scalars(
                select(Event)
                .where(Event.payload["agent_run_id"].astext == str(agent_run_id))
                .order_by(Event.seq)
            )
            return list(rows)

    async def execute(self, stmt):
        async with self.sm() as db, db.begin():
            await db.execute(stmt)


def test_session_completes_and_is_recorded(migrated_db, client, active):
    run_id = request_run(client, active)
    runtime = FakeRuntime()

    async def go():
        async with Harness(migrated_db, runtime) as h:
            await h.runner.tick()
            await h.runner.wait_idle()
            return await h.run(run_id), await h.events(run_id), len(h.registry)

    run, events, live_tokens = asyncio.run(go())
    assert run.status == AgentRunStatus.COMPLETED and run.error == ""
    assert run.model == "claude-test-1" and run.session_id == "sess-1"
    assert run.num_turns == 2 and str(run.cost_usd) == "0.042100"
    assert run.usage == {"input_tokens": 100, "output_tokens": 50}
    assert run.result == "One domain: www.example.com."
    assert run.started_at and run.finished_at
    assert live_tokens == 0  # revoked when the session ended
    assert [e.kind for e in events] == [
        "agent_run.requested",
        "agent_run.started",
        "agent.started",
        "agent.tool_use",
        "agent.tool_result",
        "agent.text",
        "agent.result",
        "agent_run.finished",
    ]
    by_kind = {e.kind: e.payload for e in events}
    assert "domain:www.example.com" in by_kind["agent.tool_result"]["text"]
    for kind in ("agent.tool_use", "agent.tool_result", "agent.text", "agent.result"):
        assert by_kind[kind]["data_trust"] == UNTRUSTED
    assert "data_trust" not in by_kind["agent.started"]
    assert by_kind["agent_run.finished"]["status"] == "completed"
    [req] = runtime.requests
    assert req.prompt == "Which domains are in scope?" and req.tools == ["query_assets"]
    assert "untrusted-data" in req.system_prompt and req.max_turns == 20


@pytest.mark.parametrize(
    ("mode", "error"),
    [
        ("is_error", "session ended with error_max_turns"),
        ("raises", "bridge refused the session (503): not configured"),
        ("no_result", "the session ended without a result"),
    ],
)
def test_unsuccessful_sessions_fail(migrated_db, client, active, mode, error):
    run_id = request_run(client, active)

    async def go():
        async with Harness(migrated_db, FakeRuntime(mode)) as h:
            await h.runner.tick()
            await h.runner.wait_idle()
            return await h.run(run_id), len(h.registry)

    run, live_tokens = asyncio.run(go())
    assert run.status == AgentRunStatus.FAILED and run.error == error
    assert live_tokens == 0


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("cancel", "cancelled by the operator"),
        ("engagement_kill", "engagement kill switch engaged"),
        ("global_kill", "global kill switch engaged"),
        ("pause", "engagement is paused"),
    ],
)
def test_running_session_is_stopped(migrated_db, client, active, change, reason):
    run_id = request_run(client, active)
    runtime = FakeRuntime("block")
    eng_id = uuid.UUID(active["id"])
    now = datetime.now(UTC)
    stmt = {
        "cancel": update(AgentRun).where(AgentRun.id == run_id).values(cancel_requested_at=now),
        "engagement_kill": update(Engagement)
        .where(Engagement.id == eng_id)
        .values(kill_switch_at=now),
        "global_kill": update(Organization).values(kill_switch_at=now),
        "pause": update(Engagement)
        .where(Engagement.id == eng_id)
        .values(status=EngagementStatus.PAUSED),
    }[change]

    async def go():
        async with Harness(migrated_db, runtime) as h:
            await h.runner.tick()
            await asyncio.wait_for(runtime.started.wait(), 5)
            await h.runner.tick()  # nothing changed: keeps running
            assert (await h.run(run_id)).status == AgentRunStatus.RUNNING
            await h.execute(stmt)
            await h.runner.tick()
            await asyncio.wait_for(h.runner.wait_idle(), 10)
            return await h.run(run_id), len(h.registry)

    run, live_tokens = asyncio.run(go())
    assert run.status == AgentRunStatus.CANCELLED and run.error == reason
    assert runtime.closed.is_set() and live_tokens == 0


def test_queued_runs_wait_while_paused_and_are_cancelled_by_a_kill_switch(
    migrated_db, client, active
):
    first = request_run(client, active)
    second = request_run(client, active)
    eng_id = uuid.UUID(active["id"])
    runtime = FakeRuntime()

    async def go():
        async with Harness(migrated_db, runtime) as h:
            await h.execute(
                update(Engagement)
                .where(Engagement.id == eng_id)
                .values(status=EngagementStatus.PAUSED)
            )
            await h.runner.tick()
            paused = [(await h.run(r)).status for r in (first, second)]
            await h.execute(
                update(Engagement)
                .where(Engagement.id == eng_id)
                .values(kill_switch_at=datetime.now(UTC))
            )
            await h.runner.tick()
            return paused, [await h.run(r) for r in (first, second)]

    paused, runs = asyncio.run(go())
    assert paused == [AgentRunStatus.QUEUED, AgentRunStatus.QUEUED]
    assert [(r.status, r.error) for r in runs] == [
        (AgentRunStatus.CANCELLED, "engagement kill switch engaged")
    ] * 2
    assert runtime.requests == [] and all(r.started_at is None for r in runs)


def test_concurrency_limit_and_order(migrated_db, client, active):
    first = request_run(client, active, "first task")
    second = request_run(client, active, "second task")
    runtime = FakeRuntime("block")

    async def go():
        async with Harness(migrated_db, runtime) as h:
            await h.runner.tick()
            await asyncio.wait_for(runtime.started.wait(), 5)
            await h.runner.tick()
            return (await h.run(first)).status, (await h.run(second)).status

    statuses = asyncio.run(go())
    assert statuses == (AgentRunStatus.RUNNING, AgentRunStatus.QUEUED)
    assert [r.prompt for r in runtime.requests] == ["first task"]


def test_shutdown_and_restart(migrated_db, client, active):
    run_id = request_run(client, active)
    stale = request_run(client, active)

    async def go():
        async with Harness(migrated_db, FakeRuntime("block")) as h:
            await h.execute(
                update(AgentRun).where(AgentRun.id == stale).values(status=AgentRunStatus.RUNNING)
            )
            await h.runner.recover()
            await h.runner.tick()
            await h.runner.shutdown()
            return await h.run(stale), await h.run(run_id)

    stale_run, stopped = asyncio.run(go())
    assert (stale_run.status, stale_run.error) == (AgentRunStatus.FAILED, "worker restarted")
    assert (stopped.status, stopped.error) == (AgentRunStatus.CANCELLED, "worker stopped")


def test_unknown_role_fails_without_a_session(migrated_db, client, active):
    run_id = request_run(client, active)
    runtime = FakeRuntime()

    async def go():
        async with Harness(migrated_db, runtime) as h:
            await h.execute(update(AgentRun).where(AgentRun.id == run_id).values(role="root"))
            await h.runner.tick()
            return await h.run(run_id)

    run = asyncio.run(go())
    assert (run.status, run.error) == (AgentRunStatus.FAILED, "unknown role 'root'")
    assert runtime.requests == []


def test_a_role_may_use_only_quiver_tools(migrated_db, client, active):
    run_id = request_run(client, active)
    runtime = FakeRuntime()
    rogue = Role("analyst", "You may run commands.", ("query_assets", "run_command"))

    async def go():
        async with Harness(migrated_db, runtime, roles={"analyst": rogue}) as h:
            await h.runner.tick()
            return await h.run(run_id), len(h.registry)

    run, live_tokens = asyncio.run(go())
    assert (run.status, run.error) == (
        AgentRunStatus.FAILED,
        "role uses unknown tools: run_command",
    )
    assert runtime.requests == [] and live_tokens == 0
