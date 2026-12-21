"""The bridge's session API (step 14): auth, credential checks, NDJSON streaming, limits and
cancellation. The SDK's `query` is replaced by a scripted fake; no CLI or network is used."""

import asyncio
import contextlib
import socket
import uuid

import httpx2
import pytest
import uvicorn
from claude_agent_sdk import AssistantMessage, ResultMessage, SystemMessage, TextBlock

from quiver.bridge.app import create_app
from quiver.bridge.config import BridgeSettings
from quiver.core.agent_protocol import AgentEvent

WORKER_TOKEN = "worker-token-0123456789"
OAUTH = "oauth-credential-value"
MCP_TOKEN = "mcp-run-token-value"


def body(**overrides) -> dict:
    return {
        "agent_run_id": str(uuid.uuid4()),
        "system_prompt": "system",
        "prompt": "List the hosts.",
        "model": "claude-opus-5-5",
        "max_turns": 5,
        "timeout": 30,
        "mcp_url": "http://worker:8100/mcp",
        "mcp_token": MCP_TOKEN,
        "tools": ["query_assets"],
    } | overrides


def make_settings(tmp_path, *, oauth=OAUTH, api_key="", max_sessions=1) -> BridgeSettings:
    (tmp_path / "token").write_text(WORKER_TOKEN)
    (tmp_path / "oauth").write_text(oauth)
    (tmp_path / "api_key").write_text(api_key)
    return BridgeSettings(
        token_file=tmp_path / "token",
        oauth_token_file=tmp_path / "oauth",
        api_key_file=tmp_path / "api_key",
        state_dir=tmp_path / "state",
        max_sessions=max_sessions,
    )


class FakeQuery:
    """Records each call; yields scripted messages, or blocks until cancelled."""

    def __init__(self, messages=(), *, block=False, error: Exception | None = None):
        self.messages = list(messages)
        self.block = block
        self.error = error
        self.calls = []
        self.started = asyncio.Event()
        self.closed = asyncio.Event()

    def __call__(self, prompt, options):
        self.calls.append((prompt, options))
        return self._gen()

    async def _gen(self):
        try:
            self.started.set()
            for message in self.messages:
                yield message
            if self.error:
                raise self.error
            if self.block:
                await asyncio.Event().wait()
        finally:
            self.closed.set()


@contextlib.asynccontextmanager
async def serve(settings, fake):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(settings, query_fn=fake, environ={})
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=10) as client:
            yield client
    finally:
        server.should_exit = True
        await task


def auth(token=WORKER_TOKEN) -> dict:
    return {"Authorization": f"Bearer {token}"}


def events(response) -> list[AgentEvent]:
    return [AgentEvent.model_validate_json(line) for line in response.text.splitlines() if line]


SCRIPT = [
    SystemMessage(
        subtype="init",
        data={
            "session_id": "s1",
            "model": "claude-opus-5-5",
            "tools": ["mcp__quiver__query_assets"],
        },
    ),
    AssistantMessage(content=[TextBlock(text="Two hosts.")], model="claude-opus-5-5"),
    ResultMessage(
        subtype="success",
        duration_ms=10,
        duration_api_ms=8,
        is_error=False,
        num_turns=1,
        session_id="s1",
        result="Two hosts.",
    ),
]


async def test_health_reports_the_mode_never_the_value(tmp_path):
    async with serve(make_settings(tmp_path), FakeQuery()) as client:
        resp = await client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["credential"] == "oauth" and data["sessions"] == 0 and data["cli_version"]
    assert OAUTH not in resp.text


async def test_sessions_need_the_worker_token(tmp_path):
    fake = FakeQuery(SCRIPT)
    async with serve(make_settings(tmp_path), fake) as client:
        for headers in ({}, auth("wrong"), {"Authorization": WORKER_TOKEN}):
            resp = await client.post("/sessions", json=body(), headers=headers)
            assert resp.status_code == 401
        resp = await client.post("/sessions", json={"prompt": "x"}, headers=auth())
        assert resp.status_code == 422
    assert fake.calls == []


@pytest.mark.parametrize(
    ("oauth", "api_key", "message"),
    [("", "", "not configured"), (OAUTH, "sk-test", "both Claude credential files")],
)
async def test_unusable_credential_is_503(tmp_path, oauth, api_key, message):
    fake = FakeQuery(SCRIPT)
    async with serve(make_settings(tmp_path, oauth=oauth, api_key=api_key), fake) as client:
        resp = await client.post("/sessions", json=body(), headers=auth())
    assert resp.status_code == 503 and message in resp.json()["error"]
    assert fake.calls == []


async def test_session_streams_events_and_cleans_up(tmp_path):
    fake = FakeQuery(SCRIPT)
    settings = make_settings(tmp_path)
    request = body()
    async with serve(settings, fake) as client:
        resp = await client.post("/sessions", json=request, headers=auth())
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/x-ndjson")
        got = events(resp)
        assert (await client.get("/health")).json()["sessions"] == 0
    assert [e.kind for e in got] == ["started", "text", "result"]
    assert got[2].text == "Two hosts." and not got[2].is_error
    [(prompt, options)] = fake.calls
    assert prompt == "List the hosts."
    assert options.tools == [] and options.setting_sources == [] and options.strict_mcp_config
    assert options.env["CLAUDE_CODE_OAUTH_TOKEN"] == OAUTH
    work = settings.state_dir / "work"
    assert list(work.iterdir()) == []  # session dir and MCP config removed


async def test_failure_is_an_error_event_without_secrets(tmp_path):
    fake = FakeQuery(SCRIPT[:1], error=RuntimeError(f"boom {OAUTH} {MCP_TOKEN}"))
    async with serve(make_settings(tmp_path), fake) as client:
        resp = await client.post("/sessions", json=body(), headers=auth())
    got = events(resp)
    assert [e.kind for e in got] == ["started", "error"]
    assert "RuntimeError" in got[1].text and "[redacted]" in got[1].text
    assert OAUTH not in resp.text and MCP_TOKEN not in resp.text


async def test_timeout_ends_the_session(tmp_path):
    # 10 s is the protocol's minimum session timeout.
    fake = FakeQuery(block=True)
    async with serve(make_settings(tmp_path), fake) as client:
        resp = await client.post("/sessions", json=body(timeout=10), headers=auth(), timeout=30)
    assert [e.kind for e in events(resp)] == ["error"]
    assert events(resp)[0].text == "session timed out"
    assert fake.closed.is_set()


async def test_limit_and_disconnect_cancels_the_session(tmp_path):
    fake = FakeQuery(block=True)
    async with serve(make_settings(tmp_path), fake) as client:
        first = body()
        async with client.stream("POST", "/sessions", json=first, headers=auth()) as resp:
            assert resp.status_code == 200
            await asyncio.wait_for(fake.started.wait(), 5)
            again = await client.post("/sessions", json=first, headers=auth())
            assert again.status_code == 409
            busy = await client.post("/sessions", json=body(), headers=auth())
            assert busy.status_code == 429
        # Leaving the block closes the connection: the bridge must stop the session.
        await asyncio.wait_for(fake.closed.wait(), 5)
        for _ in range(100):
            if (await client.get("/health")).json()["sessions"] == 0:
                break
            await asyncio.sleep(0.05)
        assert (await client.get("/health")).json()["sessions"] == 0


def test_refuses_to_start_with_a_credential_in_the_environment(tmp_path):
    settings = make_settings(tmp_path)
    with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY"):
        create_app(settings, environ={"ANTHROPIC_API_KEY": "x"})
    create_app(settings, environ={"PATH": "/bin"})
