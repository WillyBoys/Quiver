"""The worker's bridge client (step 14): the bridge's stream is validated, never trusted."""

import json
import uuid

import httpx2
import pytest
from pydantic import SecretStr

from quiver.core.agent_protocol import MAX_EVENT_LINE, SessionRequest
from quiver.worker.agents.bridge_client import BridgeError, BridgeRuntime

REQUEST = SessionRequest(
    agent_run_id=uuid.uuid4(),
    system_prompt="s",
    prompt="p",
    model="claude-opus-5-5",
    max_turns=3,
    timeout=30,
    mcp_url="http://worker:8100/mcp",
    mcp_token="run-token",
    tools=["query_assets"],
)


def runtime(handler) -> BridgeRuntime:
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    return BridgeRuntime("http://bridge:8200/", SecretStr("bridge-token"), client=client)


async def collect(rt):
    return [e async for e in rt.run(REQUEST)]


async def test_sends_the_request_and_reads_events():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = json.loads(request.content)
        lines = [
            {"kind": "started", "session_id": "s1"},
            {"kind": "text", "text": "hi"},
            {"kind": "result", "subtype": "success", "num_turns": 1},
        ]
        content = "\n".join(json.dumps(x) for x in lines) + "\n\n"
        return httpx2.Response(200, content=content.encode())

    events = await collect(runtime(handler))
    assert [e.kind for e in events] == ["started", "text", "result"]
    assert seen["url"] == "http://bridge:8200/sessions"
    assert seen["auth"] == "Bearer bridge-token"
    assert seen["body"]["mcp_token"] == "run-token"  # the real value, not "**********"
    assert seen["body"]["agent_run_id"] == str(REQUEST.agent_run_id)


async def test_refusal_carries_the_bridges_reason():
    def handler(request):
        return httpx2.Response(503, json={"error": "Claude credential not configured"})

    with pytest.raises(BridgeError, match=r"\(503\): Claude credential not configured"):
        await collect(runtime(handler))


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b'{"kind": "exec", "text": "rm -rf /"}\n', "invalid event"),
        (b'{"kind": "text", "extra": 1}\n', "invalid event"),
        (b"not json\n", "invalid event"),
        (b'{"kind": "text", "text": "' + b"x" * (MAX_EVENT_LINE + 10), "too long"),
    ],
)
async def test_bad_streams_end_the_session(content, message):
    with pytest.raises(BridgeError, match=message):
        await collect(runtime(lambda request: httpx2.Response(200, content=content)))


async def test_unreachable_bridge():
    def handler(request):
        raise httpx2.ConnectError("refused")

    with pytest.raises(BridgeError, match="bridge unreachable: ConnectError"):
        await collect(runtime(handler))
