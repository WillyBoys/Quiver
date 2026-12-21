"""The worker's MCP server for agents (step 14): token gate, engagement binding, the tool list,
and query_assets over a real HTTP server with the MCP client."""

import asyncio
import json
import socket
import uuid

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy.ext.asyncio import create_async_engine

from quiver.core.db import make_sessionmaker
from quiver.core.graph.record import Observed, record
from quiver.worker.agents.mcp_server import (
    QUIVER_TOOLS,
    UNTRUSTED_OPEN,
    TokenRegistry,
    bearer_token,
    build_app,
)
from quiver.worker.tracks.external.roles import ROLES
from tests.api_helpers import add_scope


@pytest.fixture
def two_engagements(client, eng, run_db):
    other = client.post("/engagements", json={"name": "Other Corp"}).json()
    add_scope(client, eng, "*.example.com")
    add_scope(client, eng, "203.0.113.0/24")

    async def go(db):
        await record(
            db,
            uuid.UUID(eng["id"]),
            source="parser:test",
            entities=[
                Observed("domain", {"name": "www.example.com"}),
                Observed("host", {"ip": "203.0.113.5", "banner": "x" * 2000}),
                Observed("domain", {"name": "out.example.net"}),
            ],
        )
        await record(
            db,
            uuid.UUID(other["id"]),
            source="parser:test",
            entities=[Observed("domain", {"name": "secret.other.org"})],
        )
        await db.commit()

    run_db(go)
    return uuid.UUID(eng["id"]), uuid.UUID(other["id"])


async def _serve(database_url, registry, fn):
    engine = create_async_engine(database_url)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = build_app(make_sessionmaker(engine), registry, allowed_hosts=[f"127.0.0.1:{port}"])
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)
    try:
        return await fn(f"http://127.0.0.1:{port}/mcp")
    finally:
        server.should_exit = True
        await task
        await engine.dispose()


def serve(database_url, registry, fn):
    return asyncio.run(_serve(database_url, registry, fn))


def mcp_client(url, token):
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    return Client(streamable_http_client(url, http_client=http))


def payload(result) -> dict:
    text = result.content[0].text
    assert text.startswith(UNTRUSTED_OPEN) and text.endswith("</untrusted-data>")
    return json.loads(text[len(UNTRUSTED_OPEN) : -len("\n</untrusted-data>")])


def test_requests_without_a_live_token_are_refused(migrated_db):
    registry = TokenRegistry()
    token = registry.issue(uuid.uuid4(), uuid.uuid4())

    async def go(url):
        statuses = []
        async with httpx2.AsyncClient() as http:
            init = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            for headers in (
                {},
                {"Authorization": "Bearer nope"},
                {"Authorization": token},  # no scheme
                {"Authorization": f"Basic {token}"},
            ):
                statuses.append((await http.post(url, json=init, headers=headers)).status_code)
        return statuses

    assert serve(migrated_db, registry, go) == [401, 401, 401, 401]


def test_only_quiver_tools_are_listed(migrated_db):
    registry = TokenRegistry()
    token = registry.issue(uuid.uuid4(), uuid.uuid4())

    async def go(url):
        async with mcp_client(url, token) as client:
            return (await client.list_tools()).tools

    tools = serve(migrated_db, registry, go)
    assert tuple(t.name for t in tools) == QUIVER_TOOLS
    assert all(t.annotations.read_only_hint for t in tools)
    assert "engagement" not in json.dumps([t.input_schema for t in tools])
    for role in ROLES.values():
        assert set(role.tools) <= set(QUIVER_TOOLS)


def test_query_assets_reads_only_the_tokens_engagement(migrated_db, two_engagements):
    eng_id, other_id = two_engagements
    registry = TokenRegistry()
    token = registry.issue(uuid.uuid4(), eng_id)
    other_token = registry.issue(uuid.uuid4(), other_id)

    async def go(url):
        async with mcp_client(url, token) as client:
            everything = payload(await client.call_tool("query_assets", {}))
            hosts = payload(await client.call_tool("query_assets", {"type": "host"}))
            found = payload(await client.call_tool("query_assets", {"q": "secret"}))
            in_scope = payload(
                await client.call_tool("query_assets", {"scope_status": "in_scope", "limit": 1})
            )
            too_many = await client.call_tool("query_assets", {"limit": 51})
            # Arguments the tool does not have are not a way to pick an engagement.
            sneaky = payload(
                await client.call_tool("query_assets", {"engagement_id": str(other_id)})
            )
        async with mcp_client(url, other_token) as client:
            other = payload(await client.call_tool("query_assets", {}))
        return everything, hosts, found, in_scope, too_many, sneaky, other

    everything, hosts, found, in_scope, too_many, sneaky, other = serve(migrated_db, registry, go)
    keys = [i["key"] for i in everything["items"]]
    assert keys == ["domain:out.example.net", "domain:www.example.com", "host:203.0.113.5"]
    assert everything["total"] == 3
    assert [i["key"] for i in hosts["items"]] == ["host:203.0.113.5"]
    assert len(hosts["items"][0]["attributes"]["banner"]) == 501  # 500 chars + "…"
    assert found["items"] == [] and found["total"] == 0
    assert in_scope["total"] == 2 and len(in_scope["items"]) == 1
    assert too_many.is_error
    assert [i["key"] for i in sneaky["items"]] == keys
    assert [i["key"] for i in other["items"]] == ["domain:secret.other.org"]


def test_revoked_token_stops_working(migrated_db):
    registry = TokenRegistry()
    run_id = uuid.uuid4()
    token = registry.issue(run_id, uuid.uuid4())
    kept = registry.issue(uuid.uuid4(), uuid.uuid4())

    async def go(url):
        async with mcp_client(url, token) as client:
            await client.list_tools()
        registry.revoke_run(run_id)
        async with httpx2.AsyncClient() as http:
            msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            return (
                await http.post(url, json=msg, headers={"Authorization": f"Bearer {token}"})
            ).status_code

    assert serve(migrated_db, registry, go) == 401
    assert registry.lookup(token) is None and registry.lookup(kept) is not None


def test_registry_stores_only_digests():
    registry = TokenRegistry()
    token = registry.issue(uuid.uuid4(), uuid.uuid4())
    assert token not in repr(registry._grants)
    assert registry.lookup(None) is None and registry.lookup("") is None


@pytest.mark.parametrize(
    ("headers", "token"),
    [
        ({"authorization": "Bearer abc"}, "abc"),
        ({"authorization": "bearer  abc "}, "abc"),
        ({"authorization": "Bearer "}, None),
        ({"authorization": "Token abc"}, None),
        ({}, None),
        ([(b"authorization", b"Bearer xyz")], "xyz"),
        (None, None),
    ],
)
def test_bearer_token(headers, token):
    assert bearer_token(headers) == token
