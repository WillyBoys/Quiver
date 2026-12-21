"""`AgentRuntime` backed by the bridge container (Blueprint §7.1).

The worker POSTs a `SessionRequest` to the bridge and reads NDJSON events back. The stream
carries model output shaped by target content, so every line is size-capped and validated
against `AgentEvent`; anything else ends the session with an error.
"""

import json
from collections.abc import AsyncIterator

import httpx2
from pydantic import SecretStr, ValidationError

from quiver.core.agent_protocol import MAX_EVENT_LINE, MAX_EVENTS, AgentEvent, SessionRequest
from quiver.worker.agents.runtime import RuntimeError_


class BridgeError(RuntimeError_):
    pass


def request_body(request: SessionRequest) -> bytes:
    body = request.model_dump(mode="json")
    body["mcp_token"] = request.mcp_token.get_secret_value()
    return json.dumps(body).encode()


async def _lines(response: httpx2.Response) -> AsyncIterator[bytes]:
    buffer = b""
    async for chunk in response.aiter_bytes():
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            if line.strip():
                yield line
        if len(buffer) > MAX_EVENT_LINE:
            raise BridgeError("event line from the bridge is too long")
    if buffer.strip():
        yield buffer


def _detail(raw: bytes) -> str:
    try:
        error = json.loads(raw).get("error")
    except (ValueError, AttributeError):
        error = None
    return str(error)[:300] if error else raw[:300].decode("utf-8", "replace")


class BridgeRuntime:
    def __init__(
        self, url: str, token: SecretStr, *, client: httpx2.AsyncClient | None = None
    ) -> None:
        self.url = url.rstrip("/") + "/sessions"
        self._token = token
        self._client = client

    async def run(self, request: SessionRequest) -> AsyncIterator[AgentEvent]:
        client = self._client or httpx2.AsyncClient()
        timeout = httpx2.Timeout(10.0, read=float(request.timeout) + 30.0)
        headers = {
            "Authorization": f"Bearer {self._token.get_secret_value()}",
            "Content-Type": "application/json",
        }
        try:
            async with client.stream(
                "POST", self.url, content=request_body(request), headers=headers, timeout=timeout
            ) as response:
                if response.status_code != 200:
                    raw = await response.aread()
                    raise BridgeError(
                        f"bridge refused the session ({response.status_code}): {_detail(raw)}"
                    )
                count = 0
                async for line in _lines(response):
                    count += 1
                    if count > MAX_EVENTS:
                        raise BridgeError("too many events from the bridge")
                    try:
                        yield AgentEvent.model_validate_json(line)
                    except ValidationError as exc:
                        raise BridgeError("invalid event from the bridge") from exc
        except httpx2.HTTPError as exc:
            raise BridgeError(f"bridge unreachable: {type(exc).__name__}") from exc
        finally:
            if self._client is None:
                await client.aclose()
