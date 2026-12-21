"""The bridge's HTTP API, reached only by the worker on the private `agents` network.

- `GET /health`: whether a credential is configured (the mode, never the value) and the CLI
  version.
- `POST /sessions` (worker token required): runs one agent session and streams its events as
  NDJSON. A disconnect or the session timeout stops it, which also stops the CLI process.

Only run ids and outcomes are logged: never prompts, model output, or credentials.
"""

import asyncio
import collections
import contextlib
import dataclasses
import hmac
import logging
import shutil
from collections.abc import AsyncIterator, Callable
from typing import Any

from claude_agent_sdk import ClaudeAgentOptions
from claude_agent_sdk import query as sdk_query
from claude_agent_sdk._cli_version import __cli_version__
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from quiver.bridge.config import BridgeSettings, CredentialMode, inherited_credentials
from quiver.bridge.options import build_options, write_mcp_config
from quiver.bridge.translate import translate
from quiver.core.agent_protocol import AgentEvent, SessionRequest, clip

log = logging.getLogger("quiver.bridge")

QueryFn = Callable[[str, ClaudeAgentOptions], AsyncIterator[Any]]
MAX_BODY = 128 * 1024
CREDENTIAL_PROBLEMS = {
    CredentialMode.MISSING: "Claude credential not configured: fill secrets/claude_oauth_token "
    "or secrets/anthropic_api_key",
    CredentialMode.CONFLICT: "both Claude credential files are filled; keep exactly one",
}


def _default_query(prompt: str, options: ClaudeAgentOptions) -> AsyncIterator[Any]:
    return sdk_query(prompt=prompt, options=options)


def _line(event: AgentEvent) -> bytes:
    return event.model_dump_json(exclude_none=True).encode() + b"\n"


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def create_app(
    settings: BridgeSettings,
    *,
    query_fn: QueryFn = _default_query,
    environ: dict[str, str] | None = None,
) -> Starlette:
    leaked = inherited_credentials(environ)
    if leaked:
        raise RuntimeError(
            "credential variables must not be set in the bridge's environment "
            f"(found {', '.join(leaked)}); use the secret files"
        )
    worker_token = settings.worker_token().get_secret_value()
    active: set[str] = set()

    async def health(request: Request) -> Response:
        mode, _ = settings.credential()
        return JSONResponse(
            {
                "status": "ok",
                "credential": str(mode),
                "sessions": len(active),
                "cli_version": __cli_version__,
            }
        )

    async def sessions(request: Request) -> Response:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(
            token.strip().encode(), worker_token.encode()
        ):
            return _error(401, "unauthorized")
        body = await request.body()
        if len(body) > MAX_BODY:
            return _error(413, "request too large")
        try:
            req = SessionRequest.model_validate_json(body)
        except ValidationError as exc:
            return _error(422, f"invalid session request: {exc.error_count()} error(s)")
        mode, credential = settings.credential()
        if credential is None:
            return _error(503, CREDENTIAL_PROBLEMS[mode])
        run_id = str(req.agent_run_id)
        if run_id in active:
            return _error(409, "session already running")
        if len(active) >= settings.max_sessions:
            return _error(429, "bridge is at its session limit")

        workdir = settings.state_dir / "work" / run_id
        workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        config_path = write_mcp_config(req, settings.state_dir / "work" / f"{run_id}.mcp.json")
        (settings.state_dir / "home").mkdir(parents=True, exist_ok=True)
        stderr_tail: collections.deque[str] = collections.deque(maxlen=20)
        options = dataclasses.replace(
            build_options(
                req,
                mode=mode,
                credential=credential,
                state_dir=settings.state_dir,
                workdir=workdir,
                mcp_config_path=config_path,
            ),
            stderr=stderr_tail.append,
        )
        secrets_ = (credential.get_secret_value(), req.mcp_token.get_secret_value())

        def scrub(text: str) -> str:
            for secret in secrets_:
                text = text.replace(secret, "[redacted]")
            return text

        active.add(run_id)
        log.info("session %s started (credential: %s, model: %s)", run_id, mode, req.model)

        async def stream() -> AsyncIterator[bytes]:
            outcome = "ended"
            try:
                async with asyncio.timeout(req.timeout):
                    messages = query_fn(req.prompt, options)
                    async with contextlib.aclosing(messages):
                        async for message in messages:
                            for event in translate(message):
                                yield _line(event)
            except TimeoutError:
                outcome = "timed out"
                yield _line(AgentEvent(kind="error", text="session timed out"))
            except asyncio.CancelledError:
                outcome = "cancelled"
                raise
            except Exception as exc:
                outcome = f"failed ({type(exc).__name__})"
                detail = scrub(f"{type(exc).__name__}: {exc}")
                tail = scrub("\n".join(stderr_tail))
                text = f"session failed: {detail}" + (f"\nCLI stderr:\n{tail}" if tail else "")
                yield _line(AgentEvent(kind="error", text=clip(text, 4000)))
            finally:
                active.discard(run_id)
                shutil.rmtree(workdir, ignore_errors=True)
                config_path.unlink(missing_ok=True)
                log.info("session %s %s", run_id, outcome)

        return StreamingResponse(stream(), media_type="application/x-ndjson")

    return Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/sessions", sessions, methods=["POST"]),
        ]
    )
