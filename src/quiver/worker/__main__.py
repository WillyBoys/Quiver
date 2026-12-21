"""Worker entry point (Blueprint §6, §7): runs the job scheduler and, when the bridge is
configured, the agent runner and the agents' MCP server, until SIGTERM.

The worker gates jobs and hands allowed ones to the executor; it never starts a process.
"""

import asyncio
import contextlib
import logging
import signal
from urllib.parse import urlsplit

import uvicorn

import quiver
from quiver.core.config import Settings, get_settings
from quiver.core.db import make_engine, make_sessionmaker
from quiver.worker.agents.bridge_client import BridgeRuntime
from quiver.worker.agents.mcp_server import TokenRegistry, build_app
from quiver.worker.agents.runner import AgentRunner
from quiver.worker.scheduler import Scheduler

log = logging.getLogger("quiver.worker")


def mcp_allowed_hosts(settings: Settings) -> list[str]:
    """Host header values the MCP endpoint accepts: the one in `mcp_url` (DNS rebinding)."""
    parts = urlsplit(settings.mcp_url)
    if parts.port is not None:
        return [f"{parts.hostname}:{parts.port}"]
    default = 443 if parts.scheme == "https" else 80
    return [parts.hostname or "", f"{parts.hostname}:{default}"]


class _Server(uvicorn.Server):
    """uvicorn without its own signal handlers: the worker stops everything on SIGTERM."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def _serve_mcp(server: _Server, stop: asyncio.Event) -> None:
    task = asyncio.create_task(server.serve())
    await stop.wait()
    server.should_exit = True
    await task


async def _main() -> None:
    settings = get_settings()
    engine = make_engine(settings)
    sessionmaker = make_sessionmaker(engine)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    services = [Scheduler(sessionmaker, settings).run(stop)]
    if settings.bridge_token_file is None:
        log.warning("bridge not configured (QUIVER_BRIDGE_TOKEN_FILE unset): agents disabled")
    else:
        registry = TokenRegistry()
        runtime = BridgeRuntime(settings.bridge_url, settings.bridge_token())
        app = build_app(sessionmaker, registry, allowed_hosts=mcp_allowed_hosts(settings))
        server = _Server(
            uvicorn.Config(
                app,
                host=settings.mcp_host,
                port=settings.mcp_port,
                log_level="warning",
                access_log=False,
            )
        )
        services += [
            AgentRunner(sessionmaker, settings, runtime, registry).run(stop),
            _serve_mcp(server, stop),
        ]

    log.info("worker %s started (specs: %s)", quiver.__version__, settings.job_spec_dir)
    try:
        await asyncio.gather(*services)
    finally:
        await engine.dispose()
    log.info("worker stopped")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(_main())


if __name__ == "__main__":
    main()
