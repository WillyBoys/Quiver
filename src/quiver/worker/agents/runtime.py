"""The orchestrator talks to an `AgentRuntime`, so the bridge (Claude Agent SDK) can be
replaced, e.g. by a direct Anthropic SDK runtime or a fake in tests (Blueprint §7.1)."""

from collections.abc import AsyncIterator
from typing import Protocol

from quiver.core.agent_protocol import AgentEvent, SessionRequest


class RuntimeError_(Exception):
    """The runtime could not run the session (unreachable, refused, broken stream)."""


class AgentRuntime(Protocol):
    def run(self, request: SessionRequest) -> AsyncIterator[AgentEvent]:
        """Run one session and yield its events. Closing the iterator stops the session."""
        ...
