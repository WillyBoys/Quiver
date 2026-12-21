"""Wire protocol between the worker and the bridge (Blueprint §7.1).

The worker POSTs a `SessionRequest` to the bridge's `/sessions`; the bridge answers with one
`AgentEvent` per line (NDJSON). Both sides validate: the worker does not trust the bridge's
stream (it carries model output shaped by target content), and the bridge accepts only what
this schema allows.
"""

import re
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

# Agent tools are served by the worker's MCP server under this name; the SDK exposes them to
# the model as `mcp__quiver__<tool>`.
MCP_SERVER_NAME = "quiver"
TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,99}$")

MAX_SYSTEM_PROMPT = 32_000
MAX_PROMPT = 8_000
MAX_TEXT = 32_000  # per event text field; longer text is cut by the sender
MAX_EVENT_LINE = 256 * 1024  # bytes per NDJSON line
MAX_EVENTS = 5_000  # per session


def mcp_tool_name(tool: str) -> str:
    return f"mcp__{MCP_SERVER_NAME}__{tool}"


TRUNCATED = "… [truncated]"


def clip(text: str, limit: int = MAX_TEXT) -> str:
    return text if len(text) <= limit else text[: limit - len(TRUNCATED)] + TRUNCATED


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_run_id: uuid.UUID
    system_prompt: str = Field(min_length=1, max_length=MAX_SYSTEM_PROMPT)
    prompt: str = Field(min_length=1, max_length=MAX_PROMPT)
    model: str = Field(pattern=MODEL_NAME.pattern)
    max_turns: int = Field(ge=1, le=200)
    timeout: int = Field(ge=10, le=4 * 3600)  # seconds
    mcp_url: str = Field(pattern=r"^https?://[^\s/]+(/[^\s]*)?$", max_length=500)
    mcp_token: SecretStr  # binds the agent's tool calls to this run (never logged)
    tools: list[str] = Field(min_length=1, max_length=50)  # Quiver tool names, unprefixed

    @field_validator("tools")
    @classmethod
    def _tool_names(cls, tools: list[str]) -> list[str]:
        for tool in tools:
            if not TOOL_NAME.match(tool):
                raise ValueError(f"invalid tool name: {tool!r}")
        if len(set(tools)) != len(tools):
            raise ValueError("duplicate tool names")
        return tools


EventKind = Literal[
    "started",  # the SDK session began (session_id, model)
    "text",  # assistant text
    "thinking",  # a thinking summary, when the model returns one
    "tool_use",  # the agent called a tool (name, tool_use_id, input)
    "tool_result",  # what the tool returned (tool_use_id, is_error, text)
    "rate_limit",  # the account hit a rate or usage limit (data)
    "result",  # the session ended (subtype, is_error, stop_reason, usage, ...)
    "error",  # the bridge could not run or finish the session (text)
]


class AgentEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: EventKind
    text: str = Field(default="", max_length=MAX_TEXT)
    name: str | None = Field(default=None, max_length=200)
    tool_use_id: str | None = Field(default=None, max_length=200)
    input: dict | None = None
    is_error: bool = False
    session_id: str | None = Field(default=None, max_length=100)
    model: str | None = Field(default=None, max_length=100)
    subtype: str | None = Field(default=None, max_length=100)
    stop_reason: str | None = Field(default=None, max_length=100)
    num_turns: int | None = Field(default=None, ge=0)
    duration_ms: int | None = Field(default=None, ge=0)
    cost_usd: float | None = Field(default=None, ge=0)
    usage: dict | None = None
    data: dict | None = None
