"""SDK messages → Quiver `AgentEvent`s (pure). Everything here is model or tool output, so it
is clipped to the protocol's limits and passed on as data."""

import dataclasses
import json
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    RateLimitEvent,
    ResultMessage,
    SystemMessage,
    TextBlock,
    ThinkingBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)

from quiver.core.agent_protocol import MAX_TEXT, AgentEvent, clip

MAX_INPUT = 16_000  # bytes of JSON per tool input


def _short(value: str | None, limit: int = 100) -> str | None:
    return None if value is None else value[:limit]


def _tool_input(value: Any) -> dict:
    if not isinstance(value, dict):
        return {"value": clip(str(value), 2000)}
    raw = json.dumps(value, ensure_ascii=False, default=str)
    if len(raw) > MAX_INPUT:
        return {"truncated": clip(raw, MAX_INPUT)}
    return json.loads(raw)


def _result_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
        else:
            parts.append(
                f"[{item.get('type', 'content') if isinstance(item, dict) else 'content'}]"
            )
    return "\n".join(parts)


def _plain(value: Any) -> Any:
    """JSON-safe copy of SDK data (dataclasses, enums), for `data`/`usage` fields."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = dataclasses.asdict(value)
    return json.loads(json.dumps(value, default=str))


def translate(message: Any) -> list[AgentEvent]:
    if isinstance(message, SystemMessage):
        if message.subtype != "init":
            return []
        data = message.data or {}
        servers = [
            {"name": str(s.get("name"))[:100], "status": str(s.get("status"))[:50]}
            for s in data.get("mcp_servers") or []
            if isinstance(s, dict)
        ]
        return [
            AgentEvent(
                kind="started",
                session_id=_short(data.get("session_id")),
                model=_short(data.get("model")),
                data={
                    # What the CLI actually loaded: proof that no built-in tool is present.
                    "tools": [str(t)[:200] for t in (data.get("tools") or [])][:200],
                    "mcp_servers": servers[:20],
                    "permission_mode": _short(data.get("permissionMode")),
                },
            )
        ]
    if isinstance(message, AssistantMessage):
        events = []
        for block in message.content:
            if isinstance(block, TextBlock) and block.text:
                events.append(AgentEvent(kind="text", text=clip(block.text, MAX_TEXT)))
            elif isinstance(block, ThinkingBlock) and block.thinking:
                events.append(AgentEvent(kind="thinking", text=clip(block.thinking, MAX_TEXT)))
            elif isinstance(block, ToolUseBlock):
                events.append(
                    AgentEvent(
                        kind="tool_use",
                        name=block.name[:200],
                        tool_use_id=block.id[:200],
                        input=_tool_input(block.input),
                    )
                )
        if message.error:
            events.append(AgentEvent(kind="error", text=f"model error: {message.error}"[:500]))
        return events
    if isinstance(message, UserMessage):
        if isinstance(message.content, str):
            return []
        return [
            AgentEvent(
                kind="tool_result",
                tool_use_id=block.tool_use_id[:200],
                is_error=bool(block.is_error),
                text=clip(_result_text(block.content), MAX_TEXT),
            )
            for block in message.content
            if isinstance(block, ToolResultBlock)
        ]
    if isinstance(message, RateLimitEvent):
        return [
            AgentEvent(
                kind="rate_limit",
                session_id=_short(message.session_id),
                data=_plain(message.rate_limit_info),
            )
        ]
    if isinstance(message, ResultMessage):
        data = {
            "errors": [clip(str(e), 500) for e in (message.errors or [])][:10],
            "permission_denials": len(message.permission_denials or []),
            "api_error_status": message.api_error_status,
        }
        return [
            AgentEvent(
                kind="result",
                subtype=_short(message.subtype),
                is_error=message.is_error,
                stop_reason=_short(message.stop_reason),
                session_id=_short(message.session_id),
                num_turns=max(message.num_turns, 0),
                duration_ms=max(message.duration_ms, 0),
                cost_usd=message.total_cost_usd if (message.total_cost_usd or 0) >= 0 else None,
                usage=_plain(message.usage) if message.usage else None,
                text=clip(message.result or "", MAX_TEXT),
                data={k: v for k, v in data.items() if v},
            )
        ]
    return []
