"""SDK messages → Quiver agent events (bridge, step 14)."""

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
from claude_agent_sdk.types import RateLimitInfo

from quiver.bridge.translate import translate
from quiver.core.agent_protocol import MAX_TEXT


def result(**overrides) -> ResultMessage:
    values = {
        "subtype": "success",
        "duration_ms": 1200,
        "duration_api_ms": 1000,
        "is_error": False,
        "num_turns": 3,
        "session_id": "sess-1",
        "stop_reason": "end_turn",
        "total_cost_usd": 0.0123,
        "usage": {"input_tokens": 10, "output_tokens": 20},
        "result": "Two web servers are in scope.",
    }
    return ResultMessage(**(values | overrides))


def test_init_reports_what_the_cli_loaded():
    [event] = translate(
        SystemMessage(
            subtype="init",
            data={
                "session_id": "sess-1",
                "model": "claude-opus-5-5",
                "tools": ["mcp__quiver__query_assets"],
                "mcp_servers": [{"name": "quiver", "status": "connected", "x": 1}],
                "permissionMode": "dontAsk",
            },
        )
    )
    assert event.kind == "started" and event.session_id == "sess-1"
    assert event.data == {
        "tools": ["mcp__quiver__query_assets"],
        "mcp_servers": [{"name": "quiver", "status": "connected"}],
        "permission_mode": "dontAsk",
    }
    assert translate(SystemMessage(subtype="compact_boundary", data={})) == []


def test_assistant_blocks():
    events = translate(
        AssistantMessage(
            content=[
                ThinkingBlock(thinking="Look up hosts.", signature="sig"),
                TextBlock(text="Checking the graph."),
                ToolUseBlock(id="tu_1", name="mcp__quiver__query_assets", input={"type": "host"}),
                TextBlock(text=""),
            ],
            model="claude-opus-5-5",
        )
    )
    assert [(e.kind, e.text) for e in events] == [
        ("thinking", "Look up hosts."),
        ("text", "Checking the graph."),
        ("tool_use", ""),
    ]
    assert events[2].name == "mcp__quiver__query_assets"
    assert events[2].tool_use_id == "tu_1" and events[2].input == {"type": "host"}


def test_long_text_and_inputs_are_clipped():
    [text, tool] = translate(
        AssistantMessage(
            content=[
                TextBlock(text="x" * (MAX_TEXT + 500)),
                ToolUseBlock(id="t", name="n", input={"q": "y" * 50_000}),
            ],
            model="m",
        )
    )
    assert len(text.text) == MAX_TEXT and text.text.endswith("[truncated]")
    assert set(tool.input) == {"truncated"} and len(tool.input["truncated"]) <= 16_000


def test_tool_results():
    events = translate(
        UserMessage(
            content=[
                ToolResultBlock(
                    tool_use_id="tu_1",
                    content=[{"type": "text", "text": "<untrusted-data>…"}, {"type": "image"}],
                ),
                ToolResultBlock(tool_use_id="tu_2", content="denied", is_error=True),
            ]
        )
    )
    assert [(e.kind, e.tool_use_id, e.is_error, e.text) for e in events] == [
        ("tool_result", "tu_1", False, "<untrusted-data>…\n[image]"),
        ("tool_result", "tu_2", True, "denied"),
    ]
    assert translate(UserMessage(content="the prompt")) == []


def test_result_success():
    [event] = translate(result())
    assert event.kind == "result" and not event.is_error
    assert event.text == "Two web servers are in scope."
    assert (event.num_turns, event.duration_ms, event.cost_usd) == (3, 1200, 0.0123)
    assert event.usage == {"input_tokens": 10, "output_tokens": 20}
    assert event.data == {}


def test_result_refusal_and_errors():
    [refusal] = translate(result(stop_reason="refusal", is_error=True, result=None))
    assert refusal.is_error and refusal.stop_reason == "refusal" and refusal.text == ""
    [maxed] = translate(result(subtype="error_max_turns", is_error=True, errors=["too many turns"]))
    assert maxed.subtype == "error_max_turns" and maxed.data == {"errors": ["too many turns"]}


def test_rate_limit_event_is_recorded():
    [event] = translate(
        RateLimitEvent(
            rate_limit_info=RateLimitInfo(status="rejected", resets_at=1767225600),
            uuid="u",
            session_id="sess-1",
        )
    )
    assert event.kind == "rate_limit"
    assert event.data["status"] == "rejected" and event.data["resets_at"] == 1767225600


def test_assistant_error_becomes_an_error_event():
    events = translate(AssistantMessage(content=[], model="m", error="authentication_failed"))
    assert [(e.kind, e.text) for e in events] == [("error", "model error: authentication_failed")]


def test_unknown_messages_are_ignored():
    assert translate(object()) == []
