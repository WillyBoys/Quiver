"""Claude Agent SDK options for one Quiver session (Blueprint §7.1).

The agent gets Quiver's MCP tools and nothing else:
- `tools=[]` turns off every built-in tool (Bash, file editing, web access, sub-agents);
- `setting_sources=[]` loads no user, project or local settings, and so no CLAUDE.md;
- `strict_mcp_config` ignores `.mcp.json`, plugin servers and claude.ai connectors;
- no plugins or skills; `permission_mode="dontAsk"` denies any tool not pre-approved, and only
  the run's Quiver tools are pre-approved.
The CLI gets the credential through its own environment only (never the bridge's), and the MCP
config (which holds the run's bearer token) through a 0600 file, so neither is in its argv.
"""

import json
import os
from pathlib import Path

from claude_agent_sdk import ClaudeAgentOptions
from pydantic import SecretStr

from quiver.bridge.config import CREDENTIAL_ENV, CredentialMode
from quiver.core.agent_protocol import MCP_SERVER_NAME, SessionRequest, mcp_tool_name

# Keep the CLI from reaching anything but the API: no update checks, telemetry or error
# reporting, and no other non-essential traffic.
QUIET_ENV = {
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
}


def mcp_config(request: SessionRequest) -> dict:
    return {
        "mcpServers": {
            MCP_SERVER_NAME: {
                "type": "http",
                "url": request.mcp_url,
                "headers": {"Authorization": f"Bearer {request.mcp_token.get_secret_value()}"},
            }
        }
    }


def write_mcp_config(request: SessionRequest, path: Path) -> Path:
    """Write the session's MCP config readable by the bridge user only."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(mcp_config(request), f)
    return path


def build_options(
    request: SessionRequest,
    *,
    mode: CredentialMode,
    credential: SecretStr,
    state_dir: Path,
    workdir: Path,
    mcp_config_path: Path,
) -> ClaudeAgentOptions:
    if mode not in CREDENTIAL_ENV:
        raise ValueError(f"no usable credential ({mode})")
    config_dir = state_dir / "claude"
    env = {
        **QUIET_ENV,
        "HOME": str(state_dir / "home"),
        "CLAUDE_CONFIG_DIR": str(config_dir),
        CREDENTIAL_ENV[mode]: credential.get_secret_value(),
    }
    return ClaudeAgentOptions(
        tools=[],
        allowed_tools=[mcp_tool_name(t) for t in request.tools],
        permission_mode="dontAsk",
        setting_sources=[],
        strict_mcp_config=True,
        plugins=[],
        mcp_servers=mcp_config_path,  # written by write_mcp_config
        system_prompt=request.system_prompt,
        model=request.model,
        max_turns=request.max_turns,
        thinking={"type": "adaptive", "display": "summarized"},
        cwd=str(workdir),
        env=env,
    )
