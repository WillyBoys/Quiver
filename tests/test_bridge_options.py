"""The bridge's agent isolation and credential handling (Blueprint §7.1, step 14)."""

import dataclasses
import json
import stat
import uuid

import pytest
from claude_agent_sdk._internal.transport.subprocess_cli import SubprocessCLITransport
from pydantic import SecretStr

from quiver.bridge.config import (
    CREDENTIAL_VARS,
    BridgeSettings,
    CredentialMode,
    inherited_credentials,
)
from quiver.bridge.options import QUIET_ENV, build_options, write_mcp_config
from quiver.core.agent_protocol import SessionRequest

CREDENTIAL = "credential-value-0123456789"
MCP_TOKEN = "mcp-token-abcdef"


def request(**overrides) -> SessionRequest:
    values = {
        "agent_run_id": uuid.uuid4(),
        "system_prompt": "You are a test.",
        "prompt": "List the hosts.",
        "model": "claude-opus-5-5",
        "max_turns": 7,
        "timeout": 60,
        "mcp_url": "http://worker:8100/mcp",
        "mcp_token": MCP_TOKEN,
        "tools": ["query_assets"],
    }
    return SessionRequest(**(values | overrides))


def options(tmp_path, mode=CredentialMode.OAUTH, req=None):
    req = req or request()
    config = write_mcp_config(req, tmp_path / "mcp.json")
    return build_options(
        req,
        mode=mode,
        credential=SecretStr(CREDENTIAL),
        state_dir=tmp_path / "state",
        workdir=tmp_path / "work",
        mcp_config_path=config,
    )


def cli_command(opts) -> list[str]:
    """The exact command line the pinned SDK would start the bundled CLI with."""
    transport = SubprocessCLITransport(
        prompt="ignored", options=dataclasses.replace(opts, cli_path="/opt/claude")
    )
    return transport._build_command()


def test_only_quiver_tools_and_no_host_configuration(tmp_path):
    opts = options(tmp_path)
    assert opts.tools == []
    assert opts.allowed_tools == ["mcp__quiver__query_assets"]
    assert opts.permission_mode == "dontAsk"
    assert opts.setting_sources == []
    assert opts.strict_mcp_config is True
    assert opts.plugins == []
    assert opts.disallowed_tools == []
    assert opts.agents is None and opts.hooks is None and opts.can_use_tool is None
    assert opts.max_turns == 7 and opts.model == "claude-opus-5-5"
    assert opts.system_prompt == "You are a test."
    assert opts.cwd == str(tmp_path / "work")


def test_cli_command_line_disables_builtins_and_settings(tmp_path):
    cmd = cli_command(options(tmp_path))
    assert "--tools=" in cmd  # empty list: every built-in tool off
    assert "--setting-sources=" in cmd  # no user/project/local settings, no CLAUDE.md
    assert "--strict-mcp-config" in cmd
    assert "--permission-mode=dontAsk" in cmd
    assert "--allowedTools=mcp__quiver__query_assets" in cmd
    assert not any(a.startswith("--plugin-dir") for a in cmd)
    # The MCP config is a file path: the run token is never in the CLI's argv.
    assert cmd[cmd.index("--mcp-config") + 1] == str(tmp_path / "mcp.json")
    assert not any(MCP_TOKEN in a or CREDENTIAL in a for a in cmd)


def test_mcp_config_file_is_private_and_names_only_quiver(tmp_path):
    options(tmp_path)
    path = tmp_path / "mcp.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    config = json.loads(path.read_text())
    assert config == {
        "mcpServers": {
            "quiver": {
                "type": "http",
                "url": "http://worker:8100/mcp",
                "headers": {"Authorization": f"Bearer {MCP_TOKEN}"},
            }
        }
    }


@pytest.mark.parametrize(
    ("mode", "variable"),
    [
        (CredentialMode.OAUTH, "CLAUDE_CODE_OAUTH_TOKEN"),
        (CredentialMode.API_KEY, "ANTHROPIC_API_KEY"),
    ],
)
def test_each_auth_mode_passes_exactly_its_variable(tmp_path, mode, variable):
    env = options(tmp_path, mode=mode).env
    assert env[variable] == CREDENTIAL
    assert [v for v in CREDENTIAL_VARS if v in env] == [variable]
    for name, value in QUIET_ENV.items():
        assert env[name] == value
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "state" / "claude")
    assert env["HOME"] == str(tmp_path / "state" / "home")


@pytest.mark.parametrize("mode", [CredentialMode.MISSING, CredentialMode.CONFLICT])
def test_unusable_credential_is_refused(tmp_path, mode):
    with pytest.raises(ValueError, match="no usable credential"):
        options(tmp_path, mode=mode)


def settings_with(tmp_path, oauth=None, api_key=None) -> BridgeSettings:
    paths = {}
    for name, value in (("oauth", oauth), ("api_key", api_key)):
        path = tmp_path / name
        if value is not None:
            path.write_text(value)
        paths[name] = path
    return BridgeSettings(oauth_token_file=paths["oauth"], api_key_file=paths["api_key"])


@pytest.mark.parametrize(
    ("oauth", "api_key", "mode"),
    [
        ("oauth-token\n", None, CredentialMode.OAUTH),
        ("oauth-token", "", CredentialMode.OAUTH),
        (None, "sk-test", CredentialMode.API_KEY),
        ("  \n", "sk-test", CredentialMode.API_KEY),
        (None, None, CredentialMode.MISSING),
        ("", "", CredentialMode.MISSING),
        ("oauth-token", "sk-test", CredentialMode.CONFLICT),
    ],
)
def test_credential_selection(tmp_path, oauth, api_key, mode):
    got, secret = settings_with(tmp_path, oauth, api_key).credential()
    assert got == mode
    if mode in (CredentialMode.OAUTH, CredentialMode.API_KEY):
        expected = oauth if mode == CredentialMode.OAUTH else api_key
        assert secret.get_secret_value() == expected.strip()
    else:
        assert secret is None


def test_credential_variables_in_the_environment_are_reported():
    assert inherited_credentials({"PATH": "/bin"}) == []
    assert inherited_credentials({"ANTHROPIC_API_KEY": "x", "HOME": "/"}) == ["ANTHROPIC_API_KEY"]
    assert inherited_credentials({"CLAUDE_CODE_OAUTH_TOKEN": ""}) == ["CLAUDE_CODE_OAUTH_TOKEN"]
    assert inherited_credentials({"ANTHROPIC_AUTH_TOKEN": "x"}) == ["ANTHROPIC_AUTH_TOKEN"]


@pytest.mark.parametrize(
    "bad",
    [
        {"tools": ["Bash"]},
        {"tools": ["query_assets", "query_assets"]},
        {"tools": []},
        {"model": "claude opus"},
        {"mcp_url": "file:///etc/passwd"},
        {"max_turns": 0},
    ],
)
def test_session_request_rejects(bad):
    with pytest.raises(ValueError):
        request(**bad)
