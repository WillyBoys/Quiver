"""Bridge settings (`QUIVER_BRIDGE_*`). The bridge holds the Claude credential and nothing
else of Quiver's: no database settings, no job volumes (Blueprint §7.1, §11).

The credential is one of two secret files, read when a session starts; exactly one may be
filled. It is never taken from the environment: a credential variable already set in the
bridge's own environment is a startup error, so `docker inspect` can never show one.
"""

import os
from enum import StrEnum
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from quiver.core.config import read_secret_file

CREDENTIAL_VARS = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN")


class CredentialMode(StrEnum):
    OAUTH = "oauth"  # Claude Code OAuth token (`claude setup-token`)
    API_KEY = "api_key"  # Anthropic API key
    MISSING = "missing"
    CONFLICT = "conflict"  # both files filled


# The variable the CLI reads for each usable mode.
CREDENTIAL_ENV = {
    CredentialMode.OAUTH: "CLAUDE_CODE_OAUTH_TOKEN",
    CredentialMode.API_KEY: "ANTHROPIC_API_KEY",
}


class BridgeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="QUIVER_BRIDGE_")

    host: str = "0.0.0.0"  # noqa: S104 - container interface; only the agents network reaches it
    port: int = Field(default=8200, ge=1, le=65535)
    oauth_token_file: Path | None = None
    api_key_file: Path | None = None
    token_file: Path | None = None  # shared with the worker
    state_dir: Path = Path("/data/bridge")  # CLI config and session transcripts (resume)
    max_sessions: int = Field(default=1, ge=1, le=10)

    def worker_token(self) -> SecretStr:
        return read_secret_file(self.token_file, "bridge_token")

    def credential(self) -> tuple[CredentialMode, SecretStr | None]:
        values = {
            CredentialMode.OAUTH: _optional(self.oauth_token_file),
            CredentialMode.API_KEY: _optional(self.api_key_file),
        }
        filled = [(mode, value) for mode, value in values.items() if value is not None]
        if not filled:
            return CredentialMode.MISSING, None
        if len(filled) > 1:
            return CredentialMode.CONFLICT, None
        return filled[0]


def _optional(path: Path | None) -> SecretStr | None:
    """A secret file that may be absent or empty (then None)."""
    if path is None:
        return None
    try:
        value = path.read_text().strip()
    except FileNotFoundError:
        return None
    return SecretStr(value) if value else None


def inherited_credentials(environ: dict[str, str] | None = None) -> list[str]:
    """Credential variables already in the process environment (must be none)."""
    env = os.environ if environ is None else environ
    return [name for name in CREDENTIAL_VARS if name in env]
