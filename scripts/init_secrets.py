#!/usr/bin/env python3
"""Generate Quiver's local secrets on first run.

Quiver ships with no default secrets (Blueprint §11). This script creates one random value
per file under ./secrets/, which Docker Compose mounts into containers as secret files.
Docker Compose refuses to start if any of these files is missing.

The Claude credential files (claude_oauth_token, anthropic_api_key) are created empty: the
operator fills exactly one. Safe to re-run: existing files are never overwritten. To rotate a
secret, delete its file and run the script again. Values are never printed.

Usage:  python3 scripts/init_secrets.py
"""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

# name -> bytes of randomness (encoded as URL-safe base64 text)
SECRETS = {
    "postgres_password": 32,
    "api_secret_key": 48,
    "bridge_token": 32,  # authenticates the worker to the bridge
}

# Provided by the operator, never generated: the Claude credential for the bridge. Created
# empty so Docker Compose can start; fill exactly one (Blueprint §7.1).
OPERATOR_SECRETS = {
    "claude_oauth_token": "Claude Code OAuth token (`claude setup-token`)",
    "anthropic_api_key": "Anthropic API key",
}


def init_secrets(root: Path) -> dict[str, str]:
    """Create any missing secret files under root/secrets. Returns name -> 'created' | 'kept'."""
    secrets_dir = root / "secrets"
    secrets_dir.mkdir(exist_ok=True)
    # The directory is private to the host user. Files inside are world-readable so the
    # non-root users inside containers (postgres, quiver) can read their bind-mounted copy.
    os.chmod(secrets_dir, 0o700)

    results = {}
    for name, nbytes in SECRETS.items():
        path = secrets_dir / name
        if path.exists() and path.read_text().strip():
            results[name] = "kept"
            continue
        path.write_text(secrets.token_urlsafe(nbytes))
        os.chmod(path, 0o644)
        results[name] = "created"
    for name in OPERATOR_SECRETS:
        path = secrets_dir / name
        if path.exists():
            results[name] = "kept" if path.read_text().strip() else "empty"
            continue
        path.write_text("")
        os.chmod(path, 0o644)
        results[name] = "empty"
    return results


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    results = init_secrets(root)
    for name, status in results.items():
        print(f"  {status:8} secrets/{name}")
    filled = [n for n in OPERATOR_SECRETS if results[n] == "kept"]
    if len(filled) != 1:
        print("Agents need exactly one Claude credential. Put one of these in its file:")
        for name, what in OPERATOR_SECRETS.items():
            print(f"  secrets/{name}: {what}")
    print("Secrets ready. Start the stack with: docker compose up -d --build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
