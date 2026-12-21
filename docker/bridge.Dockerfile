# syntax=docker/dockerfile:1
# Bridge service: the agent runtime (Claude Agent SDK), installed with the `bridge` extra only.
# It is the only container that holds the Claude credential (Blueprint §7.1). The SDK wheel
# bundles the Claude Code CLI binary, pinned with the SDK version in uv.lock (no Node needed).
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.0 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml uv.lock LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project --extra bridge

COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra bridge

# The bundled CLI must run on this base image (fails the build otherwise).
RUN HOME=/tmp /app/.venv/lib/python3.12/site-packages/claude_agent_sdk/_bundled/claude --version

# State (CLI config, session transcripts for resume) lives on a volume owned by the runtime
# user, so an empty named volume starts out that way.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin quiver \
    && mkdir -p /data/bridge \
    && chown 10001:10001 /data/bridge
USER quiver
ENV PATH="/app/.venv/bin:$PATH"

CMD ["python", "-m", "quiver.bridge"]
