# Quiver — Development Guide

Quiver v2 is an AI-powered continuous penetration testing platform. **[docs/BLUEPRINT.md](docs/BLUEPRINT.md) is the design reference.** Read the relevant sections before changing behavior, and update the Blueprint in the same change when a design decision changes.

## Commands

```bash
uv sync                              # install deps (Python 3.12, managed by uv)
uv run pytest                        # tests
uv run ruff check . && uv run ruff format --check .   # lint + format check
uvx pre-commit install               # once per clone: gitleaks, ruff, file checks on commit

python3 scripts/init_secrets.py      # once: generate ./secrets (gitignored)
python3 scripts/update_providers.py  # refresh third-party provider ranges (commit + review the diff)
python3 scripts/update_tools.py      # bump pinned tool binaries in docker/executor.Dockerfile (review the diff)
python3 scripts/update_wordlists.py  # re-vendor content-discovery wordlists from SecLists (review the diff)
docker compose up -d --build         # full stack; API on 127.0.0.1:8000, UI on 127.0.0.1:3000
docker compose logs -f api           # follow a service's logs
docker compose down                  # stop (add -v to also delete the database volume)
docker compose exec api quiver-admin set-password    # create/change the operator login

# Migrations (Alembic; files in src/quiver/migrations/versions/). Autogenerate needs a DB:
QUIVER_DATABASE_URL=postgresql+asyncpg://... uv run alembic revision --autogenerate -m "..."
```

CI (`.github/workflows/ci.yml`) runs on every PR and push to `main`: lint, tests (Postgres service), a full-history gitleaks scan, and a stack smoke test (`scripts/smoke_test.sh` against `docker compose up`). All four must pass before merging. To run the smoke test locally without touching your real login, use an isolated project:

```bash
COMPOSE_PROJECT_NAME=quiver-smoke QUIVER_API_PORT=8020 QUIVER_UI_PORT=3020 \
  sh -c 'docker compose up -d --build && scripts/smoke_test.sh; docker compose down -v'
```

Tests that touch the database start a throwaway Postgres container automatically (testcontainers), or use `QUIVER_TEST_DATABASE_URL` if set. Docker must be running.

Service dependencies are extras in `pyproject.toml` (`api`, `worker`, `bridge`); each image installs only its own. The `dev` group includes every extra, so local tests have everything. `claude-agent-sdk` is pinned exactly: its wheel bundles the Claude Code CLI, and the bridge's isolation tests check the command line that version builds.

Agents need a Claude credential: put a Claude Code OAuth token in `secrets/claude_oauth_token` **or** an API key in `secrets/anthropic_api_key` (exactly one; `init_secrets.py` creates both empty).

## Layout

One Python package, `src/quiver/`, built into separate container images per service:

| Path | Purpose |
|---|---|
| `src/quiver/core/` | Shared models, schemas, identity keys, **policy gate** (pure functions) |
| `src/quiver/api/` | FastAPI app: routes, auth, SSE event stream |
| `src/quiver/worker/` | Orchestrator, job queue + scheduler (gates and dispatches jobs), MCP tool server |
| `src/quiver/executor/` | Runs job processes (stdlib only); its own container with no secrets |
| `src/quiver/worker/tracks/<track>/` | Per-track entity types, tools, parsers, playbook, phases, roles |
| `src/quiver/bridge/` | Agent runtime (Claude Agent SDK); its own container |
| `tests/` | Unit tests, replay fixtures, lab end-to-end |
| `docker/` | One Dockerfile per service; `docker-compose.yml` at the root |
| `scripts/init_secrets.py` | Generates secret files under `secrets/` (stdlib only, idempotent) |

## Invariants — never break these

- **Only the executor starts processes**, and only for jobs whose spec the worker wrote after the policy gate returned ALLOW. The executor mounts specs read-only and has no secrets and no database access. The API, worker, bridge, and agents never execute anything directly.
- **Commands run as argv without a shell.** Never use `shell=True` or `bash -c` in the executor. Tools get a scrubbed environment and their own process group.
- **The settings page is the only source of scope.** Agents and scanners may create scope *suggestions*; they never add scope.
- **Deny if definitely wrong, ask if uncertain, allow only if definitely safe.** When a check cannot decide, the gate returns NEEDS_APPROVAL, never ALLOW.
- **Tool output is untrusted.** It is target-controlled. Label it as data when it is passed to an agent; never let it influence policy decisions.
- **The LLM never decides identity.** Entity and finding identity comes from deterministic keys (Blueprint §5.3).
- **Containers stay hardened:** published ports bind to `127.0.0.1` only; services run as non-root with `cap_drop: ALL`, `no-new-privileges`, and a read-only root filesystem; the database publishes no port; no Docker socket is mounted anywhere. A service that needs an exception (e.g. the executor needing `NET_RAW` for raw-socket scans) adds only that capability, with a comment explaining why. The executor gets no secrets and no `backend` network, and mounts job specs read-only; keep it that way.
- **Every API route requires a login** except the allowlist in `quiver.api.auth.PUBLIC_PATHS`. Put new routes on a router with `dependencies=[Depends(require_operator)]`. `tests/test_route_protection.py` calls every operation without a session and fails on anything but 401.
- **Scope values always pass through `quiver.core.scope.normalize_scope_value`** before they are stored, and scope decisions always go through `quiver.core.scope_match.Scope.check`. Never store or match raw operator input, and never write ad-hoc scope comparisons elsewhere.
- **Schema changes go through Alembic migrations**, never `create_all`. Review autogenerated migrations before committing. Enum columns (`native_enum=False`) need care: autogenerate does not emit their CHECK constraints but marks the columns `create_constraint=True`, which would create them under bare names. In the migration, set `create_constraint=False` and add `sa.CheckConstraint(..., name=op.f("ck_<table>_<enum name>"))` for each enum column; then confirm the constraints match a `create_all` database (the drift test does not compare CHECK constraints). `tests/test_migrations.py` fails if models and migrations drift. Top-level tables use `OwnedMixin` (`org_id`, `user_id`).
- **The bridge is the only place with the Claude credential** and has no database, no job volumes and no route to the executor (it reaches the worker only on the internal `agents` network). The agent gets no built-in tools, no host settings, CLAUDE.md, plugins or other MCP servers (`tools=[]`, `setting_sources=[]`, `strict_mcp_config`, `dontAsk`); its only tools are the worker's MCP tools listed in `QUIVER_TOOLS`, each call bound to one run's engagement by a per-run bearer token. New agent tools go through the policy gate (step 15); never give an agent a tool that bypasses it.
- **Secrets are files, not environment variables.** They are mounted from `secrets/` as Docker secrets and read via `*_FILE` settings, so they don't appear in `docker inspect`.
- **Secrets never enter the repo or logs.** Claude credentials live only in the bridge container. Agents refer to credentials by ID, never by value.

## Conventions

- Parsers are pure functions; each new tool lands with a parser and at least one recorded fixture in `tests/fixtures/tools/<tool>/` (kept byte for byte: the whitespace hooks skip that directory). Parsers never raise on bad output; they skip it and validate every item against the graph types.
- Typed tools put only targets and integers in argv (no resolver IPs or provider URLs: the gate checks them as targets). Target lists go on standard input via `ToolSpec.build_stdin`.
- Tool behaviour that may differ per engagement (rates, run times, default ports, optional noisy features) is a `SettingSpec` on the tool (`quiver.core.policy.settings`), never a hard-coded parameter default. Safety invariants are never settings.
- Tools that contact the asset take their targets on standard input with `ToolSpec.bind_stdin` set, and run with name resolution off: the worker binds hostnames to the gate's pinned addresses at dispatch. Never let a discovery tool resolve names itself. Tools that take a URL in argv run through `quiver-bind <url> -- <tool … {url} … {host} …>`, with the host on stdin (`bind_stdin`). Stdin lines are checked as host-level targets; a tool that only requests paths under its URL (content discovery) sets `ToolSpec.stdin_host_of` to that URL parameter instead, so a URL-only scope entry covers it. Tools that may roam the host (nuclei) must not set it.
- Tool binaries in `docker/executor.Dockerfile` are pinned by version and per-arch SHA-256 from the release's checksums file; bump them with `scripts/update_tools.py` in a reviewed PR. Our own tool clients live in `src/quiver/executor/tools/` as stdlib-only standalone scripts (jobs run with a cleared environment, so they cannot import Quiver). No tool gets an API key (the executor holds no secrets).
- The baseline playbook (`worker/tracks/<track>/playbook.py`) is a pure, sorted planner: it picks targets only from include entries and in-scope entities, and submits through `queue.enqueue` (never around the gate). Breadth limits are playbook settings, not hard-coded.
- Policy gate and reconciliation changes need unit tests covering the edge cases listed in Blueprint §12.
- Tests pass `Settings(...)` explicitly; never mutate `QUIVER_*` environment variables in tests.
- GitHub Actions are pinned to full commit SHAs with the tag in a comment; workflows get `permissions: contents: read` unless a job needs more, and checkouts use `persist-credentials: false`.
- Work on a branch per step (`mN-short-name`) and merge to `main` through a pull request.
