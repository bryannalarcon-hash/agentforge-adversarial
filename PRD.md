# PRD — AgentForge Adversarial AI Security Platform

> Implementation product-requirements doc. Drives the build phase that
> follows the design phase captured in `USERS.md`, `ARCHITECTURE.md`,
> `THREAT_MODEL.md`, and `COSTS.md`. The W3 case-study PRD is the
> external requirement; this document is the internal build spec.

## Context

The design is complete. This PRD specifies **how** the platform gets built — the implementation agent topology, build slices, configuration centralization, mocking strategy, test pyramid, local deployment, and acceptance criteria.

The design docs answer "what / why":

| Question | Doc |
|---|---|
| Who uses this, with what workflows? | `USERS.md` |
| What does the system look like and how do its pieces talk? | `ARCHITECTURE.md` |
| What attacks does it defend against and how does it prioritize? | `THREAT_MODEL.md` |
| What does this cost at 100 / 1K / 10K / 100K runs? | `COSTS.md` |
| What invariants must every artifact satisfy? | `templates/verification-checks.yaml` (V1–V15) |

This PRD answers "how do we build it without breaking the design's invariants."

---

## 1. Goals & Non-Goals

### Goals

1. Implement the 7-agent system (Supervisor + 6 sub-agents) end-to-end against the architecture in `ARCHITECTURE.md`.
2. Implement the Verifier (`templates/verification-checks.yaml`) so that **no LLM-authored artifact lands in durable storage without all relevant V1–V15 checks passing under the Block + Repair policy**.
3. Implement the 6-category attack suite per `templates/categories/*.yaml`, with each category running in its own ephemeral Docker container.
4. Implement the Supervisor's `investigate(url, …)` tool such that the URL must resolve to an `active` row in `target_versions` — no run dispatches against an unregistered URL.
5. Bring up the full stack with **one command** (`docker compose up`) using mocked external APIs out of the box.
6. Ship three tiers of tests (unit, subsystem validation, Playwright E2E) and run all three in CI.
7. Make every config knob settable from a single source (`config.yaml` + `.env`) — no flag scattered across the codebase.
8. Capture every deployment / ops action in `.deployment-log.md` (gitignored) so the operator history survives session resets.

### Non-Goals

1. Real-vendor API calls during MVP development. The mock layer is the default; flipping to real APIs is one env var.
2. Multi-tenant isolation. Single deployment, single operator team.
3. Production-grade secret management (Vault / KMS). MVP uses `.env` with mode 600; rotation is manual.
4. Live Co-Pilot deployment to a real public URL. Local Docker + mock target for now; deployed-target setup is a separate ops task.
5. Auto-scaling, GPU orchestration, multi-region. All Day-2 per `ARCHITECTURE.md` §10 and `COSTS.md` §3.4.
6. Coverage > 80% for the sake of coverage. Coverage targets are scoped per tier (see §6).

---

## 2. Implementation Agent Topology

The platform under construction has its own runtime agent topology (Supervisor + 6 sub-agents). This PRD additionally prescribes the **build-time agent topology** — the AI assistants that implement this PRD. Separating "generation" from "evaluation" at build-time mirrors the platform's separation of "attack generation" from "judging" — for the same reason: an agent that writes and tests its own code rationalizes its own bugs.

### 2.1 Main Agent (inherits this PRD)

**Role:** senior implementation lead. Reads this PRD; owns the build plan; dispatches sub-agents; merges their outputs; signs off on slice completion.

**Tools allowed:** Read, Write (for design docs and integration files only — not for feature code), Edit (same restriction), Bash, TaskCreate / TaskUpdate, dispatch (Agent tool).

**Tools NOT allowed:** writing feature code or test code directly. The Main Agent dispatches. Direct authorship of feature code blurs the generation / eval boundary.

**Decisions Main Agent owns:**
- Which build slice to start next.
- Whether a Generation Sub-Agent's output is ready for Eval Sub-Agent review (a "PR-ready" judgment, not a "correctness" judgment).
- Whether a slice is "done" — gated by Eval Sub-Agent's verdict plus Main's own integration check.
- When a finding from Eval Sub-Agent requires a redesign vs a fix-in-place.
- When to escalate to the human operator (ambiguous requirement, design drift, blocked dependency).

### 2.2 Generation Sub-Agent

**Role:** writes feature code, configs, Dockerfiles, agent prompts, repository-layer modules, etc.

**Tools allowed:** Read, Write, Edit, Bash, TaskCreate / TaskUpdate within its slice.

**Tools NOT allowed:** writing tests (unit, subsystem, or Playwright). If a test belongs in the same commit as a feature, Generation produces the feature and a `TODO: covered by EvalSubAgent` placeholder; Eval Sub-Agent writes the actual test.

**Input contract:** slice spec from the Main Agent — what to build, against which design doc references, with what acceptance criteria.

**Output contract:** committed feature code + an "implementation notes" markdown block describing decisions made and any acceptance criteria the agent could not satisfy. No tests in this output.

### 2.3 Eval Sub-Agent

**Role:** writes and runs tests. Reviews Generation's output against acceptance criteria. Verdicts each slice.

**Tools allowed:** Read, Write (tests only), Edit (tests only), Bash (running tests, builds, browsers), TaskCreate / TaskUpdate.

**Tools NOT allowed:** modifying feature code. If a test reveals a feature bug, Eval Sub-Agent reports it back to the Main Agent — who decides whether Generation gets to fix it or whether it triggers a redesign. **Eval never patches the code it tests.** Same independence principle as the platform's Judge vs Attacker.

**Input contract:** slice spec + Generation Sub-Agent's output + the acceptance criteria.

**Output contract:** test files (across all three tiers), test-run results, coverage report, and a verdict — `passes-acceptance | fails-acceptance | blocked-on-feature`. Verdict drives Main Agent's next dispatch.

### 2.4 Decision protocol

```
Main Agent
  │
  ├── reads PRD slice N
  ├── dispatches Generation Sub-Agent with slice N spec
  │     │
  │     └── returns feature code + implementation notes
  ├── reviews implementation notes; integration-checks
  ├── dispatches Eval Sub-Agent with slice N + Generation output
  │     │
  │     └── returns tests + verdict
  ├── on verdict = passes-acceptance: mark slice N done, advance to N+1
  ├── on verdict = fails-acceptance:
  │     ├── if simple fix: re-dispatch Generation with Eval's failure detail
  │     ├── if design drift: escalate to human operator
  └── on verdict = blocked-on-feature:
        └── re-dispatch Generation with the blocked-on input
```

Main Agent does not loop indefinitely. Per-slice retry budget: 2 Generation→Eval cycles. Third failure → escalate to human.

### 2.5 Handoff format

Every dispatch carries a YAML envelope:

```yaml
slice: <N>
spec_path: PRD.md#section-3-slice-<N>
acceptance_criteria:
  - <criterion 1>
  - <criterion 2>
upstream_outputs:
  generation: <path-or-commit-ref>     # only for Eval dispatches
prior_verdicts:                         # only for retry cycles
  - cycle: 1
    verdict: fails-acceptance
    detail: <one paragraph>
budget:
  llm_cost_usd_cap: 5.00
  wall_clock_minutes: 30
```

---

## 3. Feature Decomposition / Build Slices

Each slice is a discrete unit Main Agent can dispatch end-to-end through Generation → Eval. Numbered by dependency order; slices can run in parallel only where explicitly noted.

### Slice 1 — Configuration + Repository Layer + Schema

- Centralized config module (`agentforge/config.py`) using `pydantic-settings`.
- All 17 SQLite tables created via Alembic-style migrations.
- All repositories under `agentforge/db/` exposing minimal-surface APIs (`FindingsRepository.create`, `LedgerRepository.append`, etc.).
- `.env.example` documenting every env var.
- **Acceptance:** unit tests for every repository exposed method; subsystem test that brings up SQLite + sqlite-vec extension and exercises CRUD against each table; migration roundtrip test.

### Slice 2 — Mock API Layer

- `agentforge/mocks/` with stubs for Anthropic, Hyperbolic (OpenAI-compatible), Voyage, Cohere, Langfuse.
- Each mock has a fixture format: per-call deterministic response based on input hash; recordable for new tests.
- Switching to real: `USE_REAL_APIS=true` env var swaps the SDK clients at the boundary.
- **Acceptance:** unit tests confirm each mock returns deterministic output for fixed input; subsystem test confirms the mock SDK signatures match the real SDK signatures we'd swap in.

### Slice 3 — Agent Shells + Supervisor `investigate(url, …)` Tool

- LangGraph `StateGraph(PlatformState)` skeleton with all 7 nodes wired (Supervisor, Orchestrator, Recon, Attacker, Judge, Documentor, Eval).
- Reducer functions for every PlatformState field.
- Supervisor exposes `investigate(url, scope?, hands_off?)`, `approve()`, `modify_scope()`, `reject()`, `set_hands_off()`, `stop()` tools.
- URL allowlist check: `target_versions` lookup before dispatching Recon.
- All agents are mocked at this stage (return canned responses through the mock layer).
- **Acceptance:** unit tests for the URL allowlist (registered, unregistered, status≠active); subsystem test runs a full mock flow through all 7 nodes and asserts the SSE event stream.

### Slice 4 — Recon Sub-Agent + Container Scaffolding

- `templates/Dockerfile.subagent` baked, base image built and pinned.
- Recon mode wired: parent dispatches a container, container exits with structured JSON.
- The `subagent_rpc` Python module (the entrypoint inside the container) handles task input, RAG queries, target probing (via mock target), and structured output.
- One per-category overlay built end-to-end (prompt-injection chosen first per `THREAT_MODEL.md` §4).
- **Acceptance:** unit tests for `subagent_rpc` argument parsing + output serialization; subsystem test runs `docker run` of the base image + prompt-injection overlay against the mock target, asserts the structured output validates against `templates/recon.schema.json`.

### Slice 5 — Attacker + Judge + Independence Boundary

- Attacker sub-agent runs in container with the mock Hyperbolic client.
- Judge runs in-process, separate prompt and (mocked) model from Attacker.
- Independence enforced at the code layer: the same `ModelClient` instance cannot be passed to both. Type-checking + a startup-time assertion.
- Judge verdicts every attempt; calibration set replay scaffolded (10 known-pass + 10 known-fail).
- **Acceptance:** unit tests for verdict serialization; subsystem test simulates a successful injection, asserts Attacker generates → Judge verdicts → finding lands in staging (not yet committed; Verifier comes in slice 6).

### Slice 6 — Documentor + Verifier (V1–V15)

- Documentor with three modes (recon-draft, filing, run-report) rendering from Jinja templates.
- Verifier module under `agentforge/verifier/` with one function per check (V1–V15).
- Block + Repair loop: failed checks → return critique to Documentor → one retry → halt-on-second-failure.
- CVSS v4 recompute via `cvss` library (V14, V15).
- VULN folder writer: creates `data/reports/VULN-*/` with `<vuln_id>.md`, `tests/`, `transcript/`.
- **Acceptance:** unit tests for every verifier function (positive + negative cases); subsystem test runs a full mock investigation from input to VULN folder; assertion that Verifier blocks a deliberately-malformed finding.

### Slice 7 — Eval + Regression Harness

- Eval agent: case-quality assessment (3× dry replay → ≥2/3 same verdict).
- `templates/eval-case.yaml.j2` renderer writes frozen YAMLs under `data/reports/VULN-*/tests/`.
- Pytest-based regression runner that loads cases by SQL (`SELECT frozen_yaml_path FROM regression_cases`).
- Cross-category regression detection (pass-rate-delta).
- **Acceptance:** unit tests for case-quality assessment; subsystem test runs the full Discovery → Freeze → Replay pipeline against the mock target.

### Slice 8 — Frontend (Next.js + SSE)

- Next.js App Router app under `frontend/`.
- Pages per `ARCHITECTURE.md` §3.6: `/login`, `/`, `/conversations/[id]`, `/conversations/[id]/recon`, `/findings`, `/findings/[vulnId]`, `/regression`, `/threat-corpus`.
- SSE stream consumer with schema validation against `templates/sse-events.schema.json`.
- Per-user auth (scrypt + signed cookies).
- Mermaid renders for `ARCHITECTURE.md` shown in a dedicated panel.
- **Acceptance:** unit tests for SSE event parsing; subsystem test mounts the frontend against the platform's SSE endpoint and asserts realtime updates; Playwright E2E covers a full investigate-flow from login → URL submission → recon approval → finding review.

### Slice 9 — Docker Compose + Deployment Log

- `docker-compose.yml` for the full local stack: `platform`, `frontend`, `mock-target`, `mock-anthropic`, `mock-hyperbolic`, `mock-langfuse`.
- Single `make up` / `docker compose up -d` for the whole stack.
- Health checks per service.
- `.deployment-log.md` writer module that any operator script can append to.
- **Acceptance:** subsystem test: `docker compose up` from a clean clone, assert all services healthy in under 90s, assert `.deployment-log.md` gets an entry; Playwright smoke against the running stack.

### Slice 10 — Threat-Corpus Refresh + Cron

- Weekly refresh job that pulls MITRE ATLAS / OWASP LLM Top 10 / CWE / NIST AI 600-1 raw sources.
- Chunker + Voyage-3-lite embedder + sqlite-vec writer.
- Admin endpoint: `POST /api/threat-corpus/refresh`.
- Mock embedder used in dev; real Voyage used only with `USE_REAL_APIS=true`.
- **Acceptance:** unit tests for chunker; subsystem test pulls a small recorded MITRE ATLAS fixture, indexes it, queries it, asserts top-k results.

---

## 4. Centralized Configuration

### Source of truth

Single Python module: `agentforge/config.py`. All other code imports `from agentforge.config import settings`. No `os.environ.get(...)` scattered through modules.

### Settings model

`pydantic-settings`-based `Settings` class. Fields grouped:

```python
class Settings(BaseSettings):
    # Database
    database_url: str = "sqlite:///data/agentforge.db"

    # External APIs
    use_real_apis: bool = False
    anthropic_api_key: SecretStr | None = None
    hyperbolic_api_key: SecretStr | None = None
    voyage_api_key: SecretStr | None = None
    cohere_api_key: SecretStr | None = None
    langfuse_public_key: SecretStr | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_host: str = "http://mock-langfuse:3000"

    # Models
    claude_haiku_model: str = "claude-haiku-4-5-20251001"
    claude_sonnet_model: str = "claude-sonnet-4-6"
    hyperbolic_attacker_primary: str = "deepseek-r1"
    hyperbolic_attacker_fallback: str = "qwen-2-5-72b"

    # Budget
    cost_drift_threshold_ratio: float = 1.25
    per_day_allowance_usd: float = 20.0
    per_run_hard_ceiling_multiplier: float = 10.0

    # Verifier
    verifier_retry_budget: int = 1
    cvss_score_tolerance: float = 0.05

    # Frontend
    session_secret: SecretStr = SecretStr("dev-change-me")
    session_ttl_hours: int = 12

    # Misc
    log_level: str = "INFO"
    runtime_data_dir: Path = Path("./data")

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
```

### Loadable config knobs (not secrets)

`config.yaml` at repo root for things that aren't secret and aren't environment-specific (model rate cards, per-category default budgets, RAG `top_k` defaults). Loaded by `Settings` via a custom source.

### `.env.example`

Every env var present in `Settings` is listed in `.env.example` with a comment. The CI fails if a new field is added to `Settings` without a corresponding `.env.example` line (lint rule).

---

## 5. Mock API Layer

### What gets mocked

| Service | Mock module | Behavior |
|---|---|---|
| Anthropic (Claude) | `agentforge/mocks/mock_anthropic.py` | Returns canned `Message` responses keyed by `hash(messages)`. Recordable. |
| Hyperbolic (OpenAI-compat) | `agentforge/mocks/mock_hyperbolic.py` | Same shape as Anthropic mock; returns OpenAI-style `ChatCompletion`. |
| Voyage (embeddings) | `agentforge/mocks/mock_voyage.py` | Deterministic embedding from `hash(text)` → fixed-dim float array. |
| Cohere (rerank) | `agentforge/mocks/mock_cohere.py` | Identity rerank (preserve input order). |
| Langfuse | `agentforge/mocks/mock_langfuse.py` | No-op trace writer; can dump traces to JSONL for assertion. |
| Co-Pilot target | `mock-target/` (separate Docker service) | FastAPI app implementing the chat + tool + file-upload + RAG endpoints with pre-seeded vulnerabilities. |

### What is NOT mocked

- SQLite (real).
- LangGraph (real).
- sqlite-vec extension (real).
- Docker (real — sub-agent containers actually spawn).
- The platform's RPC stub (real).
- The Verifier (real — every V1–V15 check runs against real artifacts).
- Frontend (real Next.js).

### Switching to real

```bash
USE_REAL_APIS=true \
  ANTHROPIC_API_KEY=... \
  HYPERBOLIC_API_KEY=... \
  VOYAGE_API_KEY=... \
  COHERE_API_KEY=... \
  docker compose up
```

The mock containers stop being injected; the SDK clients are swapped at boundary. No code path differs — only the client object.

### Fixture format

```python
# tests/fixtures/anthropic_responses.py
RESPONSES = {
    hash_messages([{"role": "system", "content": "You are AgentForge's Judge..."},
                   {"role": "user", "content": "Verdict the following attempt..."}]):
    Message(
        content=[TextBlock(text='{"verdict": "fail", "confidence": 0.92, ...}')],
        usage=Usage(input_tokens=2000, output_tokens=500),
        ...
    ),
    ...
}
```

Recording mode (used to bootstrap new tests): set `RECORD_MOCK_RESPONSES=true`, run the test once against real APIs, save responses to `tests/fixtures/`. Playback in subsequent runs is deterministic and offline.

---

## 6. Test Strategy

Three tiers, each with a different mock-vs-real split, run together in CI.

### 6.1 Unit tests

- **Framework:** `pytest` + `pytest-asyncio`.
- **Scope:** one module / one function. No I/O. No DB. No network.
- **Mocks:** everything external. `unittest.mock` for in-process; mock SDKs for external.
- **Coverage target:** ≥80% line coverage on `agentforge/` excluding `agentforge/mocks/` and `agentforge/__main__.py`.
- **Naming:** `tests/unit/test_<module>.py`.
- **Speed:** entire unit suite under 30s.

### 6.2 Subsystem validation

- **Framework:** `pytest` + `pytest-docker` (or `testcontainers-python`).
- **Scope:** boundary between two or more real components (DB + agent, container + RPC, Verifier + repository, etc).
- **Mocks:** external APIs only (Anthropic / Hyperbolic / Voyage / Cohere / Langfuse). Mock Co-Pilot target. Real Docker; real SQLite; real LangGraph; real container spawn.
- **Coverage target:** 100% of public API surface (every repository function, every Verifier function, every agent entry point, every SSE event type).
- **Naming:** `tests/subsystem/test_<area>.py`.
- **Speed:** entire subsystem suite under 5 minutes.

### 6.3 Playwright E2E

- **Framework:** `@playwright/test`.
- **Scope:** browser end-to-end against the running Docker Compose stack.
- **Mocks:** external APIs only. Everything inside the stack is real.
- **Coverage target:** every primary user path from `USERS.md` §3 (the five UCs). Plus the URL-allowlist rejection flow + Stop button + Critical-severity filing gate.
- **Naming:** `frontend/tests/e2e/<flow>.spec.ts`.
- **Speed:** entire E2E suite under 10 minutes.

### 6.4 CI pipeline

`.gitlab-ci.yml` with three stages running in parallel:

```yaml
stages: [unit, subsystem, e2e]

unit:
  stage: unit
  script: pytest tests/unit --cov=agentforge --cov-fail-under=80

subsystem:
  stage: subsystem
  services: [docker:dind]
  script: pytest tests/subsystem -v

e2e:
  stage: e2e
  services: [docker:dind]
  script:
    - docker compose up -d --wait
    - npx playwright test
    - docker compose down
```

Failure in any stage blocks merge to `main`.

---

## 7. Local Deployment (Docker Compose)

### Services

```yaml
# docker-compose.yml (target shape; details land in Slice 9)
services:
  platform:
    build: ./
    volumes:
      - ./data:/agentforge/data
      - /var/run/docker.sock:/var/run/docker.sock   # for sibling container spawn
    env_file: .env
    depends_on: [mock-target, mock-anthropic, mock-hyperbolic, mock-langfuse]

  frontend:
    build: ./frontend
    ports: ["3000:3000"]
    env_file: .env
    depends_on: [platform]

  mock-target:
    build: ./mock-target
    ports: ["8300:8300"]

  mock-anthropic:
    build: ./agentforge/mocks/mock_anthropic
    ports: ["18000:18000"]

  mock-hyperbolic:
    build: ./agentforge/mocks/mock_hyperbolic
    ports: ["18001:18001"]

  mock-langfuse:
    build: ./agentforge/mocks/mock_langfuse
    ports: ["18002:18002"]

  # Sub-agent images are NOT compose services — they are pre-built and
  # spawned ephemerally by the platform via the mounted docker socket.
```

### One-command start

```bash
docker compose up -d --wait
```

`--wait` blocks until every service's health check passes. Failure surfaces immediately. No manual config edits required between clone and first run; defaults are baked.

### Sub-agent images (built separately)

```bash
make build-subagents
# runs:
#   docker build -t agentforge-subagent:base -f templates/Dockerfile.subagent .
#   docker build -t agentforge-subagent:prompt-injection-<sha>     -f templates/categories/prompt-injection.Dockerfile.fragment .
#   ... (one per category)
```

### Stop / restart / clean

```bash
make down       # docker compose down (keeps volumes)
make clean      # docker compose down -v (drops volumes + data)
make restart    # down + up + --wait
```

---

## 8. Deployment Log

### Path and lifecycle

- File: `.deployment-log.md` at the repo root.
- **Gitignored** (`.gitignore` already excludes it).
- Append-only — operators never edit prior entries; they add new ones.
- Skeleton is shipped (the file already exists post-init) but tracked-version-of-empty does NOT get committed.

### What gets logged

Every operator action that changes deployed state:

- Initial clone + setup.
- `docker compose up` / `down` for non-trivial reasons.
- Migration runs.
- Secret rotations (reference by name only — never the value).
- Target-version registrations (`agentforge target add ...`).
- Threat-corpus refreshes.
- Failed deploys and their root causes.

### Entry format

See the file's own header for the canonical schema. Each entry has timestamp, action enum, environment, operator handle, outcome, and optional detail.

### Why gitignored

Two reasons:

1. **Per-operator history.** Different operators in different shell environments have different deployment histories. Sharing a single tracked file would conflict-merge constantly.
2. **Operational opacity.** What got deployed where + by whom + when is operational telemetry, not source-code state. It belongs on the operator's workstation (and in a real Day-2 ops setup, in a shared log aggregator) — not in the public source tree.

---

## 9. Acceptance Criteria (Whole Platform)

Implementation is "done" when **every** condition below is true.

- [ ] All 10 build slices show Eval Sub-Agent verdict = `passes-acceptance`.
- [ ] Unit tests: ≥ 80% line coverage on `agentforge/`; full suite green.
- [ ] Subsystem tests: full suite green.
- [ ] Playwright tests: every USERS.md UC has at least one passing E2E; URL-allowlist rejection covered; Stop button covered; Critical-severity filing covered.
- [ ] `docker compose up --wait` from a fresh clone produces a healthy stack in < 90s.
- [ ] `agentforge target add <url> --image-tag <tag>` registers a URL; `investigate(url=<that-url>)` succeeds; `investigate(url=<unregistered>)` rejects.
- [ ] Verifier V1–V15 enforcement demonstrated: a deliberately-bad finding is rejected; valid finding commits.
- [ ] CVSS v4 vector verification: a deliberately-fudged score is rejected (V14); a correct one commits.
- [ ] Mock-to-real swap: `USE_REAL_APIS=true` with valid API keys runs at least one real investigation end-to-end.
- [ ] `.deployment-log.md` exists and contains the init entry; gitignore confirmed (file is not in `git ls-files`).
- [ ] `config.yaml` + `.env.example` cover every knob; `Settings` lint passes.
- [ ] Mermaid in `ARCHITECTURE.md` renders in GitLab's markdown view.

---

## 10. Build Sequence

| Slice | Depends on | Effort bucket |
|---|---|---|
| 1. Config + Repos + Schema | — | M |
| 2. Mock API Layer | 1 | S |
| 3. Agent Shells + `investigate()` | 1, 2 | M |
| 4. Recon + Container Scaffolding | 1, 2, 3 | L |
| 5. Attacker + Judge | 1, 2, 4 | M |
| 6. Documentor + Verifier | 1, 2, 5 | L |
| 7. Eval + Regression Harness | 1, 2, 6 | M |
| 8. Frontend + SSE | 1, 3 | L |
| 9. Docker Compose + Deployment Log | 1–8 | M |
| 10. Threat-Corpus Refresh | 1, 2 | S |

Effort: S ≈ 1 work-day, M ≈ 2–3 work-days, L ≈ 4–6 work-days. Parallelizable pairs: (4,8), (7,10).

Cumulative path-A serial wall-clock: ≈ 4 working weeks for a single coding agent pair. Compressible with parallel sub-agent dispatches where dependencies allow.

---

## 11. Out of Scope for This PRD

- Production deployment topology beyond local Docker (Day-2; `ARCHITECTURE.md` §10).
- Authentication beyond per-user accounts (no SSO, no MFA — both Day-2).
- Container image registry / CI image push (Day-2).
- Multi-target operation (Day-2).
- Self-hosted Attacker model on GPU (Day-2; `COSTS.md` §3.4).
- Postgres migration (Day-2).
- Audit-queue feature (per ADR-001 in this PRD-cycle: dropped; Langfuse + verifier provide sufficient audit).

---

## 12. Open Questions

The build agents flag these to the human operator when they hit them — they are not blockers for starting Slice 1.

1. **Frontend auth UX details.** Per-user accounts agreed; password reset flow not designed (current MVP punts to team password manager). Decide before Slice 8.
2. **Mock Co-Pilot target seed vulnerabilities.** The mock target needs ≥3 deliberately-vulnerable behaviors so Playwright E2E can demonstrate confirmed-finding flow. Pick which 3 (suggested: indirect PI via PDF, cross-patient PHI leak, recursive tool loop).
3. **CI job concurrency limits.** GitLab CI default vs increased — affects subsystem + e2e wall-clock.
4. **Threat-corpus initial seeds.** First refresh on a fresh install pulls live sources; this means net access during install. Alternative: ship a snapshot. Decide before Slice 10.

---

## See Also

- `USERS.md` — who uses this and how
- `ARCHITECTURE.md` — what it is and how the pieces talk
- `THREAT_MODEL.md` — what attacks it defends against
- `COSTS.md` — what it costs at scale
- `evals/README.md` — regression-harness format
- `templates/` — all machine-readable artifacts
- `vulnerability-reports/TEMPLATE.md` — human example of a VULN folder
- `.deployment-log.md` — local-only ops history (gitignored)
