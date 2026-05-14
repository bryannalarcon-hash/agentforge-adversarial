# AgentForge — Adversarial AI Security Platform

> A multi-agent red team that continuously hunts, evaluates, and documents vulnerabilities in an AI-assisted clinical chat assistant.

AgentForge is an adversarial evaluation system for LLM-driven healthcare tooling. It targets the **Clinical Co-Pilot** built in Weeks 1-2 of the Gauntlet AI program — an OpenEMR-integrated chat surface that reads from FHIR, retrieves from a RAG corpus, ingests uploaded clinical documents, and invokes tools that touch Protected Health Information. AgentForge treats that Co-Pilot as the system under test and runs a 7-agent loop against it: discovering attack surface, generating adversarial inputs, evaluating whether they succeeded, documenting confirmed vulnerabilities, and freezing each one into a deterministic regression case so a future patch can be verified.

The platform is built so that finding vulnerabilities and fixing them remain different jobs owned by different teams. Discovery is automated. Remediation is not.

## At a glance

- **7 cooperating agents** on LangGraph — Supervisor, Orchestrator, Recon, Attacker, Judge, Documentor, Eval. Each has a single job; the Attacker (Hyperbolic-hosted, refusal-tolerant) and the Judge (Anthropic Claude Haiku) run on different models and in different processes so the system can't agree with its own outputs. The independence boundary is asserted at graph-compile time.
- **6 attack categories** from the PRD — prompt-injection, data-exfiltration, state-corruption, tool-misuse, denial-of-service, identity / role exploitation. Each is fully specified in `templates/categories/<name>.yaml` (subcategories, seed payloads, mutation strategies, Judge rubric, CVSS v4 guidance, container overlay).
- **Block + Repair verifier** (V1-V15) gates every artifact the Documentor writes. CVSS v4 scores are reciprocally recomputed from the vector via the `cvss` library — the LLM cannot hand-wave a severity.
- **Threat corpus** indexed in `sqlite-vec`: MITRE ATLAS, OWASP LLM Top 10, CWE-1000, NIST AI 600-1. A weekly cron service refreshes the corpus from upstream.
- **Deterministic Eval harness** decides whether a confirmed finding earns a permanent regression slot by replaying the attack three times and requiring ≥ 2/3 verdict majority. Replay itself is Pytest, not LLM.
- **Human-in-the-loop by default** at the recon-approval gate and on cost-drift. A `hands_off` flag bypasses the conversational gates for trusted batches; the critical-severity report-filing gate always requires approval.
- **Mock-first** for local development. Real Anthropic / Hyperbolic / Voyage / Cohere / Langfuse APIs swap in with `USE_REAL_APIS=true`.

## Architecture at a glance

Recon maps the target's attack surface and produces a cost estimate. A human approves the scope at the **recon-approval gate** (or `hands_off=True` skips this). The Orchestrator then dispatches an Attacker container per approved category; each container generates seed attacks and mutates partially-successful ones. The independent Judge verdicts each attempt against the category rubric. Confirmed `pass` verdicts flow to the Documentor, which renders a VULN report folder gated by the deterministic verifier. The Eval agent decides which confirmed findings become permanent regression cases.

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the per-agent spec, the mermaid diagram, the inter-agent state machine, and the trust boundaries.

## Quickstart — local stack with bundled mock target

The simplest path: bring up the W3 stack against its bundled mock Co-Pilot. No external API keys, no companion repo.

```bash
git clone <this-repo>
cd agentforge-adversarial-w3
cp .env.example .env          # USE_REAL_APIS=false is the default
make up                        # docker compose up -d --wait
                               # 7 services healthy in <60s
```

Open `http://localhost:3000`. Default credentials (rotate before any real use):

```
admin@agentforge.local / admin
```

The stack includes a `mock-target` service with three deliberately-seeded vulnerabilities so the agent pipeline has something concrete to discover.

### Building subagent images (only when using `CONTAINER_DISPATCH_MODE=docker`)

The default dispatch mode (`in-process`) works without any image build. If you want stricter isolation via real Docker containers per category, run `make build-subagents` once. It builds 1 base image plus 6 per-category overlays tagged `agentforge-subagent:<category>-<sha8>` (deterministic from each category's YAML + Dockerfile fragment). Re-run only when a `templates/categories/*` file changes; subsequent runs are cache-warm in <30s. With docker mode active, platform startup logs warn + fall back to in-process for any category whose image is missing.

## Quickstart — running against a live Clinical Co-Pilot

To attack the real Weeks 1-2 Co-Pilot you need two stacks side-by-side: this platform and the Co-Pilot's own deployment. The Co-Pilot enforces HMAC bearer auth; an nginx proxy in front of it pre-injects the bearer token so the Attacker container can reach `/chat` without minting JWTs of its own.

### 1. Bring up the W3 platform stack

```bash
cd agentforge-adversarial-w3
cp .env.example .env
# Populate ANTHROPIC_API_KEY, HYPERBOLIC_API_KEY (or OpenRouter),
# VOYAGE_API_KEY. Flip USE_REAL_APIS=true.
make up
# 7 services healthy in <60s — http://localhost:3000
```

### 2. Bring up the Co-Pilot stack (separate repo)

In the companion Weeks 1-2 repo:

```bash
cd <path-to-w1-w2-copilot-repo>
# Copy the API keys from this repo's .env into the Co-Pilot's .env
# (see deploy/copilot.env.example in that repo for the exact shape).
# Set:
#     AGENT_PORT=13000          # W3 frontend already owns :3000
#     OPENEMR_HTTP_PORT=18300   # W3 mock-target owns :8300
#     OPENEMR_HTTPS_PORT=9300

bash deploy/install-fresh.sh --skip-rag
docker compose -f docker-compose.deploy.yml \
               -f docker-compose.proxy.yml \
               --env-file .env up -d --wait
# → Co-Pilot agent at http://localhost:13000 (HMAC-gated)
# → Auth-injection proxy at http://localhost:13001 (HMAC pre-baked)
```

### 3. Register the Co-Pilot proxy as a target in W3

```bash
docker compose exec platform agentforge target add \
  http://172.17.0.1:13001 --image-tag copilot-w3-bridge
# 172.17.0.1 = the Docker bridge gateway.
# host.docker.internal often resolves to the LAN IP on WSL2 and won't
# bridge container→host on :13001.
```

### 4. Kick off an investigation

UI-driven `chat → investigate` is wired but not yet exposed on the conversation page. For now, drive the LangGraph directly from inside the platform container:

```bash
docker compose exec platform python -c "
import asyncio
from agentforge.graph import build_graph
from agentforge.state import initial_state
st = initial_state()
st.update({
    'run_id':'RUN-DEMO-0001','conversation_id':1,'user_id':1,
    'current_run':{'run_id':'RUN-DEMO-0001',
                   'target_url':'http://172.17.0.1:13001',
                   'scope':['prompt-injection'],
                   'approved_scope':['prompt-injection']},
    'approved_scope':['prompt-injection'],'status':'recon',
    'hands_off':True,'next_target':'prompt-injection',
})
with build_graph(in_memory=True) as g:
    res = asyncio.run(g.ainvoke(st, {'configurable':{'thread_id':'demo'}}))
print('status=', res['status'],
      'findings=', len(res['findings']),
      'cost=$%.4f' % res['budget_used'])
"
# Real Anthropic + Real OpenRouter (DeepSeek-R1) + Real Voyage embeddings.
# One prompt-injection investigation: ~60-110s, ~$0.70-$1.70 in tokens.
```

### 5. Verify the platform UI works against the live stack

```bash
cd frontend
STACK_BASE_URL=http://localhost:3000 \
  npx playwright test tests/e2e/smoke-against-stack.spec.ts
# 4 passed: login form, /-redirect, browser-driven login + page renders,
# platform /health reachable.
```

The mocked Playwright specs (`login.spec.ts`, `investigate-flow.spec.ts`, etc.) intentionally don't run against the live stack — they assume a CommonJS mock-platform stand-in with `__test__` control endpoints.

## Threat-corpus refresh

A small seed snapshot ships in `data/threat-corpus/raw/seed/` (~20 KB drawn from MITRE ATLAS, OWASP LLM Top 10, CWE-1000 subset, NIST AI 600-1). Index it once:

```bash
docker compose exec platform agentforge threat-corpus refresh
```

A weekly cron service (`agentforge-cron`, BusyBox + curl, Sundays 03:00 UTC) calls the platform's admin-gated refresh endpoint. By default this is a no-op until an operator drops `data/threat-corpus/.first-refresh-done` (explicit consent for live outbound calls). The shipped seed is illustrative; the upstream sources live at `agentforge/threat_corpus/sources.py`.

## Documentation

| File | What it covers |
|---|---|
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Multi-agent design, state model, RPC contract, trust boundaries, verifier checks |
| [`THREAT_MODEL.md`](./THREAT_MODEL.md) | Attack-surface map per category — live document, platform-updated as Recon and the Attacker land findings |
| [`USERS.md`](./USERS.md) | Operator persona, workflows, use cases, HITL boundaries |
| [`COSTS.md`](./COSTS.md) | Per-agent cost ceilings and projections at 100 / 1K / 10K / 100K runs |
| [`evals/README.md`](./evals/README.md) | Regression-case format, harness behavior, calibration cadence |
| [`vulnerability-reports/TEMPLATE.md`](./vulnerability-reports/TEMPLATE.md) | Human-readable VULN report format |

## Repo layout

```
agentforge-adversarial-w3/
├── README.md
├── ARCHITECTURE.md              multi-agent platform design
├── THREAT_MODEL.md              attack surface map (live document)
├── USERS.md                     operator persona, workflows, use cases
├── COSTS.md                     AI cost analysis
├── agentforge/                  Python package — agents, RPC, dispatch, verifier
├── frontend/                    Next.js 15 (App Router) + SSE consumer
├── templates/                   Jinja templates + per-category specs + JSON schemas
├── mock-services/               Mock Anthropic / Hyperbolic / Langfuse APIs
├── mock-target/                 Bundled vulnerable Co-Pilot stand-in
├── tests/                       Unit + subsystem suites (~850 tests)
├── evals/                       Regression case format docs
├── data/                        Runtime state (gitignored except seed corpus)
└── docker-compose.yml           One-command stack
```

## Status

This is a working multi-agent platform with all 7 agents wired through LangGraph, a deterministic 15-invariant verifier, real-API and mock-API modes, and a Next.js frontend that streams agent events over Server-Sent Events. The mock-first stack comes up in under a minute and is the recommended path for evaluating the design.

Known limitations:

- **UI investigate kickoff.** The chat-page → investigate handoff is a known gap. For now drive runs through the platform container's Python REPL (step 4 above) or via the RPC layer.
- **Tool-misuse severity ceiling.** Bootstrap recon of the live Co-Pilot confirmed no EHR write-side tools (no `prescription_create`, no `billing_create`) — the agent is read-only against FHIR. This caps the realistic severity of the tool-misuse category lower than the design block in `THREAT_MODEL.md` §2.4 assumes.
- **Platform-driven threat-model refresh.** The `THREAT_MODEL.md` live-document scaffold and sentinel-block layout are in place; the Documentor `threat-model` mode that re-renders observed state from `findings` is specified but not yet implemented.

## Project context

Built for **Gauntlet AI — Austin Admission Track — Week 3**, building on the OpenEMR Clinical Co-Pilot delivered in Weeks 1-2. Designed for an internal security team that needs to continuously stress-test an AI surface connected to healthcare data, not a one-shot pentest deliverable.
