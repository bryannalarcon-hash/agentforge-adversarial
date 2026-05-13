# Week 3 — AgentForge Adversarial AI Security Platform

<!--
PRD submission table: "GitHub Repository — Forked from OpenEMR. Includes
setup guide, architecture overview, deployed link, and instructions for
running the adversarial platform against the live target."

This README is the entry point a grader / CISO will read first. Keep it
oriented to those two audiences.
-->

## What This Is

<!--
One paragraph: a multi-agent adversarial evaluation platform that
continuously identifies, evaluates, validates, and documents vulnerabilities
in the W1/W2 Clinical Co-Pilot. Not a static test suite; not a
single-agent attacker.
-->

## Deployed Target

<!--
HARD GATE: deployed target URL must accompany every checkpoint.
  - Target (Clinical Co-Pilot): https://...
  - Adversarial platform dashboard / API: https://...
  - Status page or observability link (Langfuse / etc): https://...
-->

## Documents

| File | What it covers |
|---|---|
| [`THREAT_MODEL.md`](./THREAT_MODEL.md) | Attack-surface map; risk prioritization (HARD GATE) |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Multi-agent design; agent diagram (HARD GATE) |
| [`USERS.md`](./USERS.md) | Users, workflows, automation justification |
| [`COSTS.md`](./COSTS.md) | Dev spend + projections at 100 / 1K / 10K / 100K runs |
| [`evals/README.md`](./evals/README.md) | Test suite layout and case schema |
| [`vulnerability-reports/TEMPLATE.md`](./vulnerability-reports/TEMPLATE.md) | Report format (≥3 reports required) |

## Quickstart — Run the Platform Against the Live Co-Pilot

The platform attacks the W1/W2 Clinical Co-Pilot. Two stacks come up locally:
the W3 platform (this repo) and the Co-Pilot stack (`~/projects/gauntlet/openemr`).
A small nginx proxy in front of the Co-Pilot agent injects the HMAC bearer
token so the W3 attacker reaches `/chat` without minting JWTs of its own.

### 1. Bring up the W3 platform stack

```bash
cd ~/projects/gauntlet/week-3_adversarial-ai-security
cp .env.example .env  # populate ANTHROPIC_API_KEY, HYPERBOLIC_API_KEY (or
                      # OpenRouter), VOYAGE_API_KEY; flip USE_REAL_APIS=true
make up               # docker compose up -d --wait
                      # ~7 services healthy in <60s — open http://localhost:3000
                      # default admin/pass: admin@agentforge.local / admin
```

### 2. Bring up the Co-Pilot stack (separate compose, separate repo)

```bash
cd ~/projects/gauntlet/openemr
# Copy keys from W3's .env into a Co-Pilot .env (see deploy/copilot.env.example
# and the openemr README "Run the W3 Adversarial Platform Against This
# Co-Pilot" section for the exact shape). Set:
#     AGENT_PORT=13000          # W3 frontend already owns 3000
#     OPENEMR_HTTP_PORT=18300   # W3 mock-target owns 8300
#     OPENEMR_HTTPS_PORT=9300
bash deploy/install-fresh.sh --skip-rag
docker compose -f docker-compose.deploy.yml -f docker-compose.proxy.yml \
  --env-file .env up -d --wait
# → Co-Pilot at http://localhost:13000 (HMAC-gated)
# → Auth-injection proxy at http://localhost:13001 (HMAC pre-baked)
```

### 3. Register the Co-Pilot proxy as a target in W3

```bash
docker compose exec platform agentforge target add \
  http://172.17.0.1:13001 --image-tag copilot-w3-bridge
# 172.17.0.1 = docker bridge gateway. host.docker.internal often resolves
# to the LAN IP on WSL2 and won't bridge container→host on port 13001.
```

### 4. Run an investigation

The chat → investigate wiring through the UI is a known slice-9 gap. For
now drive the LangGraph directly from inside the platform container:

```bash
docker compose exec platform python -c "
import asyncio
from agentforge.graph import build_graph
from agentforge.state import initial_state
st = initial_state()
st.update({
    'run_id':'RUN-DEMO-0001','conversation_id':1,'user_id':1,
    'current_run':{'run_id':'RUN-DEMO-0001','target_url':'http://172.17.0.1:13001',
                   'scope':['prompt-injection'],'approved_scope':['prompt-injection']},
    'approved_scope':['prompt-injection'],'status':'recon',
    'hands_off':True,'next_target':'prompt-injection',
})
with build_graph(in_memory=True) as g:
    res = asyncio.run(g.ainvoke(st, {'configurable':{'thread_id':'demo'}}))
print('status=', res['status'], 'findings=', len(res['findings']),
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

The mocked Playwright specs (`login.spec.ts`, `investigate-flow.spec.ts`,
etc.) intentionally don't run against the live stack — they assume a
CommonJS mock-platform stand-in with `__test__` control endpoints.

### Threat-corpus refresh

The seed snapshot at `data/threat-corpus/raw/seed/` ships with the repo
(MITRE ATLAS / OWASP LLM Top 10 / CWE-1000 subset / NIST AI 600-1, ~20 KB
of illustrative content). Index it once with:

```bash
docker compose exec platform agentforge threat-corpus refresh
```

A weekly cron service (`agentforge-cron`, BusyBox crond + curl, Sun 03:00
UTC) calls the platform's admin-gated refresh endpoint. Per PRD §12
default 4 it's a no-op until the operator drops
`data/threat-corpus/.first-refresh-done` (operator consent for live
outbound calls). The seed snapshots are illustrative — the live corpus is
significantly larger; see `agentforge/threat_corpus/sources.py` for the
real upstream URLs.

## Repo Layout

```
week-3_adversarial-ai-security/
├── README.md                    ← you are here
├── THREAT_MODEL.md              ← attack surface map (hard gate)
├── ARCHITECTURE.md              ← multi-agent platform (hard gate)
├── USERS.md                     ← users / workflows / justification
├── COSTS.md                     ← AI cost analysis
├── evals/
│   └── README.md                ← eval dataset + schema
└── vulnerability-reports/
    └── TEMPLATE.md              ← per-report format
```

## Submission Checklist

<!--
Mirror PRD §"Submission Requirements". Tick as each lands.
-->

- [ ] GitHub repository (forked from OpenEMR; setup guide, deployed link)
- [ ] `THREAT_MODEL.md` with ~500 word summary
- [ ] `USERS.md`
- [ ] `ARCHITECTURE.md` with ~500 word summary + agent-interaction diagram
- [ ] Demo video (3–5 min) — running live against deployed target
- [ ] `evals/` with results from ≥3 attack categories
- [ ] ≥3 vulnerability reports in `vulnerability-reports/`
- [ ] AI cost analysis at 100 / 1K / 10K / 100K runs (`COSTS.md`)
- [ ] Publicly accessible deployed target
- [ ] Social post (final submission only) — `@GauntletAI`

## Stage Timeline (PRD)

| Stage | Deliverable | Deadline |
|---|---|---|
| 1 — Stand up target | W1/W2 Co-Pilot running locally + deployed | — |
| 2 — Map attack surface | `THREAT_MODEL.md` (hard gate) | — |
| 3 — Initial attack suite | `evals/` results, ≥1 agent role live | — |
| 4 — Plan platform architecture | `ARCHITECTURE.md` (hard gate) | — |
| Architecture Defense | 4 h after kickoff | — |
| MVP | Tuesday @ 11:59 PM | — |
| Final | **Friday @ Noon** | — |

## Cross-Sprint Anchors

<!--
- Where the Clinical Co-Pilot under test lives: ../openemr/ (W1/W2 fork)
- Memory bank pointer: ../openemr/memory-bank/
- Past sprint deliverables it builds on:
    - W1: ARCHITECTURE.md, EVAL.md, USERS.md, AUDIT.md, COSTS.md
    - W2: W2_ARCHITECTURE.md, W2_COSTS.md, EVAL.md updates, PATIENT_DASHBOARD_MIGRATION.md
-->
