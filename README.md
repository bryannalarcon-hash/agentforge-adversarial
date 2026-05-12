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

## Quickstart — Run the Platform Against the Live Target

<!--
- Prerequisites (Python / Node / Docker / API keys)
- Clone / install
- Required env vars (target URL, OpenEMR creds, model API keys, observability keys)
- How to run a single attack category
- How to run the full suite
- Where results land
-->

```bash
# TBD
```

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
