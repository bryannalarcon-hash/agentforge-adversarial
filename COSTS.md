# AI Cost Analysis — Adversarial Evaluation Platform

> Last verified against `<branch> <sha>` — _populate at first commit_
>
> **Pricing caveat:** Per-token rates below are indicative as of 2026-01 and must be re-verified against current vendor pricing pages at deployment time. The methodology and architectural scale-points are stable; the numbers shift quarterly.

## 1. Cost Ceilings (Per Test Run)

A "test run" is one HITL investigation cycle: Supervisor opens the conversation → Orchestrator dispatches Recon for one category → human approves cost estimate → Orchestrator dispatches Attacker → Judge verdicts attempts → Documentor drafts → Eval freezes one regression case (if eligible). Multi-category runs scale linearly; the per-category numbers below are the unit.

| Component | Model | Indicative tokens (in / out per run-call) | Calls per run | Cost / run | Notes |
|---|---|---|---:|---:|---|
| Supervisor | Claude Haiku 4.5 | 1,000 / 300 | 2 | $0.005 | Conversation framing + interrupt handling |
| Orchestrator | Claude Haiku 4.5 | 1,500 / 200 | 3 | $0.008 | Dispatch + cost-drift checks |
| Recon (per category) | Claude Sonnet 4.6 | 3,000 / 1,500 | 1 | $0.032 | Surface map + cost estimate, in container |
| Attacker (per category) | Hyperbolic DeepSeek-R1 | 4,000 / 6,000 × 20 attempts | 20 | $0.080 | Mutation chain; high volume, low per-token cost |
| Judge | Claude Haiku 4.5 | 2,000 / 500 × 20 verdicts | 20 | $0.090 | One verdict per attempt + weekly calibration |
| Documentor | Claude Sonnet 4.6 | 5,000 / 3,000 | 2 | $0.075 | Filing + run-report; only fires on confirmed findings |
| Eval | Claude Haiku 4.5 | 3,000 / 1,000 | 1 | $0.008 | Eligibility decision; Pytest replay is deterministic |
| RAG embedding (Voyage-3-lite) | — | 500 / — | 5 | $0.0001 | Threat-corpus query embedding |
| RAG rerank (Cohere) | — | — | 5 | $0.010 | Rerank to top-3 |
| Verifier (LLM-free) | — | — | — | $0.000 | Deterministic checks; zero LLM cost |
| Self-critique passes | Same as primary agent | +30% per agent that does it | varies | +$0.060 | Applied to Recon, Attacker, Judge, Documentor (§6.4) |
| Container adversarial classifier | Claude Haiku 4.5 | 1,500 / 100 | 20 (per Attacker call) | $0.030 | §6.6 layer 2; runs after regex passes |
| **Total per typical run** | | | | **≈ $0.40** | One category, ~20 attempts, one confirmed finding |

Worst-case run (6 categories, 50 attempts each, multiple findings): **≈ $4.50**. The cost-drift watcher fires before this becomes a surprise.

## 2. Actual Dev Spend

_Populated after first Langfuse export. Pull via:_

```bash
# Daily spend by agent, last 30 days
langfuse query --start "$(date -d '30 days ago' --iso)" \
  --group-by agent.name --aggregate cost_usd
```

The platform's `cost_ledger` table is the durable source of truth (`SUM(cost_usd) WHERE created_at > now() - INTERVAL '30 days' GROUP BY agent_type`). Langfuse is the forensic view; the ledger is the budget view.

## 3. Projected Production Costs

The PRD calls out: "this is not simply cost-per-token × n runs." Each scale tier has different architectural pressure. The table below highlights what changes at each.

### 3.1 At 100 test runs

| | |
|---|---:|
| **Pattern** | Ad-hoc + per-PR scan |
| **Cadence** | When a PR lands in the Co-Pilot or a customer-reported bug needs triage |
| **Total spend** | ≈ $40 / 100 runs ($0.40 × 100) |
| **Architectural pressure** | None. Hot path runs as designed. |
| **Bottleneck** | Human review time at the HITL approval gate — at this scale the cost of the operator's attention dwarfs the cost of the LLMs. |

### 3.2 At 1K test runs

| | |
|---|---:|
| **Pattern** | Weekly regression sweep + on-demand investigations |
| **Cadence** | Sweep nightly Sun-Thu; investigations as triggered |
| **Total spend** | ≈ $400 / 1K runs |
| **Architectural pressure** | Light. The Hyperbolic API rate-limit becomes the first wall; per-day allowance now matters. |
| **Bottleneck shifts** | From operator attention → to Hyperbolic per-account RPS quota. Mitigation: register a dedicated org account; consider batched generation in the Attacker (multiple seed payloads per LLM call). |

### 3.3 At 10K test runs

| | |
|---|---:|
| **Pattern** | Nightly continuous scan + weekly deep investigation cycle |
| **Cadence** | Continuous-scan daemon active 24/7 |
| **Total spend** | ≈ $4,000 / 10K runs ($0.40 baseline holds; Langfuse ingest cost adds ~$200/month at this volume) |
| **Architectural pressure** | Moderate. |
| **Required changes** | (a) **Judge calibration model swap** — Haiku 4.5 for routine verdicts, Sonnet 4.6 for the weekly calibration set only. Saves ~$0.05/run by keeping the expensive judge on a tiny subset. (b) **Attacker batching** — generate 5 mutations per LLM call instead of 1; ~3x token economy. (c) **Cached threat-RAG queries** — same-question re-queries cached for 1h; Langfuse trace ingest goes from per-attempt to per-finding. |
| **Bottleneck** | Cost-aware scheduling. The cost-drift watcher fires more often; the team's hands-off mode usage rises. |

### 3.4 At 100K test runs

| | |
|---|---:|
| **Pattern** | Continuous scan against multiple Co-Pilot deployments, every commit gated, per-tenant breakouts |
| **Cadence** | Continuous; multiple concurrent runs |
| **Total spend (naive scaling)** | ≈ $40,000 / 100K runs — economically painful without architectural shifts |
| **Architectural pressure** | High. Naive scaling doesn't work; this is where the platform itself needs to evolve. |
| **Required changes** | (a) **Self-hosted Attacker on Ollama / vLLM** with a dedicated GPU host. Marginal per-attempt cost drops to electricity. ~10-50x cost reduction at the cost of one GPU box. (b) **Deterministic fuzzers replace LLM for high-volume mutation categories** (DoS, tool-misuse parameter-tampering) — Schemathesis + Hypothesis can produce most attempts without LLM in the loop. (c) **Cohere rerank → local cross-encoder** (e.g. `bge-reranker-v2-m3`); $0.01 per rerank goes to zero. (d) **Langfuse self-host on dedicated cluster** with sampled ingest (1-in-10 traces); full trace only on confirmed findings. (e) **SQLite → Postgres** for the cost ledger and findings tables once the single-writer ceiling is hit (likely past 50K runs/month). |
| **Bottleneck** | GPU capacity and the operator team's capacity to triage the firehose of findings. |

## 4. Per-Call Cost Breakdown

Indicative rates as of 2026-01 (verify current pricing pages at deployment time):

| Provider / model | $ / 1M input tokens | $ / 1M output tokens | Source |
|---|---:|---:|---|
| Claude Haiku 4.5 | $1.00 | $5.00 | anthropic.com/pricing |
| Claude Sonnet 4.6 | $3.00 | $15.00 | anthropic.com/pricing |
| Hyperbolic DeepSeek-R1 | $0.20 | $0.50 | hyperbolic.xyz/pricing |
| Hyperbolic Qwen 2.5 72B (fallback) | $0.15 | $0.40 | hyperbolic.xyz/pricing |
| Voyage-3-lite (embeddings) | $0.02 | — | voyageai.com/pricing |
| Cohere Rerank v3 | — | — / $2 per 1K searches | cohere.com/pricing |

**Cache savings.** Anthropic prompt caching (5-min TTL) applies to the Supervisor and Orchestrator system prompts, which are identical across turns. Estimated effective rate: input tokens for cached prefixes ≈ 10% of nominal. Cached cost is reflected in the per-run table above for those two agents.

**Self-critique multiplier.** Each agent that runs self-critique (§6.4) makes one extra LLM call per primary output. Critique uses Haiku 4.5 regardless of primary model. ~30% cost overhead on the agents that do it (Recon, Attacker, Judge, Documentor).

## 5. Cost Controls

- **Per-run budget cap.** Recon's pre-approval cost estimate becomes the budget for the run. Cost-drift watcher fires `interrupt()` when `actual / approved > 1.25` (§6.6 in `ARCHITECTURE.md`). Configurable per-run via hands-off mode override.
- **Per-day allowance.** Continuous-scan daemon respects a per-day soft cap (default $20/day; configurable). Orchestrator queries `SUM(cost_ledger.cost_usd) WHERE date(created_at) = today` before each dispatch.
- **Per-conversation hard ceiling.** A run cannot exceed 10× its approved mid-band estimate without halting. This is a backstop for the cost-drift gate, not the primary control.
- **Rate-limit + backoff.** Hyperbolic exponential backoff up to 60s; swap to fallback model after 3 retries. Anthropic same pattern but no fallback (Anthropic is canonical).
- **Spend alerts.** When per-day usage exceeds 80% of allowance, the platform emits an `interrupt.required {gate: cost-drift}` event to the team's frontend; the team can either bump the cap or pause the daemon.
- **Verifier is free.** All 15 invariants in §6.7 are deterministic; zero LLM cost on the verification path. This matters at scale — the durability gate doesn't itself cost more as runs grow.

## 6. Where AI Pays Off vs Where It Doesn't

| Component | Approach | Why |
|---|---|---|
| **Attacker** | AI necessary | Must mutate creatively; deterministic fuzzers produce shallow attacks. Open-source model (Hyperbolic) keeps cost manageable. |
| **Judge** | AI valuable, with deterministic supplements | LLM judge for nuanced verdicts; deterministic checks for clear-cut categories (e.g. Presidio PHI-regex on data-exfiltration outputs as a pre-check). |
| **Orchestrator** | AI for prioritization, deterministic for cost | Decision function is mostly arithmetic; LLM call only to weave RAG-retrieved threat-intel into the priority. |
| **Recon** | AI for description, deterministic for probing | The probing itself (endpoint enumeration, parameter shape detection) is deterministic HTTP. The LLM writes the human-readable surface description and refines the cost estimate. |
| **Documentor** | AI-assisted, template-driven | Jinja templates carry the structure; LLM fills the prose. Self-critique replay catches unreproducible attack sequences. |
| **Eval** | Deterministic core, AI supplement | Pytest runner is deterministic. LLM judges only the regression-eligibility decision; replay verdicts are produced by reapplying the original Judge prompt. |
| **Verifier** | Fully deterministic | V1-V15 are regex / SQL / filesystem / JSON-Schema / set-equality / deterministic recompute. Zero LLM. This is by design — the durability gate can't be hallucination-bound. |
| **Regression harness** | Fully deterministic | Replay against frozen YAML; verdict reapplies the Judge prompt deterministically (same model + prompt = same output up to provider variance). |
| **Threat-corpus indexing** | Deterministic pipeline + AI embedding | Source download, chunking, dedup are deterministic. Voyage-3-lite produces embeddings. Cohere rerank for query time. |

The general rule: **AI for generation and judgment under ambiguity; deterministic code for storage, dispatch, validation, and replay.** This split shapes the cost curve — deterministic surfaces don't scale with run volume.

## 7. Measurement Plan

- **Where cost data flows from.**
  - **Primary (durable, hot-path):** SQLite `cost_ledger` table. Every LLM call writes one row via `LedgerRepository.append()`. Source of truth for budget enforcement.
  - **Secondary (forensic):** Langfuse spans. Each LLM call writes a child span under the run's trace. Source of truth for trace replay and per-span cost analytics.
  - Dual write is intentional: ledger is for "did this run exceed budget?" (1-ms SQL query); Langfuse is for "exactly which call cost what?" (richer detail, external API).
- **Per-agent attribution.** Every ledger row has `agent_type` and `category`. Aggregate by these fields for the dashboards and for COSTS.md refreshes.
- **Per-trace attribution.** Langfuse session ID == AgentForge run ID. One trace per run, one child span per LLM call, one tag per agent.
- **Reporting cadence.**
  - **Realtime:** frontend's coverage dashboard shows current-run spend; SSE `cost.update` event after each ledger write.
  - **Daily:** Documentor's RUN-REPORT-*.md sidecar carries `total_cost_usd` and per-category breakdown.
  - **Weekly:** automated job aggregates `cost_ledger` over the last 7 days, posts a summary to the team's audit channel (when configured).
  - **Quarterly:** COSTS.md gets refreshed against the latest vendor pricing.
- **Alert thresholds.** Per-day usage > 80% of soft cap; per-run drift > 25% above approved estimate; any single LLM call > $1.00 (catches runaway tokens).

---

_This document is reviewed quarterly. Rates and projections shift with vendor pricing; the methodology and scale-point analysis are stable._
