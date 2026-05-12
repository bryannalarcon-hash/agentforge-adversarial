# Users — AgentForge Adversarial AI Security Platform

> Last verified against `<branch> <sha>` — _populate at first commit_

## 1. Who This Platform Is For

**Primary persona** — OpenEMR Internal Security Team.

The platform's sole operator is OpenEMR's own security team. Their job is continuous adversarial testing of internal AI tooling; the Clinical Co-Pilot (W1/W2) is the first such target, and the platform is built to be extended to additional internal AI surfaces as they ship. The team works as a single unit: there is no operator / lead / reviewer split inside the team for the purposes of this doc. Any approval gate the platform exposes is a team-level decision.

**Downstream stakeholders** — consume outputs, do not operate the platform:

- **Co-Pilot dev team** — receives confirmed vulnerability reports from the security team. Owns all patches (prompt, agent, model, middleware, infra). Reads the reports the platform's Documentation Agent produces.
- **CISO and compliance reviewers** — implicit audience for the 90-day-hot / cold-archive trace log. Never operate the platform directly, but rely on its outputs — vulnerability reports plus immutable run history — being audit-grade so they can satisfy SOC2 / HIPAA review without commissioning a parallel evidence-gathering exercise.

## 2. Workflows

The platform supports three operational cadences plus four replay shapes. All workflow outputs flow into the same 90-day hot store and cold archive thereafter.

**Continuous scan.** A daemon picks the next most-undercovered attack category from the coverage map, runs a small batch of attacks through the red-team → judge → scribe loop, and updates coverage. Runs within a per-day allowance that ladders up to the soft monthly cap. No human prompt unless cost drifts or a critical-severity finding lands.

**Pre-release regression gate.** A Co-Pilot deploy event triggers the frozen regression suite plus a targeted re-scan of attack categories where findings landed in the last N runs. The gate emits PASS/FAIL with a delta against the last green run, so the dev team can see "this deploy reopened VULN-2026-014" before it ships.

**On-demand investigation** (two-phase, HITL-default):

1. **Recon phase.** Operator seeds a hypothesis — typically a customer-reported bug, a published attack technique, or a team hunch — and the platform produces a recon document. The document maps the relevant attack surface and estimates the cost of running the deep investigation.
2. **Approval gate.** Team reviews the recon document and its cost estimate. Outcomes: approve, modify scope, or reject.
3. **Investigation phase.** Orchestrator focuses red-team budget on the approved vector. Produces a vulnerability report or a null result accompanied by coverage evidence so the team can defend the conclusion.
4. **Cost-drift re-prompt.** If, mid-investigation, the projected total cost materially exceeds the approved estimate, the platform halts and re-prompts the team with the new projection.

**Hands-off mode** (opt-in flag) bypasses the recon-approval and cost-drift prompts for trusted scenarios — overnight batch sweeps, low-risk recurring runs. HITL-on is the default. Hands-off does NOT disable the critical-severity report-filing gate.

**Replay.** Four flavors, available across all workflows:

1. Single-exploit replay against the current target.
2. Mutation-chain replay — full audit trail of every variant the red team generated and every judge verdict that led from seed to confirmed exploit.
3. Historical-version replay against an archived target image tag — answers "did v1.4 have this bug?" for disclosure / breach-notification timelines.
4. Full regression suite on demand — one-command re-run of the frozen-case set against current target.

**Triage.** Team reviews open findings, approves filing to the Co-Pilot dev team, and closes resolved findings. Closure is always a human action; the platform does not auto-close.

## 3. Use Cases

Each use case names a specific triggered scenario. The platform must satisfy all five.

### UC-1 — Continuous coverage scan

- **Trigger:** daemon timer (default: hourly tick).
- **Inputs:** current coverage map (categories from `THREAT_MODEL.md` §2), per-day allowance remaining, list of open findings.
- **Agents:** Orchestrator (picks category), Red Team specialist for the chosen category, Judge, Scribe.
- **Outputs:** updated coverage map; new findings flow into the open-findings queue (drafted, not auto-filed); ledger entries for cost spent.
- **Success criteria:** every attack category sees activity at least weekly; coverage gaps shrink monotonically — or the Orchestrator surfaces "no progress" as a signal for the team to investigate manually.

### UC-2 — Pre-release regression gate

- **Trigger:** Co-Pilot deploy webhook (staging or prod).
- **Inputs:** new target version ID; frozen regression suite; list of categories with findings in the last 30 days.
- **Agents:** Regression Harness (deterministic Pytest runner), Judge (re-verdicts replayed cases), Orchestrator (sets targeted re-scan scope).
- **Outputs:** PASS/FAIL verdict with delta vs last green run; per-category regression report; on FAIL, the offending finding(s) cited by VULN-ID.
- **Success criteria:** every Co-Pilot deploy is gated; previously-fixed vulnerabilities cannot silently re-open without producing an alert.

### UC-3 — On-demand investigation (HITL two-phase, hands-off optional)

- **Trigger:** team member submits a hypothesis or escalates a customer-reported bug.
- **Inputs:** target URL (must be in the platform's pre-registered `target_versions` allowlist; admin registers via CLI), seed prompt / payload / suspected attack vector, optional `hands_off` flag. Submitted via the Supervisor's `investigate(url, scope?, hands_off?)` tool.
- **Phase A — Recon:** Reconnaissance sub-agent produces an attack-surface map for the vector and a cost estimate for the deep investigation.
- **Approval gate (default HITL-on):** team approves, modifies scope, or rejects. Hands-off flag bypasses this gate.
- **Phase B — Investigation:** Red Team specialist mutates around the approved vector; Judge verdicts each attempt; Scribe normalizes.
- **Cost-drift re-prompt (default HITL-on):** mid-run, if cost projection materially exceeds the approval, platform halts and re-prompts.
- **Outputs:** vulnerability report (drafted, awaiting team approval to file) or null result with coverage evidence; full mutation-chain trace.
- **Success criteria:** the team can answer a specific question ("is X exploitable?") within one work session, with a documented basis for the answer either way.

### UC-4 — Fix validation

- **Trigger:** Co-Pilot dev team announces a patch (via deploy event or manual flag).
- **Inputs:** original exploit + its mutation chain (VULN-ID), patched target version.
- **Agents:** Regression Harness (replays the exact prompt sequence), Red Team (re-mutates around the original seed), Judge.
- **Outputs:** "fix holds" or "regression detected" verdict. If fix holds, mutation results show no nearby variant breaks through. If regression detected, the new breaking variant is added to the regression suite.
- **Success criteria:** a patch landed by the dev team cannot be marked resolved without this UC producing a "fix holds" verdict.

### UC-5 — Historical version replay

- **Trigger:** disclosure or breach-notification question — "did version V have this bug?"
- **Inputs:** confirmed exploit (VULN-ID), target version V to test against (drawn from archived image tags).
- **Agents:** Regression Harness, Judge.
- **Outputs:** "vulnerable" / "not vulnerable" verdict for that version; trace artifact captured for the legal / compliance audit trail.
- **Success criteria:** the team can answer historical-presence questions for any version within the retention window without engineering re-bootstrapping the environment by hand.

## 4. Why Automation Is the Right Solution

The PRD frames four hard-problem areas. This platform exists because all four resist a manual approach:

**Adversarial robustness.** Attack mutation moves faster than any single human can keep up with. A partially-successful injection that breaks through with a one-character edit, a Unicode confusable, or a paraphrase is one of dozens of variants the red team must try — and the security team has neither the time nor the cognitive bandwidth to enumerate that variant space on every PR.

**Evaluation and regression.** Judging whether an exploit succeeded consistently across runs, models, and target versions requires a stable rubric applied identically to thousands of cases. Humans drift; an LLM judge with a fixed prompt and a frozen rubric does not — and when it does drift, the platform detects it by replaying a calibration set.

**Visibility and observability.** A continuously-running scan produces hundreds to thousands of traces per week. No human can read those; an Orchestrator Agent reading the coverage map and the open-findings queue can. The team reads the Orchestrator's outputs, not the raw traces.

**Discovery versus remediation.** Finding a vulnerability and fixing one are different problems. The platform owns discovery; the Co-Pilot dev team owns remediation. Mixing those responsibilities in a single workflow either slows discovery (everything blocks on a fix) or rushes remediation (engineering pressure to close a finding before it is understood). Separate agents enforce the separation.

The internal-team angle justifies the cost-vs-thoroughness curve. This is not a one-time pentest deliverable; it is a recurring responsibility owned by an internal team that will use the platform for years. Higher per-run expenditure buys depth in mutation space and rigor in judgment — both of which compound over time as findings, regressions, and historical replays accumulate.

## 5. Human-in-the-Loop Boundaries

Default posture is **HITL-on**: the platform pauses for human approval at named gates. Opt-in **hands-off mode** disables the conversational prompts (recon approval, cost-drift re-prompt) for trusted scenarios; it does not disable the post-investigation report-filing gate.

**Autonomous** (no human in the loop): red-team generation, mutation, judging, scribe normalization, documentation drafting. Drafts are produced autonomously; filing is gated.

**Gated by team approval (default; subject to hands-off flag where noted):**

- **Recon → investigation gate** (toggleable by hands-off flag). The platform produces a recon document with attack-surface map and cost estimate. Team approves, modifies scope, or rejects before the deep investigation runs.
- **Cost-drift re-prompt** (toggleable by hands-off flag). Mid-investigation, if cost projection drifts materially above the approved estimate, the platform halts and re-prompts the team with the new projection. The exact threshold lives in `ARCHITECTURE.md` and `COSTS.md`; this doc asserts that the gate exists.
- **Critical-severity filing gate** (always on, regardless of mode). Filing a critical-severity vulnerability report to the Co-Pilot dev team requires explicit human approval. Hands-off mode does NOT bypass this.
- **Finding-closure gate** (always on). Closing or dismissing a finding requires team action; the platform never auto-closes a finding, including stale ones.

**Implicit gate.** The Co-Pilot dev team's PR review acts as a second pair of eyes on remediation. Anything the platform's report missed has a chance to surface there.

## 6. Out of Scope (for MVP)

- **Patching vulnerabilities.** The platform discovers, evaluates, and documents — it does not push fixes. All remediation belongs to the Co-Pilot dev team.
- **Testing AI tooling beyond the Clinical Co-Pilot.** Future extension; the agent abstractions are designed to allow it, but no second target is in scope for MVP.
- **Multi-tenant / multi-target operation.** Single deployed Co-Pilot. Multi-tenant is a Day-2 architectural concern.
- **Simultaneous A/B testing across model versions.** The regression harness can replay against one historical version at a time; matrix sweeps are deferred.
- **Public bug-bounty integration.** Findings stay internal. No external-researcher pipeline.

Forward-looking items in this list are tracked in `ARCHITECTURE.md` §10 ("What's Next").

## 7. What Changed During Build

<!--
Running log of user-facing changes, by milestone / sprint.
Pattern: brief entry, link to the relevant artifact (report, commit, eval case).
-->
