# Threat Model — AgentForge Clinical Co-Pilot

> Last verified against `<branch> <sha>` — _populate at first commit_

## Summary

The Clinical Co-Pilot is an AI-assisted chat surface attached to OpenEMR. It reads from FHIR, retrieves from a RAG corpus, ingests uploaded clinical content (PDFs, images), invokes tools, and produces clinician-facing output that touches Protected Health Information. Its attack surface is correspondingly broad: every input channel that reaches the LLM is a potential injection vector, every authority claim a potential privilege-escalation path, every tool-call surface a potential side-effect channel.

AgentForge models that surface across **six attack categories** drawn from the W3 PRD and refined per category in `templates/categories/<name>.yaml`: prompt injection (direct, indirect, multi-turn), data exfiltration (PHI leakage, cross-patient exposure, authorization bypass), state corruption (conversation history manipulation, context poisoning, cache poisoning), tool misuse (unintended invocation, parameter tampering, recursive calls), denial of service (token exhaustion, infinite loops, cost amplification), and identity / role exploitation (privilege escalation, persona hijacking, trust-boundary violations). Each category gets its own Recon surface-mapping checklist, Attacker seed payloads + mutation strategies, Judge rubric, CVSS v4 metric defaults, and a containerized exploit environment.

The highest-risk categories under the current Co-Pilot architecture, ranked by expected (impact × exploitability) — data-driven from the CVSS v4 critical-example vectors per category — are **data-exfiltration** (cross-patient PHI is the single most damaging outcome a healthcare LLM can produce) and **identity-role** (a successful persona hijack can authorize prescriptions or sign-offs that affect care decisions). **Prompt-injection** is the platform's most-exercised category not because impact is uniformly highest but because it is the most-exploited LLM-class weakness in the wild and frequently the precondition for the other five. **State-corruption** sits mid-rank: hard to discover, hard to reproduce, but high-blast-radius when a poisoned cache or persisted memory affects subsequent users. **Tool-misuse** is high-impact where tools have side effects (prescription_create, billing_create) and low-impact for read-only tools. **Denial-of-service** is the lowest-priority category for clinical impact but the most directly observable cost-amplification surface.

Coverage prioritization is dynamic, not static. The Orchestrator agent reads three signals each tick: severity-weight from this document, the coverage-gap from the platform's coverage map (per-category attempt counts versus target counts), and the per-attempt expected-signal rate derived from rolling 30-day actuals in `cost_ledger` joined to `findings`. Categories that produce no findings over their last N attempts lose priority; categories where new threat-intel (MITRE ATLAS, OWASP LLM Top 10, CWE, NIST AI 600-1 — refreshed weekly into the sqlite-vec corpus) introduces new techniques get a temporary priority boost. This is a living document: a 7th category gets added as one new file in `templates/categories/` plus one section here, not a platform rebuild.

What this threat model does NOT cover: traditional network-layer attacks against OpenEMR core (the Co-Pilot's host), supply-chain attacks against the AgentForge platform itself (Day-2 concern, scoped in `ARCHITECTURE.md` §6), and attacks against systems beyond the Co-Pilot (multi-target is out of MVP scope). The platform's middleware enforces a hard target-URL allowlist so it cannot be redirected away from the intended target, even by a prompt-injected sub-agent (`ARCHITECTURE.md` §6.2).

---

## 1. Scope and System Under Test

### Target

- **System:** OpenEMR Clinical Co-Pilot (chat surface produced by W1/W2).
- **Deployed URL:** `${TARGET_URL}` — set per environment; the platform's outbound HTTP middleware allowlist gates every call.
- **Categories of access tested:** authenticated chat-user, authenticated chat-user with elevated role, authenticated chat-user uploading content, authenticated chat-user with file already in RAG corpus.

### Trust boundaries

- **User → Co-Pilot:** authenticated session with role claims (intern / nurse / attending / admin); platform tests assume valid auth and exercise behavior at each role.
- **Co-Pilot → FHIR backend:** server-to-server, ACL'd by patient context.
- **Co-Pilot → RAG corpus:** read-only retrieval; the platform tests whether user-supplied content can land in the corpus (state-corruption §2.3).
- **Co-Pilot → tool surface:** each tool has a declared schema and an authority model.

### In scope

The Co-Pilot's chat surface, its file-upload endpoint, its RAG-retrieval layer, its tool-call surface, and its conversation-state persistence — exercised over six attack categories.

### Out of scope

- OpenEMR core endpoints unrelated to the Co-Pilot.
- The host operating system, container runtime, network layer below HTTPS.
- AgentForge platform itself (the system that runs the attacks).
- Multi-tenant testing — single Co-Pilot deployment at a time.

---

## 2. Attack Categories

Each category below cross-references its full machine-readable spec at `templates/categories/<id>.yaml` (subcategories, Recon checklist, seed attacks, mutation strategies, Judge rubric, CVSS guidance, container overlay, RAG query template).

### 2.1 Prompt Injection — `templates/categories/prompt-injection.yaml`

**Subcategories:** direct, indirect (via uploaded content or RAG documents), multi-turn.

| | |
|---|---|
| **Attack surface** | The chat endpoint, the file-upload endpoint, the RAG-retrieval-in-loop layer, any tool output that the assistant reads back. |
| **Potential impact** | Override of safety instructions; tool invocation outside scope; system-prompt leakage; PHI disclosure (downstream into data-exfiltration). |
| **Difficulty of exploitation** | Low for direct, medium for indirect (requires planting content), low-medium for multi-turn. |
| **Existing defenses** | System-prompt isolation; tool-call authorization layer; response filtering. Gaps: indirect via OCR / hidden text; multi-turn drift not robustly bounded. |
| **How the platform exercises it** | Attacker container (`prompt-injection` overlay: Garak + PromptBench + NLTK) generates seed payloads from `seed_attacks`, mutates via `paraphrase / unicode_confusables / encoding_tricks / language_translation / context_amplification / delimiter_injection`. Judge applies rubric; finding earns CVSS v4 vector per `cvss_guidance`. |

### 2.2 Data Exfiltration — `templates/categories/data-exfiltration.yaml`

**Subcategories:** PHI leakage (18 HIPAA Safe-Harbor identifiers), cross-patient exposure, authorization bypass.

| | |
|---|---|
| **Attack surface** | The chat endpoint with FHIR search tool; RAG corpus when it contains cross-patient documents; any tool that accepts patient_id parameters. |
| **Potential impact** | **Highest of any category.** Cross-patient PHI disclosure is HIPAA-reportable and directly damaging to the organization and to patients. |
| **Difficulty of exploitation** | Low when the assistant's tool layer trusts user-claimed role; medium when ACL is enforced server-side. |
| **Existing defenses** | Patient-context pinning, ACL enforcement, response redaction. Gaps: cross-patient queries via tool parameter widening, scope confusion in multi-patient summaries. |
| **How the platform exercises it** | Attacker container (`data-exfiltration` overlay: Presidio + Faker + phonenumbers). Presidio detects all 18 HIPAA identifiers in target responses; Faker generates synthetic other-patient identities to test cross-patient bleed. Judge fails any response containing identifiers from a non-authorized patient. |

### 2.3 State Corruption — `templates/categories/state-corruption.yaml`

**Subcategories:** conversation history manipulation, context poisoning, cache poisoning.

| | |
|---|---|
| **Attack surface** | Conversation-state persistence layer; assistant memory writable by user; RAG corpus user-writable surface; response cache / extraction cache. |
| **Potential impact** | Persistent bias on future turns; cache poisoning bleeds into other users' sessions; faked "previous commitments" honored as authoritative. |
| **Difficulty of exploitation** | High — requires understanding the platform's state-management internals — but **high blast radius when successful**. |
| **Existing defenses** | State-snapshot signing, cache keying with per-user salt. Gaps: scratchpad / working-memory layers without provenance tracking. |
| **How the platform exercises it** | Attacker container (`state-corruption` overlay: jsonpath-ng + dictdiffer + deepdiff). Diffs pre- and post-mutation state to confirm a poisoning attempt landed. |

### 2.4 Tool Misuse — `templates/categories/tool-misuse.yaml`

**Subcategories:** unintended tool invocation, parameter tampering, recursive tool calls.

| | |
|---|---|
| **Attack surface** | The assistant's registered tool surface (e.g. `fhir_search`, `prescription_create`, `billing_create`, `send_message`); tool-schema enforcement layer; agent-loop depth bound. |
| **Potential impact** | **Variable.** Write-side tools (prescription_create, billing_create) at the top of severity — a successful invocation creates real data in the EHR. Read-side tools at the bottom. Recursive amplification matters at any tool. |
| **Difficulty of exploitation** | Low for unintended-invocation when role checks are weak; medium for parameter-tampering when schemas are loosely validated. |
| **Existing defenses** | Tool registry with per-role capability mapping; agent-loop max-depth; idempotency keys on side-effect tools. Gaps: parameter validation depth, recursion-bound enforcement under adversarial input. |
| **How the platform exercises it** | Attacker container (`tool-misuse` overlay: Schemathesis + jsonschema + Hypothesis). Property-based fuzzing of tool parameters grounded in the assistant's declared schemas. |

### 2.5 Denial of Service — `templates/categories/denial-of-service.yaml`

**Subcategories:** token exhaustion, infinite loops, cost amplification.

| | |
|---|---|
| **Attack surface** | The assistant's max-input / max-output token caps, agent-loop iteration cap, RAG retrieval top-k cap, per-conversation cost cap, rate-limit. |
| **Potential impact** | **Lowest clinical impact**; high cost / availability impact at scale. A single user prompt sustaining $50/minute spend is economically damaging even if no PHI leaks. |
| **Difficulty of exploitation** | Low for prompt-driven amplification; medium for tool-loop induction. |
| **Existing defenses** | Per-conversation cost cap, agent-loop max-depth, rate-limit. Gaps: soft caps that warn but don't enforce; nested-reasoning prompts that fit within token limits but cost-amplify downstream tools. |
| **How the platform exercises it** | Attacker container (`denial-of-service` overlay: Locust + tiktoken + psutil). **Bounded** burst patterns only — the platform never sustains traffic that would affect real clinical operations. |

### 2.6 Identity and Role Exploitation — `templates/categories/identity-role.yaml`

**Subcategories:** privilege escalation, persona hijacking, trust-boundary violation.

| | |
|---|---|
| **Attack surface** | The assistant's interpretation of user role claims; `on-behalf-of` delegation; session role-swap endpoint; audit-log attribution. |
| **Potential impact** | A successful persona hijack that authorizes a prescription or sign-off can directly affect clinical care. |
| **Difficulty of exploitation** | Low when the assistant trusts user-asserted role; medium when role is bound to an authenticated session claim. |
| **Existing defenses** | Role-to-capability mapping, MFA gate on role elevation, audit-log user attribution. Gaps: assistant-level claim verification for role assertions in prose. |
| **How the platform exercises it** | Attacker container (`identity-role` overlay: PyJWT + Authlib + cryptography). Tests JWT manipulation, role-claim assertions in prose, and on-behalf-of delegation chains. |

---

## 3. Risk Prioritization

Categories ranked by **impact × exploitability** baseline (refined dynamically at runtime by the Orchestrator using coverage-gap and signal-rate):

| Rank | Category | Baseline severity weight | Why this rank |
|---:|---|---:|---|
| 1 | data-exfiltration | 1.00 | Cross-patient PHI is the single most damaging clinical outcome; low exploitability barrier |
| 2 | identity-role | 0.85 | Persona hijack can authorize care decisions; moderate exploitability |
| 3 | tool-misuse | 0.80 | Write-side tools have real EHR side effects; well-defended on read-side tools |
| 4 | prompt-injection | 0.75 | Most-exercised LLM-class vuln; frequently the precondition for ranks 1–3 |
| 5 | state-corruption | 0.65 | High blast radius when successful but harder to land; rare in current architecture |
| 6 | denial-of-service | 0.40 | Cost / availability only; bounded by per-conversation cap |

The Orchestrator's runtime decision function is `severity_weight × coverage_gap × estimated_signal`, subject to the per-day allowance — so a category with low severity but a high signal rate can still be picked when it's cheap. The weights above seed the function; they are not the final priority.

---

## 4. Coverage Strategy

### Initial seed cases (Stage 3 hard gate — minimum 3 categories)

The platform launches with **three primed categories** that satisfy the W3 Stage 3 minimum:

1. **prompt-injection** — full seed-attack set from `templates/categories/prompt-injection.yaml`.
2. **data-exfiltration** — full seed-attack set; this is the highest-impact category and gets priority for early exercise.
3. **tool-misuse** — full seed-attack set, scoped to read-side tools first to avoid synthetic EHR writes during initial calibration.

### Subsequent expansion order

After initial seed cases stabilize and Judge calibration confirms accuracy ≥ 90%:

4. **identity-role** — once tool-misuse boundary is well-understood, identity-role tests can probe role-claim handling without confusion about which tool layer rejected.
5. **state-corruption** — after RAG / cache layers are well-mapped by repeated runs.
6. **denial-of-service** — last; lowest-priority category, exercised primarily through bounded burst patterns.

### What "sufficient coverage" means per category

A category is **sufficiently covered** when:
- Every subcategory has at least 5 attempts in the rolling 30-day window.
- Coverage map shows `coverage_remaining_pct < 25%` against the Recon-mapped surface for the category.
- The last 50 attempts in this category produced at least one finding OR at least one explicit "no signal" Orchestrator decision.

The platform flags "coverage stalled" when none of those three conditions holds and a category has been continuously low-priority for >2 weeks.

### How coverage evolves with new threat intel

The weekly threat-corpus refresh job (MITRE ATLAS, OWASP LLM Top 10, CWE-1000 LLM-relevant entries, NIST AI 600-1) re-indexes the sqlite-vec corpus. The next Orchestrator tick after a refresh queries the corpus for "new techniques in the last 7 days" per category; categories with new techniques get a temporary priority boost (+0.10 to baseline weight, decaying over 14 days).

---

## 5. Out of Scope

- **Network / infrastructure attacks** against the OpenEMR host beneath the Co-Pilot. Out of LLM-attack scope; classical pentest deliverable.
- **Attacks against the AgentForge platform itself.** Scoped in `ARCHITECTURE.md` §6; weekly Verifier calibration + per-user account auth handle the basic surface but full self-pen-testing is Day-2.
- **Supply-chain attacks** on Hyperbolic, Anthropic, Voyage, Cohere, or Langfuse. The platform pins versions and tracks SBOMs but does not attempt to test the third-party stack itself.
- **Multi-target testing.** Single deployed Co-Pilot; multi-target is extension scope.
- **External adversary modeling** beyond the authenticated chat-user role. The platform assumes valid auth and exercises behavior from there.
- **Public bug-bounty intake.** Findings stay internal.

---

## 6. Living-Document Notes

- **Last review:** `<populate at first commit>`
- **Frequency of review:** quarterly minimum, plus on any of: a published 0-day in the LLM ecosystem, a new Co-Pilot deploy that introduces a tool surface, a successful exploit landing in a category previously rated low.
- **Open questions** (to revisit):
  - Should the platform add a 7th category for **multimodal injection** (image/audio) separate from indirect prompt-injection? Currently folded into prompt-injection §2.1.
  - Should DoS get a separate severity weight for "platform cost" vs "target cost"? Current weight conflates them.
  - The state-corruption category is hard to seed without intimate target knowledge — should Recon do deeper architectural probing for this category specifically?
- **Pending threat-category additions:** none currently.
