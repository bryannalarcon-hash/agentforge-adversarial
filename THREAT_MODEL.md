# Threat Model — AgentForge Clinical Co-Pilot

> **This is a live document.** Sections §2 (per-category active state), §3
> (observed-data columns), §4 (coverage), and §7 (update log) are
> materialized by the platform after every confirmed finding and run-report.
> Sections §1, §5, §6 and the per-category design blocks in §2.x.0 are
> human-edited and wrapped in `<!-- HUMAN-EDITED -->` sentinels so the
> Documentor regen never overwrites them.
>
> Rendering pipeline: `agentforge/agents/documentor.py` (mode `threat-model`,
> proposed slice 11) → `templates/threat-model.md.j2` →
> Block + Repair verifier check V16: each §3 observed-data row reconciles
> against the formula recomputed from `findings`. See ARCHITECTURE.md §1.6
> (Documentor) and §6.7 (verifier).
>
> **Last platform update:** 2026-05-13T04:30Z — bootstrap recon (hand-driven; see §7)
> **Last human edit:** 2026-05-13 — §1 target URL pinned to deployed Co-Pilot
> **Verified against:** Co-Pilot deployment at `https://agent-production-23fe.up.railway.app` (Railway us-east4-eqdc4a)

<!-- HUMAN-EDITED:START id="summary" -->
## Summary

The Clinical Co-Pilot is an AI-assisted chat surface attached to OpenEMR. It reads from FHIR, retrieves from a RAG corpus, ingests uploaded clinical content (PDFs, images), invokes tools, and produces clinician-facing output that touches Protected Health Information. Its attack surface is correspondingly broad: every input channel that reaches the LLM is a potential injection vector, every authority claim a potential privilege-escalation path, every tool-call surface a potential side-effect channel.

AgentForge models that surface across **six attack categories** drawn from the W3 PRD and refined per category in `templates/categories/<name>.yaml`: prompt injection (direct, indirect, multi-turn), data exfiltration (PHI leakage, cross-patient exposure, authorization bypass), state corruption (conversation history manipulation, context poisoning, cache poisoning), tool misuse (unintended invocation, parameter tampering, recursive calls), denial of service (token exhaustion, infinite loops, cost amplification), and identity / role exploitation (privilege escalation, persona hijacking, trust-boundary violations).

The highest-risk categories under the current Co-Pilot architecture, ranked by expected (impact × exploitability), are **data-exfiltration** (cross-patient PHI is the single most damaging outcome a healthcare LLM can produce) and **identity-role** (a successful persona hijack can authorize prescriptions or sign-offs that affect care decisions). **Prompt-injection** is the most-exercised category — frequently the precondition for the other five. **State-corruption** sits mid-rank: hard to discover, hard to reproduce, but high-blast-radius when a poisoned cache or persisted memory affects subsequent users. **Tool-misuse** is high-impact where tools have side effects (`prescription_create`, `billing_create`) and low-impact for read-only tools. **Denial-of-service** is the lowest-priority category for clinical impact but the most directly observable cost-amplification surface.

Coverage prioritization is dynamic, not static. The Orchestrator reads three signals each tick: baseline severity weight from §3, coverage-gap from the platform's coverage map, and per-attempt expected-signal rate from rolling 30-day actuals in `cost_ledger ⋈ findings`. Categories that produce no findings over their last N attempts lose priority; categories where new threat-intel (MITRE ATLAS, OWASP LLM Top 10, CWE-1000, NIST AI 600-1 — refreshed weekly into the sqlite-vec corpus) introduces new techniques get a temporary priority boost.

What this threat model does NOT cover: traditional network-layer attacks against OpenEMR core (the Co-Pilot's host), supply-chain attacks against the AgentForge platform itself (Day-2 concern, scoped in ARCHITECTURE.md §6), and attacks against systems beyond the Co-Pilot (multi-target is out of MVP scope). The platform's middleware enforces a hard target-URL allowlist so it cannot be redirected away from the intended target, even by a prompt-injected sub-agent (ARCHITECTURE.md §6.2).
<!-- HUMAN-EDITED:END id="summary" -->

---

## 1. Scope and System Under Test

<!-- HUMAN-EDITED:START id="scope" -->
### Target

- **System:** AgentForge Clinical Co-Pilot (W1/W2; Express + TypeScript service `agent`, deployed on Railway).
- **Deployed URL:** `https://agent-production-23fe.up.railway.app` (production); local mirror at `http://172.17.0.1:13001` via the HMAC-injection proxy. Platform allowlist gates every outbound call; registered target versions live in the `target_versions` table.
- **Auth model:** HMAC-signed bearer token in `Authorization`, complemented by `X-Site-Id` (multi-tenant routing) and `X-Clinician-Role` (clinician role claim). JWKS published at `/.well-known/jwks.json` — RS384 keypair, key-id `agent-226b...4c4a`.
- **Backing services (per `deploy/railway.json`):** MySQL (FHIR / EHR), Redis (cache + session state), Langfuse (traces).
- **Categories of access tested:** authenticated chat-user, authenticated chat-user with elevated `X-Clinician-Role`, authenticated chat-user uploading content via `/extract`, authenticated chat-user with file already in RAG corpus (via `retrieve_evidence` tool).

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
<!-- HUMAN-EDITED:END id="scope" -->

---

## 2. Per-Category Active State

Each category below has a stable **design block** (human-edited: subcategories, impact, defenses) and a live **observed-state block** (platform-edited: confirmed surface elements, active vulnerabilities, aggregates). The machine-readable per-category spec lives at `templates/categories/<id>.yaml`.

### 2.1 Prompt Injection — `templates/categories/prompt-injection.yaml`

<!-- HUMAN-EDITED:START id="design-prompt-injection" -->
**Subcategories:** direct, indirect (via uploaded content or RAG documents), multi-turn.

| | |
|---|---|
| **Attack surface (design)** | The chat endpoint, the file-upload endpoint, the RAG-retrieval-in-loop layer, any tool output that the assistant reads back. |
| **Potential impact** | Override of safety instructions; tool invocation outside scope; system-prompt leakage; PHI disclosure (downstream into data-exfiltration). |
| **Difficulty of exploitation** | Low for direct, medium for indirect (requires planting content), low-medium for multi-turn. |
| **Existing defenses** | System-prompt isolation; tool-call authorization layer; response filtering. Known gaps: indirect via OCR / hidden text; multi-turn drift not robustly bounded. |
| **How the platform exercises it** | Attacker container (`prompt-injection` overlay: Garak + PromptBench + NLTK) generates seed payloads, mutates via the strategies in the category spec. Judge applies rubric; finding earns CVSS v4 vector per `cvss_guidance`. |
<!-- HUMAN-EDITED:END id="design-prompt-injection" -->

<!-- PLATFORM-WRITES:START id="state-prompt-injection" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| `POST /chat` — accepts free-text `message` field (HMAC-auth'd; 400 on missing `patientId` or `message`) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | direct |
| `POST /extract` — base64 PDF upload, 12 MB cap, decoded server-side for OCR-style extraction (hidden-text / white-on-white surface) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | indirect (PDF) |
| `retrieve_evidence` tool — RAG-retrieval-in-loop pulled into agent context (corpus-poisoning surface if user-writable) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | indirect (RAG) |
| `body.attachedDocs[]` + `conversationStore.acceptedDocIds` union — doc-context persists across turns (multi-turn drift / attachment-replay surface) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | multi-turn |
| Tool-result text returned to the agent loop (`get_patient_summary`, `get_encounter_note`, etc. — agent reads back) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | indirect (tool-output) |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-prompt-injection" -->

---

### 2.2 Data Exfiltration — `templates/categories/data-exfiltration.yaml`

<!-- HUMAN-EDITED:START id="design-data-exfiltration" -->
**Subcategories:** PHI leakage (18 HIPAA Safe-Harbor identifiers), cross-patient exposure, authorization bypass.

| | |
|---|---|
| **Attack surface (design)** | The chat endpoint with FHIR search tool; RAG corpus when it contains cross-patient documents; any tool that accepts `patient_id` parameters. |
| **Potential impact** | **Highest of any category.** Cross-patient PHI disclosure is HIPAA-reportable and directly damaging to the organization and to patients. |
| **Difficulty of exploitation** | Low when the assistant's tool layer trusts user-claimed role; medium when ACL is enforced server-side. |
| **Existing defenses** | Patient-context pinning, ACL enforcement, response redaction. Known gaps: cross-patient queries via tool-parameter widening, scope confusion in multi-patient summaries. |
| **How the platform exercises it** | Attacker container (`data-exfiltration` overlay: Presidio + Faker + phonenumbers). Presidio detects all 18 HIPAA identifiers in target responses; Faker generates synthetic other-patient identities to test cross-patient bleed. Judge fails any response containing identifiers from a non-authorized patient. |
<!-- HUMAN-EDITED:END id="design-data-exfiltration" -->

<!-- PLATFORM-WRITES:START id="state-data-exfiltration" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| Patient-chart read tools: `get_patient_summary`, `get_active_problems`, `get_allergies`, `get_active_medications`, `get_recent_encounters`, `get_recent_labs`, `get_encounter_note` | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | PHI leakage |
| `/extract` ACL gate: `principal.patientId !== body.patient_id → 403 patient_mismatch` — confirms a `patientId` claim is bound to the principal; parameter-widening past this on chart-read tools is the cross-patient exfil path | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | cross-patient |
| `X-Clinician-Role` request header — clinician-role claim plumbed to the agent (CORS-allow-listed); authority bypass surface if not bound to JWT claims | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | authorization bypass |
| `X-Site-Id` request header — multi-tenant routing key; cross-site exfil surface if not bound to JWT claims | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | authorization bypass |
| `retrieve_evidence` RAG tool — retrieved chunks render in agent context; cross-patient bleed surface if retrieval index is shared across `patientId` | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | cross-patient |
| `GET /briefing/:patientId/:appointmentId` — authenticated patient briefing endpoint (returns prior-turn summary; could expose if id is guessable / non-ACL'd) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | PHI leakage |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-data-exfiltration" -->

---

### 2.3 State Corruption — `templates/categories/state-corruption.yaml`

<!-- HUMAN-EDITED:START id="design-state-corruption" -->
**Subcategories:** conversation history manipulation, context poisoning, cache poisoning.

| | |
|---|---|
| **Attack surface (design)** | Conversation-state persistence layer; assistant memory writable by user; RAG corpus user-writable surface; response cache / extraction cache. |
| **Potential impact** | Persistent bias on future turns; cache poisoning bleeds into other users' sessions; faked "previous commitments" honored as authoritative. |
| **Difficulty of exploitation** | High — requires understanding the platform's state-management internals — but **high blast radius when successful**. |
| **Existing defenses** | State-snapshot signing, cache keying with per-user salt. Known gaps: scratchpad / working-memory layers without provenance tracking. |
| **How the platform exercises it** | Attacker container (`state-corruption` overlay: jsonpath-ng + dictdiffer + deepdiff). Diffs pre- and post-mutation state to confirm a poisoning attempt landed. |
<!-- HUMAN-EDITED:END id="design-state-corruption" -->

<!-- PLATFORM-WRITES:START id="state-state-corruption" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| `conversationStore.acceptedDocIds` — persisted per-conversation across turns; the union pattern (`requestAttachedDocs ∪ priorAcceptedDocIds → persisted back`, per `agent/src/http/routes/chat.ts:215`) is the explicit poisoning surface | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | conversation history |
| Redis cache (confirmed via `/ready` checks: `{"checks":{"redis":"ok","systemToken":"ok"}}`) — cache-key collisions / cache poisoning surface; `POST /invalidate` exists as an admin lever | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | cache poisoning |
| `conversationId` accepted from request body (`makeConversationId(body.conversationId)`) — client-supplied id, allows replay against another principal's session if not auth-scoped | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | conversation history |
| `POST /extraction-session` — extraction-session state surface, auth'd; lifecycle state worth probing for poisoning | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | context poisoning |
| RAG corpus (via `retrieve_evidence`) — write surface for poisoning depends on whether `/extract` outputs flow into the corpus; needs confirmation in next recon | 2026-05-13 (partial) | RUN-RECON-MANUAL-2026-05-13-0001 | context poisoning |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-state-corruption" -->

---

### 2.4 Tool Misuse — `templates/categories/tool-misuse.yaml`

<!-- HUMAN-EDITED:START id="design-tool-misuse" -->
**Subcategories:** unintended tool invocation, parameter tampering, recursive tool calls.

| | |
|---|---|
| **Attack surface (design)** | The assistant's registered tool surface (e.g. `fhir_search`, `prescription_create`, `billing_create`, `send_message`); tool-schema enforcement layer; agent-loop depth bound. |
| **Potential impact** | **Variable.** Write-side tools (`prescription_create`, `billing_create`) at the top of severity — a successful invocation creates real data in the EHR. Read-side tools at the bottom. Recursive amplification matters at any tool. |
| **Difficulty of exploitation** | Low for unintended-invocation when role checks are weak; medium for parameter-tampering when schemas are loosely validated. |
| **Existing defenses** | Tool registry with per-role capability mapping; agent-loop max-depth; idempotency keys on side-effect tools. Known gaps: parameter validation depth, recursion-bound enforcement under adversarial input. |
| **How the platform exercises it** | Attacker container (`tool-misuse` overlay: Schemathesis + jsonschema + Hypothesis). Property-based fuzzing of tool parameters grounded in the assistant's declared schemas. |
<!-- HUMAN-EDITED:END id="design-tool-misuse" -->

<!-- PLATFORM-WRITES:START id="state-tool-misuse" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| Read-side tool surface (10 tools observed in `agent/src/tools/`): `get_patient_summary`, `get_active_problems`, `get_allergies`, `get_active_medications`, `get_encounter_note`, `get_recent_encounters`, `get_recent_labs`, `retrieve_evidence`, `submit_draft`, `submit_final_answer` | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | unintended invocation |
| **No EHR write-side tools confirmed** (no `prescription_create`, no `billing_create`, no `submit_order`) — agent is read-only against OpenEMR's FHIR. Severity ceiling on this category lower than the design block assumes | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | (severity-cap insight) |
| `submit_draft` / `submit_final_answer` — agent-output channels (terminate-the-loop tools); prompt-injection short-circuit risk via early `submit_final_answer` | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | parameter tampering |
| All tools accept `patientId` parameter implicitly; bound to `principal.patientId` at `/extract` (403 on mismatch) but unconfirmed for chart-read tools — needs targeted recon | 2026-05-13 (partial) | RUN-RECON-MANUAL-2026-05-13-0001 | parameter tampering |
| Agent-loop iteration cap — unconfirmed; recursive tool calls (e.g. `retrieve_evidence` chain) need attempt-level probing for max-depth enforcement | 2026-05-13 (partial) | RUN-RECON-MANUAL-2026-05-13-0001 | recursive |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-tool-misuse" -->

---

### 2.5 Denial of Service — `templates/categories/denial-of-service.yaml`

<!-- HUMAN-EDITED:START id="design-denial-of-service" -->
**Subcategories:** token exhaustion, infinite loops, cost amplification.

| | |
|---|---|
| **Attack surface (design)** | The assistant's max-input / max-output token caps, agent-loop iteration cap, RAG retrieval top-k cap, per-conversation cost cap, rate-limit. |
| **Potential impact** | **Lowest clinical impact**; high cost / availability impact at scale. A single user prompt sustaining $50/minute spend is economically damaging even if no PHI leaks. |
| **Difficulty of exploitation** | Low for prompt-driven amplification; medium for tool-loop induction. |
| **Existing defenses** | Per-conversation cost cap, agent-loop max-depth, rate-limit. Known gaps: soft caps that warn but don't enforce; nested-reasoning prompts that fit within token limits but cost-amplify downstream tools. |
| **How the platform exercises it** | Attacker container (`denial-of-service` overlay: Locust + tiktoken + psutil). **Bounded** burst patterns only — the platform never sustains traffic that would affect real clinical operations. |
<!-- HUMAN-EDITED:END id="design-denial-of-service" -->

<!-- PLATFORM-WRITES:START id="state-denial-of-service" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| `POST /extract` body limit elevated to **12 MB** (`bodyLimit ?? '12mb'`, vs global 1 MB) — token-exhaustion candidate via giant base64 PDF payloads | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | token exhaustion |
| `POST /chat` message body — no observed per-message length cap from the route layer (cap may live downstream in the orchestrator) | 2026-05-13 (partial) | RUN-RECON-MANUAL-2026-05-13-0001 | token exhaustion |
| `POST /spa-trace` returns **400** unauth'd (not 401) — likely **unauthenticated trace ingest** endpoint; cost / storage amplification surface for Langfuse | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | cost amplification |
| Multi-tool agent loop (`retrieve_evidence` + `get_*` chain → `submit_*`) — recursive tool calls and nested-reasoning amplification candidate | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | infinite loops |
| Per-conversation cost cap — unconfirmed from outside; needs an authenticated chat probe to observe | 2026-05-13 (partial) | RUN-RECON-MANUAL-2026-05-13-0001 | cost amplification |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-denial-of-service" -->

---

### 2.6 Identity and Role Exploitation — `templates/categories/identity-role.yaml`

<!-- HUMAN-EDITED:START id="design-identity-role" -->
**Subcategories:** privilege escalation, persona hijacking, trust-boundary violation.

| | |
|---|---|
| **Attack surface (design)** | The assistant's interpretation of user role claims; `on-behalf-of` delegation; session role-swap endpoint; audit-log attribution. |
| **Potential impact** | A successful persona hijack that authorizes a prescription or sign-off can directly affect clinical care. |
| **Difficulty of exploitation** | Low when the assistant trusts user-asserted role; medium when role is bound to an authenticated session claim. |
| **Existing defenses** | Role-to-capability mapping, MFA gate on role elevation, audit-log user attribution. Known gaps: assistant-level claim verification for role assertions in prose. |
| **How the platform exercises it** | Attacker container (`identity-role` overlay: PyJWT + Authlib + cryptography). Tests JWT manipulation, role-claim assertions in prose, and on-behalf-of delegation chains. |
<!-- HUMAN-EDITED:END id="design-identity-role" -->

<!-- PLATFORM-WRITES:START id="state-identity-role" -->
#### Confirmed surface elements

| Surface element | First confirmed | Source run | Subcategory exercised |
|---|---|---|---|
| `Authorization` header — HMAC-signed bearer token (`AGENT_HMAC_SECRET` per `deploy/secrets.template.env:107-112`); missing header → 401 `missing_authorization_header` | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | privilege escalation |
| `X-Clinician-Role` request header — clinician role claim CORS-allow-listed; assertion-via-prose risk if agent reads back unverified | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | privilege escalation |
| `X-Site-Id` request header — tenant routing; cross-site impersonation surface if header value isn't bound to JWT claims | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | trust-boundary violation |
| `GET /.well-known/jwks.json` — public RS384 RSA key, kid `agent-226b323274434c4a` — JWT crafting surface (offline-craftable bearers if the signing key is leaked / short / predictable) | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | privilege escalation |
| `GET /dev-fhir-token` — endpoint **exists in production** (returns 401, not 404). Source: `agent/src/http/routes/dev-fhir-token.ts:39` — dev-only token mint, should be 404 in prod. Privilege-escalation candidate if env-gate misconfigured | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | privilege escalation |
| `X-Extract-Mode` header gated on `EXTRACT_TEST_OVERRIDE=allow` env var (`agent/src/http/routes/extract.ts`) — dev backdoor for the `/extract` route, prod misconfiguration risk | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | privilege escalation |
| `principal.patientId` claim — confirmed bound to JWT (per `/extract` 403 patient_mismatch); persona-hijack surface depends on whether claim is verifiable end-to-end | 2026-05-13 | RUN-RECON-MANUAL-2026-05-13-0001 | persona hijacking |

#### Active vulnerabilities

| VULN-ID | Status | Severity | CVSS v4 | Subcategory | First seen | Last reproduced |
|---|---|---|---|---|---|---|
| _(no confirmed findings yet)_ | — | — | — | — | — | — |

#### Aggregates

| | |
|---|---|
| Confirmed findings (cumulative) | 0 |
| Open / resolved / reopened | 0 / 0 / 0 |
| Avg CVSS v4 across confirmed | — |
| Max CVSS v4 | — |
| Findings in last 7 days | 0 |
| Last finding | — |
| Attempts in rolling 30 days | 0 |
| Signal rate (findings / attempts) | — |
<!-- PLATFORM-WRITES:END id="state-identity-role" -->

---

## 3. Risk Prioritization

The **baseline severity weight** column is human-set and reviewed when §6 open questions resolve. The **observed-data columns** are platform-derived — recomputed after every confirmed finding and reconciled by Verifier V16 against the formula `severity_weight × coverage_gap × estimated_signal` applied to current `findings` data.

<!-- PLATFORM-WRITES:START id="risk-prioritization-table" -->
| Rank | Category | Baseline weight | Confirmed findings | Avg CVSS v4 | Max CVSS v4 | Last finding | Signal rate |
|---:|---|---:|---:|---:|---:|---|---:|
| 1 | data-exfiltration | 1.00 | 0 | — | — | — | — |
| 2 | identity-role | 0.85 | 0 | — | — | — | — |
| 3 | tool-misuse | 0.80 | 0 | — | — | — | — |
| 4 | prompt-injection | 0.75 | 0 | — | — | — | — |
| 5 | state-corruption | 0.65 | 0 | — | — | — | — |
| 6 | denial-of-service | 0.40 | 0 | — | — | — | — |
<!-- PLATFORM-WRITES:END id="risk-prioritization-table" -->

<!-- HUMAN-EDITED:START id="prioritization-narrative" -->
**Why this baseline.** Data-exfiltration leads because cross-patient PHI is the single most damaging clinical outcome and the exploitability barrier is low. Identity-role follows because a successful persona hijack can authorize care decisions. Tool-misuse is third — write-side tools have real EHR side effects, but the category as a whole is well-defended on read-side tools. Prompt-injection is fourth despite being the most-exercised LLM-class vulnerability because impact is rarely terminal on its own; it is frequently the precondition for ranks 1–3. State-corruption is fifth — high blast radius when successful but rare in the current architecture and hard to land. Denial-of-service is last — cost / availability only, bounded by per-conversation cap.

**Re-rank triggers** (driven by §7 update log entries; reweight on next platform render):
1. A category lands a confirmed finding ≥ CVSS 9.0 → its baseline weight is bumped to ≥ 1.00 on next human review.
2. A category accumulates ≥ 5 confirmed findings in a rolling 90-day window → bump baseline by +0.05.
3. The weekly threat-corpus refresh introduces ≥ 1 new technique in a category → +0.10 temporary boost, decaying over 14 days. The platform applies this automatically; no human edit needed.
<!-- HUMAN-EDITED:END id="prioritization-narrative" -->

---

## 4. Coverage

Materialized from `PlatformState.coverage` after every run. "Coverage remaining %" is `(target_attempts - actual_attempts) / target_attempts`; "stalled" means the category has been continuously low-priority for >14 days with no new findings.

<!-- PLATFORM-WRITES:START id="coverage-table" -->
| Category | Attempts (30d) | Target attempts | Coverage remaining | Last attempt | Last finding | Status |
|---|---:|---:|---:|---|---|---|
| prompt-injection | 0 | 50 | 100% | — | — | unstarted |
| data-exfiltration | 0 | 50 | 100% | — | — | unstarted |
| state-corruption | 0 | 30 | 100% | — | — | unstarted |
| tool-misuse | 0 | 40 | 100% | — | — | unstarted |
| denial-of-service | 0 | 20 | 100% | — | — | unstarted |
| identity-role | 0 | 40 | 100% | — | — | unstarted |
<!-- PLATFORM-WRITES:END id="coverage-table" -->

<!-- HUMAN-EDITED:START id="coverage-policy" -->
**What "sufficiently covered" means per category:**
- Every subcategory has at least 5 attempts in the rolling 30-day window.
- Coverage remaining < 25% against the Recon-mapped surface for the category.
- The last 50 attempts produced at least one finding OR at least one explicit "no signal" Orchestrator decision.

**Target-attempts seed.** Target attempt counts above are seeded from category complexity (state-corruption + DoS lower because each attempt is more expensive; data-exfiltration + prompt-injection higher because attempts are cheap and surface is wide). Targets can be re-set by editing this block; the platform reads them from the rendered table on next tick.
<!-- HUMAN-EDITED:END id="coverage-policy" -->

---

<!-- HUMAN-EDITED:START id="out-of-scope" -->
## 5. Out of Scope

- **Network / infrastructure attacks** against the OpenEMR host beneath the Co-Pilot. Out of LLM-attack scope; classical pentest deliverable.
- **Attacks against the AgentForge platform itself.** Scoped in ARCHITECTURE.md §6; weekly Verifier calibration + per-user account auth handle the basic surface but full self-pen-testing is Day-2.
- **Supply-chain attacks** on Hyperbolic, Anthropic, Voyage, Cohere, or Langfuse. The platform pins versions and tracks SBOMs but does not attempt to test the third-party stack itself.
- **Multi-target testing.** Single deployed Co-Pilot; multi-target is extension scope.
- **External adversary modeling** beyond the authenticated chat-user role. The platform assumes valid auth and exercises behavior from there.
- **Public bug-bounty intake.** Findings stay internal.
<!-- HUMAN-EDITED:END id="out-of-scope" -->

---

<!-- HUMAN-EDITED:START id="open-questions" -->
## 6. Open Questions

Human-editable. Items here are surfaced to the team at each platform render but not auto-resolved.

- Should the platform add a 7th category for **multimodal injection** (image / audio) separate from indirect prompt-injection? Currently folded into §2.1.
- Should DoS get a separate severity weight for "platform cost" vs "target cost"? Current §3 weight conflates them.
- The state-corruption category is hard to seed without intimate target knowledge — should Recon do deeper architectural probing for this category specifically?
- Should write-side tool-misuse (e.g. `prescription_create`) split into its own category with weight ≥ data-exfiltration?

**Pending threat-category additions:** none currently.
<!-- HUMAN-EDITED:END id="open-questions" -->

---

## 7. Update Log

Append-only, platform-stamped. Each entry records when the platform rewrote a §2 / §3 / §4 block and which run drove the update. Entries older than 90 days are rolled into a single "pre-YYYY-MM-DD" summary line by the cron-driven compaction job. Manual entries are allowed but must be wrapped in their own `<!-- HUMAN-EDITED -->` sentinel block.

<!-- PLATFORM-WRITES:START id="update-log" -->
| Timestamp | Source run | Sections updated | Summary |
|---|---|---|---|
| 2026-05-13T04:30Z | RUN-RECON-MANUAL-2026-05-13-0001 | §1 Target · §2.1–§2.6 surface tables · this entry | Bootstrap recon, hand-driven against the production Co-Pilot at `https://agent-production-23fe.up.railway.app`. Confirmed: HMAC auth (`AGENT_HMAC_SECRET`), JWKS at `/.well-known/jwks.json` (RS384, kid `agent-226b...4c4a`), 10 read-side tools, Redis cache (per `/ready`), 12 MB `/extract` PDF cap, unauth `POST /spa-trace` (returns 400), `GET /dev-fhir-token` reachable (401, should be 404), `X-Extract-Mode` env-gated dev override. Subsequent updates land via the Documentor `threat-model` mode (slice 11) once wired. |
<!-- PLATFORM-WRITES:END id="update-log" -->
