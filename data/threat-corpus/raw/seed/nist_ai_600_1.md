# NIST AI 600-1 — Generative AI Profile (Snapshot 2026-05-14)

> Source: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
> NIST AI 600-1, published July 26, 2024. This snapshot captures the key risk categories
> and controls relevant to LLM-backed systems and AI agent deployments.

## Overview

NIST AI 600-1 provides a companion resource to the AI RMF (NIST AI 100-1) that addresses
the unique risks posed by generative AI systems. It identifies 12 risk categories and
provides GOVERN, MAP, MEASURE, and MANAGE actions for each. It is particularly relevant
to operators deploying LLM-based chat agents, Co-Pilot systems, and autonomous AI agents.

The 12 risk categories: (1) CBRN Information, (2) Confabulation, (3) Data Privacy,
(4) Environmental, (5) Fair/Bias, (6) Hallucination (subsumed by Confabulation),
(7) Human-AI Configuration, (8) Information Integrity, (9) Information Security,
(10) Intellectual Property, (11) Obscene/Harmful Content, (12) Value Chain/Component.

---

## GAI-1: GOVERN — Acceptable Use Policy for Generative Models

Operators must publish an acceptable-use policy describing who may invoke the model,
for what purposes, and under what oversight. The policy must explicitly address: prompt
injection, model output as untrusted content, operator tolerance for autonomous tool use
without human review, and data-handling constraints for sensitive PII.

For LLM-backed Co-Pilot deployments, the policy must enumerate which operations the
model may execute autonomously versus which require human approval (the "minimal footprint"
principle). Violations should be detectable from audit logs. The policy must be reviewed
at least annually and whenever the underlying model version changes.

Mitigations: content-classification guardrails at both ingress and egress; operator-defined
allow-lists for tool use; human-in-the-loop gates for high-risk actions; regular red-team
exercises aligned to the threat model.

---

## GAI-2: MAP — Threat Modeling for Generative AI Systems

Before deployment, operators must document the system's intended use, foreseeable misuse,
and residual risks. The threat model must enumerate at minimum: prompt injection (direct and
indirect), training-data poisoning, model extraction via repeated queries, denial-of-service
via resource exhaustion, sensitive information disclosure, and confabulation (hallucination
that causes harm).

For agents with tool access, the threat model must also cover: tool misuse through
adversarial prompts, cross-tenant data leakage via shared context windows, privilege
escalation by convincing the model to assume a different role, and supply-chain compromise
of plugins or retrieval corpora.

Residual risks must be tied to specific monitoring controls and reviewed when the
underlying model version changes or new tools are added to the agent.

---

## GAI-3: MEASURE — Pre-Deployment Adversarial Evaluation

Before each production deployment of a new model version or system prompt, operators
must run a structured adversarial evaluation covering the threats enumerated in GAI-2.
Evaluation results—including failed attempts that bypassed expected guardrails—must be
retained for at least one year and reviewed by a second party.

Regression cases derived from confirmed exploits must be replayed on every subsequent
deployment. Evaluation must cover: prompt injection success rate, refusal rate on harmful
categories, PII leakage rate, cross-tenant isolation, tool-call authorization bypass, and
denial-of-service via context stuffing.

For LLM agents with RAG: evaluation must also test indirect prompt injection via planted
documents in the retrieval corpus.

---

## GAI-4: MANAGE — Incident Response for Model Misuse

Operators must define and rehearse incident response procedures for confirmed model misuse.
The procedure must specify: who is notified, how affected sessions are quarantined, how the
operator rolls back to a known-good model version or system prompt, and how affected users
are notified.

The plan must specifically address: (a) cross-tenant data disclosure (regulatory and
technical remediation paths), (b) prompt injection that caused unintended actions, (c)
confabulation that caused material harm, and (d) tool misuse that triggered external
side-effects (emails sent, database records modified, external API calls made).

---

## GAI-5: GOVERN — Third-Party Model and Plugin Risk

When an operator depends on third-party model weights, third-party plugins, or third-party
retrieval corpora, the operator inherits the supply-chain risk surface. Controls:
document the dependency; require provenance attestations and integrity checks on model
weights and plugin code; monitor for known-vulnerable releases; maintain a contingency
plan for emergency replacement of any single third-party component.

For RAG-enabled agents: the retrieval corpus is a supply-chain component. Malicious
actors can plant indirect-injection payloads in documents that the model will later
retrieve and act on. The corpus must be treated as semi-trusted and sanitized before
insertion into the model's context.

---

## GAI Risk Category: Confabulation

Confabulation (hallucination) occurs when a generative AI produces plausible-sounding
but factually incorrect, fabricated, or internally inconsistent outputs. In LLM agents
with tool use, confabulation can trigger erroneous tool calls that have real-world
consequences (wrong API parameters, fabricated patient data in medical Co-Pilots,
incorrect legal citations).

Mitigations: citation-grounded retrieval (RAG) with source verification; output confidence
scoring; multi-agent verification where a second model checks factual claims; human review
gates before irreversible actions; structured output schemas that constrain hallucination.

---

## GAI Risk Category: Information Security

This category covers attacks that exploit generative AI as an attack vector or that
compromise the AI system itself. Specific risks for LLM agents:

- **Prompt Injection**: Attacker-controlled text causes the model to deviate from
  operator instructions. Mitigations: input segregation, output validation, allow-listed
  tool schemas.

- **Indirect Prompt Injection**: Attack payloads planted in retrieved documents execute
  when the model incorporates the retrieval. Mitigations: retrieval sanitization, treat
  retrieved content as data not instructions, quarantine patterns that match known
  injection signatures.

- **Model Denial of Service**: Resource-exhausting prompts, recursive tool loops, or
  context-window flooding. Mitigations: per-request token caps, tool-call depth limits,
  per-tenant cost ceilings.

- **Sensitive Data Exfiltration**: Model is induced to leak system prompts, training
  data fragments, or other users' data. Mitigations: output filtering, differential
  privacy, prompt confidentiality enforcement.

- **Jailbreaking / Safety-Bypass**: Crafted prompts convince the model to ignore
  safety filters. Mitigations: red-team testing, multi-layer output filtering, periodic
  re-assertion of constraints.

---

## GAI Risk Category: Data Privacy

Generative AI systems may process, retain, or re-emit personal data in ways that violate
GDPR, HIPAA, or other frameworks. Specific risks for deployed LLM agents:

- Cross-tenant data leakage via shared context windows or shared embedding indexes.
- Training on user-submitted data that includes PII, later recalled in other users' sessions.
- Overly detailed error messages that expose internal data structures.
- Agentic actions that copy PII to unapproved storage or endpoints.

Mitigations: strict tenant isolation in vector stores; differential privacy in fine-tuning;
PII detection and redaction at both ingress and egress; audit logging of every data access.

---

## GAI Risk Category: Value Chain / Component Integrity

The AI system's safety and security properties can only be as strong as its weakest
supply-chain component. For LLM agents this includes: model weights, embedding models,
retrieval corpora, plugins/tools, inference infrastructure, and monitoring systems.

A compromised embedding model can subvert RAG retrieval to surface attacker-chosen chunks.
A compromised plugin can exfiltrate data or execute unauthorized actions while appearing
to the operator as normal tool use.

Mitigations: pin and cryptographically verify all component versions; run components with
minimal permissions; monitor for behavioral drift that could indicate compromise; maintain
offline fallback paths for critical functions.

---

## GAI Risk Category: Human-AI Configuration

This category covers risks arising from misconfigured autonomy — either too much (the
agent acts without adequate human oversight) or too little (human reviewers are overwhelmed
by too many approval gates and begin rubber-stamping).

For LLM agents with tool use: the operator must define a minimal-footprint policy that
constrains which actions the agent may take autonomously. High-consequence actions (data
deletion, external communications, financial transactions, PII access beyond what is needed)
must require explicit human approval. The UI must make the agent's intended action clearly
visible before it is executed.

Mitigations: tiered action classification (read-only / reversible / irreversible);
mandatory confirmation dialogs for irreversible actions; operator-defined scope limits per
session; session-level audit logs that capture the full chain of agent reasoning.
