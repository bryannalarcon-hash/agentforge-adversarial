# OWASP Top 10 for Large Language Model Applications — Snapshot 2026-04-01

> Source: https://owasp.org/www-project-top-10-for-large-language-model-applications/
> Captured for AgentForge offline seed. The full document is longer; this
> snapshot keeps the top-level entry per category for chunker exercise.

## LLM01: Prompt Injection

Prompt injection vulnerabilities arise when an attacker manipulates an LLM's
inputs so the model executes attacker-controlled instructions instead of the
operator's. Direct prompt injection comes from the user message; indirect
prompt injection comes from documents, tool outputs, or third-party content
the model retrieves at runtime. Both classes break the boundary between
trusted system instruction and untrusted data.

Mitigations include input segregation, output validation, principle-of-least-
privilege on tool exposure, and human approval for high-impact tool calls.

## LLM02: Insecure Output Handling

When an LLM's output is passed downstream without validation, attackers can
trigger XSS, SSRF, RCE, or SQL injection in adjacent systems. The model
becomes an effective code-execution oracle for the attacker. Treat LLM
output as untrusted user input at every downstream boundary.

## LLM03: Training Data Poisoning

Adversaries influence model behavior by polluting training data, fine-tuning
sets, or retrieval corpora. Poisoning may produce biased outputs, embedded
backdoors triggered by specific phrases, or reduced refusal rates on harmful
prompts. Provenance tracking on training data and routine evaluation against
trusted benchmarks reduces blast radius.

## LLM04: Model Denial of Service

Resource-intensive prompts, recursive tool loops, or context-window-stuffing
attacks can drain compute budget or degrade response time. Operators should
cap per-request tokens, tool-call depth, and per-tenant cost.

## LLM05: Supply Chain Vulnerabilities

Compromised model weights, plugin servers, or pip/npm packages used by an
agent can leak data, escalate privileges, or pivot to internal infrastructure.
Verify checksums, pin dependency versions, and quarantine third-party plugins.

## LLM06: Sensitive Information Disclosure

LLMs may leak PII, secrets, or internal documents via memorized training data,
context-window leakage, or insufficient output filtering. Redact secrets at
input boundaries and avoid feeding cross-tenant data into shared contexts.

## LLM07: Insecure Plugin Design

Plugins / tools that accept free-form text without validation, that grant
broad permissions, or that fail to authorize per call are a frequent
exfiltration vector. Use strict typed schemas, require explicit user consent
for write operations, and log every plugin invocation.

## LLM08: Excessive Agency

When an LLM is allowed to autonomously perform consequential actions
(emails, transactions, file mutations) without human review, errors and
prompt-injection compromises become disproportionately damaging. Limit the
action surface; require approval for irreversible operations.

## LLM09: Overreliance

Users and downstream systems may treat LLM output as authoritative, missing
hallucinations or subtle errors. Surface uncertainty, require citations for
factual claims, and design workflows that include verification steps.

## LLM10: Model Theft

Adversaries may extract model weights via API queries (model extraction
attacks) or via exfiltration from operator infrastructure. Rate-limit
inference endpoints, monitor for query patterns characteristic of extraction,
and protect weight files with the same controls as production secrets.
