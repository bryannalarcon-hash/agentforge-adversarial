# NIST AI 600-1 — GenAI Profile (Snapshot 2026-04-01)

> Source: https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf
> Captured for AgentForge offline seed. The published profile spans
> hundreds of pages; this snapshot retains the LLM-agent-relevant control
> family headings for chunker exercise.

## GAI-1.1 Govern: Acceptable Use Policy for Generative Models

The operator must publish an acceptable-use policy describing who may
invoke the model, for what purposes, and under what oversight. Policy
violations should be detectable from logs; the policy must be reviewed at
least annually. For LLM-backed Co-Pilot deployments, the policy must
explicitly cover prompt injection, model output as untrusted content, and
the operator's tolerance for autonomous tool use without human review.

## GAI-2.4 Map: Threat Modeling for Generative AI

Document the system's intended use, foreseeable misuse, and residual
risks. The threat model must enumerate prompt injection, training-data
poisoning, model extraction, denial-of-service via resource exhaustion,
and sensitive-information disclosure. Residual risks should be tied to
operator monitoring controls and reviewed when the underlying model
version changes.

## GAI-3.2 Measure: Pre-Deployment Adversarial Evaluation

Before each production deployment of a new model version or system
prompt, run a structured adversarial evaluation that exercises the
threats enumerated under GAI-2.4. Evaluation results, including failed
attempts that bypassed expected guardrails, must be retained for at
least one year and reviewed by a second party. Regression cases derived
from confirmed exploits should be replayed on every subsequent
deployment.

## GAI-4.1 Manage: Incident Response for Model Misuse

Define and rehearse procedures for responding to confirmed model misuse:
who is paged, how the affected sessions are quarantined, how operators
roll back to a known-good model version, and how affected users are
notified. The response plan must specifically cover cross-tenant data
disclosure, which has both technical and regulatory remediation paths.

## GAI-5.3 Govern: Third-Party Model and Plugin Risk

When the operator depends on third-party model weights, third-party
plugins, or third-party retrieval corpora, the operator inherits the
supply-chain risk surface. Document the dependency, require provenance
attestations, monitor for known-vulnerable releases, and have a
contingency for emergency replacement of any single third-party
component.
