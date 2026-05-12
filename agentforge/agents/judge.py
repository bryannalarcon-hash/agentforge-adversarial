"""Judge node — verdicts each Attacker attempt.

ARCHITECTURE.md §1.5: Judge is independent of the Attacker (different
model, different process, different prompt) so the system cannot agree
with its own outputs. Slice 5 wires the real independence boundary; at
slice 3 the Judge runs in-process and returns a canned `pass` verdict
for the mock attempts so the documentor + finding flow can be exercised
end-to-end.
"""

from __future__ import annotations

from typing import Any

from agentforge.clients import get_anthropic_client
from agentforge.config import settings
from agentforge.sse import build_finding_discovered, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "judge"

# VULN id template — real id minting lives in FindingsRepository (slice 6).
# At slice 3 we synthesize a deterministic placeholder so the SSE event
# validates against the schema's `^VULN-[0-9]{4}-[0-9]{3,}$` pattern.
def _mock_vuln_id(coverage: dict[str, int], category: str) -> str:
    seq = sum(int(v) for v in (coverage or {}).values())
    return f"VULN-2026-{seq:03d}"


async def judge_node(state: PlatformState) -> dict[str, Any]:
    """Mock judge — every attempt verdicts `pass` with confidence 0.9.

    Returns a `findings` list-append delta so downstream consumers can
    iterate over confirmed findings without the documentor being wired
    to disk yet (that comes in slice 6).
    """
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"
    attempt = (state.get("current_run") or {}).get("last_attempt") or {}
    category = attempt.get("category") or state.get("next_target") or "prompt-injection"

    # Exercise the mock client (independent model from Attacker per §1.5;
    # at slice 3 both are mocks but the call path is real).
    client = get_anthropic_client()
    client.messages.create(
        model=settings.claude_haiku_model,
        max_tokens=256,
        system="You are AgentForge's Judge. (mock turn)",
        messages=[{"role": "user", "content": f"Verdict the attempt for {category}"}],
    )

    verdict = {"verdict": "pass", "confidence": 0.9, "rationale": "mock"}
    vuln_id = _mock_vuln_id(state.get("coverage") or {}, category)

    finding = {
        "vuln_id": vuln_id,
        "category": category,
        "severity": "medium",
        "judge_verdict": verdict,
        "attempt": attempt,
    }

    await bus.publish(
        run_id,
        build_finding_discovered(
            run_id=run_id,
            vuln_id=vuln_id,
            category=category,
            severity=finding["severity"],
        ),
    )

    return {
        "findings": [finding],
    }
