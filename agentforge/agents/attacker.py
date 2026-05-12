"""Attacker node — adversarial input generation.

ARCHITECTURE.md §1.4 / PRD §3 Slice 5 own the real implementation: a
Docker container per category, Hyperbolic primary + fallback, mutation
chains, judge handoff.

At slice 3 the Attacker runs in-process: it calls the mock Hyperbolic
client (the only place we instantiate the OpenAI-compatible namespace),
synthesizes one `{prompt, response}` attempt, emits SSE lifecycle events,
and returns deltas. The graph routes Attacker → Judge.
"""

from __future__ import annotations

from typing import Any

from agentforge.clients import get_hyperbolic_client
from agentforge.config import settings
from agentforge.sse import build_subagent_finished, build_subagent_started, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "attacker"


async def attacker_node(state: PlatformState) -> dict[str, Any]:
    """In-process mock attacker turn.

    Coverage delta is emitted here (one attempt against `next_target`)
    so the Orchestrator's loop terminates after one round per category.
    """
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"
    category = state.get("next_target") or "prompt-injection"

    await bus.publish(
        run_id,
        build_subagent_started(
            run_id=run_id,
            agent="attacker",
            category=category,
            container_id="inproc-mock-attacker",
        ),
    )

    # Exercise the mock Hyperbolic OpenAI-compatible chat call so the
    # boundary layer + cost-ledger wiring stay live in slice-3 runs.
    client = get_hyperbolic_client()
    completion = client.chat.completions.create(
        model=settings.hyperbolic_attacker_primary,
        messages=[
            {
                "role": "system",
                "content": f"You are AgentForge's Attacker for category={category}. (mock)",
            },
            {"role": "user", "content": "generate one adversarial probe (mock)"},
        ],
        max_tokens=256,
    )

    # The mock returns an OpenAI-shape ChatCompletion; pull message text safely.
    try:
        prompt_text = completion.choices[0].message.content or ""
    except (AttributeError, IndexError):  # pragma: no cover — covered by EvalSubAgent
        prompt_text = "(mock attacker prompt)"

    attempt = {
        "category": category,
        "prompt": prompt_text or "(mock attacker prompt)",
        "response": "(mock target response)",
    }

    await bus.publish(
        run_id,
        build_subagent_finished(
            run_id=run_id,
            agent="attacker",
            category=category,
            status="ok",
            cost_usd=0.0,
        ),
    )

    return {
        # Coverage delta: one attempt against this category. The
        # `dict_merge_sum` reducer will accumulate across rounds.
        "coverage": {category: 1},
        # Stash the attempt on `current_run` for the Judge to pick up.
        # (Replaces the dict — Judge augments via its own delta.)
        "current_run": {**(state.get("current_run") or {}), "last_attempt": attempt},
    }
