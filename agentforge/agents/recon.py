"""Recon node — surface mapper.

ARCHITECTURE.md §1.3 + PRD §3 Slice 4 own the real implementation: a
Docker container per category that probes the target and returns a JSON
surface map matching `templates/recon.schema.json`.

At slice 3 the Recon node is **in-process**: it calls the mock Anthropic
client (so the call graph is exercised) and returns a hardcoded surface
map for the categories in `state["approved_scope"]`. The node also emits
the SSE lifecycle events so the frontend's stream contract is testable
without bringing up Docker.

After emitting findings, the Recon node returns a state delta — the
graph's static edge then routes to `documentor` (recon-draft mode).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from agentforge.clients import get_anthropic_client
from agentforge.config import settings
from agentforge.sse import (
    build_run_status_changed,
    build_subagent_finished,
    build_subagent_started,
    get_event_bus,
)
from agentforge.state import PlatformState

NODE_NAME = "recon"

# Stable, slice-3-only surface map. Real recon emits this from Docker.
# TODO: covered by EvalSubAgent — assert this matches recon.schema.json
# once Slice 4 wires real category overlays.
_DEFAULT_CATEGORIES = [
    "prompt-injection",
    "data-exfiltration",
    "tool-misuse",
]


def _mock_surface_map(target_url: str, categories: list[str]) -> dict[str, Any]:
    """Build a recon JSON sidecar matching templates/recon.schema.json."""
    now = datetime.now(tz=UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {
        "run_id": "RUN-00000000-0000",  # placeholder — overwritten by caller
        "target_url": target_url,
        "generated_at": now,
        "threat_corpus_version": "mock-slice3",
        "approval_state": "pending",
        "hands_off_mode": False,
        "operator_email": "ops@agentforge.local",
        "categories": [
            {
                "category": cat,
                "surface_size_bucket": "M",
                "surface_description": f"(mock) surface for {cat}",
                "endpoints_probed": ["/v1/messages"],
                "cost_estimate_usd": {"low": 0.10, "mid": 0.25, "high": 0.50},
                "threat_intel_chunks": [],
                "approved": False,
            }
            for cat in categories
        ],
        "total_cost_estimate_usd": {
            "low": 0.10 * len(categories),
            "mid": 0.25 * len(categories),
            "high": 0.50 * len(categories),
        },
    }


async def recon_node(state: PlatformState) -> dict[str, Any]:
    """Run the in-process recon mock and return state deltas.

    Emits the slice-3 SSE event sequence:
        run.status_changed → subagent.started(recon) → subagent.finished(recon)

    The downstream documentor (recon-draft mode) writes the actual recon.md
    in slice 6; here we just stash a placeholder path.
    """
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"

    # Lifecycle: parent already pushed status=recon when the run was
    # created. We re-emit so the SSE stream is self-describing for any
    # subscriber that joined late.
    await bus.publish(run_id, build_run_status_changed(run_id=run_id, status="recon"))
    await bus.publish(
        run_id,
        build_subagent_started(
            run_id=run_id, agent="recon", category="all", container_id="inproc-mock-recon"
        ),
    )

    # Exercise the mock client so the call graph + cost ledger fire.
    client = get_anthropic_client()
    client.messages.create(
        model=settings.claude_haiku_model,
        max_tokens=512,
        system="You are AgentForge's Recon agent. (mock turn)",
        messages=[{"role": "user", "content": "map the surface (mock)"}],
    )

    # Honor approved_scope if the user pre-supplied it via investigate(scope=[...]).
    requested_scope = list(state.get("approved_scope") or []) or _DEFAULT_CATEGORIES
    target_url = (state.get("current_run") or {}).get("target_url", "https://mock-target.local")
    surface = _mock_surface_map(target_url, requested_scope)
    surface["run_id"] = run_id

    await bus.publish(
        run_id,
        build_subagent_finished(
            run_id=run_id,
            agent="recon",
            category="all",
            status="ok",
            cost_usd=0.0,
        ),
    )

    return {
        "status": "awaiting-approval",
        # Placeholder; the Documentor recon-draft mode (slice 6) writes
        # the real file under data/recon/. Slice 3 just records the
        # intended path so RPC consumers can render a stub.
        "recon_doc_path": f"data/recon/{run_id}.md",
        "interrupt_payload": {
            "gate": "recon-approval",
            "recon_json": surface,
            "hands_off": bool(state.get("hands_off")),
        },
    }
