"""Eval node — regression case quality + dispatch.

ARCHITECTURE.md §1.7 / PRD §3 Slice 7 own the real implementation: a
Pytest replay harness, 3-dry-run flakiness check, frozen YAML emission
under `data/reports/VULN-*/tests/`.

At slice 3 the Eval node is a no-op terminal: it emits a final
`run.status_changed → complete` SSE event and returns a status delta.
The graph routes eval → END.
"""

from __future__ import annotations

from typing import Any

from agentforge.sse import build_run_status_changed, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "eval"


async def eval_node(state: PlatformState) -> dict[str, Any]:
    """Slice-3 placeholder — flip to `complete` and END."""
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"
    await bus.publish(run_id, build_run_status_changed(run_id=run_id, status="complete"))
    return {"status": "complete"}
