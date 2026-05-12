"""CostReporter — POSTs cost events to the parent's /api/internal/cost.

Per ARCHITECTURE.md §2.2: containers do NOT batch their cost; every LLM
call inside the container immediately POSTs
    {run_id, agent, category, tokens_in, tokens_out, cost_usd}
to the parent so the cost-drift watcher always has up-to-the-second data.
If the container dies mid-call, only the in-flight call is lost.

The body shape matches `agentforge.rpc.server.CostEvent`. The parent's
`LedgerRepository.append()` writes one row per POST.
"""

from __future__ import annotations

from dataclasses import dataclass

from agentforge.subagent_rpc.egress import EgressClient


@dataclass
class CostReporter:
    """Tiny client for /api/internal/cost.

    Construct once per task; call `.report(...)` after every LLM call.
    Failures (network, 5xx) are swallowed AFTER one in-place log line so
    a flaky parent doesn't crash the sub-agent — the parent will detect
    a missing cost row at end-of-run via Verifier V9.
    """

    egress: EgressClient
    run_id: str
    agent: str  # "recon" | "attacker" | ...
    category: str

    @property
    def _endpoint(self) -> str:
        base = self.egress.parent_rpc_url.rstrip("/")
        return f"{base}/api/internal/cost"

    def report(
        self,
        *,
        cost_usd: float,
        tokens_in: int = 0,
        tokens_out: int = 0,
        operation: str = "llm.call",
        run_id_int: int | None = None,
    ) -> bool:
        """POST one cost event. Returns True on 2xx, False otherwise.

        Per the parent's `CostEvent` model, `run_id` is the integer
        runs.id (nullable for early bootstrap). The textual RUN-* id is
        carried in the trace metadata, not the cost row. We pass `None`
        unless the caller has the integer mapping (common in mock mode).
        """
        body = {
            "run_id": run_id_int,
            "agent": self.agent,
            "operation": operation,
            "tokens_in": int(tokens_in),
            "tokens_out": int(tokens_out),
            "cost_usd": float(cost_usd),
        }
        try:
            response = self.egress.post(self._endpoint, json=body)
        except Exception:
            # Parent unreachable — recorded in audit log already.
            return False
        return 200 <= response.status_code < 300


__all__ = ["CostReporter"]
