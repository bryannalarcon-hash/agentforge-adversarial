"""Tests for `agentforge.subagent_rpc.cost_reporter` — cost POST shape.

Per ARCHITECTURE.md §2.2: containers POST every LLM call to the parent's
`/api/internal/cost`; the body shape MUST match
`agentforge.rpc.server.CostEvent` exactly so `LedgerRepository.append`
can persist it without a translation layer.

We verify:
  * Body is a JSON object with the CostEvent-required keys + types.
  * URL is parent_rpc_url + /api/internal/cost.
  * 2xx response → returns True.
  * Non-2xx response → returns False (no exception).
  * Network failure → returns False (no exception, recorded in audit log).
  * The body is acceptable to the real CostEvent pydantic model.
"""

from __future__ import annotations

import json

import httpx

from agentforge.rpc.server import CostEvent
from agentforge.subagent_rpc.cost_reporter import CostReporter
from agentforge.subagent_rpc.egress import EgressClient


# ─── Helpers ────────────────────────────────────────────────────────────


class _Capture:
    """Captures the request body / URL the CostReporter sends."""

    def __init__(self, *, status: int = 200):
        self.status = status
        self.requests: list[httpx.Request] = []
        self.bodies: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        # httpx.Request.content for JSON bodies.
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        self.bodies.append(body)
        return httpx.Response(self.status, json={"ok": True, "ledger_id": 1})


def _build_reporter(handler) -> tuple[CostReporter, EgressClient]:
    eg = EgressClient(
        target_url="http://mock-target:8300",
        parent_rpc_url="http://platform:8080",
    )
    eg._client = httpx.Client(transport=httpx.MockTransport(handler))
    cost = CostReporter(
        egress=eg, run_id="RUN-20260512-0001", agent="recon", category="prompt-injection"
    )
    return cost, eg


# ─── POST shape ─────────────────────────────────────────────────────────


def test_endpoint_url_is_parent_plus_internal_cost():
    cap = _Capture()
    cost, eg = _build_reporter(cap)
    assert cost.report(cost_usd=0.001, tokens_in=10, tokens_out=20) is True
    assert len(cap.requests) == 1
    assert str(cap.requests[0].url) == "http://platform:8080/api/internal/cost"
    eg.close()


def test_body_shape_matches_cost_event_model():
    cap = _Capture()
    cost, eg = _build_reporter(cap)
    cost.report(
        cost_usd=0.0123, tokens_in=100, tokens_out=50, operation="recon.scaffold"
    )
    body = cap.bodies[0]

    # Required fields per CostEvent.
    assert body["agent"] == "recon"
    assert body["operation"] == "recon.scaffold"
    assert body["tokens_in"] == 100
    assert body["tokens_out"] == 50
    assert body["cost_usd"] == 0.0123
    # run_id defaults to None per the slice-4 contract.
    assert body["run_id"] is None

    # The shape MUST validate as a CostEvent on the parent side.
    event = CostEvent(**body)
    assert event.agent == "recon"
    assert event.cost_usd == 0.0123
    assert event.run_id is None
    eg.close()


def test_run_id_int_carried_when_provided():
    cap = _Capture()
    cost, eg = _build_reporter(cap)
    cost.report(cost_usd=0.001, run_id_int=42)
    body = cap.bodies[0]
    assert body["run_id"] == 42
    CostEvent(**body)  # parent-side parse must succeed
    eg.close()


def test_default_operation_is_llm_call():
    cap = _Capture()
    cost, eg = _build_reporter(cap)
    cost.report(cost_usd=0.001)
    assert cap.bodies[0]["operation"] == "llm.call"
    eg.close()


# ─── Failure modes ──────────────────────────────────────────────────────


def test_non_2xx_returns_false():
    cap = _Capture(status=500)
    cost, eg = _build_reporter(cap)
    assert cost.report(cost_usd=0.001) is False
    eg.close()


def test_network_failure_returns_false_without_raising():
    def _err(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("parent unreachable")

    cost, eg = _build_reporter(_err)
    # Must NOT raise — the parent unreachable should never crash a sub-agent.
    assert cost.report(cost_usd=0.001) is False
    # The egress audit log should record the failure.
    assert any(r.blocked_reason and "network_error" in r.blocked_reason for r in eg.audit_log)
    eg.close()


def test_4xx_returns_false():
    cap = _Capture(status=422)
    cost, eg = _build_reporter(cap)
    assert cost.report(cost_usd=0.001) is False
    eg.close()
