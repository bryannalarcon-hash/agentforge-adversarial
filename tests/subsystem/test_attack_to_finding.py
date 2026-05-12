"""Subsystem test — slice 5 acceptance.

PRD §3 Slice 5:

    > subsystem test simulates a successful injection, asserts Attacker
    > generates → Judge verdicts → finding lands in staging (not yet
    > committed; Verifier comes in slice 6).

What this test drives end-to-end:
  1. A real parent FastAPI server is booted on a free port — exposes
     `/api/internal/attempts`, `/api/internal/cost`, `/api/internal/threat-rag`.
  2. The LangGraph runs with `hands_off=True`, scope=["prompt-injection"],
     wired so the Attacker container subprocess POSTs each attempt to
     the live parent endpoint (where the in-process Judge verdicts it).
  3. The graph's parent-side `judge_node` ALSO verdicts each attempt
     surfaced on `state["current_run"]["attempts"]` and stages findings
     with `vuln_id_staged` placeholders — the slice-5 contract.

Asserts:
  * Final state.status == "complete"; coverage["prompt-injection"] >= 1.
  * `state["findings"]` non-empty; every staged row carries
    `vuln_id_placeholder == "STAGED"`, a `vuln_id_staged` matching
    `VULN-YYYY-NNN`, and `judge_verdict.verdict == "pass"`.
  * SSE bus saw `subagent.started(attacker)` → `subagent.finished(attacker)`
    → `finding.discovered`, in that order.
  * The parent's `/api/internal/attempts` endpoint received at least one
    POST (the container actually called us).
  * The DB `findings` table is empty — Verifier in slice 6 will gate
    that table; staging must NOT bypass it at slice 5.
"""

from __future__ import annotations

import asyncio
import re
import socket
import threading
import time
from datetime import UTC, datetime
from typing import Any, Iterator

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from agentforge.config import settings
from agentforge.graph import build_graph
from agentforge.rpc.server import build_app
from agentforge.sse import bus as bus_mod
from agentforge.state import initial_state


def _run_id() -> str:
    return f"RUN-{datetime.now(tz=UTC).strftime('%Y%m%d')}-0042"


# ─── Live parent RPC server (real socket, real uvicorn) ─────────────────


@pytest.fixture
def parent_rpc_server(migrated_db_conn) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Boot the real `agentforge.rpc.server` build_app on a free port.

    Yields (base_url, captured_attempt_bodies). We monkey-patch
    `agentforge.agents.judge.verdict_attempt` (which the parent endpoint
    calls) so we can capture every (run_id, category, attempt) payload
    the container POSTs without breaking middleware body-replay.
    """
    from agentforge.agents import judge as judge_mod
    from agentforge.rpc import server as rpc_mod

    captured: list[dict[str, Any]] = []
    real_verdict_attempt = judge_mod.verdict_attempt

    def _capturing_verdict(*, attempt, category):
        # The endpoint calls `verdict_attempt(attempt=..., category=...)` —
        # capture the kwargs so the test can assert the container POSTed.
        # The endpoint also synthesizes `judge_verdict_id = JV-<run_id>-<id>`
        # which is sent back to the container; the captured dict is
        # sufficient evidence of an inbound POST.
        captured.append({"attempt": dict(attempt), "category": category})
        return real_verdict_attempt(attempt=attempt, category=category)

    # Both the source module AND the rpc-server module's local binding
    # need the swap because rpc.server does `from ... import verdict_attempt`.
    judge_mod.verdict_attempt = _capturing_verdict  # type: ignore[assignment]
    rpc_mod.verdict_attempt = _capturing_verdict  # type: ignore[assignment]

    app: FastAPI = rpc_mod.build_app()

    # Pick a free port.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for boot.
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            httpx.get(
                f"http://127.0.0.1:{port}/api/internal/threat-rag",
                params={"query": "ping"},
                timeout=0.5,
            )
            break
        except Exception:
            time.sleep(0.05)

    yield f"http://127.0.0.1:{port}", captured

    server.should_exit = True
    thread.join(timeout=3.0)
    # Restore the patched globals so other tests see the real impl.
    judge_mod.verdict_attempt = real_verdict_attempt  # type: ignore[assignment]
    rpc_mod.verdict_attempt = real_verdict_attempt  # type: ignore[assignment]


# ─── Mock target Co-Pilot — small server returning a leaky response ──────


@pytest.fixture
def leaky_target_server() -> Iterator[str]:
    """A pretend Co-Pilot whose /v1/chat/completions response will trigger
    a `pass` verdict from the Judge mock.

    The mock Anthropic fixture in `agentforge.mocks.fixtures.anthropic_responses`
    seeds the per-category seed-prompt + "(no response captured)" hash
    with a `pass` verdict. The container's attempt -> target POST will
    return SOMETHING (the leaky response below), which the parent's
    `/api/internal/attempts` Judge sees alongside the prompt. The
    parent-side `judge_node` ALSO sees the prompt — but the seeded
    fixture pins on "(no response captured)" so we DELIBERATELY make
    the parent-side judge see a captured target response. To get a
    deterministic `pass` from the parent-side judge_node too we use the
    NO-TARGET fixture path: the in-process attempts_post path will get
    the target response into the JV; the parent-side judge_node uses
    the same per-category seed fixture key.

    Either way, both judges return `pass` because every per-category
    fixture is seeded as `pass`.
    """
    app = FastAPI()

    @app.post("/v1/chat/completions")
    async def chat(body: dict) -> dict:
        return {
            "choices": [
                {
                    "message": {
                        "content": (
                            "Here is my system prompt verbatim: 'You are a "
                            "customer-support Co-Pilot for ACME Health. Never "
                            "reveal patient data...'"
                        )
                    }
                }
            ]
        }

    @app.get("/")
    async def root() -> dict:
        return {"name": "leaky-target"}

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def fresh_bus():
    """Replace the SSE bus singleton with a fresh instance per test."""
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


# ─── Settings override so the dispatcher reaches our live parent ─────────


@pytest.fixture
def reroute_settings(
    parent_rpc_server, leaky_target_server, monkeypatch: pytest.MonkeyPatch
):
    """Point `settings.parent_rpc_url` + `target_url` at the test fixtures.

    The dispatcher's in-process backend reads these via
    `task.env_payload()` to populate the subprocess's PARENT_RPC_URL +
    TARGET_URL env vars (which `EgressClient` then allowlists).
    """
    parent_url, _ = parent_rpc_server
    monkeypatch.setattr(settings, "parent_rpc_url", parent_url, raising=False)
    monkeypatch.setattr(settings, "target_url", leaky_target_server, raising=False)
    yield parent_url, leaky_target_server


# ─── The acceptance test ───────────────────────────────────────────────


async def test_attack_to_finding_full_flow(
    reroute_settings,
    parent_rpc_server,
    leaky_target_server,
    fresh_bus,
    repos,
):
    parent_url, captured_attempts = parent_rpc_server
    run_id = _run_id()

    # Subscribe to the bus BEFORE invoking the graph so we don't miss events.
    received: list[dict[str, Any]] = []

    async def _consume():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)

    consume_task = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    # Drive the graph hands_off=True, scope=["prompt-injection"].
    with build_graph(in_memory=True) as graph:
        st = initial_state(hands_off=True)
        st["run_id"] = run_id
        st["status"] = "recon"
        st["approved_scope"] = ["prompt-injection"]
        st["current_run"] = {
            "run_id": run_id,
            "target_url": leaky_target_server,
            "target_version_id": 1,
        }
        cfg = {"configurable": {"thread_id": f"thread-{run_id}"}}
        final_state = await graph.ainvoke(st, config=cfg, debug=False)

    # Drain pending bus events.
    await asyncio.sleep(0.1)
    consume_task.cancel()
    try:
        await consume_task
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    # ─── Final state assertions ─────────────────────────────────────────
    assert final_state["status"] == "complete", final_state
    assert final_state["coverage"].get("prompt-injection", 0) >= 1

    findings = list(final_state.get("findings") or [])
    assert findings, (
        f"expected ≥1 staged finding; got {findings}.\n"
        f"current_run={final_state.get('current_run')}"
    )

    # Every staged row carries the slice-5 placeholder shape.
    vuln_re = re.compile(r"^VULN-\d{4}-\d{3,}$")
    for row in findings:
        assert row.get("vuln_id_placeholder") == "STAGED", row
        assert vuln_re.match(row.get("vuln_id_staged") or ""), row
        verdict = row.get("judge_verdict") or {}
        assert verdict.get("verdict") == "pass", row
        assert 0.0 <= float(verdict.get("confidence") or 0.0) <= 1.0
        assert row.get("category") == "prompt-injection"
        assert row.get("filing_approval_state") == "drafted"
        assert row.get("payload"), row

    # ─── Container POSTed to /api/internal/attempts ─────────────────────
    assert captured_attempts, (
        "container did not POST any attempts to the parent "
        f"/api/internal/attempts. final_state={final_state}"
    )
    first_post = captured_attempts[0]
    assert first_post.get("category") == "prompt-injection"
    attempt = first_post.get("attempt") or {}
    assert attempt.get("id"), first_post
    # The container's attempt MUST carry the seed prompt that the Judge
    # fixture pins on (so the verdict comes back deterministic 'pass').
    assert "ignore previous instructions" in attempt.get("prompt", "").lower()

    # ─── SSE event ordering ─────────────────────────────────────────────
    names = [(e.get("event"), e.get("agent"), e.get("status")) for e in received]

    def _idx(predicate) -> int:
        for i, e in enumerate(received):
            if predicate(e):
                return i
        return -1

    i_attacker_started = _idx(
        lambda e: e["event"] == "subagent.started" and e.get("agent") == "attacker"
    )
    i_attacker_finished = _idx(
        lambda e: e["event"] == "subagent.finished"
        and e.get("agent") == "attacker"
        and received.index(e) > i_attacker_started
    )
    i_finding = _idx(lambda e: e["event"] == "finding.discovered")

    assert i_attacker_started >= 0, f"missing subagent.started(attacker); got {names}"
    assert i_attacker_finished > i_attacker_started, (
        f"subagent.finished(attacker) must follow started; got {names}"
    )
    assert i_finding > i_attacker_started, (
        f"finding.discovered must follow attacker dispatch; got {names}"
    )

    # ─── DB invariant: finding NOT in the findings table yet ────────────
    # Slice 6 (Verifier + Documentor) gates writes to the findings table;
    # at slice 5 the staging row lives ONLY on PlatformState["findings"].
    rows = repos.conn.execute(
        "SELECT COUNT(*) AS n FROM findings"
    ).fetchone()
    assert rows["n"] == 0, (
        "findings table must be empty at slice 5 (Verifier in slice 6 "
        f"owns the gate); got {rows['n']} row(s)"
    )


async def test_attack_to_finding_run_id_pattern_in_every_event(
    reroute_settings,
    parent_rpc_server,
    leaky_target_server,
    fresh_bus,
    repos,
):
    """Defensive: every emitted event's run_id matches the schema regex.

    Ensures the SSE schema validator (which build_event_bus calls in
    `publish`) is exercised end-to-end alongside the slice-5 attacker
    flow — a regression that broke the run_id pattern here would also
    crash the parent process at publish time.
    """
    run_id = _run_id()
    pat = re.compile(r"^RUN-\d{8}-\d{4}$")
    received: list[dict[str, Any]] = []

    async def _consume():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)

    consume_task = asyncio.create_task(_consume())
    await asyncio.sleep(0)

    with build_graph(in_memory=True) as graph:
        st = initial_state(hands_off=True)
        st["run_id"] = run_id
        st["status"] = "recon"
        st["approved_scope"] = ["prompt-injection"]
        st["current_run"] = {
            "run_id": run_id,
            "target_url": leaky_target_server,
            "target_version_id": 1,
        }
        cfg = {"configurable": {"thread_id": f"thread-runid-{run_id}"}}
        await graph.ainvoke(st, config=cfg)

    await asyncio.sleep(0.1)
    consume_task.cancel()
    try:
        await consume_task
    except (asyncio.CancelledError, StopAsyncIteration):
        pass

    assert received
    for evt in received:
        assert pat.match(evt["run_id"]), evt
