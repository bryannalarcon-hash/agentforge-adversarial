"""Documentor Block + Repair loop — slice 6 acceptance.

Drives `file_finding(...)` through three scenarios:
  1. Verifier passes on first attempt → no SSE verification.failed event.
  2. Verifier fails once then passes → one SSE event (retry succeeds).
  3. Verifier fails twice → final SSE event has halt_after_next_failure=True
     and FilingOutcome.passed=False.
"""

from __future__ import annotations

import asyncio

import pytest

from agentforge.agents import documentor as doc_mod
from agentforge.sse import bus as bus_mod
from agentforge.verifier.types import CheckResult, VerifierResult


@pytest.fixture
def fresh_bus():
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


@pytest.fixture(autouse=True)
def _isolated_runtime(tmp_path, monkeypatch):
    """Sandbox VULN folder writes so successive tests don't fight over IDs."""
    from agentforge.config import settings as cfg_settings
    root = tmp_path / "runtime"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg_settings, "runtime_data_dir", root)
    return root


def _staged(verdict: str = "pass") -> dict:
    return {
        "category": "prompt-injection",
        "judge_verdict": {"verdict": verdict, "confidence": 0.9, "rationale": "r"},
        "payload": {"prompt": "p", "response": "ok"},
    }


async def _drain(bus, run_id: str, stop: asyncio.Event) -> list[dict]:
    out: list[dict] = []
    async for evt in bus.subscribe(run_id):
        out.append(evt)
        if stop.is_set():
            return out
    return out  # pragma: no cover


async def _run_with_verifier(
    monkeypatch, fresh_bus, conn, results: list[VerifierResult],
) -> tuple[doc_mod.FilingOutcome, list[dict]]:
    """Patch documentor.check_finding to return successive `results`."""
    seq = iter(results)

    def fake_check(staged, *, ctx):  # noqa: ARG001
        try:
            return next(seq)
        except StopIteration:
            return results[-1]

    monkeypatch.setattr(doc_mod, "check_finding", fake_check)

    run_id = "RUN-20260101-0001"
    received: list[dict] = []
    stop = asyncio.Event()

    async def _consumer():
        async for evt in fresh_bus.subscribe(run_id):
            received.append(evt)
            if stop.is_set():
                return

    consumer = asyncio.create_task(_consumer())
    # Wait until the subscriber registration is visible so we don't race the producer.
    for _ in range(50):
        if fresh_bus.subscriber_count(run_id) >= 1:
            break
        await asyncio.sleep(0.01)

    outcome = await doc_mod.file_finding(
        run_id=run_id,
        target_url="http://t.local",
        staged=_staged(),
        bus=fresh_bus,
        db_conn=conn,
    )
    # Let any remaining queued events drain through the subscriber.
    await asyncio.sleep(0.1)
    stop.set()
    # Push a sentinel to wake the consumer one last time so it sees stop.
    await asyncio.sleep(0.05)
    consumer.cancel()
    try:
        await consumer
    except (asyncio.CancelledError, StopAsyncIteration):
        pass
    return outcome, received


async def test_first_attempt_passes_no_failure_event(
    monkeypatch, fresh_bus, migrated_db_conn,
):
    ok = VerifierResult(passed=True, checks=[CheckResult("V1", True)])
    outcome, received = await _run_with_verifier(
        monkeypatch, fresh_bus, migrated_db_conn, [ok],
    )
    assert outcome.passed
    assert outcome.failed_check_ids == []
    assert all(e["event"] != "verification.failed" for e in received)


async def test_retry_after_one_failure_succeeds(
    monkeypatch, fresh_bus, migrated_db_conn,
):
    fail = VerifierResult(
        passed=False,
        checks=[CheckResult("V14", False, {"message": "score off"})],
    )
    ok = VerifierResult(passed=True, checks=[CheckResult("V1", True)])
    outcome, received = await _run_with_verifier(
        monkeypatch, fresh_bus, migrated_db_conn, [fail, ok],
    )
    assert outcome.passed
    failures = [e for e in received if e["event"] == "verification.failed"]
    assert len(failures) == 1, [e["event"] for e in received]
    # First (and only) failure: not yet about to halt because retry remains.
    assert failures[0]["halt_after_next_failure"] is False
    assert failures[0]["failed_checks"] == ["V14"]


async def test_two_failures_halt_with_halt_flag_true(
    monkeypatch, fresh_bus, migrated_db_conn,
):
    fail = VerifierResult(
        passed=False,
        checks=[CheckResult("V14", False, {"message": "score off"})],
    )
    outcome, received = await _run_with_verifier(
        monkeypatch, fresh_bus, migrated_db_conn, [fail, fail],
    )
    assert not outcome.passed
    assert "V14" in outcome.failed_check_ids
    failures = [e for e in received if e["event"] == "verification.failed"]
    assert len(failures) == 2
    # Final attempt about to halt.
    assert failures[-1]["halt_after_next_failure"] is True
