"""Subsystem test — Q-010: punt event protocol.

ARCHITECTURE §6.5 specifies a punt event protocol; today no agent emits one.
This test exercises the new `agentforge/sse/punt.py` module:
  1. `build_punt_event()` returns a dict matching templates/punt-event.schema.json.
  2. `emit_punt()` publishes interrupt.required SSE event with gate='punt'
     and the punt-event payload.

Fails today because punt.py doesn't exist.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from agentforge.sse import bus as bus_mod


_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "templates"
    / "punt-event.schema.json"
)
with _SCHEMA_PATH.open("r", encoding="utf-8") as _fh:
    _PUNT_SCHEMA = json.load(_fh)
_PUNT_VALIDATOR = Draft202012Validator(_PUNT_SCHEMA)


@pytest.fixture(autouse=True)
def _fresh_bus():
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


def test_punt_module_exists():
    """The punt.py module must exist and export build_punt_event + emit_punt."""
    from agentforge.sse import punt as punt_mod
    assert hasattr(punt_mod, "build_punt_event")
    assert hasattr(punt_mod, "emit_punt")


def test_build_punt_event_matches_schema():
    """build_punt_event() output must validate against punt-event.schema.json."""
    from agentforge.sse.punt import build_punt_event

    event = build_punt_event(
        run_id="RUN-20260101-0001",
        agent="recon",
        reason="target_unreachable",
        reason_detail="Container dispatch raised network error 3 times in a row.",
        partial_state={"category": "prompt-injection", "attempts_so_far": 0},
        suggested_human_action="Verify the target URL is reachable and retry.",
        retry_count=3,
        halt_recommended=False,
    )
    _PUNT_VALIDATOR.validate(event)
    assert event["event"] == "punt"
    assert event["agent"] == "recon"
    assert event["reason"] == "target_unreachable"
    assert event["retry_count"] == 3
    assert event["halt_recommended"] is False


def test_emit_punt_publishes_interrupt_required_with_gate_punt(_fresh_bus):
    """emit_punt() must publish an interrupt.required SSE event with gate='punt'
    and a payload matching the punt-event schema."""
    import asyncio
    from agentforge.sse.punt import emit_punt

    received = []

    async def _consume():
        async for evt in _fresh_bus.subscribe("RUN-20260101-0001"):
            received.append(evt)

    async def _drive():
        consume_task = asyncio.create_task(_consume())
        await asyncio.sleep(0)  # give subscriber a tick
        await emit_punt(
            _fresh_bus,
            run_id="RUN-20260101-0001",
            agent="judge",
            reason="model_provider_outage",
            reason_detail="Anthropic API returned 5xx on primary + fallback.",
            retry_count=2,
            halt_recommended=False,
        )
        await asyncio.sleep(0.05)
        consume_task.cancel()
        try:
            await consume_task
        except (asyncio.CancelledError, StopAsyncIteration):
            pass

    asyncio.run(_drive())

    interrupts = [e for e in received if e.get("event") == "interrupt.required"]
    assert interrupts, f"No interrupt.required event published; got {received}"
    evt = interrupts[0]
    assert evt["gate"] == "punt"
    payload = evt["payload"]
    # payload must validate as a punt-event
    _PUNT_VALIDATOR.validate(payload)
    assert payload["agent"] == "judge"
    assert payload["reason"] == "model_provider_outage"


def test_punt_reasons_enum_matches_schema():
    """The PUNT_REASONS Literal in punt.py must exactly match the schema's enum."""
    from agentforge.sse.punt import PUNT_REASONS
    schema_reasons = set(
        _PUNT_SCHEMA["properties"]["reason"]["enum"]
    )
    # PUNT_REASONS is a Literal; extract its args.
    import typing
    py_reasons = set(typing.get_args(PUNT_REASONS))
    assert py_reasons == schema_reasons, (
        f"PUNT_REASONS mismatch.\n"
        f"In schema only: {schema_reasons - py_reasons}\n"
        f"In Python only: {py_reasons - schema_reasons}"
    )
