"""Unit tests for `agentforge.independence` — Attacker ↔ Judge boundary.

Per ARCHITECTURE.md §1.5 and PRD §3 Slice 5 hard rule, the Judge must be
provably independent from the Attacker. The boundary is enforced at two
layers:

1. **Type-side (NewType wrappers)** — `AttackerClient` and `JudgeClient`
   are distinct types so swapping them is a static-typecheck error. We
   sanity-check the wrappers exist and produce the right names.

2. **Runtime registry** — `assert_independence()` raises on (a) same
   instance, (b) same provider, (c) same model. This file exercises all
   three failure modes plus the legitimate happy path.
"""

from __future__ import annotations

import pytest

from agentforge import independence as ind
from agentforge.independence import (
    AttackerClient,
    IndependenceViolation,
    JudgeClient,
    assert_independence,
    current_registrations,
    register_attacker_client,
    register_judge_client,
    reset_registrations,
)


@pytest.fixture(autouse=True)
def _isolate_registrations():
    """Each test starts with a clean registry (avoid cross-test bleed)."""
    reset_registrations()
    yield
    reset_registrations()


# ─── Stand-in clients (no real SDK / no network) ────────────────────────


class _FakeHyperbolic:
    """Class name contains 'hyperbolic' so `_provider_for` resolves correctly."""

    pass


class _FakeAnthropic:
    """Class name contains 'anthropic' so `_provider_for` resolves correctly."""

    pass


# ─── Type-side wrappers ─────────────────────────────────────────────────


def test_attacker_and_judge_are_distinct_newtypes():
    """The two NewType wrappers must be distinct objects with distinct names."""
    assert AttackerClient is not JudgeClient
    assert AttackerClient.__name__ == "AttackerClient"
    assert JudgeClient.__name__ == "JudgeClient"


def test_newtype_wrappers_pass_through_at_runtime():
    """NewType is a no-op at runtime; the wrapped object is returned as-is."""
    raw = _FakeHyperbolic()
    wrapped = AttackerClient(raw)
    assert wrapped is raw  # identity preserved (NewType is no-op)


# ─── Happy path ─────────────────────────────────────────────────────────


def test_assert_independence_ok_for_legit_pair():
    register_attacker_client(_FakeHyperbolic(), model="deepseek-r1")
    register_judge_client(_FakeAnthropic(), model="claude-haiku-4-5-20251001")
    # Should not raise.
    assert_independence()
    atk_reg, judge_reg = current_registrations()
    assert atk_reg is not None and judge_reg is not None
    assert atk_reg.provider == "hyperbolic"
    assert judge_reg.provider == "anthropic"
    assert atk_reg.model != judge_reg.model


# ─── Violations ─────────────────────────────────────────────────────────


def test_assert_independence_raises_when_attacker_unregistered():
    # Only register Judge.
    register_judge_client(_FakeAnthropic(), model="claude-haiku-4-5-20251001")
    with pytest.raises(IndependenceViolation, match="Attacker"):
        assert_independence()


def test_assert_independence_raises_when_judge_unregistered():
    register_attacker_client(_FakeHyperbolic(), model="deepseek-r1")
    with pytest.raises(IndependenceViolation, match="Judge"):
        assert_independence()


def test_assert_independence_raises_on_same_instance():
    """Same physical client object on both sides → boundary breach."""
    same = _FakeHyperbolic()
    register_attacker_client(same, model="deepseek-r1")
    register_judge_client(same, model="claude-haiku-4-5-20251001")
    with pytest.raises(IndependenceViolation, match="SAME client instance"):
        assert_independence()


def test_assert_independence_raises_on_same_provider():
    """Two distinct instances of the same provider class still share provider."""
    register_attacker_client(_FakeAnthropic(), model="model-a")
    register_judge_client(_FakeAnthropic(), model="model-b")
    with pytest.raises(IndependenceViolation, match="provider"):
        assert_independence()


def test_assert_independence_raises_on_same_model():
    """Distinct providers but identical model strings → still a breach.

    The provider check fires first when providers ALSO match, so this
    case constructs a corner where providers differ but the model name
    is identical (fabricate a non-anthropic / non-hyperbolic provider
    on the Judge side so the provider check passes).
    """
    class _UnknownProvider:
        pass

    register_attacker_client(_FakeHyperbolic(), model="shared-model")
    register_judge_client(_UnknownProvider(), model="shared-model")
    with pytest.raises(IndependenceViolation, match="model"):
        assert_independence()


# ─── Reset helper ────────────────────────────────────────────────────────


def test_reset_registrations_clears_both_sides():
    register_attacker_client(_FakeHyperbolic(), model="deepseek-r1")
    register_judge_client(_FakeAnthropic(), model="claude-haiku-4-5-20251001")
    a, j = current_registrations()
    assert a is not None and j is not None
    reset_registrations()
    a, j = current_registrations()
    assert a is None and j is None


# ─── Factory swap-prevention smoke test ────────────────────────────────


def test_get_attacker_and_get_judge_register_distinct_clients(
    monkeypatch: pytest.MonkeyPatch,
):
    """`get_attacker_client / get_judge_client` should populate the
    registry with two physically-distinct objects from two different
    providers — even though they live behind the same boundary layer."""
    # Force-clear the boundary lru_cache so the test sees a fresh build.
    from agentforge import clients as boundary

    boundary.reset_client_cache()

    a = ind.get_attacker_client()
    j = ind.get_judge_client()
    # Different python ids — independence registry sanity.
    assert id(a) != id(j)
    # And assert_independence accepts the pair.
    assert_independence()
