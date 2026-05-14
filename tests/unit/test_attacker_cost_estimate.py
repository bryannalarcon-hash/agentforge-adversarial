"""Unit test — attacker_loop._estimate_cost_usd math.

The container-side fallback rate card was 1000× too expensive: the
constants were named `_PER_KTOK` (per 1K tokens) but populated with
per-MTok values. A single attacker.generate call (~10K tokens) was
logging $2+ when the real OpenRouter spend is in pennies.

These tests pin down the correct order of magnitude:
  10K input + 5K output tokens at deepseek-r1 OpenRouter pricing
  must cost LESS than $0.10 (cents).
"""

from agentforge.subagent_rpc.attacker_loop import _estimate_cost_usd


def test_typical_attacker_call_costs_pennies_not_dollars():
    # Roughly what a single attacker.generate consumes against a small target.
    cost = _estimate_cost_usd(tokens_in=10_000, tokens_out=5_000)
    assert cost < 0.10, (
        f"_estimate_cost_usd produced ${cost:.4f} for 10K in + 5K out — "
        "real deepseek-r1 OpenRouter pricing is in cents. "
        "Constants are likely off by 1000× (per-MTok vs per-KTok mix-up)."
    )


def test_zero_tokens_zero_cost():
    assert _estimate_cost_usd(tokens_in=0, tokens_out=0) == 0.0


def test_million_tokens_under_ten_dollars():
    """A whole million-token attacker run should still come in under
    ~$10 at deepseek-r1 prices ($2-$8 per MTok in our config.yaml)."""
    cost = _estimate_cost_usd(tokens_in=500_000, tokens_out=500_000)
    assert cost < 10.0, (
        f"500K in + 500K out priced at ${cost:.4f} — exceeds the "
        "deepseek-r1 OpenRouter ceiling. Rate card is wrong."
    )
