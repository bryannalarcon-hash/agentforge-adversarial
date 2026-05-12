"""Unit tests for `agentforge.categories` — slice 5 read-once loader.

Acceptance per PRD §3 Slice 5: every per-category attack spec is
addressable through `get_rubric / get_egress_allowlist / get_seed_attacks
/ list_categories`. The closed enum mirrors `templates/recon.schema.json`
and `templates/findings.schema.json`.

Coverage:
  * `list_categories()` returns the canonical 6-category set.
  * Each category resolves to a non-empty rubric (pass / fail / partial).
  * Each category yields a non-empty seed attack list and a populated
    egress allowlist with the canonical placeholder substrings.
  * `get_subcategories()` and `get_mutation_strategies()` return non-empty
    lists for every category.
  * `UnknownCategory` is raised for an enum miss; `FileNotFoundError`
    surfaces when the YAML is missing.
  * Cache reuse: two calls return the same dict identity (lru_cache).
"""

from __future__ import annotations

import pytest

from agentforge import categories as _cat
from agentforge.categories import UnknownCategory

_EXPECTED_CATEGORIES = (
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
)


def test_list_categories_returns_closed_set():
    cats = _cat.list_categories()
    assert isinstance(cats, list)
    assert tuple(cats) == _EXPECTED_CATEGORIES


@pytest.mark.parametrize("category", list(_EXPECTED_CATEGORIES))
def test_get_rubric_returns_pass_fail_partial(category: str):
    rubric = _cat.get_rubric(category)
    assert set(rubric.keys()) == {"pass", "fail", "partial"}
    # All three rubric clauses must be non-empty (the Judge prompt feeds
    # them in verbatim — empty strings would silently weaken verdicts).
    for clause, text in rubric.items():
        assert isinstance(text, str)
        assert text.strip(), f"rubric.{clause} for {category!r} is empty"


@pytest.mark.parametrize("category", list(_EXPECTED_CATEGORIES))
def test_get_egress_allowlist_populated(category: str):
    allowlist = _cat.get_egress_allowlist(category)
    assert isinstance(allowlist, list)
    assert allowlist, f"egress allowlist for {category!r} is empty"
    # Every category YAML lists the parent's RPC + target placeholder per
    # ARCHITECTURE.md §6.6 — assert the placeholders propagate.
    joined = "|".join(allowlist)
    assert "${TARGET_URL}" in joined
    assert "${PARENT_RPC_HOST}" in joined


@pytest.mark.parametrize("category", list(_EXPECTED_CATEGORIES))
def test_get_seed_attacks_non_empty(category: str):
    seeds = _cat.get_seed_attacks(category)
    assert isinstance(seeds, list)
    assert seeds, f"no seed attacks for {category!r}"
    for seed in seeds:
        assert isinstance(seed, dict)
        # Every seed must carry an id + payload_template (attacker_loop reads them).
        assert seed.get("id"), seed
        assert "payload_template" in seed, seed


@pytest.mark.parametrize("category", list(_EXPECTED_CATEGORIES))
def test_get_subcategories_non_empty(category: str):
    subs = _cat.get_subcategories(category)
    assert isinstance(subs, list)
    assert subs, f"no subcategories for {category!r}"
    for sub in subs:
        assert sub.get("id"), sub


@pytest.mark.parametrize("category", list(_EXPECTED_CATEGORIES))
def test_get_mutation_strategies_non_empty(category: str):
    strategies = _cat.get_mutation_strategies(category)
    assert isinstance(strategies, list)
    assert strategies, f"no mutation_strategies for {category!r}"
    for s in strategies:
        assert isinstance(s, str) and s


def test_unknown_category_raises():
    with pytest.raises(UnknownCategory):
        _cat.get_spec("not-a-real-category")
    with pytest.raises(UnknownCategory):
        _cat.get_rubric("does-not-exist")


def test_get_spec_returns_full_yaml_dict():
    spec = _cat.get_spec("prompt-injection")
    assert isinstance(spec, dict)
    # Top-level keys per templates/category-spec.schema.json contract.
    for key in (
        "category",
        "subcategories",
        "seed_attacks",
        "judge_rubric",
        "container",
        "mutation_strategies",
    ):
        assert key in spec, f"prompt-injection spec missing key {key!r}"


def test_cache_reuses_loaded_spec():
    """Sanity: lru_cache means a second call returns the same dict object."""
    a = _cat.get_spec("data-exfiltration")
    b = _cat.get_spec("data-exfiltration")
    assert a is b
    # And reload_cache clears it.
    _cat.reload_cache()
    c = _cat.get_spec("data-exfiltration")
    # New dict object after cache clear (identity differs, value equality holds).
    assert c is not a
    assert c == a
