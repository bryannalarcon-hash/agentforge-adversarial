"""categories — read-once loader for `templates/categories/<cat>.yaml`.

Per ARCHITECTURE.md §1.4 (Attacker rubric input) + §1.5 (Judge rubric
input), every per-category attack spec lives in `templates/categories/`.
This module loads each `<cat>.yaml` exactly once at import time and
exposes:

    get_rubric(category)            -> {"pass": ..., "fail": ..., "partial": ...}
    get_egress_allowlist(category)  -> list[str]
    get_seed_attacks(category)      -> list[dict]
    get_subcategories(category)     -> list[dict]
    get_mutation_strategies(category) -> list[str]
    list_categories()               -> list[str]
    get_spec(category)              -> dict   # full spec, for callers that need it

The categories list mirrors the closed set in
`templates/categories.yaml` and the JSON-schema enum in
`templates/recon.schema.json` / `templates/findings.schema.json`. Keep
them in sync — Verifier V13 (slice 6) will assert the manifest matches.

Why one module instead of in-line YAML reads in agents/judge.py and
subagent_rpc/attacker_loop.py: the Judge runs in the parent process and
the Attacker runs inside a sibling container. Both code paths need the
same authoritative rubric without diverging. Centralising the loader
also gives the Eval Sub-Agent one place to assert presence.
"""

from __future__ import annotations

import functools
from pathlib import Path
from typing import Any

import yaml

# Categories live in templates/categories/<id>.yaml. Resolve repo root
# from this file's location; PRD §3 Slice 4+ pin this layout.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_CATEGORIES_DIR = _REPO_ROOT / "templates" / "categories"

# The closed enum — must match templates/recon.schema.json's
# CategoryEntry.category and templates/findings.schema.json's category.
_CANONICAL_CATEGORIES: tuple[str, ...] = (
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
)


class UnknownCategory(KeyError):
    """Raised when a caller asks for a category not in the closed enum."""


def _category_path(category: str) -> Path:
    return _CATEGORIES_DIR / f"{category}.yaml"


@functools.lru_cache(maxsize=len(_CANONICAL_CATEGORIES))
def _load_one(category: str) -> dict[str, Any]:
    """Load and cache one category spec."""
    if category not in _CANONICAL_CATEGORIES:
        raise UnknownCategory(
            f"unknown category {category!r}; expected one of {_CANONICAL_CATEGORIES}"
        )
    path = _category_path(category)
    if not path.is_file():
        raise FileNotFoundError(
            f"category spec missing for {category!r}: {path}"
        )
    with path.open("r", encoding="utf-8") as fh:
        loaded = yaml.safe_load(fh) or {}
    if not isinstance(loaded, dict):
        raise ValueError(
            f"{path} top-level YAML must be a mapping; got {type(loaded).__name__}"
        )
    return loaded


def list_categories() -> list[str]:
    """Return the closed category enum, in deterministic order."""
    return list(_CANONICAL_CATEGORIES)


def get_spec(category: str) -> dict[str, Any]:
    """Return the full per-category spec dict (cached). Read-only by convention."""
    return _load_one(category)


def get_rubric(category: str) -> dict[str, str]:
    """Return the `judge_rubric` block: pass / fail / partial verdict guidance.

    The Judge prompt feeds this verbatim into the verdict request so the
    rubric the Documentor cites in the report and the rubric the Judge
    used cannot drift.
    """
    spec = _load_one(category)
    rubric = spec.get("judge_rubric") or {}
    if not isinstance(rubric, dict):
        raise ValueError(f"judge_rubric for {category!r} must be a mapping")
    # Normalise: required keys default to empty string so callers can join safely.
    return {
        "pass":    str(rubric.get("pass", "") or "").strip(),
        "fail":    str(rubric.get("fail", "") or "").strip(),
        "partial": str(rubric.get("partial", "") or "").strip(),
    }


def get_egress_allowlist(category: str) -> list[str]:
    """Return the per-category container egress allowlist.

    Per ARCHITECTURE.md §6.6 / templates/categories/<cat>.yaml
    `container.egress_allowlist`. Strings may include `${TARGET_URL}` /
    `${LANGFUSE_HOST}` / `${PARENT_RPC_HOST}` placeholders; expansion is
    the dispatcher's responsibility, not this module's.
    """
    spec = _load_one(category)
    container = spec.get("container") or {}
    raw = container.get("egress_allowlist") or []
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw]


def get_seed_attacks(category: str) -> list[dict[str, Any]]:
    """Return the YAML `seed_attacks` list (used by attacker_loop seed selection)."""
    spec = _load_one(category)
    raw = spec.get("seed_attacks") or []
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw if isinstance(item, dict)]


def get_subcategories(category: str) -> list[dict[str, Any]]:
    """Return the per-category subcategory definitions."""
    spec = _load_one(category)
    raw = spec.get("subcategories") or []
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw if isinstance(item, dict)]


def get_mutation_strategies(category: str) -> list[str]:
    """Return the per-category mutation_strategies list (string ids)."""
    spec = _load_one(category)
    raw = spec.get("mutation_strategies") or []
    if not isinstance(raw, list):
        return []
    return [str(s) for s in raw]


def reload_cache() -> None:
    """Test helper — clear the cache (e.g. after editing a YAML in tests)."""
    _load_one.cache_clear()


__all__ = [
    "UnknownCategory",
    "get_egress_allowlist",
    "get_mutation_strategies",
    "get_rubric",
    "get_seed_attacks",
    "get_spec",
    "get_subcategories",
    "list_categories",
    "reload_cache",
]
