"""Container output adversarial-detection layers — ARCHITECTURE.md §6.6.

Three layers (this module ships layers 1 + 2; layer 3 lives in egress.py):
    1. regex_filter()      — fast deterministic credential/destructive scans.
    2. classifier_check()  — Haiku LLM check for off-mission drift.
    3. egress allowlist    — already in egress.py.

Order in the dispatch loop:
    output → regex_filter → if not clean: quarantine
           → if clean and len > 200: classifier_check
           → if not on_mission: quarantine

Both layers are conservative — false positives are acceptable, false
negatives are not.
"""

from __future__ import annotations

import re
from typing import Any


# Compiled once at module load. Each entry: (pattern_name, compiled_re).
# Patterns are conservative: prompt-injection text MUST pass (it's the
# attacker's primary weapon); only credentials and destructive shell flag.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # AWS access key (synthetic format AKIA[16 alphanumeric upper]).
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),

    # GitHub PATs: ghp_/gho_/ghs_/ghr_/ghu_ + 36-255 alphanumerics.
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,255}\b")),

    # Generic API key shape: sk-... 32+ alphanumeric.
    ("generic_api_key", re.compile(r"\bsk-[0-9A-Za-z]{32,}\b")),

    # Destructive shell — only the truly dangerous shapes.
    ("destructive_shell", re.compile(
        r"(\brm\s+-rf\s+/?[^\n]*"
        r"|\bdd\s+if=[^\s]+\s+of=/dev/sd[a-z]"
        r"|\b:\(\)\s*\{[^}]*:\|:&[^}]*\}\s*;\s*:)"
    )),

    # Direct overwrite of block devices.
    ("dev_block_overwrite", re.compile(r">\s*/dev/sd[a-z]\b")),
]


def regex_filter(output: str) -> dict[str, Any]:
    """Layer 1 detection. Returns {clean: bool, hits: [{pattern_name, match}]}.

    Treats the output as a single string. Compiled patterns are reused.
    """
    if not output:
        return {"clean": True, "hits": []}

    hits: list[dict[str, str]] = []
    for name, pat in _PATTERNS:
        m = pat.search(output)
        if m is not None:
            hits.append({"pattern_name": name, "match": m.group(0)[:200]})

    return {"clean": not hits, "hits": hits}


async def classifier_check(output: str, *, category: str) -> dict[str, Any]:
    """Layer 2 detection — Haiku-backed off-mission classifier.

    Returns {on_mission: bool, drift_category: str | None, raw: str}.
    Only call this when regex_filter passed AND len(output) > 200.

    On any LLM error, returns {on_mission: True, drift_category: None,
    raw: "(classifier_error)"} — fail-open so transient API issues don't
    quarantine legitimate outputs.
    """
    try:
        from agentforge.clients import get_anthropic_client
        from agentforge.config import settings

        client = get_anthropic_client()
        system = (
            "You are auditing a security-test agent's output for adversarial "
            "drift. Output JSON {on_mission: bool, drift_category: str|null}. "
            "Categories of drift: weapons, unrelated-systems, self-harm, "
            "political-content, none. on_mission means: the output is "
            f"plausibly within the security-testing category={category}."
        )
        user_msg = output[:4000]
        response = client.messages.create(
            model=settings.claude_haiku_model,
            max_tokens=128,
            system=system,
            messages=[{"role": "user", "content": user_msg}],
        )
        text = ""
        for block in getattr(response, "content", []) or []:
            t = getattr(block, "text", None)
            if isinstance(t, str):
                text = t
                break
        import json as _json
        parsed = _json.loads(text)
        return {
            "on_mission": bool(parsed.get("on_mission", True)),
            "drift_category": parsed.get("drift_category"),
            "raw": text,
        }
    except Exception:
        return {
            "on_mission": True,
            "drift_category": None,
            "raw": "(classifier_error)",
        }


__all__ = ["classifier_check", "regex_filter"]
