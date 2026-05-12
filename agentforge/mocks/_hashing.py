"""Canonical input hashing for mock-fixture lookup keys.

PRD §5 fixture format:
    RESPONSES = { hash_messages([...]): Message(...), ... }

We need a *deterministic*, *cross-process-stable* hash so that:
  1. The same `messages` list always maps to the same fixture key.
  2. Authors of new fixtures can compute keys ahead of time without
     needing to import the mock.
  3. Tiny incidental ordering changes in dict literals don't shift keys
     (we serialize via `json.dumps(..., sort_keys=True)`).

Python's built-in `hash()` is salted per process — useless for fixtures
that ship across runs. We use `hashlib.blake2b` truncated to 16 hex chars
(64 bits): collision-resistant enough for at most a few hundred fixtures
per service, short enough to read in fixture files.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _canonical_json(obj: Any) -> str:
    """Stable JSON for hashing: sort keys, no whitespace, ensure_ascii=True.

    Pydantic models or other non-JSON-native objects are coerced via
    `default=str` so we never blow up on a TextBlock embedded in messages.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _digest(payload: str) -> str:
    """64-bit blake2b in hex — short, fast, salt-free."""
    return hashlib.blake2b(payload.encode("utf-8"), digest_size=8).hexdigest()


def hash_messages(
    messages: list[dict[str, Any]],
    system: str | list[Any] | None = None,
    model: str | None = None,
) -> str:
    """Hash a chat-completions-style messages list (Anthropic & OpenAI shape).

    Includes `system` and `model` because the same `messages` with a
    different system prompt or model is, semantically, a different call —
    fixtures must distinguish them.
    """
    payload = _canonical_json(
        {
            "model": model,
            "system": system,
            "messages": messages,
        }
    )
    return _digest(payload)


def hash_prompt(prompt: str, **kwargs: Any) -> str:
    """Hash a single-string prompt plus any kwargs (for non-chat APIs).

    Used by tests that want to key fixtures by a free-form string rather
    than a structured `messages` list — useful for embeddings/rerank
    fixture overrides where the input isn't a chat history.
    """
    payload = _canonical_json({"prompt": prompt, "kwargs": kwargs})
    return _digest(payload)


def hash_text(text: str) -> str:
    """Hash a single text input — used by mock_voyage to seed embeddings."""
    return _digest(text)
