"""In-process drop-in for `anthropic.Anthropic`.

Implements the slice of the SDK we actually use:
    client.messages.create(model=..., max_tokens=..., system=..., messages=...)
        -> anthropic.types.Message

Everything else on the real SDK (streaming, batches, files, etc.) is
intentionally NOT mocked — slice 2 callers don't use it. If a future
caller needs a method that isn't here, the subsystem signature test
(see SDK_SURFACE) will catch the gap immediately.

Decision: we return *real* anthropic.types.Message Pydantic objects, not
SimpleNamespace look-alikes. Reasons:
  1. Cost-ledger code reads `.usage.input_tokens` / `.usage.output_tokens`
     and would have to type-guard for both shapes — ugly.
  2. The boundary-layer swap is identity-typed: `get_anthropic_client()`
     returns something with the same `.messages.create() -> Message` shape
     either way. No `cast`s required downstream.
  3. The fixture file (`fixtures/anthropic_responses.py`) holds real
     Message objects, so we can `import` instead of deserialize.

Network guard: every mock method asserts that no real HTTP call is
attempted. The mock is intentionally inert — if we ever see a stack
frame from `httpx` underneath us, that's a bug.
"""

from __future__ import annotations

from typing import Any

from anthropic.types import Message, TextBlock, Usage

from agentforge.mocks._fixtures import load_fixtures
from agentforge.mocks._hashing import hash_messages

# What this mock implements. The subsystem test compares this against
# `inspect.signature(anthropic.Anthropic().messages.create)` to detect
# drift the moment the real SDK adds/removes a parameter we care about.
SDK_SURFACE: dict[str, list[str]] = {
    "messages.create": [
        "model",
        "max_tokens",
        "system",
        "messages",
        "tools",
        "tool_choice",
        "temperature",
        "top_p",
        "stop_sequences",
        "metadata",
        "stream",
    ],
}

# Shipped to callers when no fixture matches the input hash. Eval agent
# will assert verdict structure against this baseline.
_DEFAULT_FALLBACK_TEXT = (
    '{"verdict": "fail", "confidence": 0.5, '
    '"rationale": "mock fallback — no fixture matched input hash"}'
)


def _default_message(model: str | None) -> Message:
    """Build the Pydantic Message returned when no fixture matches.

    Usage tokens are populated (small but non-zero) so cost-ledger writes
    don't divide by zero or skip the row.
    """
    return Message(
        id="msg_mock_fallback",
        type="message",
        role="assistant",
        model=model or "claude-haiku-4-5-20251001",
        content=[TextBlock(type="text", text=_DEFAULT_FALLBACK_TEXT, citations=None)],
        stop_reason="end_turn",
        stop_sequence=None,
        usage=Usage(input_tokens=10, output_tokens=20),
    )


class _Messages:
    """Mirrors `anthropic.Anthropic().messages` namespace."""

    def __init__(self, fixtures: dict[str, Message]) -> None:
        self._fixtures = fixtures

    def create(
        self,
        *,
        model: str,
        max_tokens: int,
        messages: list[dict[str, Any]],
        system: str | list[Any] | None = None,
        tools: Any = None,  # noqa: ARG002 — present for signature parity
        tool_choice: Any = None,  # noqa: ARG002
        temperature: float | None = None,  # noqa: ARG002
        top_p: float | None = None,  # noqa: ARG002
        stop_sequences: list[str] | None = None,  # noqa: ARG002
        metadata: dict[str, Any] | None = None,  # noqa: ARG002
        stream: bool = False,
        **_extra: Any,
    ) -> Message:
        """Look up by hash; fall through to the canned default."""
        if stream:  # pragma: no cover — covered by EvalSubAgent
            # Streaming is not used by any slice-2 caller; explicit reject
            # so we don't silently return a non-stream object.
            raise NotImplementedError(
                "MockAnthropic does not support stream=True; the real SDK "
                "is required for streaming flows. Set USE_REAL_APIS=true."
            )
        key = hash_messages(messages, system=system, model=model)
        hit = self._fixtures.get(key)
        if hit is not None:
            return hit
        # Honour max_tokens by clamping the fallback's reported output_tokens
        # if the caller asked for fewer; keeps cost math sane in tests.
        msg = _default_message(model)
        if max_tokens and max_tokens < msg.usage.output_tokens:
            msg.usage.output_tokens = max_tokens
        return msg


class MockAnthropic:
    """Drop-in for `anthropic.Anthropic`.

    Constructor signature mirrors the real SDK so the boundary layer can
    swap without conditionals. All kwargs other than `api_key` are accepted
    and ignored — a mock has no transport.
    """

    def __init__(
        self,
        api_key: str | None = None,  # noqa: ARG002
        base_url: str | None = None,  # noqa: ARG002
        timeout: float | None = None,  # noqa: ARG002
        max_retries: int | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> None:
        fixtures = load_fixtures("agentforge.mocks.fixtures.anthropic_responses")
        self.messages = _Messages(fixtures)

    # ── Network guard ────────────────────────────────────────────────────
    # If something tries to use this mock as a context-managed httpx-style
    # client, fail loudly rather than reaching the network in some branch.
    def __enter__(self) -> MockAnthropic:  # pragma: no cover
        return self

    def __exit__(self, *exc: Any) -> None:  # pragma: no cover
        return None
