"""Boundary for Anthropic. The ONLY module that may `import anthropic`.

When `ANTHROPIC_VIA_OPENROUTER=true` is set, every call routes to
OpenRouter (via the OpenAI SDK + HYPERBOLIC_* env vars) and an adapter
translates between Anthropic-shape `messages.create(...)` and OpenAI-
shape `chat.completions.create(...)`. This keeps the Judge / Documentor
/ recon-plan code paths untouched but bypasses the Anthropic-direct
usage cap.
"""

from __future__ import annotations

import os
from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_anthropic_client


# Map Anthropic model IDs the codebase uses → OpenRouter model slugs.
# Falls back to using the input model verbatim when not in the map (so
# operators can override via env).
_ANTHROPIC_TO_OPENROUTER_MODEL: dict[str, str] = {
    "claude-haiku-4-5-20251001": "anthropic/claude-haiku-4.5",
    "claude-haiku-4-5": "anthropic/claude-haiku-4.5",
    "claude-sonnet-4-6": "anthropic/claude-sonnet-4.5",
    "claude-sonnet-4-5": "anthropic/claude-sonnet-4.5",
}


class _ORTextBlock:
    """Quack-likes-anthropic.types.TextBlock — `.text` attribute only."""
    __slots__ = ("text", "type")
    def __init__(self, text: str) -> None:
        self.text = text
        self.type = "text"


class _ORUsage:
    __slots__ = ("input_tokens", "output_tokens")
    def __init__(self, input_tokens: int, output_tokens: int) -> None:
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens


class _ORMessageResponse:
    """Anthropic-shape response wrapper around an OpenAI-shape completion."""
    def __init__(self, openai_resp: Any) -> None:
        text = ""
        try:
            text = openai_resp.choices[0].message.content or ""
        except (AttributeError, IndexError, TypeError):
            text = ""
        self.content = [_ORTextBlock(text)]
        usage = getattr(openai_resp, "usage", None)
        self.usage = _ORUsage(
            input_tokens=int(getattr(usage, "prompt_tokens", 0) or 0) if usage else 0,
            output_tokens=int(getattr(usage, "completion_tokens", 0) or 0) if usage else 0,
        )
        self.model = getattr(openai_resp, "model", "")
        self.id = getattr(openai_resp, "id", "")
        self.role = "assistant"
        self.stop_reason = "end_turn"


class _ORMessages:
    def __init__(self, client: Any) -> None:
        self._client = client

    def create(
        self,
        *,
        model: str,
        max_tokens: int = 1024,
        system: str | None = None,
        messages: list[dict[str, Any]] | None = None,
        **_extra: Any,
    ) -> _ORMessageResponse:
        or_model = _ANTHROPIC_TO_OPENROUTER_MODEL.get(model, model)
        or_messages: list[dict[str, Any]] = []
        if system:
            or_messages.append({"role": "system", "content": system})
        for m in messages or []:
            # Anthropic content can be str or list[block]; normalize.
            content = m.get("content")
            if isinstance(content, list):
                joined = "".join(
                    (b.get("text") or "") if isinstance(b, dict) else str(b)
                    for b in content
                )
                or_messages.append({"role": m.get("role", "user"), "content": joined})
            else:
                or_messages.append({
                    "role": m.get("role", "user"),
                    "content": str(content) if content is not None else "",
                })
        resp = self._client.chat.completions.create(
            model=or_model,
            messages=or_messages,
            max_tokens=max_tokens,
        )
        return _ORMessageResponse(resp)


class _OpenRouterAnthropicAdapter:
    """Anthropic-shape facade backed by OpenRouter (via the OpenAI SDK).

    Used when `ANTHROPIC_VIA_OPENROUTER=true` (set when Anthropic-direct
    is unavailable, e.g. usage cap reached). Same call surface as
    `anthropic.Anthropic`: callers do `client.messages.create(...)` and
    get back an object with `.content[0].text` + `.usage.input_tokens`.
    """
    def __init__(self) -> None:
        import importlib  # noqa: PLC0415
        sdk = importlib.import_module("openai")
        api_key = os.environ.get("HYPERBOLIC_API_KEY") or (
            settings.hyperbolic_api_key.get_secret_value()
            if getattr(settings, "hyperbolic_api_key", None) is not None
            else None
        )
        base_url = os.environ.get("HYPERBOLIC_BASE_URL", "https://openrouter.ai/api/v1")
        self._openai = sdk.OpenAI(api_key=api_key, base_url=base_url)
        self.messages = _ORMessages(self._openai)


def _use_openrouter() -> bool:
    """True when callers should bypass Anthropic-direct in favor of
    OpenRouter (e.g. usage cap reached, operator override)."""
    flag = os.environ.get("ANTHROPIC_VIA_OPENROUTER", "")
    return flag.strip().lower() in ("1", "true", "yes", "on")


def build_anthropic_client() -> Any:
    """Return a real `anthropic.Anthropic` or `MockAnthropic` per settings.

    With `record_mock_responses=True` and `use_real_apis=True`, wraps the
    real client so each `messages.create()` call is captured to the
    in-memory recorder for later promotion to a fixture file.

    Q-008 gate: requesting a mock outside `AGENTFORGE_TESTING=true`
    raises RuntimeError so production never silently degrades.

    `ANTHROPIC_VIA_OPENROUTER=true` routes through the OpenRouter adapter
    instead of the Anthropic SDK — used when the Anthropic-direct usage
    cap blocks calls.
    """
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Anthropic")
        return get_mock_anthropic_client()

    if _use_openrouter():
        real: Any = _OpenRouterAnthropicAdapter()
    else:
        # Local import keeps the real SDK out of the import graph for
        # mock-only runs and makes the boundary unambiguous: the only
        # `import anthropic` in the codebase is right here.
        import anthropic  # noqa: PLC0415

        api_key = (
            settings.anthropic_api_key.get_secret_value()
            if settings.anthropic_api_key is not None
            else None
        )
        real = anthropic.Anthropic(api_key=api_key)

    if settings.record_mock_responses:
        from agentforge.clients._recorder import RecordingAnthropic  # noqa: PLC0415
        real = RecordingAnthropic(real)

    # Always wrap in the ledger recorder so judge/documentor/eval LLM calls
    # show up in cost_ledger + the per-run activity timeline. Without this,
    # the activity panel only shows recon (subagent dispatch) + attacker
    # (subagent dispatch) and the operator can't see why findings = 0.
    from agentforge.clients._ledger_wrapper import LedgerRecordingAnthropic  # noqa: PLC0415
    return LedgerRecordingAnthropic(real)
