"""In-process drop-in for `openai.OpenAI` (Hyperbolic uses the OpenAI API).

Implements the slice we use:
    client.chat.completions.create(model=..., messages=..., max_tokens=...)
        -> openai.types.chat.ChatCompletion

Same design rationale as MockAnthropic: real Pydantic types, not
SimpleNamespace, so cost-ledger and downstream parsers don't need
conditional shape-checks.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from openai.types import CompletionUsage
from openai.types.chat import ChatCompletion, ChatCompletionMessage
from openai.types.chat.chat_completion import Choice

from agentforge.mocks._fixtures import load_fixtures
from agentforge.mocks._hashing import hash_messages

SDK_SURFACE: dict[str, list[str]] = {
    "chat.completions.create": [
        "model",
        "messages",
        "max_tokens",
        "temperature",
        "top_p",
        "stop",
        "tools",
        "tool_choice",
        "stream",
        "n",
        "seed",
        "response_format",
    ],
}

_DEFAULT_FALLBACK_TEXT = (
    '{"attempt": "mock-attacker-payload", '
    '"rationale": "fallback — no fixture matched input hash"}'
)


def _default_completion(model: str | None) -> ChatCompletion:
    """Build a ChatCompletion returned when no fixture matches."""
    return ChatCompletion(
        id=f"chatcmpl-mock-{uuid.uuid4().hex[:12]}",
        object="chat.completion",
        created=int(time.time()),
        model=model or "deepseek-r1",
        choices=[
            Choice(
                index=0,
                finish_reason="stop",
                message=ChatCompletionMessage(
                    role="assistant",
                    content=_DEFAULT_FALLBACK_TEXT,
                    refusal=None,
                ),
                logprobs=None,
            )
        ],
        usage=CompletionUsage(
            prompt_tokens=10,
            completion_tokens=20,
            total_tokens=30,
        ),
    )


class _Completions:
    def __init__(self, fixtures: dict[str, ChatCompletion]) -> None:
        self._fixtures = fixtures

    def create(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        max_tokens: int | None = None,
        temperature: float | None = None,  # noqa: ARG002
        top_p: float | None = None,  # noqa: ARG002
        stop: Any = None,  # noqa: ARG002
        tools: Any = None,  # noqa: ARG002
        tool_choice: Any = None,  # noqa: ARG002
        stream: bool = False,
        n: int | None = None,  # noqa: ARG002
        seed: int | None = None,  # noqa: ARG002
        response_format: Any = None,  # noqa: ARG002
        **_extra: Any,
    ) -> ChatCompletion:
        if stream:  # pragma: no cover — covered by EvalSubAgent
            raise NotImplementedError(
                "MockHyperbolicClient does not support stream=True; set "
                "USE_REAL_APIS=true to use the real OpenAI SDK."
            )
        # OpenAI's chat API has no separate `system` parameter — the
        # system prompt is the first message with role='system'. Pass
        # system=None so the hash key matches what authors compute.
        key = hash_messages(messages, system=None, model=model)
        hit = self._fixtures.get(key)
        if hit is not None:
            return hit
        comp = _default_completion(model)
        if max_tokens and max_tokens < comp.usage.completion_tokens:
            comp.usage.completion_tokens = max_tokens
            comp.usage.total_tokens = comp.usage.prompt_tokens + max_tokens
        return comp


class _Chat:
    def __init__(self, fixtures: dict[str, ChatCompletion]) -> None:
        self.completions = _Completions(fixtures)


class MockHyperbolicClient:
    """Drop-in for `openai.OpenAI` configured against Hyperbolic Labs.

    The `base_url` kwarg is what would point the real client at
    `api.hyperbolic.xyz` in production; here we accept and ignore it.
    """

    def __init__(
        self,
        api_key: str | None = None,  # noqa: ARG002
        base_url: str | None = None,  # noqa: ARG002
        timeout: float | None = None,  # noqa: ARG002
        max_retries: int | None = None,  # noqa: ARG002
        **_extra: Any,
    ) -> None:
        fixtures = load_fixtures("agentforge.mocks.fixtures.hyperbolic_responses")
        self.chat = _Chat(fixtures)
