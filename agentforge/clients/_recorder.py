"""Recording-mode wrappers for the boundary layer.

When `settings.use_real_apis=True` AND `settings.record_mock_responses=True`,
each per-provider client module wraps the real SDK call in one of these
recorders. The recorder:

  1. Computes a fixture key from the call's input (same hash function the
     mocks use at lookup time).
  2. Calls the real SDK.
  3. Stores `(key, response)` in the in-memory recorder under
     `agentforge.mocks._fixtures._RECORDED[<service>]`.
  4. Returns the real response unchanged.

Slice 2 ships the wrappers; the .py-fixture file emitter is a slice 7
deliverable (see `agentforge.mocks._fixtures.dump_recorded_to_file`).
"""

from __future__ import annotations

from typing import Any

from agentforge.mocks._fixtures import record_response
from agentforge.mocks._hashing import hash_messages, hash_prompt


class RecordingMessages:
    """Wraps `client.messages` (Anthropic shape) to record on every create()."""

    def __init__(self, real_messages: Any, service: str) -> None:
        self._real = real_messages
        self._service = service

    def create(self, **kwargs: Any) -> Any:
        key = hash_messages(
            messages=kwargs.get("messages") or [],
            system=kwargs.get("system"),
            model=kwargs.get("model"),
        )
        resp = self._real.create(**kwargs)
        record_response(self._service, key, resp)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingCompletions:
    """Wraps `client.chat.completions` (OpenAI/Hyperbolic shape)."""

    def __init__(self, real_completions: Any, service: str) -> None:
        self._real = real_completions
        self._service = service

    def create(self, **kwargs: Any) -> Any:
        key = hash_messages(
            messages=kwargs.get("messages") or [],
            system=None,
            model=kwargs.get("model"),
        )
        resp = self._real.create(**kwargs)
        record_response(self._service, key, resp)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingChat:
    """Wraps `client.chat` namespace so `.completions` is the recorded shim."""

    def __init__(self, real_chat: Any, service: str) -> None:
        self._real = real_chat
        self.completions = RecordingCompletions(real_chat.completions, service)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingAnthropic:
    """Forwarder around real `anthropic.Anthropic` with recording on .messages."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client
        self.messages = RecordingMessages(real_client.messages, "anthropic")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingOpenAI:
    """Forwarder around real `openai.OpenAI` with recording on .chat.completions."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client
        self.chat = RecordingChat(real_client.chat, "hyperbolic")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingVoyage:
    """Forwarder around real `voyageai.Client` with recording on .embed."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client

    def embed(self, texts: list[str], **kwargs: Any) -> Any:
        key = hash_prompt("voyage.embed", texts=texts, **kwargs)
        resp = self._real.embed(texts, **kwargs)
        record_response("voyage", key, resp)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class RecordingCohere:
    """Forwarder around real `cohere.Client` with recording on .rerank."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client

    def rerank(self, **kwargs: Any) -> Any:
        key = hash_prompt(
            "cohere.rerank",
            query=kwargs.get("query"),
            documents=list(kwargs.get("documents") or []),
            model=kwargs.get("model"),
            top_n=kwargs.get("top_n"),
        )
        resp = self._real.rerank(**kwargs)
        record_response("cohere", key, resp)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)
