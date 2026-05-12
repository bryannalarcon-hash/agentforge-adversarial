"""Client boundary layer.

Every other module in `agentforge/` imports its provider client from
HERE — never directly from `anthropic`, `openai`, `voyageai`, `cohere`,
or `langfuse`. This is the single chokepoint that decides:

  * `settings.use_real_apis = False` → return the mock from `agentforge.mocks`.
  * `settings.use_real_apis = True`  → instantiate the real SDK with the
    secret from `agentforge.config.settings`. If
    `settings.record_mock_responses = True`, wrap the real client in a
    recorder that captures responses keyed by input hash.

Public API:
    get_anthropic_client()  -> anthropic.Anthropic | MockAnthropic
    get_hyperbolic_client() -> openai.OpenAI       | MockHyperbolicClient
    get_voyage_client()     -> voyageai.Client     | MockVoyageClient
    get_cohere_client()     -> cohere.Client       | MockCohereClient
    get_langfuse_client()   -> langfuse.Langfuse   | MockLangfuse

Each accessor is `lru_cache`'d so a process gets one client per provider —
matches the real SDKs' typical singleton usage and keeps fixture state
consistent.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from agentforge.clients.anthropic_client import build_anthropic_client
from agentforge.clients.cohere_client import build_cohere_client
from agentforge.clients.hyperbolic_client import build_hyperbolic_client
from agentforge.clients.langfuse_client import build_langfuse_client
from agentforge.clients.voyage_client import build_voyage_client


@lru_cache(maxsize=1)
def get_anthropic_client() -> Any:
    return build_anthropic_client()


@lru_cache(maxsize=1)
def get_hyperbolic_client() -> Any:
    return build_hyperbolic_client()


@lru_cache(maxsize=1)
def get_voyage_client() -> Any:
    return build_voyage_client()


@lru_cache(maxsize=1)
def get_cohere_client() -> Any:
    return build_cohere_client()


@lru_cache(maxsize=1)
def get_langfuse_client() -> Any:
    return build_langfuse_client()


def reset_client_cache() -> None:
    """Test helper — clear all cached clients (e.g. after toggling settings)."""
    get_anthropic_client.cache_clear()
    get_hyperbolic_client.cache_clear()
    get_voyage_client.cache_clear()
    get_cohere_client.cache_clear()
    get_langfuse_client.cache_clear()


__all__ = [
    "get_anthropic_client",
    "get_cohere_client",
    "get_hyperbolic_client",
    "get_langfuse_client",
    "get_voyage_client",
    "reset_client_cache",
]
