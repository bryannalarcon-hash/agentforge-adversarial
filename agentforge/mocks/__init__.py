"""Mock provider SDKs.

Per PRD §5: every external service call (Anthropic, Hyperbolic, Voyage,
Cohere, Langfuse) goes through a mock by default. The boundary layer in
`agentforge.clients` decides mock-vs-real based on `settings.use_real_apis`.

Public API of this package — the five `get_mock_*_client()` constructors:
    from agentforge.mocks import (
        get_mock_anthropic_client,
        get_mock_hyperbolic_client,
        get_mock_voyage_client,
        get_mock_cohere_client,
        get_mock_langfuse_client,
    )

These are thin factories so the boundary layer never has to know about
fixture loading or mock-internal state.

NO module outside `agentforge.clients` should import from this package
directly — the rule is enforced by code review and (slice 2 acceptance)
the subsystem test that scans imports.
"""

from __future__ import annotations

from agentforge.mocks.mock_anthropic import MockAnthropic
from agentforge.mocks.mock_cohere import MockCohereClient
from agentforge.mocks.mock_hyperbolic import MockHyperbolicClient
from agentforge.mocks.mock_langfuse import MockLangfuse
from agentforge.mocks.mock_voyage import MockVoyageClient


def get_mock_anthropic_client() -> MockAnthropic:
    return MockAnthropic()


def get_mock_hyperbolic_client() -> MockHyperbolicClient:
    return MockHyperbolicClient()


def get_mock_voyage_client() -> MockVoyageClient:
    return MockVoyageClient()


def get_mock_cohere_client() -> MockCohereClient:
    return MockCohereClient()


def get_mock_langfuse_client() -> MockLangfuse:
    return MockLangfuse()


__all__ = [
    "MockAnthropic",
    "MockCohereClient",
    "MockHyperbolicClient",
    "MockLangfuse",
    "MockVoyageClient",
    "get_mock_anthropic_client",
    "get_mock_cohere_client",
    "get_mock_hyperbolic_client",
    "get_mock_langfuse_client",
    "get_mock_voyage_client",
]
