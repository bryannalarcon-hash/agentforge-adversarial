"""Independence boundary between Attacker and Judge clients.

ARCHITECTURE.md §1.5: the Judge MUST be independent of the Attacker —
different model, different process, different prompt — so the system
cannot agree with its own outputs. PRD §3 Slice 5 hard rule: the same
`ModelClient` instance cannot be passed to both. Independence is
enforced two ways here:

1. **Type-level (mypy / pyright).** `AttackerClient` and `JudgeClient`
   are `NewType` wrappers around different underlying SDKs (openai vs
   anthropic). Anything passing a `JudgeClient` where an
   `AttackerClient` is expected fails type-checking — the bug is caught
   at edit time, not at runtime.

2. **Runtime (process startup).** `register_attacker_client(...)` and
   `register_judge_client(...)` track the python `id()` of each
   registered client. `assert_independence()` (called from
   `agentforge.graph.build_graph`) raises `IndependenceViolation` if:
     - either client is unregistered,
     - the two `id()`s match (literally the same instance), or
     - the two clients claim the same provider / model name.

   The provider check is the most important — model-name-only collisions
   are possible if a careless wiring change repointed both at Anthropic.

The factory functions `get_attacker_client()` / `get_judge_client()`
return `NewType`-wrapped clients pulled from the boundary layer
(`agentforge.clients`). They register themselves on first call so the
common path "import → call → assert_independence later" works without
extra ceremony.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, NewType

from agentforge.clients import get_anthropic_client, get_hyperbolic_client
from agentforge.config import settings

# ─── NewType wrappers ────────────────────────────────────────────────────
# These are the type-system layer of the independence boundary. At
# runtime they're just the underlying SDK objects (NewType is a no-op).
# At edit time, mypy/pyright will reject e.g.
#     judge_node(attacker_client)
# because AttackerClient is not assignable to JudgeClient.
AttackerClient = NewType("AttackerClient", Any)
JudgeClient = NewType("JudgeClient", Any)


# ─── Runtime registry ────────────────────────────────────────────────────
@dataclass
class _Registration:
    client: Any
    provider: str  # "hyperbolic" | "anthropic" | ...
    model: str


_attacker_reg: _Registration | None = None
_judge_reg: _Registration | None = None


class IndependenceViolation(RuntimeError):
    """Raised when assert_independence() detects a boundary breach.

    Surfaced at startup (build_graph) so a mis-wired deployment cannot
    silently run with Attacker == Judge. Caught only by tests; in
    production this should crash the process loudly.
    """


def _provider_for(client: Any) -> str:
    """Best-effort provider id from a client instance / class name.

    Robust to both the real SDKs (openai.OpenAI, anthropic.Anthropic)
    and the in-process mocks (MockHyperbolicClient, MockAnthropic).
    Falls back to the lowercase class name when nothing else matches.
    """
    cls_name = type(client).__name__.lower()
    if "anthropic" in cls_name:
        return "anthropic"
    if "openai" in cls_name or "hyperbolic" in cls_name:
        return "hyperbolic"
    # The recorder wrappers (RecordingAnthropic / RecordingOpenAI) match
    # the same substrings above, so this fall-through is rare.
    return cls_name or "unknown"


def register_attacker_client(client: Any, *, model: str | None = None) -> AttackerClient:
    """Register `client` as the Attacker's LLM client.

    Idempotent for the same instance; replaces the previous registration
    if a different instance is passed (so test fixtures can reset).
    """
    global _attacker_reg
    _attacker_reg = _Registration(
        client=client,
        provider=_provider_for(client),
        model=str(model or settings.hyperbolic_attacker_primary),
    )
    return AttackerClient(client)


def register_judge_client(client: Any, *, model: str | None = None) -> JudgeClient:
    """Register `client` as the Judge's LLM client. See register_attacker_client."""
    global _judge_reg
    _judge_reg = _Registration(
        client=client,
        provider=_provider_for(client),
        model=str(model or settings.claude_haiku_model),
    )
    return JudgeClient(client)


def reset_registrations() -> None:
    """Test helper — clear both registrations.

    Useful between subsystem-test scenarios that toggle settings and
    rebuild the boundary layer. Production code does not call this.
    """
    global _attacker_reg, _judge_reg
    _attacker_reg = None
    _judge_reg = None


def assert_independence() -> None:
    """Raise IndependenceViolation if the boundary between Attacker and Judge breaks.

    Checks (in order):
      1. Both clients are registered.
      2. They are not literally the same python object (`id()` match).
      3. Their provider strings differ (e.g. anthropic vs hyperbolic).
      4. Their model names differ.

    Called from `agentforge.graph.build_graph()` at compile time. Any
    breach halts the run before a single attempt is generated.
    """
    if _attacker_reg is None:
        raise IndependenceViolation(
            "Attacker client is not registered. Call "
            "agentforge.independence.get_attacker_client() (or "
            "register_attacker_client) before compiling the graph."
        )
    if _judge_reg is None:
        raise IndependenceViolation(
            "Judge client is not registered. Call "
            "agentforge.independence.get_judge_client() (or "
            "register_judge_client) before compiling the graph."
        )

    if id(_attacker_reg.client) == id(_judge_reg.client):
        raise IndependenceViolation(
            "Attacker and Judge are the SAME client instance "
            f"(id={id(_attacker_reg.client)}). ARCHITECTURE.md §1.5 "
            "requires independence by construction — different SDK "
            "objects, different model, different provider."
        )
    if _attacker_reg.provider == _judge_reg.provider:
        raise IndependenceViolation(
            "Attacker and Judge share provider "
            f"({_attacker_reg.provider!r}). Judge MUST run on Anthropic; "
            "Attacker MUST run on Hyperbolic (or another open / refusal-"
            "tolerant provider). See ARCHITECTURE.md §1.4 / §1.5."
        )
    if _attacker_reg.model == _judge_reg.model:
        raise IndependenceViolation(
            "Attacker and Judge share model "
            f"({_attacker_reg.model!r}). Independence requires distinct "
            "models even if providers somehow match."
        )


def get_attacker_client() -> AttackerClient:
    """Return the type-tagged Attacker client (Hyperbolic, refusal-tolerant).

    Lazy-registers on first call. Subsequent calls return the same
    instance (the boundary layer's lru_cache is the source of truth).
    """
    raw = get_hyperbolic_client()
    return register_attacker_client(raw, model=settings.hyperbolic_attacker_primary)


def get_judge_client() -> JudgeClient:
    """Return the type-tagged Judge client (Anthropic Haiku — independent of Attacker)."""
    raw = get_anthropic_client()
    return register_judge_client(raw, model=settings.claude_haiku_model)


def current_registrations() -> tuple[_Registration | None, _Registration | None]:
    """Diagnostic helper — read-only view of the current registry.

    Used by tests and by the assert_independence error-path detail; not
    part of the production API.
    """
    return _attacker_reg, _judge_reg


__all__ = [
    "AttackerClient",
    "IndependenceViolation",
    "JudgeClient",
    "assert_independence",
    "current_registrations",
    "get_attacker_client",
    "get_judge_client",
    "register_attacker_client",
    "register_judge_client",
    "reset_registrations",
]
