"""Cost-ledger recording wrappers for the boundary-layer clients.

Wraps Anthropic / Hyperbolic-OpenAI / Voyage clients so every
`messages.create` / `chat.completions.create` / `embed` call writes
one row to `cost_ledger` after the call returns.

Usage:
    with bind_ledger_context(run_id="RUN-...", agent_type="recon", operation="llm.call"):
        client.messages.create(...)

The wrappers tolerate:
  * Missing usage object       → 0 tokens, 0 cost (warning log).
  * Missing rate-card entry    → 0 cost (warning log).
  * Ledger DB write failures   → swallowed + warning log; never raises
    (don't take down an agent because the cost DB is locked).

Ledger row attribution:
  * `run_id` (numeric FK on cost_ledger.run_id) is resolved by looking
    up the string `RUN-...` id via `RunsRepository.get(...)`. If that
    row does not exist we still write the ledger row with `run_id=None`
    so the cost is captured (the foreign key permits NULL).
  * `agent_type` and `operation` come from the bound context.

The wrappers PRESERVE the underlying client's identity for `__getattr__`-
style passthrough — `wrapper.some_attr` reaches the real client. The
`messages` / `chat.completions` / `embed` attributes are intercepted.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
from dataclasses import dataclass
from typing import Any, Optional

from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.db.cost_ledger import LedgerRepository
from agentforge.db.runs import RunsRepository

log = logging.getLogger(__name__)


# ─── Bound context (set/reset by callers around LLM calls) ─────────────────
@dataclass(frozen=True)
class _LedgerContext:
    """Per-call attribution metadata for a ledger row.

    Must be bound by the caller (an agent node) BEFORE invoking the LLM.
    Unbound calls still execute and return successfully — they just write
    a ledger row with `agent_type='unattributed'` so the cost is never
    silently dropped.
    """

    run_id: Optional[str] = None
    agent_type: str = "unattributed"
    operation: str = "llm.call"


_current_run_context: contextvars.ContextVar[_LedgerContext] = contextvars.ContextVar(
    "_current_run_context", default=_LedgerContext()
)


_UNSET = object()


@contextlib.contextmanager
def bind_ledger_context(
    run_id: Any = _UNSET,
    agent_type: Any = _UNSET,
    operation: Any = _UNSET,
):
    """Bind the current cost-ledger attribution metadata for `run_id`.

    Pattern:
        with bind_ledger_context(state['run_id'], 'recon', 'recon.llm'):
            client.messages.create(...)

    Reentrant: nested binds restore the previous context on exit.
    Fields left at the default sentinel inherit from the parent context,
    so an inner `bind_ledger_context(agent_type='judge')` within an outer
    `bind_ledger_context(run_id=...)` retains the outer run_id.
    """
    parent = _current_run_context.get()
    new = _LedgerContext(
        run_id=parent.run_id if run_id is _UNSET else run_id,
        agent_type=parent.agent_type if agent_type is _UNSET else agent_type,
        operation=parent.operation if operation is _UNSET else operation,
    )
    token = _current_run_context.set(new)
    try:
        yield
    finally:
        _current_run_context.reset(token)


# ─── Cost computation ─────────────────────────────────────────────────────
def _compute_cost_usd(model: Any, tokens_in: int, tokens_out: int) -> float:
    """Look up the rate card for `model` and compute USD cost.

    Returns 0.0 on missing rate card (with a warning log) so the ledger
    row is still written for token-count auditability.
    """
    if not model:
        return 0.0
    rate_cards = settings.model_rate_cards or {}
    card = rate_cards.get(str(model))
    if not card:
        log.warning(
            "cost-ledger: no rate card for model=%r; writing 0 cost", model
        )
        return 0.0
    in_rate = float(card.get("input_per_mtok_usd", 0.0))
    out_rate = float(card.get("output_per_mtok_usd", 0.0))
    return (tokens_in / 1_000_000.0) * in_rate + (tokens_out / 1_000_000.0) * out_rate


def _resolve_run_pk(run_id_str: Optional[str]) -> Optional[int]:
    """Resolve the string `RUN-...` id to the numeric `runs.id` PK.

    Returns None if the run row is missing — the cost_ledger.run_id FK
    is nullable, so the row still writes for audit.
    """
    if not run_id_str:
        return None
    try:
        repo = RunsRepository()
        try:
            row = repo.get(run_id_str)
        finally:
            repo.close()
    except Exception as exc:
        log.warning("cost-ledger: run lookup failed for %r: %s", run_id_str, exc)
        return None
    return row.id if row else None


def _write_ledger_row(
    *,
    model: Any,
    tokens_in: int,
    tokens_out: int,
    operation_override: Optional[str] = None,
) -> None:
    """Append one row to `cost_ledger`. Failures are swallowed + logged."""
    ctx = _current_run_context.get()
    cost_usd = _compute_cost_usd(model, tokens_in, tokens_out)
    op = operation_override or ctx.operation
    try:
        run_pk = _resolve_run_pk(ctx.run_id)
        repo = LedgerRepository()
        try:
            repo.append(
                agent_type=ctx.agent_type,
                operation=op,
                cost_usd=float(cost_usd),
                tokens_in=int(tokens_in),
                tokens_out=int(tokens_out),
                run_id=run_pk,
            )
        finally:
            repo.close()
    except Exception as exc:
        # Defensive — never take down an agent because the ledger DB is
        # locked / migrated mid-write / etc.
        log.warning(
            "cost-ledger: append failed (model=%r agent=%r op=%r): %s",
            model, ctx.agent_type, op, exc,
        )


# ─── Anthropic wrappers ────────────────────────────────────────────────────
class _LedgerRecordingMessages:
    """Wraps `client.messages` (Anthropic shape) to ledger every create()."""

    def __init__(self, real_messages: Any) -> None:
        self._real = real_messages

    def create(self, **kwargs: Any) -> Any:
        resp = self._real.create(**kwargs)
        try:
            usage = getattr(resp, "usage", None)
            tokens_in = int(getattr(usage, "input_tokens", 0) or 0)
            tokens_out = int(getattr(usage, "output_tokens", 0) or 0)
            _write_ledger_row(
                model=kwargs.get("model"),
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        except Exception as exc:  # pragma: no cover — defense in depth
            log.warning("cost-ledger anthropic: usage parse failed: %s", exc)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class LedgerRecordingAnthropic:
    """Forwarder around an Anthropic-shaped client with ledger on .messages."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client
        self.messages = _LedgerRecordingMessages(real_client.messages)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


# ─── Hyperbolic / OpenAI wrappers ──────────────────────────────────────────
class _LedgerRecordingCompletions:
    """Wraps `client.chat.completions` (OpenAI shape) to ledger every create()."""

    def __init__(self, real_completions: Any) -> None:
        self._real = real_completions

    def create(self, **kwargs: Any) -> Any:
        resp = self._real.create(**kwargs)
        try:
            usage = getattr(resp, "usage", None)
            tokens_in = int(getattr(usage, "prompt_tokens", 0) or 0)
            tokens_out = int(getattr(usage, "completion_tokens", 0) or 0)
            _write_ledger_row(
                model=kwargs.get("model"),
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        except Exception as exc:  # pragma: no cover — defense in depth
            log.warning("cost-ledger openai: usage parse failed: %s", exc)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class _LedgerRecordingChat:
    """Wraps `client.chat` so `.completions` is the ledger-recording shim."""

    def __init__(self, real_chat: Any) -> None:
        self._real = real_chat
        self.completions = _LedgerRecordingCompletions(real_chat.completions)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


class LedgerRecordingHyperbolic:
    """Forwarder around an OpenAI-shaped client with ledger on .chat.completions."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client
        self.chat = _LedgerRecordingChat(real_client.chat)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


# ─── Voyage wrappers ────────────────────────────────────────────────────────
class LedgerRecordingVoyage:
    """Forwarder around a Voyage-shaped client with ledger on .embed()."""

    def __init__(self, real_client: Any) -> None:
        self._real = real_client

    def embed(self, texts: Any, **kwargs: Any) -> Any:
        resp = self._real.embed(texts, **kwargs)
        try:
            usage = getattr(resp, "usage", None) or getattr(resp, "total_tokens", None)
            # Voyage's `EmbeddingsObject.total_tokens` is a top-level int.
            tokens = 0
            if isinstance(usage, int):
                tokens = usage
            elif usage is not None:
                tokens = int(getattr(usage, "total_tokens", 0) or 0)
            else:
                tokens = int(getattr(resp, "total_tokens", 0) or 0)
            _write_ledger_row(
                model=kwargs.get("model"),
                tokens_in=tokens,
                tokens_out=0,
            )
        except Exception as exc:  # pragma: no cover — defense in depth
            log.warning("cost-ledger voyage: usage parse failed: %s", exc)
        return resp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


__all__ = [
    "LedgerRecordingAnthropic",
    "LedgerRecordingHyperbolic",
    "LedgerRecordingVoyage",
    "bind_ledger_context",
]
