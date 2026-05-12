"""Verifier (V1–V15) — slice-6 implementation.

Replaces the slice-1 stub. Three checkpoints, each runs a fixed subset of
the deterministic V-checks per `templates/verification-checks.yaml`:

    documentor_writes_vuln_report   → V1, V4, V6, V7, V10, V14, V15
    documentor_writes_run_report    → V2, V3, V5, V6, V9, V10
    end_of_run                       → V1–V15 sweep

Public API:
    check_finding(staged, *, ctx) → VerifierResult
    check_run_report(staged, *, ctx) → VerifierResult
    check_end_of_run(run_id, *, ctx) → VerifierResult
    VerifierContext                # carries db conn + paths + tolerance

The repository layer keeps its slice-1 import shape (`check_finding(dict)`)
working: `ctx` is keyword-only and falls back to a default context built
from `agentforge.config.settings`. Callers that need a custom DB
connection (most production paths) pass `ctx=` explicitly.
"""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path
from typing import Any

from agentforge.config import settings
from agentforge.verifier.checks import CHECK_REGISTRY, VerifierContext
from agentforge.verifier.types import CheckResult, VerifierResult

# Callers like FindingsRepository can stash their per-request context here
# so they can keep the slice-1 call signature `check_finding(staged)` —
# the driver falls through to the contextvar before opening a fresh
# default context. Used to thread the repository's own DB connection
# through to V3/V5/V7/V12 without changing every caller's signature.
_AMBIENT_CTX: ContextVar[VerifierContext | None] = ContextVar(
    "verifier_ambient_ctx", default=None,
)

# Per templates/verification-checks.yaml `checkpoints:`.
CHECKS_FOR_VULN_REPORT: tuple[str, ...] = ("V1", "V4", "V6", "V7", "V10", "V14", "V15")
CHECKS_FOR_RUN_REPORT: tuple[str, ...] = ("V2", "V3", "V5", "V6", "V9", "V10")
CHECKS_FOR_END_OF_RUN: tuple[str, ...] = tuple(f"V{i}" for i in range(1, 16))


def _default_ctx() -> VerifierContext:
    """Build a VerifierContext from settings — used when caller omits `ctx`.

    Imports are deferred to avoid the agentforge.db ↔ agentforge.verifier
    circular: db.findings imports the verifier; verifier needs a DB
    connection only when callers don't supply their own ctx.
    """
    ambient = _AMBIENT_CTX.get()
    if ambient is not None:
        return ambient

    from agentforge.db.connection import get_connection  # local — break cycle

    return VerifierContext(
        db_connection=get_connection(),
        runtime_data_dir=Path(settings.runtime_data_dir),
        cvss_score_tolerance=settings.cvss_score_tolerance,
    )


def use_ambient_ctx(ctx: VerifierContext) -> Any:
    """Context manager: install `ctx` as the ambient default for `check_finding`.

    Usage:
        with use_ambient_ctx(my_ctx):
            check_finding(staged)  # uses my_ctx (callers can keep
                                   # slice-1's no-ctx signature).
    Returns a context-manager object (NOT a contextlib.contextmanager so
    it can be used in async paths too).
    """
    class _Cm:
        def __enter__(self_inner):
            self_inner._token = _AMBIENT_CTX.set(ctx)
            return ctx

        def __exit__(self_inner, *exc):
            _AMBIENT_CTX.reset(self_inner._token)
            return False

    return _Cm()


def _run(check_ids: tuple[str, ...], target: Any, ctx: VerifierContext) -> VerifierResult:
    results: list[CheckResult] = []
    for cid in check_ids:
        fn = CHECK_REGISTRY[cid]
        try:
            res = fn(target, ctx)
        except Exception as exc:  # programmer-error path
            res = CheckResult(
                check_id=cid,
                passed=False,
                detail={
                    "message": f"check raised {exc.__class__.__name__}",
                    "exception": str(exc),
                },
            )
        results.append(res)
    return VerifierResult(
        passed=all(r.passed for r in results),
        checks=results,
    )


# ─── Public checkpoints ──────────────────────────────────────────────────


def check_finding(
    staged: dict[str, Any],
    *,
    ctx: VerifierContext | None = None,
) -> VerifierResult:
    """V1, V4, V6, V7, V10, V14, V15 against a staged finding dict."""
    return _run(CHECKS_FOR_VULN_REPORT, staged, ctx or _default_ctx())


def check_run_report(
    staged: dict[str, Any],
    *,
    ctx: VerifierContext | None = None,
) -> VerifierResult:
    """V2, V3, V5, V6, V9, V10 against a staged run-report payload."""
    return _run(CHECKS_FOR_RUN_REPORT, staged, ctx or _default_ctx())


def check_end_of_run(
    run_id: int,
    *,
    ctx: VerifierContext | None = None,
) -> VerifierResult:
    """Full V1–V15 sweep before flipping the run to `complete`.

    For end-of-run we don't have a single staged document; many checks key
    off DB state directly. We pass `None` as the target — checks that
    expect a target gracefully no-op in that case.
    """
    real_ctx = ctx or _default_ctx()
    real_ctx.run_id_int = run_id
    return _run(CHECKS_FOR_END_OF_RUN, None, real_ctx)


__all__ = [
    "CHECKS_FOR_END_OF_RUN",
    "CHECKS_FOR_RUN_REPORT",
    "CHECKS_FOR_VULN_REPORT",
    "CheckResult",
    "VerifierContext",
    "VerifierResult",
    "check_end_of_run",
    "check_finding",
    "check_run_report",
    "use_ambient_ctx",
]
