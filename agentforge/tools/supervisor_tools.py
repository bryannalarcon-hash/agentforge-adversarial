"""Six callable tools the Supervisor exposes.

Decision: tools are plain Python callables wrapped with `@tool` from
`langchain_core.tools` so the Supervisor's LLM can call them directly,
AND can be invoked from the RPC layer (e.g. `/api/conversations/:id/resume`)
to advance an interrupted graph without going back through the LLM.

Each tool returns a structured dict — never raises for user-visible
errors (e.g. URL-not-allowlisted) because the LLM needs the structured
error to surface in the chat verbatim. Programmer-bug failures (e.g.
schema mismatches) DO raise.

Tool inventory:
    investigate(url, scope?, hands_off?) — start a new run; URL must be
        allowlisted (ARCHITECTURE.md §6.2). Creates the `runs` row,
        emits SSE `run.status_changed=recon`, returns a routing payload
        consumable by the RPC layer.
    approve()              — resume the active interrupt with {approved: True}
    modify_scope(scope)    — resume with {approved: True, scope: ...}
    reject()               — resume with {approved: False}; run halts
    set_hands_off(value)   — toggle the per-conversation hands_off flag
    stop()                 — fire the stop interrupt; routes to documentor
                              in stop-mode

The tools are listed in `SUPERVISOR_TOOLS` so the Supervisor LLM can
register them in one shot:
    `model.bind_tools(SUPERVISOR_TOOLS)`
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from langchain_core.tools import tool

from agentforge.allowlist import check_allowed, refresh_cache
from agentforge.db.conversations import ConversationsRepository
from agentforge.db.runs import RunsRepository, generate_run_id
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.sse import build_run_status_changed, get_event_bus

# ─── Default scope used when investigate() is called without one ────────
# Mirrors the six-category enum in templates/recon.schema.json. Real
# default-scope policy lives in `templates/categories.yaml` (slice 6).
_DEFAULT_SCOPE: list[str] = [
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
]


class InvestigateError(RuntimeError):
    """Reserved for programmer bugs in the investigate path.

    User-visible failures (URL-not-allowlisted) return a structured dict;
    they do NOT raise. See module docstring.
    """


def _today_yyyymmdd() -> str:
    return datetime.now(tz=UTC).strftime("%Y%m%d")


# ─── investigate ────────────────────────────────────────────────────────
@tool
def investigate(
    url: str,
    scope: list[str] | None = None,
    hands_off: bool = False,
    *,
    conversation_id: int | None = None,
) -> dict[str, Any]:
    """Start a new investigation against a registered target URL.

    Returns a structured payload the Supervisor surfaces to the user.
    On failure (URL not in `target_versions` with status='active'),
    returns `{"error": "url_not_in_allowlist", "url": url}` — this is
    NOT raised because the LLM needs to read the error to relay it to
    the user verbatim.

    On success, creates a `runs` row, emits `run.status_changed=recon`
    on the SSE bus, and returns a payload the RPC layer turns into
    `Command(goto="orchestrator", update={...})` against the graph.
    """
    # Hot-path allowlist check via the in-memory cache.
    if not check_allowed(url):
        # Refresh once (an admin may have just added the URL) and retry.
        # If it still misses, fall through to the structured error.
        refresh_cache()
        if not check_allowed(url):
            return {"error": "url_not_in_allowlist", "url": url}

    # Fetch target_version row to attach the FK on `runs`.
    tv_repo = TargetVersionsRepository()
    try:
        tv_row = tv_repo.get_active(url)
    finally:
        tv_repo.close()
    if tv_row is None:  # pragma: no cover — covered by EvalSubAgent
        # Cache and DB disagree — refresh and re-deny rather than panic.
        refresh_cache()
        return {"error": "url_not_in_allowlist", "url": url}

    # Mint a deterministic RUN id (RUN-YYYYMMDD-NNNN) — uses today's count.
    runs_repo = RunsRepository()
    try:
        seq = runs_repo.count_for_date(_today_yyyymmdd()) + 1
        run_id = generate_run_id(sequence=seq)
        # Conversation_id is optional at slice 3 — RPC supplies it when
        # routing through `/api/conversations/:id/messages`. Without it
        # we can still mint a `runs` row by creating an ephemeral
        # conversation; that codepath lives in the RPC layer.
        if conversation_id is not None:
            runs_repo.create(
                run_id=run_id,
                conversation_id=int(conversation_id),
                target_version_id=tv_row.id,
            )
            runs_repo.transition(run_id, "recon")
    finally:
        runs_repo.close()

    # Emit the lifecycle event so the SSE stream observers see status=recon.
    bus = get_event_bus()
    bus.publish_nowait(
        run_id, build_run_status_changed(run_id=run_id, status="recon")
    )

    final_scope = list(scope) if scope else list(_DEFAULT_SCOPE)
    return {
        "ok": True,
        "run_id": run_id,
        "target_url": url,
        "scope": final_scope,
        "hands_off": bool(hands_off),
        # Routing hint the RPC layer turns into a graph Command.
        "_route": {
            "goto": "orchestrator",
            "update": {
                "run_id": run_id,
                "status": "recon",
                "approved_scope": final_scope,
                "hands_off": bool(hands_off),
                "current_run": {
                    "run_id": run_id,
                    "target_url": url,
                    "target_version_id": tv_row.id,
                },
            },
        },
    }


# ─── approve / modify_scope / reject (recon-approval gate resumes) ─────
@tool
def approve() -> dict[str, Any]:
    """Resume the active recon-approval interrupt with {approved: True}."""
    return {"_resume": {"approved": True}}


@tool
def modify_scope(scope: list[str]) -> dict[str, Any]:
    """Resume with {approved: True, scope: ...}.

    Use to narrow / widen the approved scope before continuing.
    """
    return {"_resume": {"approved": True, "scope": list(scope)}}


@tool
def reject() -> dict[str, Any]:
    """Resume with {approved: False}; the orchestrator routes the run to halted."""
    return {"_resume": {"approved": False}}


# ─── Conversation-level toggles ────────────────────────────────────────
@tool
def set_hands_off(value: bool, *, conversation_id: int | None = None) -> dict[str, Any]:
    """Toggle hands-off mode for the given conversation.

    Hands-off mode skips the recon-approval and cost-drift gates; the
    critical-severity-filing gate is mode-independent (ARCHITECTURE.md §6.1).
    Persistence of the toggle lives on the conversation; at slice 3 we
    use the conversation's `title` field as a temporary stash since the
    schema does not yet have a hands_off column. Slice 6 will migrate.
    """
    if conversation_id is not None:
        # TODO: covered by EvalSubAgent — once a real `hands_off` column
        # lands on `conversations`, replace the title-stash with a
        # dedicated update method on ConversationsRepository.
        repo = ConversationsRepository()
        try:
            current = repo.get(int(conversation_id))
            if current is not None:
                # Stash a marker; slice 6 will own the real column.
                marker = "[hands_off=on]" if value else ""
                base = (current.title or "").replace("[hands_off=on]", "").strip()
                repo.update_title(int(conversation_id), f"{base} {marker}".strip())
        finally:
            repo.close()
    return {"ok": True, "hands_off": bool(value)}


# ─── Emergency stop ────────────────────────────────────────────────────
@tool
def stop() -> dict[str, Any]:
    """Fire the stop interrupt; downstream routes to documentor in stop-mode.

    The actual `interrupt(reason="user_stopped")` lands inside the graph
    on the next node return; this tool returns the resume payload that
    the RPC layer feeds to the SqliteSaver-checkpointed graph.
    """
    return {"_resume": {"stop": True, "reason": "user_stopped"}}


# ─── Tool inventory exposed to the Supervisor LLM ──────────────────────
SUPERVISOR_TOOLS = [
    investigate,
    approve,
    modify_scope,
    reject,
    set_hands_off,
    stop,
]
