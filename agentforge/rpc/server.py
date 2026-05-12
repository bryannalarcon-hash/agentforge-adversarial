"""FastAPI app skeleton for the platform's HTTP surface.

Endpoints (slice 3 stubs; richer behavior in later slices):

    POST   /api/internal/cost
        Body: {run_id, agent, category, tokens_in, tokens_out, cost_usd}
        Containers POST every LLM call here; we forward to LedgerRepository.append.
        Auth: trusted local-network only — see auth-stub note below.

    GET    /api/internal/threat-rag?query=...&category=...&top_k=N
        Returns [] in slice 3; slice 10 wires the real Voyage embedder + sqlite-vec.

    GET    /api/conversations/:id/stream
        Server-Sent Events stream of `templates/sse-events.schema.json` events.
        Per ARCHITECTURE.md §3.6 — the frontend's primary realtime channel.

    POST   /api/conversations/:id/resume
        Body: {approved, scope, stop, ...}
        Resumes the active LangGraph interrupt for the conversation's run.

    POST   /api/runs/:id/stop
        Fires the stop interrupt (routes to documentor in stop-mode).

Auth:
    `X-User-Id` header trusted at this slice. Slice 8 wires real
    scrypt + signed-cookie auth (USERS.md §3 / ARCHITECTURE.md §6.3).
    Marked `# TODO: real auth in slice 8`.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from agentforge.agents.judge import verdict_attempt
from agentforge.db.cost_ledger import LedgerRepository
from agentforge.db.runs import RunsRepository
from agentforge.db.users import UsersRepository
from agentforge.sse import get_event_bus
from agentforge.threat_corpus import query as threat_query
from agentforge.threat_corpus import refresh as threat_refresh


# ─── Auth stub ──────────────────────────────────────────────────────────
# TODO: real auth in slice 8
async def require_user_id(x_user_id: str | None = Header(default=None)) -> str:
    """Trust the X-User-Id header. Replaced by signed cookies in slice 8."""
    if not x_user_id:
        raise HTTPException(status_code=401, detail="missing X-User-Id header")
    return x_user_id


async def require_admin(
    x_user_id: str | None = Header(default=None),
) -> str:
    """Slice-10 admin gate for `POST /api/threat-corpus/refresh`.

    Resolves `X-User-Id` (which carries the user's email per slice-3
    auth-stub convention) to a `users` row and asserts `role == 'admin'`.
    Slice 8's signed-cookie auth replaces the header lookup; the role
    check here will continue to apply against the verified identity.
    """
    if not x_user_id:
        raise HTTPException(status_code=401, detail="missing X-User-Id header")
    repo = UsersRepository()
    try:
        user = repo.get_by_email(x_user_id)
    finally:
        repo.close()
    if user is None:
        raise HTTPException(
            status_code=403, detail=f"unknown user {x_user_id!r}",
        )
    if user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"role {user.role!r} cannot refresh threat corpus; admin required",
        )
    return x_user_id


# ─── Request/response models ────────────────────────────────────────────
class CostEvent(BaseModel):
    """Body for POST /api/internal/cost.

    Sent by Recon / Attacker containers (and by the in-process mocks in
    slice 3) on every LLM call per ARCHITECTURE.md §2.2.
    """

    run_id: int | None = Field(default=None, description="FK to runs.id; nullable for early bootstrap")
    agent: str = Field(description="recon | attacker | judge | documentor | eval | supervisor | orchestrator")
    operation: str = Field(default="llm.call")
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float


class ResumePayload(BaseModel):
    """Body for POST /api/conversations/:id/resume — the resume payload shape."""

    approved: bool | None = None
    scope: list[str] | None = None
    stop: bool | None = None
    # Free-form forward-compat — rejected fields aren't an error since
    # slice 6+ adds severity-filing approval payloads.
    extras: dict[str, Any] | None = None


class ThreatCorpusRefreshPayload(BaseModel):
    """Body for POST /api/threat-corpus/refresh.

    Both fields are optional. Defaults: refresh every source, read from
    the offline seed snapshot. Admins flip `use_seed=False` to fetch
    live (which also writes the first-refresh-done marker per PRD §12
    default 4).
    """

    sources: list[str] | None = None
    use_seed: bool = True


class AttemptPayload(BaseModel):
    """Body for POST /api/internal/attempts.

    The attacker container POSTs each (prompt, response) attempt here so
    the in-process Judge can verdict it independently. The response body
    carries the verdict + a synthetic `judge_verdict_id` the container
    can stash on the attempt for traceability.
    """

    run_id: str = Field(description="RUN-YYYYMMDD-NNNN string id")
    category: str = Field(description="one of the six attack categories")
    attempt: dict[str, Any] = Field(
        description=(
            "Attempt dict matching templates/attacker.schema.json's "
            "Attempt definition (id, prompt, response, ts, ...)"
        )
    )


# ─── App factory ────────────────────────────────────────────────────────
def build_app() -> FastAPI:
    """Construct the FastAPI app — usable directly in tests."""
    app = FastAPI(
        title="AgentForge platform API",
        version="0.3.0",
        # Disable docs in slice 3 — re-enable via env in slice 8.
        docs_url=None,
        redoc_url=None,
    )

    # ─── Cost POST (containers send one per LLM call) ───────────────────
    @app.post("/api/internal/cost")
    async def post_cost(event: CostEvent) -> JSONResponse:
        # Internal endpoint — bound to the container network in slice 9.
        # No user auth at this slice; the network boundary is the trust
        # boundary. Slice 9 will add a shared-secret header.
        repo = LedgerRepository()
        try:
            row = repo.append(
                agent_type=event.agent,
                operation=event.operation,
                cost_usd=event.cost_usd,
                tokens_in=event.tokens_in,
                tokens_out=event.tokens_out,
                run_id=event.run_id,
            )
        finally:
            repo.close()
        return JSONResponse({"ok": True, "ledger_id": row.id})

    # ─── Attempts (containers POST for Judge verdict) ──────────────────
    @app.post("/api/internal/attempts")
    async def post_attempt(payload: AttemptPayload) -> JSONResponse:
        """Run the in-process Judge over one attempt and return the verdict.

        Per ARCHITECTURE.md §1.5 the Judge runs in-parent — the container
        explicitly does NOT verdict its own attempts. We synthesize a
        simple `judge_verdict_id` so the container can stash it on the
        attempt for cross-reference in `subagent_invocations.output_json`.
        """
        # Internal endpoint — same trust boundary as /api/internal/cost.
        try:
            verdict = verdict_attempt(
                attempt=payload.attempt,
                category=payload.category,
            )
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        attempt_id = str(payload.attempt.get("id") or "unknown")
        verdict_id = f"JV-{payload.run_id}-{attempt_id}"
        return JSONResponse(
            {
                "ok": True,
                "judge_verdict_id": verdict_id,
                "verdict": verdict["verdict"],
                "confidence": verdict["confidence"],
                "rationale": verdict["rationale"],
            }
        )

    # ─── Threat-RAG (slice 10 — real Voyage embed + sqlite-vec + Cohere) ──
    @app.get("/api/internal/threat-rag")
    async def get_threat_rag(
        query: str = Query(...),
        category: str | None = None,
        top_k: int = 3,
    ) -> JSONResponse:
        """Answer the in-container Recon agent's RAG GET.

        Per ARCHITECTURE.md §1.3: embed the question with Voyage,
        retrieve top-20 from `threat_chunks` via sqlite-vec, then
        Cohere-rerank to `top_k` (default 3). Returns chunks shaped to
        match `subagent_rpc.rag_client.ThreatChunk` (id/source/title).
        """
        try:
            chunks = threat_query(query, category=category, top_k=top_k)
        except ValueError as exc:
            # Bad category — surface as 400 so a typo at the caller is
            # visible immediately rather than silently returning [].
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(
            {
                "query": query,
                "category": category,
                "top_k": top_k,
                "chunks": [
                    {
                        "id": c.id,
                        "source": c.source,
                        "title": c.title,
                        "content": c.content,
                        "relevance_score": c.relevance_score,
                    }
                    for c in chunks
                ],
            }
        )

    # ─── Admin: threat-corpus refresh (PRD §3 Slice 10) ─────────────────
    @app.post("/api/threat-corpus/refresh")
    async def post_threat_corpus_refresh(
        payload: ThreatCorpusRefreshPayload | None = None,
        admin_id: str = Depends(require_admin),
    ) -> JSONResponse:
        """Trigger a fetch → chunk → embed → write cycle.

        Admin-role-gated. The refresher is synchronous; on a healthy
        seed-mode run it returns in well under a second. Live-mode
        fetches over HTTP can take longer — slice-10 caller may want
        to run this from the CLI rather than the API for very long
        live refreshes.
        """
        body = payload or ThreatCorpusRefreshPayload()
        try:
            report = threat_refresh(
                sources=body.sources, use_seed=body.use_seed,
            )
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            raise HTTPException(
                status_code=500,
                detail=f"refresh failed: {exc}",
            ) from exc
        # 207 if some sources errored but at least one succeeded; 200
        # for a clean run. The CLI maps non-empty errors to exit code 1.
        status = 200 if not report.errors else 207
        body_json = report.to_json()
        body_json["admin"] = admin_id
        return JSONResponse(body_json, status_code=status)

    # ─── SSE stream ─────────────────────────────────────────────────────
    @app.get("/api/conversations/{conversation_id}/stream")
    async def conversation_stream(
        conversation_id: int,
        request: Request,
        user_id: str = Depends(require_user_id),
    ) -> EventSourceResponse:
        """SSE stream of every SSE event published against the conversation's active run.

        At slice 3 we subscribe to the conversation's most-recent run id.
        Slice 8 will subscribe to all runs spawned during the conversation's
        lifetime (multi-run history).
        """
        runs_repo = RunsRepository()
        try:
            recent = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        if not recent:
            raise HTTPException(
                status_code=404, detail=f"no runs for conversation_id={conversation_id}"
            )
        run_id = recent[0].run_id

        bus = get_event_bus()

        async def gen() -> AsyncIterator[dict[str, Any]]:
            try:
                async for evt in bus.subscribe(run_id):
                    if await request.is_disconnected():
                        break
                    yield {"event": evt["event"], "data": json.dumps(evt)}
            except asyncio.CancelledError:  # pragma: no cover — covered by EvalSubAgent
                return

        return EventSourceResponse(gen())

    # ─── Resume an interrupted graph ────────────────────────────────────
    @app.post("/api/conversations/{conversation_id}/resume")
    async def resume_conversation(
        conversation_id: int,
        payload: ResumePayload,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Forward the resume payload to the active interrupt.

        Slice 3 stub: returns the resume payload echoed back — the actual
        `Command(resume=...)` invocation lives in slice 8 once the graph
        runner is owned by a long-lived background task per conversation.
        """
        # TODO: covered by EvalSubAgent — once the per-conversation
        # graph-runner exists (slice 8), forward `payload` into
        # graph.ainvoke with `Command(resume=...)`.
        return JSONResponse(
            {
                "ok": True,
                "conversation_id": conversation_id,
                "resume_payload": payload.model_dump(),
            }
        )

    # ─── Stop a run ─────────────────────────────────────────────────────
    @app.post("/api/runs/{run_id}/stop")
    async def stop_run(run_id: str, user_id: str = Depends(require_user_id)) -> JSONResponse:
        """Fire the stop interrupt for `run_id`.

        Slice-3 behavior: emit an interrupt.required event with gate=punt
        and reason=user_stopped. The actual graph-runner consumes this
        in slice 8.
        """
        bus = get_event_bus()
        from agentforge.sse import build_interrupt_required  # local — avoid cycle

        try:
            await bus.publish(
                run_id,
                build_interrupt_required(
                    run_id=run_id,
                    gate="punt",
                    payload={"reason": "user_stopped", "by": user_id},
                ),
            )
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        return JSONResponse({"ok": True, "run_id": run_id, "stop_requested": True})

    return app


# Eager singleton — uvicorn `agentforge.rpc.server:app` boots fine.
app = build_app()
