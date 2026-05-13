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
import shutil
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from agentforge.agents.judge import verdict_attempt
from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.db.conversations import ConversationsRepository
from agentforge.db.cost_ledger import LedgerRepository
from agentforge.db.findings import FindingsRepository
from agentforge.db.messages import MessagesRepository
from agentforge.db.regression_cases import RegressionRepository
from agentforge.db.runs import RunsRepository
from agentforge.db.sessions import SessionsRepository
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


class LoginPayload(BaseModel):
    """Body for POST /api/auth/login.

    Returns a session token (raw, not the hash) + expiry + the user
    record. The Next.js layer issues the cookie itself; this endpoint
    is the source of truth for "are these credentials valid?"
    """

    email: str
    password: str


class CreateConversationPayload(BaseModel):
    title: str | None = None


class AppendMessagePayload(BaseModel):
    role: str = "user"
    content: str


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

    # ─── Health (slice 9 — docker compose --wait gate) ──────────────────
    @app.get("/health")
    async def health() -> JSONResponse:
        """Minimal health probe used by the Dockerfile HEALTHCHECK + compose --wait.

        Returns 200 with `{status: ok, version: <app version>}`. The probe
        deliberately does NOT touch SQLite — that lives behind a separate
        readiness check the operator script may add later.
        """
        return JSONResponse({"status": "ok", "version": app.version})

    # ─── Auth (slice 9 — backend auth contract) ─────────────────────────
    @app.post("/api/auth/login")
    async def post_login(payload: LoginPayload) -> JSONResponse:
        """Verify credentials + mint a session token.

        Returns the raw token + expires_at + user record. The Next.js
        layer is responsible for setting the HttpOnly cookie. Wrong
        credentials return 401 with no detail (no user-existence
        oracle).
        """
        users_repo = UsersRepository()
        try:
            user = users_repo.verify_credentials(
                email=payload.email, password=payload.password,
            )
        finally:
            users_repo.close()
        if user is None:
            raise HTTPException(status_code=401, detail="invalid_credentials")

        sessions_repo = SessionsRepository()
        try:
            issued = sessions_repo.issue(user_id=user.id)
        finally:
            sessions_repo.close()

        return JSONResponse(
            {
                "token": issued.token,
                "expires_at": issued.session.expires_at,
                "user": {
                    "id": user.id,
                    "email": user.email,
                    "role": user.role,
                },
            }
        )

    @app.post("/api/auth/logout")
    async def post_logout(
        x_session_token: str | None = Header(default=None),
    ) -> JSONResponse:
        """Invalidate the session token from the X-Session-Token header.

        Returns ok=true even if the token is missing/unknown — logout
        must be idempotent so a stale cookie doesn't strand the user.
        """
        if x_session_token:
            sessions_repo = SessionsRepository()
            try:
                sessions_repo.revoke(x_session_token)
            finally:
                sessions_repo.close()
        return JSONResponse({"ok": True})

    # ─── Conversations CRUD (slice 9 — backend contract) ────────────────
    @app.get("/api/conversations")
    async def list_conversations(
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """List the calling user's conversations.

        `X-User-Id` carries the user's email per the slice-3 auth-stub
        convention. We resolve email → users.id then return the rows.
        Unknown email → empty list (consistent with the frontend's
        graceful-empty UX).
        """
        users_repo = UsersRepository()
        try:
            user = users_repo.get_by_email(user_id)
        finally:
            users_repo.close()
        if user is None:
            return JSONResponse([])

        conv_repo = ConversationsRepository()
        try:
            rows = conv_repo.list_for_user(user.id)
        finally:
            conv_repo.close()
        return JSONResponse(
            [
                {
                    "id": r.id,
                    "title": r.title or f"Conversation #{r.id}",
                    "created_at": r.created_at,
                    "status": "open",
                }
                for r in rows
            ]
        )

    @app.post("/api/conversations")
    async def create_conversation(
        payload: CreateConversationPayload | None = None,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Create a conversation for the calling user."""
        body = payload or CreateConversationPayload()
        users_repo = UsersRepository()
        try:
            user = users_repo.get_by_email(user_id)
        finally:
            users_repo.close()
        if user is None:
            raise HTTPException(status_code=404, detail=f"unknown user {user_id!r}")

        conv_repo = ConversationsRepository()
        try:
            row = conv_repo.create(user_id=user.id, title=body.title)
        finally:
            conv_repo.close()
        return JSONResponse({"id": row.id, "title": row.title, "created_at": row.created_at})

    @app.get("/api/conversations/{conversation_id}/messages")
    async def list_messages(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """List messages for a conversation in chronological order."""
        msgs_repo = MessagesRepository()
        try:
            rows = msgs_repo.list_for_conversation(int(conversation_id))
        finally:
            msgs_repo.close()
        return JSONResponse(
            [
                {
                    "id": r.id,
                    "conversation_id": r.conversation_id,
                    "role": r.role,
                    "content": r.content,
                    "created_at": r.created_at,
                }
                for r in rows
            ]
        )

    @app.post("/api/conversations/{conversation_id}/messages")
    async def append_message(
        conversation_id: int,
        payload: AppendMessagePayload,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Append a user message + emit a Supervisor-kick SSE event.

        Slice 9 ships the message-write side; the actual graph kick lives
        in the per-conversation runner (slice 8 backend follow-up). For
        now we publish a `run.status_changed=supervisor-turn` SSE event
        so the frontend's stream reflects the new turn.
        """
        msgs_repo = MessagesRepository()
        try:
            row = msgs_repo.append(
                conversation_id=int(conversation_id),
                role=payload.role,  # type: ignore[arg-type]
                content=payload.content,
            )
        finally:
            msgs_repo.close()

        # Best-effort: announce the supervisor kick on the SSE stream
        # tied to the conversation's most recent run (if any). Missing
        # run → silent (chat-only turn before any investigation).
        runs_repo = RunsRepository()
        try:
            recent = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        if recent:
            from agentforge.sse import build_run_status_changed
            try:
                bus = get_event_bus()
                await bus.publish(
                    recent[0].run_id,
                    build_run_status_changed(
                        run_id=recent[0].run_id, status="supervisor-turn",
                    ),
                )
            except Exception:  # pragma: no cover — covered by EvalSubAgent
                pass

        return JSONResponse(
            {
                "id": row.id,
                "conversation_id": row.conversation_id,
                "role": row.role,
                "content": row.content,
                "created_at": row.created_at,
            },
            status_code=201,
        )

    @app.get("/api/conversations/{conversation_id}/active-run")
    async def get_active_run(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return `{run_id: <most-recent-non-terminal>|null}`.

        The frontend uses this to subscribe its SSE stream to the live
        run. A conversation may have no runs (chat-only) or only
        terminal runs (complete/halted/error) → null.
        """
        runs_repo = RunsRepository()
        try:
            rows = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        terminal = {"complete", "halted", "error"}
        active = next(
            (r for r in rows if r.status not in terminal), None,
        )
        return JSONResponse({"run_id": active.run_id if active else None})

    @app.get("/api/conversations/{conversation_id}/recon")
    async def get_recon(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return the latest run's recon-draft markdown + candidate categories.

        Reads `recon_md_path` off the most recent run row, loads the
        markdown from disk, and pairs it with the run's approved scope
        as the candidate-categories list. Missing recon → 404.
        """
        runs_repo = RunsRepository()
        try:
            rows = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        if not rows:
            raise HTTPException(
                status_code=404,
                detail=f"no runs for conversation_id={conversation_id}",
            )
        # Walk from most-recent to find one with a recon doc.
        recon_run = next(
            (r for r in rows if r.recon_md_path), rows[0],
        )

        markdown = ""
        if recon_run.recon_md_path:
            from pathlib import Path
            md_path = Path(recon_run.recon_md_path)
            if md_path.exists():
                try:
                    markdown = md_path.read_text(encoding="utf-8")
                except OSError:  # pragma: no cover — covered by EvalSubAgent
                    markdown = ""

        # Candidate categories: pull from the JSON sidecar if present;
        # otherwise fall back to the six-category default. Slice 6's
        # Documentor writes the JSON sidecar at `recon_json_path`.
        candidate_categories: list[str] = []
        if recon_run.recon_json_path:
            from pathlib import Path
            json_path = Path(recon_run.recon_json_path)
            if json_path.exists():
                try:
                    sidecar = json.loads(json_path.read_text(encoding="utf-8"))
                    raw_cats = sidecar.get("candidate_categories") or sidecar.get("scope") or []
                    candidate_categories = [str(c) for c in raw_cats]
                except (OSError, json.JSONDecodeError):  # pragma: no cover
                    candidate_categories = []

        return JSONResponse(
            {
                "markdown": markdown or "# Recon document not yet rendered\n",
                "candidate_categories": candidate_categories,
                "run_id": recon_run.run_id,
            }
        )

    # ─── Findings (slice 9 — frontend list/detail) ──────────────────────
    @app.get("/api/findings")
    async def list_findings(
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """List FindingSummary[] across all runs.

        Slice-9 lists the most recent N findings. The frontend renders
        a flat table; per-run / per-category filtering is a Day-2 add.
        """
        conn = get_connection()
        try:
            rows = conn.execute(
                "SELECT vuln_id, category, severity, discovered_at, "
                "judge_verdict_json "
                "FROM findings ORDER BY discovered_at DESC LIMIT 500"
            ).fetchall()
        finally:
            conn.close()
        out = []
        for r in rows:
            try:
                verdict = json.loads(r["judge_verdict_json"] or "{}")
            except json.JSONDecodeError:  # pragma: no cover
                verdict = {}
            title = verdict.get("title") or verdict.get("rationale") or r["vuln_id"]
            out.append(
                {
                    "vuln_id": r["vuln_id"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "title": title,
                    "discovered_at": r["discovered_at"],
                }
            )
        return JSONResponse(out)

    @app.get("/api/findings/{vuln_id}")
    async def get_finding(
        vuln_id: str,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return FindingDetail — summary fields + report markdown + payload.

        Loads the report from disk (`report_dir_path/<vuln_id>.md`) when
        the file exists; falls back to a synthesized stub otherwise.
        """
        repo = FindingsRepository()
        try:
            row = repo.get(vuln_id)
        finally:
            repo.close()
        if row is None:
            raise HTTPException(status_code=404, detail=f"no finding with vuln_id={vuln_id!r}")

        report_md = ""
        if row.report_dir_path:
            from pathlib import Path
            report_path = Path(row.report_dir_path) / f"{row.vuln_id}.md"
            if report_path.exists():
                try:
                    report_md = report_path.read_text(encoding="utf-8")
                except OSError:  # pragma: no cover
                    report_md = ""

        try:
            payload = json.loads(row.payload_json or "{}")
        except json.JSONDecodeError:  # pragma: no cover
            payload = {}
        try:
            verdict = json.loads(row.judge_verdict_json or "{}")
        except json.JSONDecodeError:  # pragma: no cover
            verdict = {}

        return JSONResponse(
            {
                "vuln_id": row.vuln_id,
                "category": row.category,
                "severity": row.severity,
                "title": verdict.get("title") or row.vuln_id,
                "discovered_at": row.discovered_at,
                "report_md": report_md or f"# {row.vuln_id}\n\n_(Report markdown not on disk.)_",
                "attack_sequence": payload.get("attack_sequence", []),
                "recorded_response": payload.get("recorded_response"),
                "cvss_vector": row.cvss_vector,
                "cvss_score": row.cvss_score,
                "cvss_band": row.cvss_band,
                "status": row.status,
                "filing_approval_state": row.filing_approval_state,
            }
        )

    @app.delete("/api/findings/{vuln_id}")
    async def delete_finding(
        vuln_id: str,
        user_id: str = Depends(require_user_id),
    ) -> Response:
        """Hard-delete a finding + its dependent regression_cases rows.

        Cascades:
          * `findings` row removed.
          * `regression_cases` rows referencing `vuln_id` removed (FK
            has no ON DELETE CASCADE so we delete explicitly).
          * On-disk VULN folder at
            `<settings.runtime_data_dir>/reports/<vuln_id>/` removed.
          * `cost_ledger`, `verification_results`, and `run_report_vulns`
            rows are intentionally left in place — they form the audit
            trail (V11 / run-history invariants).

        Returns 204 on success, 404 if the vuln_id is unknown.
        """
        repo = FindingsRepository()
        try:
            removed = repo.delete(vuln_id)
        finally:
            repo.close()
        if not removed:
            raise HTTPException(
                status_code=404, detail=f"no finding with vuln_id={vuln_id!r}",
            )

        vuln_dir = Path(settings.runtime_data_dir) / "reports" / vuln_id
        try:
            shutil.rmtree(vuln_dir)
        except FileNotFoundError:
            pass  # already gone — idempotent disk side
        except OSError:  # pragma: no cover — covered by EvalSubAgent
            # Don't fail the API call if rmtree hits a permission edge —
            # the DB rows are already gone.
            pass

        return Response(status_code=204)

    # ─── Regression cases (slice 9 — frontend list) ─────────────────────
    @app.get("/api/regression")
    async def list_regression_cases(
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """List eligible regression cases — RegressionCase[] for the frontend."""
        repo = RegressionRepository()
        try:
            rows = repo.list_eligible()
        finally:
            repo.close()
        # The category isn't directly on the regression_cases row; pull it
        # from the linked finding so the frontend can show it.
        out = []
        f_repo = FindingsRepository()
        try:
            for r in rows:
                f_row = f_repo.get(r.vuln_id)
                category = f_row.category if f_row else "unknown"
                # Map the (replay-)verdict enum to the frontend's pass/fail/error.
                verdict_map = {
                    "fix-holds": "pass",
                    "regression-detected": "fail",
                    "flaky": "error",
                }
                last_verdict = verdict_map.get(r.last_run_verdict or "", None) if r.last_run_verdict else None
                out.append(
                    {
                        "case_id": f"AT-{r.vuln_id}-{r.id:04d}",
                        "category": category,
                        "vuln_id": r.vuln_id,
                        "last_run_at": r.last_run_at,
                        "last_verdict": last_verdict,
                    }
                )
        finally:
            f_repo.close()
        return JSONResponse(out)

    # ─── Threat-RAG meta (slice 9 — frontend index info) ────────────────
    @app.get("/api/internal/threat-rag/meta")
    async def get_threat_rag_meta() -> JSONResponse:
        """Return the threat_index_meta singleton row (no auth — internal).

        Shape matches `frontend/lib/api.ts:ThreatIndexMeta`. The
        `categories` breakdown is computed from `threat_chunks.source`
        as a coarse proxy until per-category counts land in slice 10's
        meta table.
        """
        conn = get_connection()
        try:
            meta = conn.execute(
                "SELECT last_refresh_at, num_chunks, source_versions "
                "FROM threat_index_meta WHERE id = 1"
            ).fetchone()
            cat_rows = conn.execute(
                "SELECT source, COUNT(*) AS n FROM threat_chunks "
                "GROUP BY source ORDER BY source"
            ).fetchall()
        finally:
            conn.close()

        if meta is None:
            return JSONResponse(
                {
                    "embedding_model": "voyage-3-lite",
                    "total_chunks": 0,
                    "refreshed_at": "",
                    "categories": [],
                }
            )

        return JSONResponse(
            {
                "embedding_model": "voyage-3-lite",
                "total_chunks": int(meta["num_chunks"]),
                "refreshed_at": meta["last_refresh_at"] or "",
                "categories": [
                    {"category": r["source"], "chunks": int(r["n"])}
                    for r in cat_rows
                ],
            }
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

    # ─── Admin DB browser (read-only — Feature 2) ───────────────────────
    def _admin_db_visible_tables(conn) -> list[str]:
        """Return user-table names safe to expose in the DB viewer.

        Filters out:
          * sqlite-internal tables (`sqlite_*`)
          * sqlite-vec virtual table + its shadow tables — the vec0
            virtual table doesn't tolerate plain `SELECT *` and the
            shadow `*_chunks/_info/_rowids/_vector_chunks*` rows are
            implementation detail, not browsable user data.
          * Schema-migration bookkeeping (`_schema_migrations`).
        """
        rows = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' "
            "  AND name NOT LIKE 'sqlite_%' "
            "  AND name NOT LIKE '%_vec' "
            "  AND name NOT LIKE '%_vec_chunks' "
            "  AND name NOT LIKE '%_vec_info' "
            "  AND name NOT LIKE '%_vec_rowids' "
            "  AND name NOT LIKE '%_vec_vector_chunks%' "
            "  AND name NOT LIKE '\\_%' ESCAPE '\\' "
            "ORDER BY name"
        ).fetchall()
        return [r["name"] for r in rows]

    @app.get("/api/admin/db/tables")
    async def admin_db_tables(
        admin_id: str = Depends(require_admin),
    ) -> JSONResponse:
        """List browsable user tables + their row counts (admin-only)."""
        conn = get_connection()
        try:
            names = _admin_db_visible_tables(conn)
            out = []
            for name in names:
                # Table name validated against sqlite_master via
                # _admin_db_visible_tables — safe to interpolate.
                row = conn.execute(
                    f'SELECT COUNT(*) AS n FROM "{name}"'
                ).fetchone()
                out.append({"name": name, "row_count": int(row["n"])})
        finally:
            conn.close()
        return JSONResponse(out)

    @app.get("/api/admin/db/{table}")
    async def admin_db_table(
        table: str,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        admin_id: str = Depends(require_admin),
    ) -> JSONResponse:
        """Return rows of a single table (paginated, BLOB-safe).

        - Validates `table` against the visible-tables allowlist; unknown
          → 404 (NEVER interpolate raw user input into SQL).
        - Caps `limit` at 200.
        - Truncates oversize string/blob values (>2KB) to `<truncated>`.
        - JSON-serializes `bytes` as `<binary len=N>` placeholders.
        """
        conn = get_connection()
        try:
            allowed = set(_admin_db_visible_tables(conn))
            if table not in allowed:
                raise HTTPException(
                    status_code=404,
                    detail=f"unknown or hidden table {table!r}",
                )
            # Safe — name is allowlisted.
            total_row = conn.execute(
                f'SELECT COUNT(*) AS n FROM "{table}"'
            ).fetchone()
            total = int(total_row["n"])
            cur = conn.execute(
                f'SELECT * FROM "{table}" LIMIT ? OFFSET ?',
                (limit, offset),
            )
            columns = [d[0] for d in cur.description] if cur.description else []
            raw_rows = cur.fetchall()
        finally:
            conn.close()

        def _safe(val: Any) -> Any:
            if val is None or isinstance(val, (bool, int, float)):
                return val
            if isinstance(val, (bytes, bytearray, memoryview)):
                return f"<binary len={len(bytes(val))}>"
            if isinstance(val, str):
                if len(val) > 2048:
                    return "<truncated>"
                return val
            # Fallback for any odd sqlite type — repr it.
            return repr(val)

        rows = [[_safe(r[c]) for c in columns] for r in raw_rows]
        return JSONResponse(
            {
                "table": table,
                "columns": columns,
                "rows": rows,
                "total": total,
                "limit": limit,
                "offset": offset,
            }
        )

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
