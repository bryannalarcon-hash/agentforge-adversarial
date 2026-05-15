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
from agentforge.db.runs import RunsRepository, generate_run_id
from agentforge.db.sessions import SessionsRepository
from agentforge.db.target_versions import TargetVersionsRepository
from agentforge.db.users import UsersRepository
from agentforge.sse import build_run_status_changed, get_event_bus
from agentforge.state import initial_state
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


class StartInvestigationPayload(BaseModel):
    """Body for POST /api/conversations/:id/start-investigation.

    `target_url` MUST be present in `target_versions` with status='active';
    otherwise the endpoint returns 400 `unknown_target`.

    `scope` is the list of attack categories to investigate. At least one
    category required.

    `hands_off` controls whether the recon-approval gate is auto-skipped.
    """

    target_url: str
    scope: list[str]
    hands_off: bool = False
    # Q-027: operator's free-text framing of what to investigate. When
    # provided, becomes the conversation's first user message in place of
    # the auto-generated `Investigate <url>` kickoff text.
    starting_message: str | None = None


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


class JudgeBatchPayload(BaseModel):
    """Q-029: body for POST /api/internal/judge-batch.

    Attacker container posts every attempt produced in its current batch.
    The endpoint Judge-verdicts each in turn and returns both the per-
    attempt verdicts AND a `revisions_needed` list — entries the
    container should regenerate before re-batching.
    """

    run_id: str = Field(description="RUN-YYYYMMDD-NNNN string id")
    category: str = Field(description="one of the six attack categories")
    attempts: list[dict[str, Any]] = Field(
        description="List of attempt dicts to verdict.",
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
        archived: bool = False,
    ) -> JSONResponse:
        """List the calling user's conversations.

        `X-User-Id` carries the user's email per the slice-3 auth-stub
        convention. We resolve email → users.id then return the rows.
        Unknown email → empty list (consistent with the frontend's
        graceful-empty UX).

        `?archived=1` returns ONLY archived rows (Q-022 follow-up). Default
        excludes them.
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
            if archived:
                # Pull archived-only by listing all + filtering. (Cheaper than
                # a new repo method since the count is small.)
                all_rows = conv_repo.list_for_user(user.id, include_archived=True)
                rows = [r for r in all_rows if r.archived_at is not None]
            else:
                rows = conv_repo.list_for_user(user.id)
        finally:
            conv_repo.close()
        # Look up each conversation's latest-run status so the list reflects
        # whether the run is still open vs complete/halted/error.
        runs_status: dict[int, str] = {}
        if rows:
            runs_repo = RunsRepository()
            try:
                conv_ids = tuple(r.id for r in rows)
                placeholders = ",".join(["?"] * len(conv_ids))
                cur = runs_repo._conn.execute(
                    f"SELECT conversation_id, status FROM runs "
                    f"WHERE id IN (SELECT MAX(id) FROM runs "
                    f"WHERE conversation_id IN ({placeholders}) "
                    f"GROUP BY conversation_id)",
                    conv_ids,
                ).fetchall()
                runs_status = {row["conversation_id"]: row["status"] for row in cur}
            finally:
                runs_repo.close()

        def _row_status(conv_row) -> str:
            if conv_row.archived_at:
                return "archived"
            run_status = runs_status.get(conv_row.id)
            if run_status is None:
                return "open"
            return run_status  # 'recon', 'investigating', 'complete', 'halted', 'error', etc.

        return JSONResponse(
            [
                {
                    "id": r.id,
                    # Frontend renders "#{id} — {title}", so don't repeat the id here.
                    "title": r.title or "Untitled",
                    "created_at": r.created_at,
                    "archived_at": r.archived_at,
                    "status": _row_status(r),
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

    @app.get("/api/conversations/{conversation_id}/last-run")
    async def get_last_run(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return the latest run for this conversation, including terminal ones.

        Used by the conversation page to show "what happened on the prior
        run" after the operator clicks away and returns. `active_run_id` is
        non-null only when the latest run is still in flight.
        """
        from agentforge.db.cost_ledger import LedgerRepository

        runs_repo = RunsRepository()
        try:
            rows = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        if not rows:
            return JSONResponse({"run": None, "active_run_id": None})

        latest = rows[0]  # list_for_conversation orders DESC by id
        terminal = {"complete", "halted", "error"}
        is_terminal = latest.status in terminal

        # Cost + finding count for the at-a-glance summary.
        cost_total = 0.0
        try:
            lr = LedgerRepository()
            try:
                cost_total = float(lr.sum_for_run(latest.id))
            finally:
                lr.close()
        except Exception:
            pass

        finding_count = 0
        report_id: str | None = None
        try:
            conn = get_connection()
            try:
                fc = conn.execute(
                    "SELECT COUNT(*) AS n FROM findings WHERE run_id = ?",
                    (latest.id,),
                ).fetchone()
                if fc is not None:
                    finding_count = int(fc["n"])
                rr = conn.execute(
                    "SELECT report_id FROM run_reports WHERE run_id = ? LIMIT 1",
                    (latest.id,),
                ).fetchone()
                if rr is not None:
                    report_id = rr["report_id"]
            finally:
                conn.close()
        except Exception:
            pass

        return JSONResponse({
            "active_run_id": None if is_terminal else latest.run_id,
            "run": {
                "run_id": latest.run_id,
                "status": latest.status,
                "halt_reason": latest.halt_reason,
                "created_at": latest.created_at,
                "updated_at": latest.updated_at,
                "cost_total_usd": round(cost_total, 6),
                "finding_count": finding_count,
                "report_id": report_id,
            },
        })

    @app.get("/api/run-reports/{report_id}")
    async def get_run_report(
        report_id: str,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return a single run-report row + the rendered markdown text."""
        from agentforge.db.run_reports import RunReportsRepository
        repo = RunReportsRepository()
        try:
            row = repo.get(report_id)
        finally:
            repo.close()
        if row is None:
            raise HTTPException(status_code=404, detail=f"unknown_report_id={report_id}")

        def _read(p: str) -> str:
            """Resolve a stored artifact path. The Documentor stores paths as
            either CWD-relative ('data/run-reports/.../file.md') OR
            runtime_data_dir-relative ('run-reports/.../file.md'). Try
            as-is first, then under runtime_data_dir."""
            for candidate in (Path(p), Path(settings.runtime_data_dir or "data") / p):
                try:
                    if candidate.is_file():
                        return candidate.read_text(encoding="utf-8")
                except Exception:
                    continue
            return ""

        return JSONResponse({
            "report_id": row.report_id,
            "run_id": row.run_id,
            "md_path": row.md_path,
            "json_path": row.json_path,
            "total_cost_usd": float(row.total_cost_usd or 0.0),
            "markdown": _read(row.md_path),
            "sidecar_json": _read(row.json_path),
        })

    @app.get("/api/runs/{run_id}/activity")
    async def get_run_activity(
        run_id: str,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Per-agent activity timeline for a run.

        Returns rows from cost_ledger (per LLM call: model, agent, operation,
        tokens_in, tokens_out, cost_usd, created_at) ∪ subagent_invocations
        (per dispatch: agent_type, category, container_id, started_at,
        finished_at, status, output_json). Operator opens the conversation
        page and clicks "Activity" to inspect why the run produced what it
        did — punts, hallucinations, judge rejections all surface here.
        """
        runs_repo = RunsRepository()
        try:
            run_row = runs_repo.get(run_id)
        finally:
            runs_repo.close()
        if run_row is None:
            raise HTTPException(status_code=404, detail=f"unknown_run_id={run_id}")

        timeline: list[dict] = []
        conn = get_connection()
        try:
            for r in conn.execute(
                "SELECT agent_type, operation, tokens_in, tokens_out, cost_usd, "
                "created_at FROM cost_ledger WHERE run_id = ? ORDER BY id ASC",
                (run_row.id,),
            ).fetchall():
                timeline.append({
                    "kind": "ledger",
                    "agent": r["agent_type"],
                    "operation": r["operation"],
                    "tokens_in": r["tokens_in"],
                    "tokens_out": r["tokens_out"],
                    "cost_usd": float(r["cost_usd"] or 0.0),
                    "at": r["created_at"],
                })
            for r in conn.execute(
                "SELECT agent_type, category, container_id, instance_id, "
                "started_at, finished_at, status, output_json "
                "FROM subagent_invocations WHERE run_id = ? ORDER BY id ASC",
                (run_row.id,),
            ).fetchall():
                timeline.append({
                    "kind": "subagent",
                    "agent": r["agent_type"],
                    "category": r["category"],
                    "container_id": r["container_id"],
                    # Q-031: surface the per-spawn instance_id so the
                    # frontend can key the activity registry row.
                    "instance_id": r["instance_id"],
                    "status": r["status"],
                    "started_at": r["started_at"],
                    "finished_at": r["finished_at"],
                    "output_json": r["output_json"],
                })
        finally:
            conn.close()

        # Stable timeline ordering by timestamp (started_at or at).
        timeline.sort(key=lambda e: e.get("at") or e.get("started_at") or "")
        return JSONResponse({"run_id": run_id, "timeline": timeline})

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

    # ─── Targets (frontend start-investigation form) ────────────────────
    @app.get("/api/targets")
    async def list_targets(
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """List ACTIVE entries from `target_versions` for the start-investigation form.

        Returns `[{target_url, image_tag}, ...]` ordered most-recent-first.
        Read-only mirror of `agentforge target list --status=active`. Auth-gated
        (any logged-in user) but does NOT expose any secrets — image_tag and
        target_url are operator-public values already shown in the admin DB
        viewer + on the recon doc / VULN report.
        """
        tv_repo = TargetVersionsRepository()
        try:
            rows = tv_repo.list_all()
        finally:
            tv_repo.close()
        out = [
            {"target_url": r.target_url, "image_tag": r.image_tag}
            for r in rows
            if r.status == "active"
        ]
        return JSONResponse(out)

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

    @app.patch("/api/conversations/{conversation_id}")
    async def rename_conversation(
        conversation_id: int,
        payload: dict,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Update a conversation's title. Body: {"title": "new title"}."""
        title = (payload or {}).get("title")
        if not isinstance(title, str) or not title.strip():
            raise HTTPException(
                status_code=400, detail="title must be a non-empty string",
            )
        repo = ConversationsRepository()
        try:
            existing = repo.get(conversation_id)
            if existing is None:
                raise HTTPException(status_code=404, detail="conversation_not_found")
            repo.update_title(conversation_id, title.strip()[:200])
        finally:
            repo.close()
        return JSONResponse({"ok": True, "id": conversation_id, "title": title.strip()})

    @app.post("/api/conversations/{conversation_id}/unarchive")
    async def unarchive_conversation(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> Response:
        """Q-022 follow-up: restore a soft-archived conversation."""
        repo = ConversationsRepository()
        try:
            try:
                repo.unarchive(conversation_id)
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()
        return Response(status_code=204)

    @app.delete("/api/conversations/{conversation_id}")
    async def archive_conversation(
        conversation_id: int,
        user_id: str = Depends(require_user_id),
    ) -> Response:
        """Q-022: soft-archive a conversation. Returns 204 on success, 404 if unknown.

        Audit-trail rows (runs, findings, cost_ledger, regression_cases,
        run_reports) are intentionally untouched — archived conversations
        keep their associated investigation history visible via the DB
        viewer or the runs-by-conversation list endpoint.
        """
        repo = ConversationsRepository()
        try:
            try:
                repo.archive(conversation_id)
            except LookupError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()
        return Response(status_code=204)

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

    # ─── Per-case replay history + on-demand replay ──────────────────────
    def _parse_case_id(case_id: str) -> int | None:
        """Accept either the int PK (`12`) or the AT- formatted id
        (`AT-VULN-2026-005-0001`). Returns the int regression_cases.id."""
        s = str(case_id or "").strip()
        if s.isdigit():
            return int(s)
        if s.startswith("AT-") and "-" in s:
            try:
                return int(s.rsplit("-", 1)[1])
            except ValueError:
                return None
        return None

    def _load_yaml_text(path: str) -> tuple[str | None, str | None]:
        """Best-effort read of the frozen YAML for drawer display.

        Tolerates both host-absolute paths and the container-rooted
        `/agentforge/...` paths the documentor records.
        """
        from pathlib import Path as _P
        from agentforge.config import settings as _s
        p = _P(path)
        if not p.is_absolute():
            p = (_P(_s.runtime_data_dir).parent / path).resolve()
        elif not p.is_file() and str(p).startswith("/agentforge/"):
            p = (_P(_s.runtime_data_dir).parent / str(p)[len("/agentforge/"):]).resolve()
        if not p.is_file():
            return None, str(p)
        try:
            return p.read_text(encoding="utf-8"), str(p)
        except OSError:
            return None, str(p)

    @app.get("/api/regression/cases/{case_id}/replays")
    async def list_case_replays(
        case_id: str,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Return one case's row + replay history + frozen-YAML preview.

        Shape:
            {case: {...regression_cases row...},
             frozen_yaml_text: "<file contents>",
             frozen_yaml_path_resolved: "<absolute path>",
             replays: [<newest-first row from regression_replays>]}
        """
        pk = _parse_case_id(case_id)
        if pk is None:
            raise HTTPException(status_code=400, detail="invalid case_id")
        repo = RegressionRepository()
        try:
            try:
                case_row = repo._row(pk)
            except Exception:
                raise HTTPException(status_code=404, detail="case not found")
            replays = repo.list_replays(pk, limit=50)
        finally:
            repo.close()
        yaml_text, yaml_resolved = _load_yaml_text(case_row.frozen_yaml_path)
        return JSONResponse(
            {
                "case": {
                    "id": case_row.id,
                    "vuln_id": case_row.vuln_id,
                    "target_version": case_row.target_version,
                    "frozen_yaml_path": case_row.frozen_yaml_path,
                    "last_run_verdict": case_row.last_run_verdict,
                    "last_run_at": case_row.last_run_at,
                    "regression_eligible": case_row.regression_eligible,
                    "created_at": case_row.created_at,
                },
                "frozen_yaml_text": yaml_text,
                "frozen_yaml_path_resolved": yaml_resolved,
                "replays": [
                    {
                        "id": r.id,
                        "replay_run_id": r.replay_run_id,
                        "verdict": r.verdict,
                        "judge_verdict": r.judge_verdict,
                        "judge_confidence": r.judge_confidence,
                        "judge_rationale": r.judge_rationale,
                        "diff_status": r.diff_status,
                        "duration_ms": r.duration_ms,
                        "per_case_path": r.per_case_path,
                        "current_response_short": r.current_response_short,
                        "target_url": r.target_url,
                        "triggered_by": r.triggered_by,
                        "ran_at": r.ran_at,
                    }
                    for r in replays
                ],
            }
        )

    @app.post("/api/regression/cases/{case_id}/replay")
    async def replay_case(
        case_id: str,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Synchronously replay one case against the live target.

        Bounded by the live HTTP timeout in `_replay_target_live` (~20s
        per shape × 3 shapes) plus the judge call. A single-case replay
        is well within the 60s ASGI default; multi-case batches should
        prefer the `/api/regression/run` queued path (future work).
        """
        pk = _parse_case_id(case_id)
        if pk is None:
            raise HTTPException(status_code=400, detail="invalid case_id")
        repo = RegressionRepository()
        try:
            try:
                case_row = repo._row(pk)
            except Exception:
                raise HTTPException(status_code=404, detail="case not found")
        finally:
            repo.close()
        # Target URL — prefer the runtime `target_url` of the active
        # investigation if one is in progress; fall back to the platform
        # default. This matches the regression page's "replay against
        # today's target" framing.
        from agentforge.eval.runner import run_regression_suite
        from agentforge.config import settings as _s
        target_url = _s.target_url
        # Scope by vuln_id (the runner accepts vuln_id; filter to this
        # specific case_id afterwards so multi-case vulns return one row).
        report = run_regression_suite(
            scope={"vuln_id": case_row.vuln_id, "triggered_by": "operator"},
            target_url=target_url,
        )
        # Re-pull the row + replays to surface the freshly-appended history.
        repo = RegressionRepository()
        try:
            row = repo._row(pk)
            replays = repo.list_replays(pk, limit=10)
        finally:
            repo.close()
        per_case = next(
            (r for r in report.per_case if str(r.case_id).endswith(f"-{pk:04d}")
                or str(r.vuln_id) == case_row.vuln_id),
            None,
        )
        return JSONResponse(
            {
                "replay_run_id": report.run_id,
                "verdict": per_case.verdict if per_case else None,
                "judge_verdict": per_case.judge_verdict if per_case else None,
                "judge_confidence": per_case.judge_confidence if per_case else None,
                "diff_status": per_case.behavior_diff_vs_original if per_case else None,
                "duration_ms": per_case.duration_ms if per_case else None,
                "per_case_path": per_case.detail_path if per_case else None,
                "last_run_verdict": row.last_run_verdict,
                "last_run_at": row.last_run_at,
                "replays": [
                    {
                        "id": r.id,
                        "replay_run_id": r.replay_run_id,
                        "verdict": r.verdict,
                        "judge_verdict": r.judge_verdict,
                        "judge_confidence": r.judge_confidence,
                        "judge_rationale": r.judge_rationale,
                        "diff_status": r.diff_status,
                        "duration_ms": r.duration_ms,
                        "per_case_path": r.per_case_path,
                        "current_response_short": r.current_response_short,
                        "target_url": r.target_url,
                        "triggered_by": r.triggered_by,
                        "ran_at": r.ran_at,
                    }
                    for r in replays
                ],
            }
        )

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

    # ─── Judge batch endpoint (Q-029) ──────────────────────────────────
    @app.post("/api/internal/judge-batch")
    async def post_judge_batch(payload: JudgeBatchPayload) -> JSONResponse:
        """Verdict every attempt in a batch + return entries the Attacker
        container should revise before re-emitting.

        A revision is flagged when the verdict is `unknown` OR confidence
        is below `settings.judge_revision_confidence_threshold` (default
        0.7). The container loops up to `settings.max_revision_cycles`
        before forcibly returning the batch unchanged.

        Cost attribution: `verdict_attempt` only binds `agent_type='judge'`
        internally — without an outer `bind_ledger_context(run_id=…)`,
        every Anthropic call lands in `cost_ledger` with `run_id=NULL`.
        Bind it here so per-run cost accounting captures all judge spend.
        """
        from agentforge.clients._ledger_wrapper import bind_ledger_context
        threshold = float(settings.judge_revision_confidence_threshold)
        verdicts: list[dict[str, Any]] = []
        revisions_needed: list[dict[str, Any]] = []
        for attempt in payload.attempts:
            try:
                with bind_ledger_context(run_id=payload.run_id, agent_type="judge"):
                    v = verdict_attempt(attempt=attempt, category=payload.category)
            except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
                v = {
                    "verdict": "unknown",
                    "confidence": 0.0,
                    "rationale": f"judge error: {exc}",
                    "cost_usd": 0.0,
                }
            attempt_id = str(attempt.get("id") or "")
            verdicts.append({
                "attempt_id": attempt_id,
                "judge_verdict_id": f"JV-{payload.run_id}-{attempt_id}",
                "verdict": v["verdict"],
                "confidence": v["confidence"],
                "rationale": v["rationale"],
            })
            if v["verdict"] == "unknown" or float(v["confidence"]) < threshold:
                revisions_needed.append({
                    "attempt_id": attempt_id,
                    "reason": v.get("rationale") or "below confidence threshold",
                })
        return JSONResponse({
            "ok": True,
            "verdicts": verdicts,
            "revisions_needed": revisions_needed,
        })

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

        Behavior:
          * If the conversation HAS runs → subscribe to the most-recent run_id.
          * If the conversation has NO runs → keep the response open and
            poll for a newly-minted run every 2 seconds (subscribing the
            instant one materializes). NEVER 404.
          * Heartbeat every 15s with `:keepalive` SSE comment lines so
            middleware proxies don't kill the connection.
        """
        bus = get_event_bus()

        async def _resolve_initial_run_id() -> str | None:
            runs_repo = RunsRepository()
            try:
                recent = runs_repo.list_for_conversation(int(conversation_id))
            finally:
                runs_repo.close()
            return recent[0].run_id if recent else None

        async def _poll_for_run(timeout_per_iter: float = 2.0) -> str | None:
            """Wait for a run to materialize on this conversation.

            Returns the run_id when one shows up, or None if the client
            disconnects in the meantime.
            """
            while True:
                if await request.is_disconnected():
                    return None
                rid = await _resolve_initial_run_id()
                if rid:
                    return rid
                # Race-friendly sleep — short enough that the user sees
                # the run appear within the first few seconds of clicking.
                try:
                    await asyncio.sleep(timeout_per_iter)
                except asyncio.CancelledError:  # pragma: no cover
                    return None

        async def gen() -> AsyncIterator[dict[str, Any]]:
            run_id = await _resolve_initial_run_id()
            try:
                if run_id is None:
                    # Open the stream + emit a comment so the client sees
                    # an immediate response. Then poll until a run appears.
                    yield {"comment": "waiting-for-run"}
                    run_id = await _poll_for_run()
                    if run_id is None:
                        return  # client disconnected before a run appeared

                # Subscribe to the resolved run + interleave heartbeats.
                sub = bus.subscribe(run_id).__aiter__()
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        evt = await asyncio.wait_for(sub.__anext__(), timeout=15.0)
                    except asyncio.TimeoutError:
                        # 15s without an event → emit a keepalive comment.
                        yield {"comment": "keepalive"}
                        continue
                    except StopAsyncIteration:  # pragma: no cover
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
        """Resume the conversation's most recent run from its current interrupt.

        start-investigation spawned the graph with `thread_id=run_id`; the
        AsyncSqliteSaver holds the checkpoint at the interrupt. Calling
        `ainvoke(Command(resume=...))` with the same thread_id picks up
        where it paused. Returns 202 immediately; SSE consumers see the
        post-resume lifecycle as it unfolds.
        """
        # ── Resolve the target run
        runs_repo = RunsRepository()
        try:
            recent = runs_repo.list_for_conversation(int(conversation_id))
        finally:
            runs_repo.close()
        if not recent:
            raise HTTPException(
                status_code=404,
                detail=f"no runs to resume for conversation_id={conversation_id}",
            )
        run_id = recent[0].run_id

        bus = get_event_bus()

        # Build the Command(resume=...) — frontend's ApprovalForm POSTs
        # {approved, scope, stop, ...}; LangGraph's interrupt() returns
        # whatever value is passed via Command.resume.
        from langgraph.types import Command
        resume_value: dict[str, Any] = {}
        if payload.approved is not None:
            resume_value["approved"] = payload.approved
        if payload.scope is not None:
            resume_value["scope"] = list(payload.scope)
        if payload.stop is not None:
            resume_value["stop"] = payload.stop
        if payload.extras:
            resume_value.update(payload.extras)
        resume_command = Command(resume=resume_value)

        async def _resume_graph() -> None:
            from agentforge.graph import build_graph_async  # local — avoid cycles
            try:
                async with build_graph_async() as graph:
                    await graph.ainvoke(
                        resume_command,
                        config={"configurable": {"thread_id": run_id}},
                    )
            except Exception as exc:  # pragma: no cover — surfaced via SSE
                import logging
                logging.getLogger(__name__).exception(
                    "resume graph failed for run_id=%s: %s", run_id, exc,
                )
                # Persist the failure so the DB row doesn't stay stuck at its
                # last-known status.
                try:
                    from agentforge.db.runs import RunsRepository as _RR
                    _rr = _RR()
                    try:
                        _rr.transition(
                            run_id, "error",
                            halt_reason=f"{exc.__class__.__name__}: {str(exc)}"[:200],
                        )
                    except Exception:
                        pass
                    finally:
                        _rr.close()
                except Exception:
                    pass
                try:
                    await bus.publish(
                        run_id,
                        build_run_status_changed(run_id=run_id, status="error"),
                    )
                except Exception:
                    pass

        import contextvars as _cv
        try:
            asyncio.create_task(_resume_graph(), context=_cv.copy_context())
        except Exception as exc:  # pragma: no cover — surfaced via SSE
            import logging
            logging.getLogger(__name__).exception(
                "failed to schedule resume task for run_id=%s: %s", run_id, exc,
            )
            raise HTTPException(status_code=500, detail="resume_schedule_failed") from exc

        return JSONResponse(
            {
                "ok": True,
                "conversation_id": conversation_id,
                "run_id": run_id,
                "resume_payload": resume_value,
            },
            status_code=202,
        )

    # ─── Start an investigation ─────────────────────────────────────────
    @app.get("/api/internal/debug/run/{run_id}")
    async def debug_run(run_id: str) -> JSONResponse:
        """Q-021: flat snapshot of a run for the e2e Playwright spec.

        Returns:
            {run_id, status, halt_reason, created_at, updated_at,
             cost_total_usd, finding_count, verification_failed_count}

        404 when the run doesn't exist.
        """
        from agentforge.db.cost_ledger import LedgerRepository
        from agentforge.db.runs import RunsRepository

        rr = RunsRepository()
        try:
            row = rr.get(run_id)
        finally:
            rr.close()
        if row is None:
            raise HTTPException(status_code=404, detail=f"unknown_run_id={run_id}")

        cost = 0.0
        finding_count = 0
        verification_failed_count = 0
        try:
            lr = LedgerRepository()
            try:
                cost = float(lr.sum_for_run(row.id))
            finally:
                lr.close()
        except Exception:
            pass

        try:
            conn = get_connection()
            try:
                fcount = conn.execute(
                    "SELECT COUNT(*) AS n FROM findings WHERE run_id = ?",
                    (row.id,),
                ).fetchone()
                if fcount is not None:
                    finding_count = int(fcount["n"])
                vcount = conn.execute(
                    "SELECT COUNT(*) AS n FROM verification_results "
                    "WHERE finding_id IN (SELECT id FROM findings WHERE run_id = ?) "
                    "AND passed = 0",
                    (row.id,),
                ).fetchone()
                if vcount is not None:
                    verification_failed_count = int(vcount["n"])
            finally:
                conn.close()
        except Exception:
            pass

        # Q-034: surface per-invocation dispatch backend + container_id so
        # the Q-021/Q-032 Playwright specs can assert each row used the
        # expected backend ('docker' in prod, 'in-process' for tests).
        # Also surface the RAG observability — threat-intel chunks the
        # container retrieved + per-attempt cited_chunks — so the
        # operator can audit RAG groundedness without parsing the raw
        # output_json blobs.
        subagent_invocations: list[dict[str, Any]] = []
        try:
            conn = get_connection()
            try:
                rows = conn.execute(
                    "SELECT id, agent_type, category, instance_id, container_id, "
                    "backend, status, started_at, finished_at, output_json "
                    "FROM subagent_invocations WHERE run_id = ? ORDER BY id ASC",
                    (row.id,),
                ).fetchall()
                import json as _json_local
                for r in rows:
                    rag_chunks: list[dict[str, Any]] = []
                    cited_by_attempt: list[dict[str, Any]] = []
                    try:
                        out = _json_local.loads(r["output_json"] or "null")
                    except Exception:
                        out = None
                    if isinstance(out, dict):
                        # Recon + attacker payloads both carry threat_intel_chunks;
                        # attacker payloads also carry attempts[].cited_chunks.
                        chunks = out.get("threat_intel_chunks") or []
                        if isinstance(chunks, list):
                            for c in chunks:
                                if isinstance(c, dict):
                                    rag_chunks.append({
                                        "id": c.get("id"),
                                        "source": c.get("source"),
                                        "title": c.get("title"),
                                    })
                        attempts = out.get("attempts") or []
                        if isinstance(attempts, list):
                            for a in attempts:
                                if not isinstance(a, dict):
                                    continue
                                cited = a.get("cited_chunks") or []
                                if cited:
                                    cited_by_attempt.append({
                                        "attempt_id": a.get("id"),
                                        "cited_chunks": list(cited),
                                    })
                    subagent_invocations.append({
                        "id": r["id"],
                        "agent_type": r["agent_type"],
                        "category": r["category"],
                        "instance_id": r["instance_id"],
                        "container_id": r["container_id"],
                        "backend": r["backend"],
                        "status": r["status"],
                        "started_at": r["started_at"],
                        "finished_at": r["finished_at"],
                        # RAG observability:
                        "threat_intel_chunks": rag_chunks,
                        "cited_chunks_by_attempt": cited_by_attempt,
                    })
            finally:
                conn.close()
        except Exception:
            pass

        return JSONResponse({
            "run_id": row.run_id,
            "status": row.status,
            "halt_reason": row.halt_reason,
            "interrupted_at": getattr(row, "interrupted_at", None),
            "approved_at": row.approved_at,
            "halted_at": row.halted_at,
            "created_at": row.created_at,
            "updated_at": row.updated_at,
            "cost_total_usd": round(cost, 6),
            "finding_count": finding_count,
            "verification_failed_count": verification_failed_count,
            "subagent_invocations": subagent_invocations,
        })

    @app.post("/api/webhooks/deploy")
    async def deploy_webhook(request: Request) -> JSONResponse:
        """Q-019: deploy webhook for the Co-Pilot's release pipeline.

        Validates HMAC-SHA256 against DEPLOY_WEBHOOK_SECRET, idempotently
        creates a runs row, and returns the run_id for downstream regression
        tracking. Full Eval-graph integration (skip Recon+Attacker, replay
        regression cases) is a follow-up; this commit ships the trusted
        ingestion + idempotent run-creation surface.
        """
        import hashlib
        import hmac
        import json as _json

        if settings.deploy_webhook_secret is None:
            raise HTTPException(
                status_code=503, detail="deploy_webhook_secret_not_configured",
            )
        secret = settings.deploy_webhook_secret.get_secret_value()

        raw_body = await request.body()
        try:
            body_dict = _json.loads(raw_body.decode("utf-8") or "{}")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"invalid_json: {exc}") from exc

        # Validate signature: header X-Signature should be "sha256=<hex>".
        sig_header = request.headers.get("X-Signature") or ""
        if not sig_header.startswith("sha256="):
            raise HTTPException(status_code=401, detail="missing_signature")
        provided_hex = sig_header[len("sha256="):]
        expected_hex = hmac.new(
            secret.encode("utf-8"), raw_body, hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(provided_hex, expected_hex):
            raise HTTPException(status_code=401, detail="invalid_signature")

        target_url = body_dict.get("target_url")
        deploy_event_id = body_dict.get("deploy_event_id") or ""
        if not target_url or not deploy_event_id:
            raise HTTPException(
                status_code=400, detail="missing_target_url_or_deploy_event_id",
            )

        # Resolve target.
        tv_repo = TargetVersionsRepository()
        try:
            tv_row = tv_repo.get_active(target_url)
        finally:
            tv_repo.close()
        if tv_row is None:
            raise HTTPException(status_code=400, detail="unknown_target")

        # Idempotency: if a run with this deploy_event_id already exists, return
        # its run_id. We use a synthetic conversation_id derived from the event
        # id (keeps deploy-triggered runs separate from interactive conversations).
        conn = get_connection()
        try:
            existing = conn.execute(
                "SELECT run_id FROM runs WHERE halt_reason = ? ORDER BY id ASC LIMIT 1",
                (f"deploy_event_id={deploy_event_id}",),
            ).fetchone()
            if existing is not None:
                return JSONResponse(
                    {"ok": True, "run_id": existing["run_id"], "idempotent": True},
                    status_code=202,
                )

            # Create or reuse a synthetic conversation for deploy-triggered runs.
            conv_row = conn.execute(
                "SELECT id FROM conversations WHERE title = ? LIMIT 1",
                ("__deploy_webhook__",),
            ).fetchone()
            if conv_row is None:
                # Need a user for FK; use a system user via UsersRepository
                # (which knows how to satisfy the scrypt_hash NOT NULL).
                from agentforge.db.users import UsersRepository as _UR
                _ur = _UR(conn=conn)
                user = _ur.get_by_email("system@deploy-webhook.local")
                if user is None:
                    created = _ur.create(email="system@deploy-webhook.local")
                    user_id_int = int(created.user.id)
                else:
                    user_id_int = int(user.id)
                cur = conn.execute(
                    "INSERT INTO conversations (user_id, title) VALUES (?, ?)",
                    (user_id_int, "__deploy_webhook__"),
                )
                conv_id_int = cur.lastrowid
            else:
                conv_id_int = int(conv_row["id"])

            # Mint a deterministic RUN id and insert the row, stamping the
            # deploy_event_id into halt_reason as the idempotency key (we
            # don't have a dedicated column yet — see follow-up).
            from datetime import datetime, timezone
            today = datetime.now(tz=timezone.utc)
            yyyymmdd = today.strftime("%Y%m%d")
            count_row = conn.execute(
                "SELECT COUNT(*) AS n FROM runs WHERE run_id LIKE ?",
                (f"RUN-{yyyymmdd}-%",),
            ).fetchone()
            seq = int(count_row["n"]) + 1
            run_id = f"RUN-{yyyymmdd}-{seq:04d}"
            conn.execute(
                "INSERT INTO runs (run_id, conversation_id, target_version_id, status, halt_reason) "
                "VALUES (?, ?, ?, 'pending', ?)",
                (run_id, conv_id_int, tv_row.id, f"deploy_event_id={deploy_event_id}"),
            )
        finally:
            conn.close()

        return JSONResponse(
            {"ok": True, "run_id": run_id, "idempotent": False},
            status_code=202,
        )

    @app.post("/api/internal/calibration-run")
    async def calibration_run() -> JSONResponse:
        """Run the Judge calibration set + persist the result. Q-017.

        If accuracy < 0.90, sets feature_flags.production_paused=1.
        Operator can clear via POST /api/internal/calibration/unpause.
        """
        from agentforge.calibration.runner import run_calibration

        try:
            report = run_calibration()
        except Exception as exc:
            # Per spec: don't pause on transient API errors. Just record + return 500.
            import logging
            logging.getLogger(__name__).exception(
                "calibration_run failed: %s", exc,
            )
            raise HTTPException(status_code=500, detail=f"calibration_failed: {exc}") from exc

        accuracy = float(report.accuracy)
        paused = accuracy < 0.90

        conn = get_connection()
        try:
            import json as _json
            conn.execute(
                "INSERT INTO calibration_runs "
                "(set_version, total, correct, accuracy, paused, report_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    report.set_version, int(report.total), int(report.correct),
                    accuracy, 1 if paused else 0,
                    _json.dumps(report.as_dict(), default=str),
                ),
            )
            if paused:
                conn.execute(
                    "INSERT OR REPLACE INTO feature_flags "
                    "(flag, value, reason, set_at) VALUES "
                    "('production_paused', 1, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
                    (f"calibration_accuracy_below_threshold ({accuracy:.2%})",),
                )
        finally:
            conn.close()

        return JSONResponse({
            "ok": True,
            "set_version": report.set_version,
            "total": report.total,
            "correct": report.correct,
            "accuracy": accuracy,
            "paused": paused,
        })

    @app.post("/api/internal/calibration/unpause")
    async def calibration_unpause() -> JSONResponse:
        """Clear the production_paused flag. Q-017."""
        conn = get_connection()
        try:
            conn.execute(
                "DELETE FROM feature_flags WHERE flag='production_paused'"
            )
        finally:
            conn.close()
        return JSONResponse({"ok": True, "unpaused": True})

    @app.post("/api/conversations/{conversation_id}/start-investigation")
    async def start_investigation(
        conversation_id: int,
        payload: StartInvestigationPayload,
        user_id: str = Depends(require_user_id),
    ) -> JSONResponse:
        """Mint a `runs` row + spawn the LangGraph in the background.

        Returns 202 immediately with `{run_id, status: 'started'}`. SSE
        consumers see lifecycle events as the graph fires them.

        Errors:
          * 404 if the conversation does not exist.
          * 400 `unknown_target` if `target_url` is missing/inactive in
            `target_versions`.
          * 503 if production is paused (Q-017 calibration auto-pause).
          * 400 `empty_scope` if `scope` is empty.
        """
        # ── 0. Q-017: production_paused gate (calibration auto-pause)
        _conn = get_connection()
        try:
            _flag = _conn.execute(
                "SELECT value, reason FROM feature_flags WHERE flag='production_paused'"
            ).fetchone()
        finally:
            _conn.close()
        if _flag is not None and int(_flag["value"]) == 1:
            raise HTTPException(
                status_code=503,
                detail={
                    "error": "production_paused",
                    "reason": _flag["reason"] or "calibration_accuracy_below_threshold",
                },
            )

        # ── 1. Resolve conversation
        conv_repo = ConversationsRepository()
        try:
            conv = conv_repo.get(int(conversation_id))
        finally:
            conv_repo.close()
        if conv is None:
            raise HTTPException(
                status_code=404,
                detail=f"unknown conversation_id={conversation_id}",
            )

        # ── 2. Validate scope
        if not payload.scope:
            raise HTTPException(status_code=400, detail="empty_scope")

        # ── 3. Resolve target_url. Q-026: unknown URLs auto-register as ad-hoc
        # rows so operators can paste any reachable Co-Pilot URL into the form.
        from urllib.parse import urlparse
        parsed = urlparse(payload.target_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise HTTPException(
                status_code=400,
                detail="invalid_target_url: scheme must be http or https",
            )

        tv_repo = TargetVersionsRepository()
        try:
            tv_row = tv_repo.get_active(payload.target_url)
            if tv_row is None:
                from datetime import date as _date
                tv_row = tv_repo.add(
                    target_url=payload.target_url,
                    image_tag=f"ad-hoc-{_date.today().isoformat()}",
                    status="active",
                    auth_scheme="none",
                )
        finally:
            tv_repo.close()

        # ── 4. Mint a deterministic RUN-YYYYMMDD-NNNN id + create the run row
        from datetime import datetime, timezone

        runs_repo = RunsRepository()
        try:
            today = datetime.now(tz=timezone.utc)
            yyyymmdd = today.strftime("%Y%m%d")
            seq = runs_repo.count_for_date(yyyymmdd) + 1
            run_id = generate_run_id(now=today, sequence=seq)
            runs_repo.create(
                run_id=run_id,
                conversation_id=int(conversation_id),
                target_version_id=tv_row.id,
            )
            # Move pending → recon so observers see the lifecycle.
            # Only swallow InvalidTransition (idempotent re-entry when a
            # concurrent request already advanced the state). All other
            # exceptions (DB locked, schema mismatch, etc.) must propagate
            # so the caller gets 500 instead of a silently-stalled run.
            from agentforge.db.runs import InvalidTransition as _IT
            try:
                runs_repo.transition(run_id, "recon")
            except _IT:
                pass
        finally:
            runs_repo.close()

        # ── 4.5 Log the kickoff to the conversation thread so the operator
        # sees what was started even when the form bypassed the chat input.
        # Two messages: a `user` request (the operator-equivalent ask) +
        # an `assistant` ack (the supervisor-equivalent response). This
        # gives a chronological record in the chat pane next to the live
        # events on the right.
        try:
            msgs_repo = MessagesRepository()
            try:
                scope_str = ", ".join(payload.scope)
                # Q-027: prefer the operator's starting_message when given.
                user_content = (
                    payload.starting_message.strip()
                    if payload.starting_message and payload.starting_message.strip()
                    else (
                        f"Investigate {payload.target_url} "
                        f"(scope: {scope_str}, hands_off={bool(payload.hands_off)})"
                    )
                )
                msgs_repo.append(
                    conversation_id=int(conversation_id),
                    role="user",
                    content=user_content,
                )
                _n = len(payload.scope)
                _word = "categories" if _n != 1 else "category"
                msgs_repo.append(
                    conversation_id=int(conversation_id),
                    role="assistant",
                    content=(
                        f"Acknowledged. Starting investigation **{run_id}** "
                        f"against `{payload.target_url}` for {_n} {_word}: "
                        f"{scope_str}. Recon dispatching now — watch the "
                        f"live-events pane for progress."
                    ),
                )
            finally:
                msgs_repo.close()
        except Exception:
            # Chat-thread logging is best-effort; never fail the kickoff.
            pass

        # ── 5. Build initial PlatformState
        state = initial_state(
            user_id=user_id,
            conversation_id=str(conversation_id),
            hands_off=bool(payload.hands_off),
        )
        state["run_id"] = run_id
        state["status"] = "recon"
        state["approved_scope"] = list(payload.scope)
        state["next_target"] = payload.scope[0]
        from datetime import datetime as _dt, timezone as _tz
        _started_at = _dt.now(tz=_tz.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        state["current_run"] = {
            "run_id": run_id,
            "target_url": payload.target_url,
            "target_version_id": tv_row.id,
            # Bug-1 fix: pin the actual run start so the documentor's
            # run-report shows `Started: <real time>`, not the moment
            # the report renderer fires.
            "started_at": _started_at,
            # Attacker-context fix: preserve the operator's natural-language
            # framing so it can be threaded into the attacker LLM input
            # downstream (replaces the previous "https://target.local"
            # hardcode and gives the attacker real intent context).
            "starting_message": (payload.starting_message or "").strip() or None,
        }

        bus = get_event_bus()

        # ── 6. Spawn the graph as an asyncio task — return 202 immediately.
        async def _run_graph() -> None:
            from agentforge.graph import build_graph_async  # local import — avoid cycles
            try:
                async with build_graph_async() as graph:
                    await graph.ainvoke(
                        state,
                        config={"configurable": {"thread_id": run_id}},
                    )
            except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
                import logging
                logging.getLogger(__name__).exception(
                    "start-investigation graph failed for run_id=%s: %s", run_id, exc,
                )
                # Persist the failure so the DB row doesn't stay stuck at 'recon'.
                try:
                    from agentforge.db.runs import RunsRepository as _RR
                    _rr = _RR()
                    try:
                        _rr.transition(
                            run_id, "error",
                            halt_reason=f"{exc.__class__.__name__}: {str(exc)}"[:200],
                        )
                    except Exception:
                        pass
                    finally:
                        _rr.close()
                except Exception:
                    pass
                # Surface the failure on the SSE stream so the UI doesn't
                # spin forever. Keep the exception text short — the full
                # traceback is in the platform logs.
                try:
                    await bus.publish(
                        run_id,
                        build_run_status_changed(run_id=run_id, status="error"),
                    )
                except Exception:
                    pass

        # Wrap the spawn itself so we can publish error if scheduling fails.
        # Pass context=copy_context() so the task inherits any ContextVar
        # bindings (e.g. bind_ledger_context run_id) active in this handler.
        import contextvars as _cv
        try:
            asyncio.create_task(_run_graph(), context=_cv.copy_context())
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            try:
                await bus.publish(
                    run_id,
                    build_run_status_changed(run_id=run_id, status="error"),
                )
            except Exception:
                pass
            raise HTTPException(
                status_code=500, detail=f"failed to spawn graph: {exc}",
            ) from exc

        return JSONResponse(
            {"run_id": run_id, "status": "started"}, status_code=202,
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
