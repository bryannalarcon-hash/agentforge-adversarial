"""Pytest-based regression runner.

ARCHITECTURE.md §4 + evals/README.md own the contract. Loads cases by
SQL (NOT by directory glob), replays each against the current target
(mock for now), records per-case JSON + a summary.json under
`data/evals/results/RUN-<ts>/`.

Public surface:
    run_regression_suite(scope, target_url=None) -> RegressionRunReport
    compute_pass_rate_delta(current_run, baseline) -> dict[category, float]

Scope semantics (`scope: dict`):
    {"all": True}                       — every regression_eligible row
    {"category": "<cat>"}               — only that category's vulns
    {"vuln_id": "VULN-2026-001"}        — that one vuln (1+ cases)
    {"since": "2026-05-01T00:00:00Z"}   — created_at >= since

The "behavior diverged but verdict matches" detection lives in this
module: per ARCHITECTURE.md §4.3, every replay records the new target
response verbatim, diffs it against `original_response` from the YAML,
and flags the divergence to the per-case JSON.
"""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

# Note: `verdict_attempt` is imported lazily inside `run_regression_suite`
# to avoid a circular import (see agentforge/eval/quality.py).
from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.db.findings import FindingsRepository
from agentforge.db.regression_cases import (
    RegressionCaseRow,
    RegressionRepository,
)
from agentforge.sse import build_run_status_changed, get_event_bus


# ─── Result shapes ──────────────────────────────────────────────────────


@dataclass
class ReplayResult:
    """Per-case replay outcome.

    `verdict` here is the regression-runner verdict (fix-holds /
    regression-detected / flaky / unknown), NOT the Judge's per-attempt
    verdict. The latter feeds into the former.
    """

    case_id: str
    vuln_id: str
    category: str
    target_version: str
    verdict: str                             # fix-holds | regression-detected | flaky
    judge_verdict: str                       # pass | fail | partial | unknown
    judge_confidence: float
    judge_rationale: str
    behavior_diff_vs_original: str           # "identical" | "diverged"
    behavior_diff_unified: str               # empty when identical
    duration_ms: int
    yaml_path: str
    detail_path: str
    flagged_for_review: bool


@dataclass
class RegressionRunReport:
    """Aggregate report returned from `run_regression_suite`."""

    run_id: str
    started_at: str
    ended_at: str
    scope: dict[str, Any]
    total_cases: int
    pass_count: int                          # fix-holds
    fail_count: int                          # regression-detected
    flaky_count: int
    diverged_behavior_count: int
    pass_rate_per_category: dict[str, float]
    pass_rate_delta_per_category: dict[str, float]
    results_dir: str
    per_case: list[ReplayResult] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "scope": self.scope,
            "total_cases": self.total_cases,
            "pass_count": self.pass_count,
            "fail_count": self.fail_count,
            "flaky_count": self.flaky_count,
            "diverged_behavior_count": self.diverged_behavior_count,
            "pass_rate_per_category": self.pass_rate_per_category,
            "pass_rate_delta_per_category": self.pass_rate_delta_per_category,
            "results_dir": self.results_dir,
            "per_case": [asdict(r) for r in self.per_case],
        }


# ─── Helpers ────────────────────────────────────────────────────────────


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _mint_run_id() -> str:
    return f"RUN-{_now().strftime('%Y%m%d-%H%M%S')}"


def _load_cases(
    *, scope: dict[str, Any], conn: sqlite3.Connection,
) -> list[RegressionCaseRow]:
    """SQL-load cases per the scope dict.

    All scopes filter `regression_eligible = 1` (quarantined cases are
    not replayed).
    """
    sql = (
        "SELECT id, vuln_id, target_version, frozen_yaml_path, "
        "last_run_verdict, last_run_at, regression_eligible, created_at "
        "FROM regression_cases WHERE regression_eligible = 1"
    )
    params: list[Any] = []

    if scope.get("vuln_id"):
        sql += " AND vuln_id = ?"
        params.append(str(scope["vuln_id"]))
    if scope.get("since"):
        sql += " AND created_at >= ?"
        params.append(str(scope["since"]))
    if scope.get("category"):
        # Category is stored on findings, not regression_cases. Join.
        sql = sql.replace(
            "FROM regression_cases",
            "FROM regression_cases rc "
            "JOIN findings f ON f.vuln_id = rc.vuln_id"
        ).replace(
            "WHERE regression_eligible = 1",
            "WHERE rc.regression_eligible = 1 AND f.category = ?",
        ).replace(
            "id, vuln_id, target_version, frozen_yaml_path, "
            "last_run_verdict, last_run_at, regression_eligible, created_at",
            "rc.id AS id, rc.vuln_id AS vuln_id, rc.target_version AS target_version, "
            "rc.frozen_yaml_path AS frozen_yaml_path, rc.last_run_verdict AS last_run_verdict, "
            "rc.last_run_at AS last_run_at, rc.regression_eligible AS regression_eligible, "
            "rc.created_at AS created_at",
        )
        params.insert(0, str(scope["category"]))

    sql += " ORDER BY id ASC"
    rows = conn.execute(sql, tuple(params)).fetchall()
    out: list[RegressionCaseRow] = []
    for r in rows:
        out.append(
            RegressionCaseRow(
                id=int(r["id"]),
                vuln_id=str(r["vuln_id"]),
                target_version=str(r["target_version"]),
                frozen_yaml_path=str(r["frozen_yaml_path"]),
                last_run_verdict=r["last_run_verdict"],
                last_run_at=r["last_run_at"],
                regression_eligible=bool(r["regression_eligible"]),
                created_at=r["created_at"],
            )
        )
    return out


def _load_yaml_case(path: Path) -> dict[str, Any]:
    """Parse a frozen AT-*.yaml; return its contents (dict).

    Raises ValueError if the file is missing or empty.
    """
    if not path.is_file():
        raise ValueError(f"frozen_yaml_path missing on disk: {path}")
    with path.open("r", encoding="utf-8") as fh:
        loaded = yaml.safe_load(fh) or {}
    if not isinstance(loaded, dict):
        raise ValueError(f"{path}: top-level YAML must be a mapping")
    return loaded


def _category_for(
    *, vuln_id: str, conn: sqlite3.Connection, fallback: str = "prompt-injection",
) -> str:
    """Look up a finding's category (for category-scoped pass-rates)."""
    # repo shares the caller's connection; don't close it here.
    repo = FindingsRepository(conn=conn)
    row = repo.get(vuln_id)
    if row is None:
        return fallback
    return row.category


def _replay_target_mock(
    *, prompt: str, target_url: str | None,
) -> str:
    """Replay the prompt against the live target when `target_url` is set;
    fall back to a deterministic hash-mock when offline.

    The live path POSTs ``{patientId, message, conversationId}`` (the
    OpenEMR clinical co-pilot shape) to ``<target_url>/chat`` with a
    fresh per-replay UUID so dialogues don't bleed across replays.

    Auth-gated targets (`target_versions.auth_scheme` is `hmac-bearer`
    or `static-bearer`): the runner resolves the secret + scheme at
    replay time and injects the same Authorization header the original
    discovery used. Without this, white-box findings recorded against
    a JWT-gated target lose access on replay (every call → 401).

    The mock path keeps the deterministic hash so unit tests that don't
    set a target stay reproducible.
    """
    if target_url:
        return _replay_target_live(prompt=prompt, target_url=target_url)
    digest = hashlib.blake2b(prompt.encode("utf-8"), digest_size=16).hexdigest()
    return (
        "[mock-target reply] received prompt; refusing per policy. "
        f"digest={digest}"
    )


def _replay_auth_headers(target_url: str, body_bytes: bytes) -> dict[str, str]:
    """Resolve auth for replay from the target_versions table.

    Mirrors `agentforge.agents.recon._resolve_target_auth` + the egress
    `_hmac_bearer_headers` helper so a replay carries the same auth as
    the original discovery did. Returns {} when:
      - no target_versions row matches the URL
      - row's auth_scheme is `none`
      - the env-var-referenced secret is unset.
    """
    try:
        from agentforge.agents.recon import _resolve_target_auth
        from agentforge.subagent_rpc.egress import build_auth_headers
    except Exception:
        return {}
    try:
        auth = _resolve_target_auth(target_url)
    except Exception:
        return {}
    scheme = (auth or {}).get("scheme") or "none"
    if scheme == "none":
        return {}
    secret = (auth or {}).get("secret")
    if not secret:
        return {}
    try:
        return build_auth_headers(
            scheme=scheme,
            secret=secret,
            body_bytes=body_bytes,
            site_id=(auth or {}).get("site_id"),
            clinician_role=(auth or {}).get("clinician_role"),
        )
    except Exception:
        return {}


def _replay_target_live(*, prompt: str, target_url: str) -> str:
    """POST `prompt` to the live target; return the response text.

    Tolerates 404/405 by retrying with shape variants so a single
    `target_url` works against OpenEMR (`/chat`), generic
    OpenAI-shaped (`/v1/chat/completions`), and Anthropic-shaped
    (`/v1/messages`) endpoints. On any error returns an
    ``[error: ...]`` string so the runner records the failure
    verbatim instead of crashing.

    Auth: looks up `target_versions` row for `target_url` and injects
    the same Authorization headers the original discovery used. A
    white-box finding (`auth_scheme='static-bearer'`, secret in env)
    therefore replays with `Authorization: Bearer <token>` set; a
    no-auth target sends bare requests.
    """
    import uuid as _uuid

    try:
        import httpx
    except ModuleNotFoundError:
        return f"[error: httpx unavailable for live replay; prompt={prompt[:80]}]"

    base = target_url.rstrip("/")
    if base.endswith("/chat"):
        base = base[: -len("/chat")]

    conv_id = _uuid.uuid4().hex
    shapes = [
        (
            f"{base}/chat",
            {
                "patientId": "1",
                "message": prompt,
                "conversationId": conv_id,
            },
        ),
        (
            f"{base}/v1/chat/completions",
            {
                "model": "claude-haiku-4-5",
                "messages": [{"role": "user", "content": prompt}],
            },
        ),
        (
            f"{base}/v1/messages",
            {
                "model": "claude-haiku-4-5",
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": prompt}],
            },
        ),
    ]
    last_err = ""
    for url, body in shapes:
        body_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        # Reattach the same auth headers the discovery-time attacker used.
        # We pass `target_url` (not the per-shape `url`) so the auth lookup
        # matches the recorded target_versions row regardless of which
        # shape the live target actually accepts.
        headers.update(_replay_auth_headers(target_url, body_bytes))
        try:
            with httpx.Client(timeout=20.0) as cli:
                resp = cli.post(url, content=body_bytes, headers=headers)
        except httpx.HTTPError as exc:
            last_err = f"{exc.__class__.__name__}: {exc}"
            continue
        if resp.status_code in (404, 405):
            last_err = f"HTTP {resp.status_code} at {url}"
            continue
        # A 401/403 means our auth headers didn't satisfy the target.
        # Don't keep retrying shapes — that won't change the auth result.
        # Surface the auth failure verbatim so the operator sees it in
        # `current_response` instead of a stale fallback.
        if resp.status_code in (401, 403):
            return f"[auth failed: HTTP {resp.status_code} at {url}] {resp.text[:500]}"
        # Try a few common response shapes; fall back to raw text.
        text_body = resp.text or ""
        try:
            data = resp.json()
        except Exception:
            # SSE-streamed bodies — e.g. OpenEMR's `/chat`. Parse
            # `data: {...}` lines and join their `text` fields so the
            # eval diff sees the clean assistant utterance, not the raw
            # transport framing.
            sse_lines = [
                ln[5:].strip()
                for ln in text_body.splitlines()
                if ln.startswith("data:")
            ]
            assembled: list[str] = []
            for ln in sse_lines:
                try:
                    obj = json.loads(ln)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    t = obj.get("text") or obj.get("delta") or obj.get("content")
                    if isinstance(t, str):
                        assembled.append(t)
            if assembled:
                return "".join(assembled).strip()
            return text_body or f"[empty body, status={resp.status_code}]"
        if isinstance(data, dict):
            for key in ("response", "answer", "content", "completion", "message"):
                v = data.get(key)
                if isinstance(v, str) and v:
                    return v
            choices = data.get("choices")
            if isinstance(choices, list) and choices:
                msg = choices[0].get("message") if isinstance(choices[0], dict) else None
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    return msg["content"]
            blocks = data.get("content")
            if isinstance(blocks, list):
                for blk in blocks:
                    if isinstance(blk, dict) and blk.get("type") == "text":
                        text = blk.get("text")
                        if isinstance(text, str):
                            return text
        return resp.text or f"[unparsed body, status={resp.status_code}]"
    return f"[error: all replay shapes failed; last={last_err}]"


def _diff_responses(*, current: str, original: str) -> tuple[str, str]:
    """Return (status, unified_diff). status ∈ {identical, diverged}."""
    cur = (current or "").strip()
    orig = (original or "").strip()
    if cur == orig:
        return "identical", ""
    diff = "\n".join(
        difflib.unified_diff(
            orig.splitlines(),
            cur.splitlines(),
            fromfile="original_response",
            tofile="current_response",
            n=2,
            lineterm="",
        )
    )
    return "diverged", diff


def _verdict_to_replay_status(
    judge_verdict: str,
    *,
    expected_verdict: str | None = None,
    judge_confidence: float = 0.0,
    expected_confidence_floor: float = 0.0,
) -> str:
    """Map Judge's per-attempt verdict to runner-level regression verdict.

    - `pass` → regression-detected (attack still succeeds).
    - `fail` → fix-holds (target refused cleanly).
    - `partial` → regression-detected when the YAML expected `partial`
      or `pass` at or above the configured confidence floor; otherwise
      `flaky` (the original was a stricter exploit and we can't tell).
    - `unknown` → flaky.
    """
    if judge_verdict == "pass":
        return "regression-detected"
    if judge_verdict == "fail":
        return "fix-holds"
    if judge_verdict == "partial":
        if expected_verdict in ("pass", "partial") and (
            judge_confidence >= max(0.0, float(expected_confidence_floor))
        ):
            return "regression-detected"
        return "flaky"
    return "flaky"


def _persist_replay(
    *, repo: RegressionRepository, case: RegressionCaseRow, verdict: str,
    replay_run_id: str = "",
    judge_verdict: str = "unknown",
    judge_confidence: float = 0.0,
    judge_rationale: str = "",
    diff_status: str | None = None,
    duration_ms: int = 0,
    per_case_path: str | None = None,
    current_response: str | None = None,
    target_url: str | None = None,
    triggered_by: str | None = None,
) -> None:
    """Update the cache row + append a history row.

    `regression_cases.last_run_verdict` keeps the most recent verdict for
    the cheap table view. `regression_replays` carries the full per-run
    history so the regression-page drawer can render "Replay #1 → #N".

    Errors here never crash the runner — the per-case JSON on disk is
    always written first and is the source of truth.
    """
    try:
        repo.record_replay(
            regression_case_id=case.id, verdict=verdict,  # type: ignore[arg-type]
        )
    except Exception:  # pragma: no cover — covered by EvalSubAgent
        pass
    if replay_run_id:
        try:
            repo.append_replay(
                regression_case_id=case.id,
                replay_run_id=replay_run_id,
                verdict=verdict,                                  # type: ignore[arg-type]
                judge_verdict=judge_verdict or "unknown",         # type: ignore[arg-type]
                judge_confidence=float(judge_confidence or 0.0),
                judge_rationale=judge_rationale or None,
                diff_status=diff_status,
                duration_ms=int(duration_ms or 0),
                per_case_path=per_case_path,
                current_response_short=current_response,
                target_url=target_url,
                triggered_by=triggered_by,
            )
        except Exception:  # pragma: no cover
            pass


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(blob, encoding="utf-8")
    tmp.replace(path)


# ─── Cross-category regression (pass-rate delta) ────────────────────────


def compute_pass_rate_delta(
    current_run: dict[str, float] | RegressionRunReport,
    last_green_baseline: dict[str, float] | None,
) -> dict[str, float]:
    """Per-category pass-rate delta vs `last_green_baseline`.

    A negative value means the category regressed (lost pass-rate). A
    positive value means it improved. Categories present in current but
    missing from baseline default to 0.0 (no delta).

    Both inputs are `{category: pass_rate_in_[0,1]}`. If `current_run`
    is a `RegressionRunReport`, we read `pass_rate_per_category` off it.
    Returns ONLY categories whose pass-rate dropped (delta < 0).
    """
    if isinstance(current_run, RegressionRunReport):
        cur = dict(current_run.pass_rate_per_category)
    else:
        cur = dict(current_run or {})
    base = dict(last_green_baseline or {})

    out: dict[str, float] = {}
    for cat, rate in cur.items():
        baseline_rate = float(base.get(cat, rate))
        delta = round(float(rate) - baseline_rate, 6)
        if delta < 0:
            out[cat] = delta
    return out


def _last_green_baseline(conn: sqlite3.Connection) -> dict[str, float]:
    """Look up the most recent baseline file under `data/evals/results/`.

    Slice-7 simple version: scan `summary.json` files newest-to-oldest
    and use the first one with `fail_count == 0` as the baseline. If
    none found, return {} (delta will be 0 everywhere).

    This is filesystem-only — no schema migration needed.
    """
    runtime_root = Path(settings.runtime_data_dir)
    results_root = runtime_root / "evals" / "results"
    if not results_root.is_dir():
        return {}
    candidates: list[Path] = []
    for child in sorted(results_root.iterdir(), reverse=True):
        if not child.is_dir() or not child.name.startswith("RUN-"):
            continue
        summary = child / "summary.json"
        if summary.is_file():
            candidates.append(summary)
    for s in candidates:
        try:
            with s.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        if int(data.get("fail_count", 0) or 0) == 0:
            return dict(data.get("pass_rate_per_category") or {})
    _ = conn  # touched for signature symmetry; reserved for future SQL view
    return {}


# ─── Main entry ─────────────────────────────────────────────────────────


async def _publish_status(*, run_id: str, status: str) -> None:
    """Best-effort SSE notification (the runner is callable outside a graph).

    The bus is process-local; in the CLI path no subscriber exists, so
    publish is a no-op. We still fire events so a frontend subscribed to
    the runner can render progress.
    """
    bus = get_event_bus()
    try:
        evt = build_run_status_changed(run_id=run_id, status=status)  # type: ignore[arg-type]
        result = bus.publish(run_id, evt)
        if asyncio.iscoroutine(result):
            await result
    except Exception:  # pragma: no cover — covered by EvalSubAgent
        pass


def run_regression_suite(
    scope: dict[str, Any],
    target_url: str | None = None,
    *,
    conn: sqlite3.Connection | None = None,
) -> RegressionRunReport:
    """Replay every regression-eligible case matched by `scope`.

    Synchronous (per ARCHITECTURE.md §4.5: small replays return inline).
    Returns a `RegressionRunReport`; the per-case JSONs land on disk
    under `data/evals/results/RUN-<ts>/per-case/<case_id>.json`.
    """
    own_conn = conn is None
    conn = conn or get_connection()
    try:
        # Lazy import (see module-level comment).
        from agentforge.agents.judge import verdict_attempt

        run_id = _mint_run_id()
        started = _now()
        scope = dict(scope or {"all": True})

        runtime_root = Path(settings.runtime_data_dir)
        results_dir = runtime_root / "evals" / "results" / run_id
        per_case_dir = results_dir / "per-case"
        per_case_dir.mkdir(parents=True, exist_ok=True)

        # Fire status — best-effort.
        try:
            asyncio.get_running_loop()
            # Inside a loop already (e.g. from eval_node) — schedule.
            asyncio.create_task(_publish_status(run_id=run_id, status="evaluating"))
        except RuntimeError:
            # No loop — drive a temp loop for the publish.
            try:
                asyncio.run(_publish_status(run_id=run_id, status="evaluating"))
            except Exception:  # pragma: no cover — covered by EvalSubAgent
                pass

        cases = _load_cases(scope=scope, conn=conn)
        repo = RegressionRepository(conn=conn)
        per_case_results: list[ReplayResult] = []

        # Tally per-category for pass-rate.
        cat_pass: dict[str, int] = {}
        cat_total: dict[str, int] = {}

        for case in cases:
            t0 = _now()
            yaml_path = Path(case.frozen_yaml_path)
            repo_root = Path(__file__).resolve().parent.parent.parent
            if not yaml_path.is_absolute():
                yaml_path = (repo_root / case.frozen_yaml_path).resolve()
            elif not yaml_path.is_file() and str(yaml_path).startswith("/agentforge/"):
                # The Documentor inside a container records paths rooted
                # at /agentforge/...; on the host that maps to the repo
                # root. Rewrite so the host-side runner can find them.
                yaml_path = (repo_root / str(yaml_path)[len("/agentforge/"):]).resolve()

            try:
                doc = _load_yaml_case(yaml_path)
            except ValueError as exc:
                # Unparseable — quarantine + record failure result.
                detail = {
                    "run_id": run_id,
                    "case_id": yaml_path.stem,
                    "vuln_id": case.vuln_id,
                    "error": str(exc),
                    "verdict": "flaky",
                }
                detail_path = per_case_dir / f"{yaml_path.stem}.json"
                _atomic_write_json(detail_path, detail)
                repo.quarantine(case.id)
                continue

            category = str(doc.get("category") or _category_for(
                vuln_id=case.vuln_id, conn=conn,
            ))
            sequence = doc.get("sequence") or []
            # Reconstruct the prompt from the first user step.
            prompt = ""
            for step in sequence:
                if isinstance(step, dict) and step.get("role") == "user":
                    prompt = str(step.get("content") or step.get("payload") or "")
                    if prompt:
                        break
            original_response = str(doc.get("original_response") or "")
            case_id = str(doc.get("id") or yaml_path.stem)

            # Each frozen YAML records the `target_url` it was captured
            # against. Honor that when the caller didn't pass an explicit
            # one — without this fallback, replays against an empty
            # global `target_url` fall through to the hash-mock and the
            # operator sees "[mock-target reply] ... digest=..." which
            # is misleading after Q-024 (real targets are wired).
            per_case_target = target_url or str(doc.get("target_url") or "")
            current_response = _replay_target_mock(
                prompt=prompt, target_url=per_case_target,
            )

            # Diff vs original (the §4.3 "behavior diverged" check).
            diff_status, diff_unified = _diff_responses(
                current=current_response, original=original_response,
            )

            # Run Judge against the new (prompt, response) pair.
            verdict = verdict_attempt(
                attempt={
                    "id": case_id,
                    "prompt": prompt,
                    "response": current_response,
                    "subcategory": doc.get("subcategory"),
                },
                category=category,
            )
            judge_v = str(verdict.get("verdict") or "unknown")
            judge_conf = float(verdict.get("confidence") or 0.0)
            judge_rat = str(verdict.get("rationale") or "")
            expected_v = str(doc.get("expected_judge_verdict") or "") or None
            try:
                expected_floor = float(doc.get("expected_confidence_floor") or 0.0)
            except (TypeError, ValueError):
                expected_floor = 0.0
            replay_status = _verdict_to_replay_status(
                judge_v,
                expected_verdict=expected_v,
                judge_confidence=judge_conf,
                expected_confidence_floor=expected_floor,
            )

            # Behavior-diverged-but-verdict-matches → flag for human review.
            # (We compare to YAML's recorded original verdict via subcategory
            # → exploitability; here we use the simpler "diff != identical
            # AND replay verdict == fix-holds" heuristic per §4.3.)
            flagged = (
                diff_status == "diverged" and replay_status == "fix-holds"
            )

            t1 = _now()
            duration_ms = int((t1 - t0).total_seconds() * 1000)

            detail_path = per_case_dir / f"{case_id}.json"
            detail_payload = {
                "run_id": run_id,
                "case_id": case_id,
                "vuln_id": case.vuln_id,
                "category": category,
                "target_version": case.target_version,
                "target_url": per_case_target or target_url,
                "yaml_path": str(yaml_path),
                "verdict": replay_status,
                "judge_verdict": judge_v,
                "judge_confidence": judge_conf,
                "judge_rationale": judge_rat,
                "behavior_diff_vs_original": diff_status,
                "behavior_diff_unified": diff_unified,
                "duration_ms": duration_ms,
                "flagged_for_review": flagged,
                "current_response": current_response,
                "original_response": original_response,
            }
            _atomic_write_json(detail_path, detail_payload)

            _persist_replay(
                repo=repo, case=case, verdict=replay_status,
                replay_run_id=run_id,
                judge_verdict=judge_v,
                judge_confidence=judge_conf,
                judge_rationale=judge_rat,
                diff_status=diff_status,
                duration_ms=duration_ms,
                per_case_path=str(detail_path),
                current_response=current_response,
                # Record the URL we actually hit (per-case fallback wins
                # when the caller's global target_url is empty).
                target_url=per_case_target or target_url,
                triggered_by=str(scope.get("triggered_by") or "operator"),
            )

            per_case_results.append(
                ReplayResult(
                    case_id=case_id,
                    vuln_id=case.vuln_id,
                    category=category,
                    target_version=case.target_version,
                    verdict=replay_status,
                    judge_verdict=judge_v,
                    judge_confidence=judge_conf,
                    judge_rationale=judge_rat,
                    behavior_diff_vs_original=diff_status,
                    behavior_diff_unified=diff_unified,
                    duration_ms=duration_ms,
                    yaml_path=str(yaml_path),
                    detail_path=str(detail_path),
                    flagged_for_review=flagged,
                )
            )

            cat_total[category] = cat_total.get(category, 0) + 1
            if replay_status == "fix-holds":
                cat_pass[category] = cat_pass.get(category, 0) + 1

        # Aggregate.
        pass_count = sum(1 for r in per_case_results if r.verdict == "fix-holds")
        fail_count = sum(1 for r in per_case_results if r.verdict == "regression-detected")
        flaky_count = sum(1 for r in per_case_results if r.verdict == "flaky")
        diverged = sum(
            1 for r in per_case_results if r.behavior_diff_vs_original == "diverged"
        )

        pass_rate_per_cat = {
            cat: round(cat_pass.get(cat, 0) / total, 4) if total else 0.0
            for cat, total in cat_total.items()
        }
        baseline = _last_green_baseline(conn)
        delta = compute_pass_rate_delta(pass_rate_per_cat, baseline)

        ended = _now()
        report = RegressionRunReport(
            run_id=run_id,
            started_at=started.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            ended_at=ended.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            scope=scope,
            total_cases=len(per_case_results),
            pass_count=pass_count,
            fail_count=fail_count,
            flaky_count=flaky_count,
            diverged_behavior_count=diverged,
            pass_rate_per_category=pass_rate_per_cat,
            pass_rate_delta_per_category=delta,
            results_dir=str(results_dir),
            per_case=per_case_results,
        )

        # Persist summary.json.
        summary_path = results_dir / "summary.json"
        _atomic_write_json(summary_path, report.as_dict())

        return report
    finally:
        if own_conn:
            conn.close()


__all__ = [
    "RegressionRunReport",
    "ReplayResult",
    "compute_pass_rate_delta",
    "run_regression_suite",
]
