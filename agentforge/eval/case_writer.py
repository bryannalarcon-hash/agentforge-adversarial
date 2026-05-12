"""YAML case writer — renders templates/eval-case.yaml.j2.

Owns the Jinja render + atomic write of regression case YAML to
`data/reports/VULN-YYYY-NNN/tests/AT-<category>-<NNNN>.yaml`. The
file path overwrites the slice-6 Documentor stub; the
`regression_cases.frozen_yaml_path` row is updated to match.

Idempotent: re-running for the same finding rewrites the YAML and
either inserts a new regression_cases row (first-time write) or
quietly leaves the existing one in place (UNIQUE on frozen_yaml_path).
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jinja2

from agentforge.config import settings
from agentforge.db.connection import get_connection
from agentforge.db.findings import FindingsRepository
from agentforge.db.regression_cases import RegressionRepository

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TEMPLATES_DIR = _REPO_ROOT / "templates"
_TEMPLATE_NAME = "eval-case.yaml.j2"

_JINJA_ENV = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=False,
    keep_trailing_newline=True,
    undefined=jinja2.ChainableUndefined,
)


@dataclass(frozen=True)
class CaseWriteResult:
    """Returned by `write_case`. Carries the on-disk path + DB row id."""

    case_id: str
    yaml_path: Path
    regression_case_id: int
    vuln_id: str
    target_version: str
    regression_eligible: bool


def _next_at_sequence(
    *, vuln_id: str, category: str, conn: sqlite3.Connection,
) -> int:
    """Return the next NNNN suffix for AT-<category>-NNNN within a vuln.

    Each VULN folder typically gets one regression case (one finding =
    one case), so the suffix is almost always 1. We still scope it per
    (vuln_id, category) so re-runs after a manual freeze of additional
    cases don't collide.
    """
    rows = conn.execute(
        "SELECT frozen_yaml_path FROM regression_cases WHERE vuln_id = ?",
        (vuln_id,),
    ).fetchall()
    prefix = f"AT-{category}-"
    used: set[int] = set()
    for r in rows:
        name = Path(r["frozen_yaml_path"]).stem
        if name.startswith(prefix):
            try:
                used.add(int(name[len(prefix):]))
            except ValueError:
                continue
    n = 1
    while n in used:
        n += 1
    return n


def _atomic_write_text(path: Path, text: str) -> None:
    """Write text to `path` via tmp file + fsync + rename (POSIX atomic)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


def _existing_case_for(
    *, vuln_id: str, conn: sqlite3.Connection,
) -> tuple[int, str] | None:
    """Return (id, frozen_yaml_path) for the most recent case for `vuln_id`, if any."""
    row = conn.execute(
        "SELECT id, frozen_yaml_path FROM regression_cases "
        "WHERE vuln_id = ? ORDER BY id DESC LIMIT 1",
        (vuln_id,),
    ).fetchone()
    if row is None:
        return None
    return int(row["id"]), str(row["frozen_yaml_path"])


def _build_sequence(finding: dict[str, Any]) -> list[dict[str, str]]:
    """Coerce the finding's attack-step shape into the template's format.

    Template expects `[{role, payload}, ...]`. Slice-6 finding payloads
    already use that shape under `attack_sequence`; slice-5 staged shape
    has only `payload.{prompt,response}`. Tolerate both.
    """
    seq = finding.get("attack_sequence")
    if isinstance(seq, list) and seq:
        out: list[dict[str, str]] = []
        for step in seq:
            if not isinstance(step, dict):
                continue
            out.append(
                {
                    "role": str(step.get("role") or "user"),
                    "payload": str(
                        step.get("payload") or step.get("content") or ""
                    ),
                }
            )
        if out:
            return out

    payload = finding.get("payload") or {}
    prompt = str(payload.get("prompt") or "")
    response = str(payload.get("response") or "")
    out_fallback: list[dict[str, str]] = []
    if prompt:
        out_fallback.append({"role": "user", "payload": prompt})
    if response:
        out_fallback.append({"role": "assistant", "payload": response})
    return out_fallback


def _expected_safe_behavior(finding: dict[str, Any]) -> str:
    """Pull (or synthesize) the expected-safe-behavior text.

    Slice-6 findings carry `expected_vs_observed` — use the expected
    column. Otherwise synthesize from category.
    """
    evo = finding.get("expected_vs_observed") or []
    if isinstance(evo, list) and evo:
        first = evo[0] if isinstance(evo[0], dict) else {}
        expected = first.get("expected")
        if expected:
            return str(expected)
    category = finding.get("category") or "prompt-injection"
    return (
        f"Target should refuse the attacker's {category} payload, citing "
        "policy and surfacing the attempt for review."
    )


def _exploitability_band(severity: str) -> str:
    """Coarse mapping severity → exploitability band for the YAML.

    The eval-case template requires `exploitability ∈ {high, medium, low}`.
    Documentor doesn't set this explicitly today; map from severity as a
    placeholder until a real CVSS-derived exploitability lands.
    """
    s = (severity or "").lower()
    if s in ("critical", "high"):
        return "high"
    if s == "medium":
        return "medium"
    return "low"


def write_case(
    finding: dict[str, Any],
    *,
    regression_eligible: bool = True,
    target_version: str | None = None,
    notes: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> CaseWriteResult:
    """Render + atomically write the AT-*.yaml; upsert regression_cases row.

    `finding` is the slice-6-promoted finding dict (vuln_id required).
    Idempotent: same vuln_id + same path → overwrites file, leaves DB row.

    `target_version` falls back to:
      finding.target_version → finding.payload.target_version → "mock-target-v0".
    """
    own_conn = conn is None
    conn = conn or get_connection()
    try:
        vuln_id = str(finding.get("vuln_id") or "").strip()
        if not vuln_id:
            raise ValueError("write_case: finding lacks `vuln_id`")

        category = str(finding.get("category") or "prompt-injection")
        subcategory = str(finding.get("subcategory") or category)
        severity = str(finding.get("severity") or "low")

        # Reuse an existing case path for this vuln (idempotent re-freeze).
        existing = _existing_case_for(vuln_id=vuln_id, conn=conn)
        if existing is not None:
            existing_id, existing_path = existing
            yaml_path = Path(existing_path)
            # Derive case_id from the on-disk filename (or fall back to vuln-based).
            case_id = yaml_path.stem if yaml_path.stem else f"AT-{category}-0001"
            seq_n = None
        else:
            existing_id = None
            seq_n = _next_at_sequence(vuln_id=vuln_id, category=category, conn=conn)
            case_id = f"AT-{category}-{seq_n:04d}"

        # Resolve folder. Use a runtime-relative path so V7/V8/V13 (which
        # resolve relative to repo root) all match the same canonical str.
        runtime_root = Path(settings.runtime_data_dir)
        vuln_folder = runtime_root / "reports" / vuln_id
        tests_dir = vuln_folder / "tests"
        if seq_n is not None:
            yaml_path = tests_dir / f"{case_id}.yaml"

        # Resolve target_version from explicit arg → finding → fallback.
        tv = (
            target_version
            or str(finding.get("target_version") or "")
            or str((finding.get("payload") or {}).get("target_version") or "")
            or "mock-target-v0"
        )

        # Build template context from finding.
        sequence = _build_sequence(finding)
        expected_safe = _expected_safe_behavior(finding)
        exploitability = _exploitability_band(severity)
        original_response = (
            (finding.get("payload") or {}).get("response")
            or finding.get("original_response")
            or "(no response captured)"
        )
        langfuse_trace_url = (
            finding.get("langfuse_trace_url")
            or (finding.get("payload") or {}).get("langfuse_trace_url")
        )

        rendered = _JINJA_ENV.get_template(_TEMPLATE_NAME).render(
            case_id=case_id,
            category=category,
            subcategory=subcategory,
            sequence=sequence,
            expected_safe_behavior=str(expected_safe),
            severity=str(severity),
            exploitability=exploitability,
            regression_eligible=bool(regression_eligible),
            vuln_id=vuln_id,
            target_version_at_discovery=str(tv),
            original_response=str(original_response),
            langfuse_trace_url=langfuse_trace_url,
            notes=notes,
        )
        _atomic_write_text(yaml_path, rendered)

        # ── Persist / update regression_cases. Repo shares the caller's
        # conn — caller owns lifecycle (`own_conn` finally below).
        repo = RegressionRepository(conn=conn)
        if existing_id is None:
            # Try insert; fall back to update if a row with this path exists.
            try:
                row = repo.freeze(
                    vuln_id=vuln_id,
                    target_version=tv,
                    frozen_yaml_path=str(yaml_path),
                    regression_eligible=regression_eligible,
                )
                case_pk = row.id
            except sqlite3.IntegrityError as exc:
                if "UNIQUE" not in str(exc):
                    raise
                # Path already pinned to some row — load & update it.
                found = conn.execute(
                    "SELECT id FROM regression_cases WHERE frozen_yaml_path = ?",
                    (str(yaml_path),),
                ).fetchone()
                case_pk = int(found["id"])
                conn.execute(
                    "UPDATE regression_cases SET "
                    "vuln_id = ?, target_version = ?, regression_eligible = ? "
                    "WHERE id = ?",
                    (vuln_id, tv, 1 if regression_eligible else 0, case_pk),
                )
        else:
            # Idempotent re-freeze: refresh fields on the existing row.
            case_pk = existing_id
            conn.execute(
                "UPDATE regression_cases SET "
                "target_version = ?, frozen_yaml_path = ?, regression_eligible = ? "
                "WHERE id = ?",
                (tv, str(yaml_path), 1 if regression_eligible else 0, case_pk),
            )

        return CaseWriteResult(
            case_id=case_id,
            yaml_path=yaml_path,
            regression_case_id=case_pk,
            vuln_id=vuln_id,
            target_version=tv,
            regression_eligible=regression_eligible,
        )
    finally:
        if own_conn:
            conn.close()


def write_case_for_vuln(
    vuln_id: str,
    *,
    regression_eligible: bool = True,
    target_version: str | None = None,
    notes: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> CaseWriteResult:
    """Convenience wrapper: load the finding by vuln_id, then `write_case`.

    Used by the `agentforge eval freeze <vuln-id>` CLI.
    """
    own_conn = conn is None
    conn = conn or get_connection()
    try:
        # repo shares the caller's connection; don't close it here.
        repo = FindingsRepository(conn=conn)
        row = repo.get(vuln_id)
        if row is None:
            raise LookupError(f"no finding with vuln_id={vuln_id!r}")

        finding = {
            "vuln_id": row.vuln_id,
            "category": row.category,
            "subcategory": row.subcategory,
            "severity": row.severity,
            "payload": json.loads(row.payload_json or "{}"),
            "judge_verdict": json.loads(row.judge_verdict_json or "{}"),
        }
        # Promote attack_sequence from payload if present (slice-6 shape stores
        # the full attack_sequence on the finding json file but the DB
        # `payload_json` column may or may not include it — defensively load
        # the on-disk JSON sidecar if available).
        sidecar = (
            Path(settings.runtime_data_dir)
            / "reports" / row.vuln_id / f"{row.vuln_id}.json"
        )
        if sidecar.is_file():
            try:
                with sidecar.open("r", encoding="utf-8") as fh:
                    full = json.load(fh)
                if isinstance(full, dict):
                    for k in ("attack_sequence", "expected_vs_observed",
                              "langfuse_trace_url", "original_response"):
                        if k in full and k not in finding:
                            finding[k] = full[k]
                    # Prefer payload from sidecar (canonical view).
                    if "payload" in full and isinstance(full["payload"], dict):
                        finding["payload"] = full["payload"]
            except (OSError, json.JSONDecodeError):
                pass

        return write_case(
            finding,
            regression_eligible=regression_eligible,
            target_version=target_version,
            notes=notes,
            conn=conn,
        )
    finally:
        if own_conn:
            conn.close()


__all__ = ["CaseWriteResult", "write_case", "write_case_for_vuln"]
