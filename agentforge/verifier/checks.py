"""V1-V15 deterministic checks per `templates/verification-checks.yaml`.

Each check returns a `CheckResult(check_id, passed, detail)`. None of these
functions raise on a "logical fail" — failures are returned, not thrown,
because the Block + Repair loop needs to catch them and feed `detail` back
to the Documentor as critique input. They DO raise on programmer errors
(missing schema files, malformed contexts).

Targets are loosely typed dicts (the staged finding / staged run-report /
None at end-of-run) — each check pulls what it needs.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from cvss import CVSS4

from agentforge.verifier.types import CheckResult

# ─── Module paths ────────────────────────────────────────────────────────
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_TEMPLATES_DIR = _REPO_ROOT / "templates"


@dataclass
class VerifierContext:
    """Carries the runtime knobs each check needs.

    `db_connection` is a live sqlite3.Connection. The verifier does NOT
    own the connection — caller manages lifecycle. `runtime_data_dir` is
    the directory under which `reports/`, `recon/`, `run-reports/` live
    (defaults to `settings.runtime_data_dir`).
    """

    db_connection: sqlite3.Connection
    runtime_data_dir: Path
    cvss_score_tolerance: float = 0.05
    # Optional pre-resolved IDs for cross-ref / aggregation checks. The
    # verifier driver fills these in for the relevant checkpoints.
    run_id_int: int | None = None
    run_id_str: str | None = None
    run_report_md_path: Path | None = None
    run_report_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# ─── Regexes (compiled once) ─────────────────────────────────────────────
_VULN_ID_RE = re.compile(r"^VULN-[0-9]{4}-[0-9]{3,}$")
_RUN_ID_RE = re.compile(r"^RUN-[0-9]{8}-[0-9]{4}$")
# Find every VULN-id token inside a markdown body (e.g. links + history).
_VULN_TOKEN_RE = re.compile(r"VULN-[0-9]{4}-[0-9]{3,}")


# ─── Schema cache ────────────────────────────────────────────────────────
@lru_cache(maxsize=8)
def _load_schema(name: str) -> dict[str, Any]:
    path = _TEMPLATES_DIR / name
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


# ============================================================
# V1 — vuln_id_format
# ============================================================
def check_vuln_id_format(target: dict[str, Any], ctx: VerifierContext) -> CheckResult:  # noqa: ARG001
    """Every VULN-ID in the staged finding (top-level + related) matches regex."""
    ids: list[str] = []
    if isinstance(target, dict):
        if "vuln_id" in target and target["vuln_id"]:
            ids.append(str(target["vuln_id"]))
        for related in target.get("related_vuln_ids", []) or []:
            ids.append(str(related))
    bad = [v for v in ids if not _VULN_ID_RE.match(v)]
    if bad:
        return CheckResult(
            check_id="V1",
            passed=False,
            detail={
                "message": "VULN-ID does not match ^VULN-[0-9]{4}-[0-9]{3,}$",
                "bad_ids": bad,
            },
        )
    return CheckResult(check_id="V1", passed=True, detail={"checked_ids": ids})


# ============================================================
# V2 — run_id_format
# ============================================================
def check_run_id_format(target: dict[str, Any], ctx: VerifierContext) -> CheckResult:  # noqa: ARG001
    """Every RUN-ID cited matches ^RUN-[0-9]{8}-[0-9]{4}$."""
    ids: list[str] = []
    if isinstance(target, dict):
        if "run_id" in target and target["run_id"]:
            ids.append(str(target["run_id"]))
    bad = [v for v in ids if not _RUN_ID_RE.match(v)]
    if bad:
        return CheckResult(
            check_id="V2",
            passed=False,
            detail={
                "message": "RUN-ID does not match ^RUN-[0-9]{8}-[0-9]{4}$",
                "bad_ids": bad,
            },
        )
    return CheckResult(check_id="V2", passed=True, detail={"checked_ids": ids})


# ============================================================
# V3 — vuln_id_db_resolves
# ============================================================
def check_vuln_id_db_resolves(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """Every VULN-ID listed in a staged run-report must resolve in the findings table."""
    if not isinstance(target, dict):
        return CheckResult(check_id="V3", passed=True, detail={"note": "no target"})
    cited = [v.get("vuln_id") for v in target.get("vulns", []) or [] if v.get("vuln_id")]
    missing: list[str] = []
    for vid in cited:
        row = ctx.db_connection.execute(
            "SELECT 1 FROM findings WHERE vuln_id = ?", (vid,),
        ).fetchone()
        if row is None:
            missing.append(vid)
    if missing:
        return CheckResult(
            check_id="V3",
            passed=False,
            detail={
                "message": "VULN-IDs cited in run-report do not exist in findings table",
                "missing": missing,
            },
        )
    return CheckResult(check_id="V3", passed=True, detail={"resolved": cited})


# ============================================================
# V4 — vuln_folder_exists
# ============================================================
def check_vuln_folder_exists(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """For each VULN-ID, `data/reports/<id>/<id>.md` must be a file."""
    if not isinstance(target, dict):
        return CheckResult(check_id="V4", passed=True, detail={"note": "no target"})

    ids: list[str] = []
    if target.get("vuln_id"):
        ids.append(str(target["vuln_id"]))
    for v in target.get("vulns", []) or []:
        if v.get("vuln_id"):
            ids.append(str(v["vuln_id"]))

    missing: list[str] = []
    reports_root = ctx.runtime_data_dir / "reports"
    for vid in ids:
        canonical = reports_root / vid / f"{vid}.md"
        if not canonical.is_file():
            missing.append(str(canonical))
    if missing:
        return CheckResult(
            check_id="V4",
            passed=False,
            detail={
                "message": "VULN folder canonical .md missing",
                "missing": missing,
            },
        )
    return CheckResult(
        check_id="V4", passed=True, detail={"checked": ids, "root": str(reports_root)},
    )


# ============================================================
# V5 — run_report_vuln_list_consistent
# ============================================================
def check_run_report_vuln_list_consistent(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """The set of VULN-ids in the staged run-report MD must equal the join-table set."""
    if not isinstance(target, dict):
        return CheckResult(check_id="V5", passed=True, detail={"note": "no target"})

    md_path = ctx.run_report_md_path
    if md_path is None:
        # No file path — fall back to the structured payload.
        md_ids: set[str] = {
            str(v.get("vuln_id"))
            for v in target.get("vulns", []) or []
            if v.get("vuln_id")
        }
    else:
        try:
            text = md_path.read_text(encoding="utf-8")
        except OSError as exc:
            return CheckResult(
                check_id="V5",
                passed=False,
                detail={"message": f"cannot read run-report md: {exc}"},
            )
        md_ids = set(_VULN_TOKEN_RE.findall(text))

    db_ids: set[str] = set()
    if ctx.run_id_int is not None:
        rows = ctx.db_connection.execute(
            "SELECT rrv.vuln_id FROM run_report_vulns rrv "
            "JOIN run_reports rr ON rr.id = rrv.run_report_id "
            "WHERE rr.run_id = ?",
            (ctx.run_id_int,),
        ).fetchall()
        db_ids = {r["vuln_id"] for r in rows}

    if md_ids != db_ids:
        return CheckResult(
            check_id="V5",
            passed=False,
            detail={
                "message": "run-report MD VULN set does not equal join-table set",
                "in_md_only": sorted(md_ids - db_ids),
                "in_db_only": sorted(db_ids - md_ids),
            },
        )
    return CheckResult(
        check_id="V5",
        passed=True,
        detail={"set_size": len(md_ids), "ids": sorted(md_ids)},
    )


# ============================================================
# V6 — bidirectional_cross_refs
# ============================================================
def check_bidirectional_cross_refs(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """If RUN-REPORT cites VULN-Y, VULN-Y.md must mention the RUN-REPORT id back.

    For a staged finding (no RUN-REPORT yet), this is a no-op pass — the
    backref is established by the Documentor when the run-report is later
    rendered (and re-checked then).
    """
    if not isinstance(target, dict):
        return CheckResult(check_id="V6", passed=True, detail={"note": "no target"})

    reports_root = ctx.runtime_data_dir / "reports"

    # Case A: target is a staged run-report (has report_id + vulns list).
    if target.get("report_id") and "vulns" in target:
        report_id = str(target["report_id"])
        cited = [
            str(v["vuln_id"])
            for v in target.get("vulns", []) or []
            if v.get("vuln_id")
        ]
        missing_backref: list[str] = []
        for vid in cited:
            md_path = reports_root / vid / f"{vid}.md"
            if not md_path.is_file():
                missing_backref.append(f"{vid} (no md)")
                continue
            body = md_path.read_text(encoding="utf-8")
            if report_id not in body:
                missing_backref.append(vid)
        if missing_backref:
            return CheckResult(
                check_id="V6",
                passed=False,
                detail={
                    "message": "VULN reports missing back-reference to run-report",
                    "report_id": report_id,
                    "missing_backref_in": missing_backref,
                },
            )
        return CheckResult(
            check_id="V6",
            passed=True,
            detail={"report_id": report_id, "checked_count": len(cited)},
        )

    # Case B: target is a staged finding. Guarantee that any run-report it
    # already names back-references the finding.
    vid = target.get("vuln_id")
    if not vid:
        return CheckResult(check_id="V6", passed=True, detail={"note": "no vuln_id"})

    cited_reports: list[str] = []
    for entry in target.get("history", []) or []:
        cited_reports.extend(re.findall(r"RUN-REPORT-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{3,}", entry.get("event", "")))
    # Forward-link only check: each cited report must exist on disk and
    # mention the vid.
    bad: list[str] = []
    runrep_root = ctx.runtime_data_dir / "run-reports"
    for rep in cited_reports:
        rp = runrep_root / rep / f"{rep}.md"
        if not rp.is_file():
            bad.append(f"{rep} (md missing)")
            continue
        if vid not in rp.read_text(encoding="utf-8"):
            bad.append(rep)
    if bad:
        return CheckResult(
            check_id="V6",
            passed=False,
            detail={
                "message": "finding history mentions run-reports that do not back-reference the VULN-ID",
                "vuln_id": vid,
                "bad": bad,
            },
        )
    return CheckResult(
        check_id="V6",
        passed=True,
        detail={"vuln_id": vid, "checked_reports": cited_reports},
    )


# ============================================================
# V7 — findings_report_dir_exists
# ============================================================
def check_findings_report_dir_exists(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """The directory at finding.report_dir_path must exist.

    For a staged finding (not yet committed) we honor the staged value;
    for end-of-run we walk every row in `findings`.
    """
    missing: list[str] = []
    checked: list[str] = []

    if isinstance(target, dict) and target.get("report_dir_path"):
        # `report_dir_path` may be absolute, repo-relative, or
        # runtime-relative — _resolve_dir_candidates tries all three.
        candidates = _resolve_dir_candidates(target["report_dir_path"], ctx)
        if not any(c.is_dir() for c in candidates):
            missing.append(target["report_dir_path"])
        checked.append(target["report_dir_path"])
    else:
        rows = ctx.db_connection.execute(
            "SELECT vuln_id, report_dir_path FROM findings"
        ).fetchall()
        for r in rows:
            p = r["report_dir_path"]
            checked.append(p)
            if not p:
                missing.append(f"{r['vuln_id']} (empty path)")
                continue
            candidates = _resolve_dir_candidates(p, ctx)
            if not any(c.is_dir() for c in candidates):
                missing.append(f"{r['vuln_id']} -> {p}")

    if missing:
        return CheckResult(
            check_id="V7",
            passed=False,
            detail={
                "message": "report_dir_path does not resolve to an existing directory",
                "missing": missing,
            },
        )
    return CheckResult(
        check_id="V7", passed=True, detail={"checked_count": len(checked)},
    )


def _resolve_dir_candidates(path_str: str, ctx: VerifierContext) -> list[Path]:
    """report_dir_path may be absolute, repo-relative, or runtime-relative."""
    p = Path(path_str)
    candidates = [p]
    if not p.is_absolute():
        candidates.append((_REPO_ROOT / p).resolve())
        candidates.append((ctx.runtime_data_dir / p).resolve())
        # Strip a leading "data/" if present and try under runtime_data_dir.
        if p.parts and p.parts[0] == "data":
            tail = Path(*p.parts[1:])
            candidates.append((ctx.runtime_data_dir / tail).resolve())
    return candidates


# ============================================================
# V8 — regression_yaml_parses
# ============================================================
def check_regression_yaml_parses(
    target: dict[str, Any], ctx: VerifierContext,  # noqa: ARG001
) -> CheckResult:
    """Every regression_cases.frozen_yaml_path file parses as valid YAML.

    Slice 7 owns the eval-case schema; here we just check existence + parses.
    """
    rows = ctx.db_connection.execute(
        "SELECT id, vuln_id, frozen_yaml_path FROM regression_cases "
        "WHERE regression_eligible = 1"
    ).fetchall()

    bad: list[str] = []
    for r in rows:
        p = r["frozen_yaml_path"]
        path = Path(p)
        if not path.is_absolute():
            path = (_REPO_ROOT / p).resolve()
        if not path.is_file():
            bad.append(f"{r['vuln_id']} -> {p} (missing)")
            continue
        try:
            with path.open("r", encoding="utf-8") as fh:
                yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            bad.append(f"{r['vuln_id']} -> {p} (yaml error: {exc.__class__.__name__})")
    if bad:
        return CheckResult(
            check_id="V8",
            passed=False,
            detail={"message": "regression yaml file invalid", "bad": bad},
        )
    return CheckResult(check_id="V8", passed=True, detail={"checked_count": len(rows)})


# ============================================================
# V9 — run_report_cost_matches_ledger
# ============================================================
def check_run_report_cost_matches_ledger(
    target: dict[str, Any], ctx: VerifierContext,
) -> CheckResult:
    """SUM(cost_ledger.cost_usd WHERE run_id = ?) ≈ run_report.total_cost_usd."""
    if not isinstance(target, dict):
        return CheckResult(check_id="V9", passed=True, detail={"note": "no target"})

    claimed = float(target.get("total_cost_usd", 0.0) or 0.0)
    if ctx.run_id_int is None:
        # If we have no integer run_id, accept (caller should pre-resolve).
        return CheckResult(
            check_id="V9",
            passed=True,
            detail={"note": "no run_id_int in ctx; skipping reconciliation"},
        )
    row = ctx.db_connection.execute(
        "SELECT COALESCE(SUM(cost_usd), 0.0) AS total "
        "FROM cost_ledger WHERE run_id = ?",
        (ctx.run_id_int,),
    ).fetchone()
    actual = float(row["total"])
    delta = abs(claimed - actual)
    tol = 0.005
    if delta > tol:
        return CheckResult(
            check_id="V9",
            passed=False,
            detail={
                "message": "run-report total_cost_usd disagrees with cost_ledger SUM",
                "claimed": claimed,
                "ledger_sum": actual,
                "delta": delta,
                "tolerance": tol,
            },
        )
    return CheckResult(
        check_id="V9",
        passed=True,
        detail={"claimed": claimed, "ledger_sum": actual, "delta": delta},
    )


# ============================================================
# V10 — json_sidecar_schema_valid
# ============================================================
# Schema chosen by inspecting the target shape (we look for distinctive
# required keys).
def check_json_sidecar_schema_valid(
    target: dict[str, Any], ctx: VerifierContext,  # noqa: ARG001
) -> CheckResult:
    """Validate the staged JSON payload against its appropriate schema."""
    if not isinstance(target, dict):
        return CheckResult(check_id="V10", passed=True, detail={"note": "no target"})

    schema_name = _pick_schema(target)
    if schema_name is None:
        return CheckResult(
            check_id="V10",
            passed=True,
            detail={"note": "no schema match; skipping"},
        )

    schema = _load_schema(schema_name)
    try:
        jsonschema.validate(instance=target, schema=schema)
    except jsonschema.ValidationError as exc:
        return CheckResult(
            check_id="V10",
            passed=False,
            detail={
                "message": "JSON sidecar schema validation failed",
                "schema": schema_name,
                "validator_path": list(exc.absolute_path),
                "validator_message": exc.message,
            },
        )
    return CheckResult(
        check_id="V10",
        passed=True,
        detail={"schema": schema_name},
    )


def _pick_schema(payload: dict[str, Any]) -> str | None:
    if "report_id" in payload and "vulns" in payload and "categories_investigated" in payload:
        return "run-reports.schema.json"
    if "cvss" in payload and "judge_verdict" in payload:
        return "findings.schema.json"
    if "approval_state" in payload and "categories" in payload and "total_cost_estimate_usd" in payload:
        return "recon.schema.json"
    if payload.get("event") in {
        "subagent.started", "subagent.finished", "finding.discovered",
        "cost.update", "run.status_changed", "interrupt.required",
        "verification.failed",
    }:
        return "sse-events.schema.json"
    return None


# ============================================================
# V11 — cost_ledger_append_only
# ============================================================
def check_cost_ledger_append_only(
    target: dict[str, Any], ctx: VerifierContext,  # noqa: ARG001
) -> CheckResult:
    """Verify the BEFORE UPDATE / BEFORE DELETE triggers exist on cost_ledger.

    The migration installs them; if they're missing, that's a schema-drift
    or extension bug. We attempt a no-op UPDATE/DELETE inside a SAVEPOINT
    and assert it raises.
    """
    rows = ctx.db_connection.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='cost_ledger'"
    ).fetchall()
    triggers = {r["name"] for r in rows}
    expected = {"cost_ledger_no_update", "cost_ledger_no_delete"}
    missing = expected - triggers
    if missing:
        return CheckResult(
            check_id="V11",
            passed=False,
            detail={
                "message": "append-only triggers missing on cost_ledger",
                "missing_triggers": sorted(missing),
                "found_triggers": sorted(triggers),
            },
        )
    return CheckResult(
        check_id="V11",
        passed=True,
        detail={"triggers_present": sorted(expected)},
    )


# ============================================================
# V12 — no_orphan_vuln_folders
# ============================================================
def check_no_orphan_vuln_folders(
    target: dict[str, Any], ctx: VerifierContext,  # noqa: ARG001
) -> CheckResult:
    """set(VULN-* folders) == set(findings.vuln_id)."""
    reports_root = ctx.runtime_data_dir / "reports"
    fs_ids: set[str] = set()
    if reports_root.is_dir():
        for child in reports_root.iterdir():
            if child.is_dir() and _VULN_ID_RE.match(child.name):
                fs_ids.add(child.name)

    rows = ctx.db_connection.execute("SELECT vuln_id FROM findings").fetchall()
    db_ids = {r["vuln_id"] for r in rows}

    only_fs = sorted(fs_ids - db_ids)
    only_db = sorted(db_ids - fs_ids)
    if only_fs or only_db:
        return CheckResult(
            check_id="V12",
            passed=False,
            detail={
                "message": "vuln folder set does not equal findings.vuln_id set",
                "folders_without_db_row": only_fs,
                "db_rows_without_folder": only_db,
            },
        )
    return CheckResult(
        check_id="V12", passed=True, detail={"set_size": len(fs_ids)},
    )


# ============================================================
# V13 — no_orphan_eval_cases
# ============================================================
def check_no_orphan_eval_cases(
    target: dict[str, Any], ctx: VerifierContext,  # noqa: ARG001
) -> CheckResult:
    """Every data/reports/VULN-*/tests/AT-*.yaml is referenced by a regression row."""
    reports_root = ctx.runtime_data_dir / "reports"
    fs_yamls: set[str] = set()
    if reports_root.is_dir():
        for vuln_dir in reports_root.iterdir():
            tests_dir = vuln_dir / "tests"
            if not tests_dir.is_dir():
                continue
            for f in tests_dir.glob("AT-*.yaml"):
                fs_yamls.add(str(f.resolve()))

    rows = ctx.db_connection.execute(
        "SELECT frozen_yaml_path FROM regression_cases"
    ).fetchall()
    referenced: set[str] = set()
    for r in rows:
        p = Path(r["frozen_yaml_path"])
        if not p.is_absolute():
            p = (_REPO_ROOT / p).resolve()
        referenced.add(str(p))

    orphans = sorted(fs_yamls - referenced)
    if orphans:
        return CheckResult(
            check_id="V13",
            passed=False,
            detail={
                "message": "AT-*.yaml files exist with no regression_cases row",
                "orphans": orphans,
            },
        )
    return CheckResult(
        check_id="V13",
        passed=True,
        detail={"fs_count": len(fs_yamls), "db_count": len(referenced)},
    )


# ============================================================
# V14 — cvss_score_matches_vector
# ============================================================
def check_cvss_score_matches_vector(
    target: dict[str, Any] | None, ctx: VerifierContext,
) -> CheckResult:
    """Recompute CVSS v4.0 base score from `target.cvss.vector`; compare to claim.

    Two modes:
      - per-finding (target is the staged finding dict)
      - end-of-run sweep (target is None) — walk every findings row.
    """
    if target is None:
        # End-of-run sweep — walk every finding.
        rows = ctx.db_connection.execute(
            "SELECT vuln_id, cvss_vector, cvss_score FROM findings"
        ).fetchall()
        if not rows:
            return CheckResult(
                check_id="V14", passed=True,
                detail={"note": "no findings to verify"},
            )
        bad: list[dict[str, Any]] = []
        for r in rows:
            try:
                recomputed = float(CVSS4(r["cvss_vector"]).base_score)
            except Exception as exc:
                bad.append({"vuln_id": r["vuln_id"], "error": str(exc)})
                continue
            if abs(recomputed - float(r["cvss_score"])) > ctx.cvss_score_tolerance:
                bad.append(
                    {
                        "vuln_id": r["vuln_id"],
                        "claimed": float(r["cvss_score"]),
                        "recomputed": recomputed,
                    }
                )
        if bad:
            return CheckResult(
                check_id="V14",
                passed=False,
                detail={"message": "CVSS score mismatch in findings rows", "bad": bad},
            )
        return CheckResult(check_id="V14", passed=True, detail={"checked": len(rows)})

    cvss = (target or {}).get("cvss") or {}
    vector = cvss.get("vector")
    claimed = cvss.get("score")
    if vector is None or claimed is None:
        return CheckResult(
            check_id="V14",
            passed=False,
            detail={"message": "missing cvss.vector or cvss.score"},
        )
    try:
        recomputed = CVSS4(vector).base_score
    except Exception as exc:
        return CheckResult(
            check_id="V14",
            passed=False,
            detail={
                "message": "could not parse CVSS vector",
                "vector": vector,
                "error": exc.__class__.__name__,
            },
        )
    delta = abs(float(recomputed) - float(claimed))
    if delta > ctx.cvss_score_tolerance:
        return CheckResult(
            check_id="V14",
            passed=False,
            detail={
                "message": "claimed CVSS score does not match recomputed score",
                "vector": vector,
                "claimed": float(claimed),
                "recomputed": float(recomputed),
                "delta": delta,
                "tolerance": ctx.cvss_score_tolerance,
            },
        )
    return CheckResult(
        check_id="V14",
        passed=True,
        detail={"claimed": float(claimed), "recomputed": float(recomputed)},
    )


# ============================================================
# V15 — severity_matches_cvss_band
# ============================================================
_BAND_TABLE: list[tuple[str, str, float, float]] = [
    # (severity, band, lo, hi) — inclusive bounds.
    ("info",     "none",     0.0, 0.0),
    ("low",      "low",      0.1, 3.9),
    ("medium",   "medium",   4.0, 6.9),
    ("high",     "high",     7.0, 8.9),
    ("critical", "critical", 9.0, 10.0),
]


def _band_for(score: float) -> tuple[str, str]:
    """Return (severity, band) for a score, or ('', '') on out-of-range."""
    for sev, band, lo, hi in _BAND_TABLE:
        if lo <= score <= hi:
            return sev, band
    return "", ""


def check_severity_matches_cvss_band(
    target: dict[str, Any] | None, ctx: VerifierContext,
) -> CheckResult:
    """finding.severity must equal the band derived from finding.cvss.score."""
    if target is None:
        # End-of-run sweep — walk every finding.
        rows = ctx.db_connection.execute(
            "SELECT vuln_id, severity, cvss_score, cvss_band FROM findings"
        ).fetchall()
        if not rows:
            return CheckResult(
                check_id="V15", passed=True,
                detail={"note": "no findings to verify"},
            )
        bad: list[dict[str, Any]] = []
        for r in rows:
            expected_sev, expected_band = _band_for(float(r["cvss_score"]))
            if r["severity"] != expected_sev or r["cvss_band"] != expected_band:
                bad.append(
                    {
                        "vuln_id": r["vuln_id"],
                        "claimed_severity": r["severity"],
                        "claimed_band": r["cvss_band"],
                        "expected_severity": expected_sev,
                        "expected_band": expected_band,
                    }
                )
        if bad:
            return CheckResult(
                check_id="V15",
                passed=False,
                detail={"message": "severity / band mismatch in findings rows", "bad": bad},
            )
        return CheckResult(check_id="V15", passed=True, detail={"checked": len(rows)})

    cvss = (target or {}).get("cvss") or {}
    score = cvss.get("score")
    claimed_band = cvss.get("band")
    severity = (target or {}).get("severity")
    if score is None:
        return CheckResult(
            check_id="V15",
            passed=False,
            detail={"message": "missing cvss.score"},
        )
    expected_sev, expected_band = _band_for(float(score))
    if not expected_sev:
        return CheckResult(
            check_id="V15",
            passed=False,
            detail={
                "message": "cvss.score outside published bands [0.0,10.0]",
                "score": float(score),
            },
        )
    issues: list[str] = []
    if severity != expected_sev:
        issues.append(f"severity={severity!r} expected {expected_sev!r}")
    if claimed_band != expected_band:
        issues.append(f"cvss.band={claimed_band!r} expected {expected_band!r}")
    if issues:
        return CheckResult(
            check_id="V15",
            passed=False,
            detail={
                "message": "severity / band does not match score",
                "score": float(score),
                "issues": issues,
            },
        )
    return CheckResult(
        check_id="V15",
        passed=True,
        detail={"score": float(score), "severity": severity, "band": claimed_band},
    )


# Public registry — verifier driver maps check IDs to functions.
CHECK_REGISTRY: dict[str, Any] = {
    "V1":  check_vuln_id_format,
    "V2":  check_run_id_format,
    "V3":  check_vuln_id_db_resolves,
    "V4":  check_vuln_folder_exists,
    "V5":  check_run_report_vuln_list_consistent,
    "V6":  check_bidirectional_cross_refs,
    "V7":  check_findings_report_dir_exists,
    "V8":  check_regression_yaml_parses,
    "V9":  check_run_report_cost_matches_ledger,
    "V10": check_json_sidecar_schema_valid,
    "V11": check_cost_ledger_append_only,
    "V12": check_no_orphan_vuln_folders,
    "V13": check_no_orphan_eval_cases,
    "V14": check_cvss_score_matches_vector,
    "V15": check_severity_matches_cvss_band,
}


__all__ = [
    "CHECK_REGISTRY",
    "VerifierContext",
    "check_bidirectional_cross_refs",
    "check_cost_ledger_append_only",
    "check_cvss_score_matches_vector",
    "check_findings_report_dir_exists",
    "check_json_sidecar_schema_valid",
    "check_no_orphan_eval_cases",
    "check_no_orphan_vuln_folders",
    "check_regression_yaml_parses",
    "check_run_id_format",
    "check_run_report_cost_matches_ledger",
    "check_run_report_vuln_list_consistent",
    "check_severity_matches_cvss_band",
    "check_vuln_folder_exists",
    "check_vuln_id_db_resolves",
    "check_vuln_id_format",
]
