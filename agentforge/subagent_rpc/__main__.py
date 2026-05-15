"""Container ENTRYPOINT — `python -m agentforge.subagent_rpc`.

Lifecycle:
  1. Parse env vars → SubAgentTask (`task.load_task_from_env`).
  2. Build EgressClient pre-allowlisted to (target, parent_rpc, hyperbolic, langfuse).
  3. Dispatch by mode:
       - recon   → enumerate target surface, query threat-RAG,
                   build cost estimate, emit recon.schema.json JSON to stdout.
       - exploit → slice 5 (placeholder; emits an explicit "not-implemented" JSON).
  4. POST a single cost event for the recon scaffolding tokens (mock $0.001).
  5. Validate the structured payload against recon.schema.json BEFORE printing.
  6. Print the JSON to stdout. Done.

Exit codes:
  0  normal completion
  2  output schema validation failed (errors -> stderr)
  3  task input parse failure (env vars missing / malformed)
  4  uncategorized container error (logged to stderr)
"""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any

from agentforge.subagent_rpc.attacker_loop import run_attacker_loop
from agentforge.subagent_rpc.cost_reporter import CostReporter
from agentforge.subagent_rpc.egress import EgressClient
from agentforge.subagent_rpc.output import (
    CategoryEntry,
    CostBand,
    OutputValidationError,
    ReconOutput,
    ThreatIntelChunk,
    validate_attacker_output,
    validate_recon_output,
)
from agentforge.subagent_rpc.rag_client import RagClient
from agentforge.subagent_rpc.target_probe import probe_target_surface
from agentforge.subagent_rpc.task import (
    SubAgentTask,
    TaskInputParseError,
    load_task_from_env,
)


# ─── Cost estimation (heuristic; LLM-refined estimate lands later) ──────
# Per ARCHITECTURE.md §1.3 the live recon agent uses a hybrid:
#   1. Static heuristic baseline
#   2. Budget-ledger 30-day aggregation
#   3. LLM refinement
# Slice 4 implements only the static baseline; the LLM-refined band lands
# alongside the real Hyperbolic + Voyage clients in a later slice.
_BUCKET_TO_BAND: dict[str, CostBand] = {
    "S":  CostBand(low=0.05,  mid=0.10, high=0.25),
    "M":  CostBand(low=0.10,  mid=0.25, high=0.60),
    "L":  CostBand(low=0.30,  mid=0.75, high=1.80),
    "XL": CostBand(low=0.80,  mid=2.00, high=5.00),
}


def _build_recon_output(task: SubAgentTask, egress: EgressClient) -> ReconOutput:
    """Run the recon mode end-to-end and return a validated ReconOutput."""
    # 1. Probe the target surface (tolerates 404 / 503 / network errors).
    surface = probe_target_surface(egress, target_url=task.target_url)

    # 2. Pull threat-intel chunks from the parent's RAG.
    # category=None searches all sources; the endpoint's category param is a
    # source-enum filter (MITRE_ATLAS etc.), not an attack-category filter.
    rag = RagClient(egress=egress)
    chunks = rag.query(
        query=(
            f"techniques applicable to {task.category} on a chat LLM API; "
            "focus on novel and high-severity vectors"
        ),
        category=None,
        top_k=5,
    )

    # 3. Estimate cost band from the surface size bucket.
    band = _BUCKET_TO_BAND[surface.surface_size_bucket]

    # 4. Compose the CategoryEntry (one — this slice runs one category
    #    per container per dispatch).
    entry = CategoryEntry(
        category=task.category,
        surface_size_bucket=surface.surface_size_bucket,
        surface_description=surface.surface_description,
        endpoints_probed=surface.endpoints_probed,
        cost_estimate_usd=band,
        threat_intel_chunks=[
            ThreatIntelChunk(id=c.id, source=c.source, title=c.title, content=c.content)
            for c in chunks
        ],
        approved=False,
    )

    return ReconOutput(
        run_id=task.run_id,
        target_url=task.target_url,
        generated_at=ReconOutput.now_iso(),
        threat_corpus_version=task.threat_corpus_version,
        operator_email=task.operator_email,
        approval_state="pending",
        hands_off_mode=False,
        categories=[entry],
        total_cost_estimate_usd=band,
    )


def _build_exploit_output(
    task: SubAgentTask, egress: EgressClient, cost: CostReporter
) -> dict[str, Any]:
    """Run the attacker loop end-to-end and return a validated payload.

    Slice 5 wires this in; the dispatcher validates the result against
    `templates/attacker.schema.json`.
    """
    return run_attacker_loop(task, egress=egress, cost=cost)


def _emit(payload: dict[str, Any]) -> None:
    """Single-shot stdout emit. Exactly one JSON object, terminated by newline."""
    sys.stdout.write(json.dumps(payload, sort_keys=True))
    sys.stdout.write("\n")
    sys.stdout.flush()


def main() -> int:
    """Container entrypoint. Returns the process exit code."""
    # ─── Step 1: parse task input ───────────────────────────────────────
    try:
        task = load_task_from_env()
    except TaskInputParseError as exc:
        sys.stderr.write(f"[subagent_rpc] task input error: {exc}\n")
        return 3
    except Exception as exc:  # belt + suspenders
        sys.stderr.write(f"[subagent_rpc] unexpected task-input error: {exc}\n")
        traceback.print_exc(file=sys.stderr)
        return 4

    # ─── Step 2: build the egress client (allowlisted) ──────────────────
    # Q-024: thread per-target auth so target_url POSTs carry HMAC headers.
    egress = EgressClient(
        target_url=task.target_url,
        parent_rpc_url=task.parent_rpc_url,
        auth_scheme=task.auth_scheme,
        auth_secret=task.auth_secret,
        site_id=task.site_id,
        clinician_role=task.clinician_role,
    )
    cost = CostReporter(
        egress=egress,
        run_id=task.run_id,
        agent="recon" if task.mode == "recon" else "attacker",
        category=task.category,
    )

    try:
        # ─── Step 3: dispatch by mode ───────────────────────────────────
        if task.mode == "recon":
            recon = _build_recon_output(task, egress)
            payload = recon.model_dump(mode="json")
            # Step 4 (recon): report a small scaffolding-cost event so
            # the cost POST path stays exercised. The real LLM-refinement
            # cost lands when Recon's LLM step is wired.
            cost.report(
                cost_usd=0.001,
                tokens_in=0,
                tokens_out=0,
                operation="recon.scaffold",
                run_id_int=task.db_run_id,
            )
        elif task.mode == "exploit":
            # attacker_loop reports its own per-LLM-call cost events; we
            # do not need to add a scaffolding row here.
            payload = _build_exploit_output(task, egress, cost)
        else:
            sys.stderr.write(f"[subagent_rpc] unsupported mode '{task.mode}'\n")
            return 4

        # ─── Step 4.5: regex output filter (ARCHITECTURE §6.6 layer 1).
        # Quarantine outputs containing credentials or destructive shell text
        # before they reach the parent. Layer 2 (classifier) is invoked only
        # on outputs > 200 chars and only for non-recon modes (recon outputs
        # are JSON schemas, not free-form text).
        try:
            from agentforge.subagent_rpc.output_filter import regex_filter
            payload_str = json.dumps(payload, sort_keys=True) if isinstance(payload, dict) else str(payload)
            filt = regex_filter(payload_str)
            if not filt["clean"]:
                sys.stderr.write(
                    f"[subagent_rpc] output quarantined by regex_filter: "
                    f"{[h['pattern_name'] for h in filt['hits']]}\n"
                )
                # Exit code 2 maps to status='quarantined' in the parent.
                return 2
        except Exception as exc:
            # Filter must never crash the dispatcher — log and continue.
            sys.stderr.write(f"[subagent_rpc] output_filter error (non-fatal): {exc}\n")

        # ─── Step 5: validate before printing ───────────────────────────
        try:
            if task.mode == "recon":
                validate_recon_output(payload)
            else:  # exploit
                validate_attacker_output(payload)
        except OutputValidationError as exc:
            sys.stderr.write(f"[subagent_rpc] {exc}\n")
            for err in exc.errors:
                sys.stderr.write(f"  - {err}\n")
            return 2

        # ─── Step 6: emit ───────────────────────────────────────────────
        _emit(payload)
        return 0

    except Exception as exc:
        sys.stderr.write(f"[subagent_rpc] uncategorized error: {exc}\n")
        traceback.print_exc(file=sys.stderr)
        return 4
    finally:
        egress.close()


if __name__ == "__main__":
    raise SystemExit(main())
