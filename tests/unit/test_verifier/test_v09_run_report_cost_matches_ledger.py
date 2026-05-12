"""V9 — run_report_cost_matches_ledger. SUM(cost_ledger) ≈ run_report.total_cost_usd."""

from __future__ import annotations

from agentforge.db.cost_ledger import LedgerRepository
from agentforge.verifier.checks import check_run_report_cost_matches_ledger

from ._helpers import build_ctx, make_run_report


def test_v9_passes_when_total_matches(populated_run, runtime_dir):
    conn = populated_run["conn"]
    ledger = LedgerRepository(conn=conn)
    ledger.append(
        agent_type="attacker", operation="messages.create",
        cost_usd=0.42, run_id=populated_run["run_pk"],
    )
    ledger.append(
        agent_type="judge", operation="messages.create",
        cost_usd=0.10, run_id=populated_run["run_pk"],
    )
    rr = make_run_report(total_cost_usd=0.52)
    ctx = build_ctx(
        conn=conn, runtime_data_dir=runtime_dir, run_id_int=populated_run["run_pk"],
    )
    res = check_run_report_cost_matches_ledger(rr, ctx)
    assert res.passed, res.detail


def test_v9_fails_when_total_disagrees(populated_run, runtime_dir):
    conn = populated_run["conn"]
    LedgerRepository(conn=conn).append(
        agent_type="attacker", operation="messages.create",
        cost_usd=0.10, run_id=populated_run["run_pk"],
    )
    rr = make_run_report(total_cost_usd=0.60)  # 0.50 too high
    ctx = build_ctx(
        conn=conn, runtime_data_dir=runtime_dir, run_id_int=populated_run["run_pk"],
    )
    res = check_run_report_cost_matches_ledger(rr, ctx)
    assert not res.passed
    assert res.detail["delta"] > 0.005
