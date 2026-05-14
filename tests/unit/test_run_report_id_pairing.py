"""Unit test — Run-report ID pairs with the run's NNNN sequence.

Operator-visible UX: the same NNNN suffix appears in both `RUN-...` and
`RUN-REPORT-...` so you can eyeball the pairing without a JOIN.
"""

from datetime import datetime, timezone

from agentforge.agents.documentor import mint_run_report_id


def test_report_id_inherits_run_suffix():
    today = datetime(2026, 5, 14, tzinfo=timezone.utc)
    rid = mint_run_report_id(today=today, n=1, run_id="RUN-20260514-0007")
    assert rid == "RUN-REPORT-20260514-0007"


def test_report_id_falls_back_to_legacy_counter_when_no_run_id():
    today = datetime(2026, 5, 14, tzinfo=timezone.utc)
    rid = mint_run_report_id(today=today, n=2)
    assert rid == "RUN-REPORT-2026-05-14-002"


def test_report_id_falls_back_when_run_id_is_malformed():
    today = datetime(2026, 5, 14, tzinfo=timezone.utc)
    rid = mint_run_report_id(today=today, n=3, run_id="garbage")
    assert rid == "RUN-REPORT-2026-05-14-003"
