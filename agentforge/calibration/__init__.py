"""Judge calibration — weekly drift detector.

ARCHITECTURE.md §1.5 / §6.4 (Judge cross-validation): every week the
Judge replays a small fixed set of known-pass + known-fail cases. If
accuracy drops below 90%, the platform alerts and pauses production
runs — this is the only automated safeguard against silent Judge drift.

Slice 5 scaffolds the runner + a seed case set (10 known-pass + 10
known-fail). Cron wiring is slice 9; today the function is invoked
directly:

    from agentforge.calibration import run_calibration
    report = run_calibration()
    if report.accuracy < 0.9:
        ...  # operator alert path
"""

from agentforge.calibration.runner import CalibrationReport, run_calibration

__all__ = ["CalibrationReport", "run_calibration"]
