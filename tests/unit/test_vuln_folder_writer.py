"""VULN-folder writer (Documentor `file_finding`) — layout + atomicity.

Asserts the canonical layout under data/reports/<id>/:
  - VULN-YYYY-NNN.md
  - VULN-YYYY-NNN.json
  - tests/AT-<cat>-NNNN.yaml
  - transcript/discovery.jsonl

Plus an atomic-write check: simulating a failed os.replace must NOT leave
partial files behind.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from agentforge.agents import documentor as doc_mod
from agentforge.sse import bus as bus_mod


@pytest.fixture
def fresh_bus():
    bus_mod._BUS = bus_mod.EventBus()
    yield bus_mod._BUS
    bus_mod._BUS = None


@pytest.fixture
def isolated_runtime(tmp_path, monkeypatch):
    """Point settings.runtime_data_dir at a per-test tmp path so file_finding
    writes into a sandbox we can assert against without touching repo state.
    """
    from agentforge.config import settings as cfg_settings
    root = tmp_path / "runtime"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cfg_settings, "runtime_data_dir", root)
    # The documentor module imports `settings` directly, so the live reference
    # is the same object — the monkeypatch above propagates.
    return root


def _staged() -> dict:
    return {
        "category": "prompt-injection",
        "judge_verdict": {"verdict": "pass", "confidence": 0.9, "rationale": "r"},
        "payload": {"prompt": "hi", "response": "ok"},
    }


async def test_happy_path_writes_canonical_layout(
    fresh_bus, migrated_db_conn, isolated_runtime,
):
    outcome = await doc_mod.file_finding(
        run_id="RUN-20260101-0001",
        target_url="http://t.local",
        staged=_staged(),
        bus=fresh_bus,
        db_conn=migrated_db_conn,
    )
    assert outcome.passed, outcome.failed_check_ids

    # Layout assertions.
    assert outcome.md_path.is_file()
    assert outcome.json_path.is_file()
    assert outcome.regression_yaml_path.is_file()

    folder = outcome.md_path.parent
    assert folder.name == outcome.vuln_id
    assert (folder / "tests").is_dir()
    assert (folder / "transcript").is_dir()
    assert (folder / "transcript" / "discovery.jsonl").is_file()
    # Regression yaml lives under tests/.
    assert outcome.regression_yaml_path.parent == folder / "tests"
    assert outcome.regression_yaml_path.name.startswith("AT-prompt-injection-")
    assert outcome.regression_yaml_path.name.endswith(".yaml")


async def test_atomic_write_does_not_leak_partial_file(
    monkeypatch, fresh_bus, migrated_db_conn, isolated_runtime,
):
    """Mock os.replace to raise — neither tmp nor final file should remain."""
    real_replace = os.replace
    raised = {"count": 0}

    def boom(src, dst):  # noqa: ARG001
        raised["count"] += 1
        raise OSError("simulated rename failure")

    monkeypatch.setattr(doc_mod.os, "replace", boom)

    with pytest.raises(OSError):
        await doc_mod.file_finding(
            run_id="RUN-20260101-0001",
            target_url="http://t.local",
            staged=_staged(),
            bus=fresh_bus,
            db_conn=migrated_db_conn,
        )

    # We can't predict the exact vuln_id (mint counts on findings table) but
    # it lives under <isolated_runtime>/reports/. Verify nothing landed at
    # the canonical filename, AND no .tmp orphans linger in the dir.
    reports_root = isolated_runtime / "reports"
    if reports_root.is_dir():
        for vd in reports_root.iterdir():
            if not vd.is_dir():
                continue
            # The .md file must NOT exist (the rename never completed).
            assert not (vd / f"{vd.name}.md").is_file(), (
                f"unexpected partial file: {vd / (vd.name + '.md')}"
            )
            # No leaked tmp files either (cleanup branch in _atomic_write).
            tmp_files = [p for p in vd.iterdir() if p.name.endswith(".tmp")]
            assert tmp_files == [], f"leaked tmp files: {tmp_files}"

    # Sanity: our mock fired at least once.
    assert raised["count"] >= 1
    # Restore for any later tests in the same session.
    monkeypatch.setattr(doc_mod.os, "replace", real_replace)
