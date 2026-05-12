"""Unit tests for `agentforge.deployment_log` (PRD §3 Slice 9 / PRD §8).

Coverage:
  * `append_entry()` writes a well-formed Markdown block at the path it
    returns. Block contains the schema-required fields (Action /
    Environment / Operator / Outcome / Refs).
  * Missing-file path: `append_entry()` creates the file with the
    canonical header before appending — fresh-clone bootstrap works.
  * Refs accept iterable + single string + None — each renders sanely.
  * Detail block, when supplied, lands as a paragraph after the bullets.
  * Repeated appends preserve prior entries (append-only semantics).
  * Failures (e.g. unwritable parent dir) DO NOT raise — they print to
    stderr per the module's "best-effort" contract.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agentforge.deployment_log import (
    _DEFAULT_LOG_FILENAME,
    _format_refs,
    _utc_now_str,
    append_entry,
)


# ─── _utc_now_str / _format_refs ─────────────────────────────────────────


def test_utc_now_str_matches_schema_pattern():
    """`YYYY-MM-DD HH:MM UTC` per the in-file schema header."""
    s = _utc_now_str()
    # `2026-05-12 23:01 UTC`
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$", s), s


def test_format_refs_handles_none_and_empty():
    assert _format_refs(None) == "_(none)_"
    assert _format_refs("") == "_(none)_"
    assert _format_refs([]) == "_(none)_"
    assert _format_refs(["", None]) == "_(none)_"  # filtered


def test_format_refs_handles_single_string():
    assert _format_refs("RUN-20260512-0001") == "`RUN-20260512-0001`"


def test_format_refs_handles_iterable():
    out = _format_refs(["a", "b", "c"])
    assert out == "`a`, `b`, `c`"


# ─── append_entry — writes the canonical block ───────────────────────────


def test_append_entry_creates_file_when_missing(tmp_path: Path):
    """Fresh-clone bootstrap path — file doesn't exist before the call."""
    log_path = tmp_path / "subdir" / ".deployment-log.md"
    assert not log_path.exists()

    returned = append_entry(
        action="init",
        environment="local-dev",
        operator="test-operator",
        outcome="success",
        refs=["clone"],
        detail="initial bootstrap",
        log_path=log_path,
    )

    assert returned == log_path
    assert log_path.exists()
    text = log_path.read_text(encoding="utf-8")

    # The header from the module's _INITIAL_HEADER lands first.
    assert text.startswith("# Deployment Log")
    assert "## Schema (per entry)" in text
    assert "## Entries" in text

    # The entry itself
    assert "### " in text
    assert "— init" in text
    assert "- **Action:** init" in text
    assert "- **Environment:** local-dev" in text
    assert "- **Operator:** test-operator" in text
    assert "- **Outcome:** success" in text
    assert "- **Refs:** `clone`" in text
    assert "initial bootstrap" in text


def test_append_entry_append_only_preserves_prior(tmp_path: Path):
    log_path = tmp_path / ".deployment-log.md"
    append_entry(
        action="up",
        environment="local-dev",
        operator="op-A",
        outcome="success",
        refs=None,
        log_path=log_path,
    )
    append_entry(
        action="down",
        environment="local-dev",
        operator="op-B",
        outcome="success",
        refs="docker compose down",
        log_path=log_path,
    )

    text = log_path.read_text(encoding="utf-8")
    assert "- **Action:** up" in text
    assert "- **Action:** down" in text
    # The first entry's operator survives the second append.
    assert "op-A" in text
    assert "op-B" in text
    # The two action labels must appear in chronological order in the file.
    assert text.index("op-A") < text.index("op-B"), text


def test_append_entry_omits_detail_block_when_none(tmp_path: Path):
    log_path = tmp_path / ".deployment-log.md"
    append_entry(
        action="up",
        environment="local-dev",
        operator="op",
        outcome="success",
        refs=None,
        detail=None,
        log_path=log_path,
    )
    text = log_path.read_text(encoding="utf-8")
    # The block ends with the Refs line + newline; no extra paragraph.
    block_after_header = text.split("## Entries")[-1]
    # No two consecutive bullet-then-paragraph lines other than the bullets themselves.
    lines = [l for l in block_after_header.strip().splitlines() if l.strip()]
    # Last meaningful line is the **Refs:** bullet.
    assert lines[-1].startswith("- **Refs:**"), lines


def test_append_entry_outcome_failed_round_trip(tmp_path: Path):
    """Outcome enum values from the header schema all serialize correctly."""
    log_path = tmp_path / ".deployment-log.md"
    for oc in ("success", "failed", "partial"):
        append_entry(
            action="migrate",
            environment="local-dev",
            operator="op",
            outcome=oc,
            refs=["sha-123"],
            log_path=log_path,
        )
    text = log_path.read_text(encoding="utf-8")
    for oc in ("success", "failed", "partial"):
        assert f"- **Outcome:** {oc}" in text


def test_append_entry_default_path_resolves_to_repo_root_log(tmp_path: Path, monkeypatch):
    """When log_path is omitted, _find_repo_root() resolves the destination.

    We verify the path-shape contract (filename + parent existence) without
    actually writing to the real repo's `.deployment-log.md` — instead we
    monkey-patch _find_repo_root to point at tmp_path.
    """
    import agentforge.deployment_log as dl

    monkeypatch.setattr(dl, "_find_repo_root", lambda: tmp_path)
    returned = append_entry(
        action="up",
        environment="local-dev",
        operator="auto",
        outcome="success",
    )
    assert returned == tmp_path / _DEFAULT_LOG_FILENAME
    assert returned.exists()


def test_append_entry_does_not_raise_on_oserror(tmp_path: Path, monkeypatch, capsys):
    """Best-effort contract: an OSError MUST be swallowed + warned, never raised."""
    log_path = tmp_path / ".deployment-log.md"

    # Pre-create the file so the open("a") path is exercised.
    log_path.write_text("# header\n", encoding="utf-8")

    real_open = Path.open

    def boom(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if str(self).endswith(".deployment-log.md") and "a" in (args[0] if args else kwargs.get("mode", "")):
            raise OSError("simulated disk full")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", boom)

    # Should NOT raise.
    returned = append_entry(
        action="up",
        environment="local-dev",
        operator="op",
        outcome="failed",
        refs=None,
        log_path=log_path,
    )
    assert returned == log_path
    captured = capsys.readouterr()
    assert "could not append" in captured.err.lower()


def test_append_entry_includes_timestamp_header(tmp_path: Path):
    """The block must lead with `### YYYY-MM-DD HH:MM UTC — <action>`."""
    log_path = tmp_path / ".deployment-log.md"
    append_entry(
        action="rotate-secret",
        environment="prod",
        operator="op",
        outcome="success",
        refs=None,
        log_path=log_path,
    )
    text = log_path.read_text(encoding="utf-8")
    assert re.search(
        r"### \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC — rotate-secret",
        text,
    ), text
