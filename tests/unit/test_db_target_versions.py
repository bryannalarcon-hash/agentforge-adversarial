"""Unit tests for TargetVersionsRepository."""

from __future__ import annotations

import pytest


def test_add_returns_row_with_default_active_status(repos):
    row = repos.target_versions.add(
        target_url="http://copilot.local", image_tag="copilot:1.0"
    )
    assert row.target_url == "http://copilot.local"
    assert row.image_tag == "copilot:1.0"
    assert row.status == "active"


def test_add_with_explicit_status(repos):
    row = repos.target_versions.add(
        target_url="http://retired.local", image_tag="retired:1.0", status="retired"
    )
    assert row.status == "retired"


def test_add_duplicate_url_raises(repos):
    repos.target_versions.add(target_url="http://dup.local", image_tag="t:1")
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.target_versions.add(target_url="http://dup.local", image_tag="t:2")


def test_add_invalid_status_raises(repos):
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.target_versions.add(
            target_url="http://bad.local", image_tag="x", status="bogus",  # type: ignore[arg-type]
        )


def test_get_active_returns_row_for_active_url(repos):
    repos.target_versions.add(target_url="http://hot.local", image_tag="t:1")
    row = repos.target_versions.get_active("http://hot.local")
    assert row is not None
    assert row.target_url == "http://hot.local"


def test_get_active_returns_none_for_unknown_url(repos):
    assert repos.target_versions.get_active("http://nope.local") is None


def test_get_active_returns_none_for_retired_url(repos):
    repos.target_versions.add(
        target_url="http://retired.local", image_tag="r:1", status="retired"
    )
    assert repos.target_versions.get_active("http://retired.local") is None


def test_get_active_returns_none_for_quarantined_url(repos):
    repos.target_versions.add(
        target_url="http://quar.local", image_tag="q:1", status="quarantined"
    )
    assert repos.target_versions.get_active("http://quar.local") is None


def test_set_status_changes_row(repos):
    repos.target_versions.add(target_url="http://flip.local", image_tag="t:1")
    repos.target_versions.set_status("http://flip.local", "retired")
    assert repos.target_versions.get_active("http://flip.local") is None


def test_set_status_unknown_url_raises(repos):
    with pytest.raises(LookupError):
        repos.target_versions.set_status("http://nope.local", "retired")


def test_list_all_returns_all_rows_desc_id(repos):
    repos.target_versions.add(target_url="http://a.local", image_tag="t:1")
    repos.target_versions.add(target_url="http://b.local", image_tag="t:2")
    rows = repos.target_versions.list_all()
    assert [r.target_url for r in rows] == ["http://b.local", "http://a.local"]
