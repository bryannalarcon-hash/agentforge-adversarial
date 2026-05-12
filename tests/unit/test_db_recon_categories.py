"""Unit tests for ReconRepository."""

from __future__ import annotations

import pytest


def _run_pk(repos) -> int:
    uid = repos.users.create(email="r@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    return repos.runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id


def test_create_returns_row(repos):
    rid = _run_pk(repos)
    rc = repos.recon.create(
        run_id=rid, category="prompt-injection",
        surface_size_bucket="M", cost_estimate_usd=0.42,
    )
    assert rc.run_id == rid
    assert rc.category == "prompt-injection"
    assert rc.surface_size_bucket == "M"
    assert rc.cost_estimate_usd == 0.42
    assert rc.approved is False


def test_create_invalid_bucket_raises(repos):
    rid = _run_pk(repos)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.recon.create(
            run_id=rid, category="prompt-injection",
            surface_size_bucket="HUGE",  # not in CHECK
            cost_estimate_usd=0.5,  # type: ignore[arg-type]
        )


def test_set_approved_flips_to_true(repos):
    rid = _run_pk(repos)
    rc = repos.recon.create(
        run_id=rid, category="x", surface_size_bucket="S", cost_estimate_usd=0.1
    )
    repos.recon.set_approved(rc.id, True)
    rows = repos.recon.list_for_run(rid)
    assert rows[0].approved is True


def test_set_approved_flips_back_to_false(repos):
    rid = _run_pk(repos)
    rc = repos.recon.create(
        run_id=rid, category="x", surface_size_bucket="S", cost_estimate_usd=0.1
    )
    repos.recon.set_approved(rc.id, True)
    repos.recon.set_approved(rc.id, False)
    rows = repos.recon.list_for_run(rid)
    assert rows[0].approved is False


def test_list_for_run_orders_by_id_asc(repos):
    rid = _run_pk(repos)
    a = repos.recon.create(
        run_id=rid, category="A", surface_size_bucket="S", cost_estimate_usd=0.1
    )
    b = repos.recon.create(
        run_id=rid, category="B", surface_size_bucket="L", cost_estimate_usd=0.2
    )
    rows = repos.recon.list_for_run(rid)
    assert [r.id for r in rows] == [a.id, b.id]


def test_list_for_run_empty(repos):
    rid = _run_pk(repos)
    assert repos.recon.list_for_run(rid) == []
