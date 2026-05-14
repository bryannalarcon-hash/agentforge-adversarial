"""Subsystem test — Q-035: CONTAINER_DISPATCH_MODE=docker is the default
+ a real sibling container actually spawns end-to-end.

Failures today:
  * `.env.example` ships `CONTAINER_DISPATCH_MODE=in-process`.
  * Despite Q-018/Q-025 being DONE, no docker dispatch has ever run live.
  * No Makefile target exercises a sibling container spawn.

After Q-035:
  1. `.env.example` default reads `CONTAINER_DISPATCH_MODE=docker` with a
     comment naming `in-process` as the fallback for CI / no-docker hosts.
  2. `make verify-docker-dispatch` target exists.
  3. A docker-mode dispatch against `mock-target` succeeds end-to-end:
     `result.backend == 'docker'` AND `result.container_id` is non-empty.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _docker_available() -> bool:
    return shutil.which("docker") is not None


# ── env defaults ────────────────────────────────────────────────────────


def test_env_example_defaults_to_docker():
    txt = (_REPO_ROOT / ".env.example").read_text()
    # Match the active (non-comment) assignment, not a commented sample.
    active = re.search(
        r"^CONTAINER_DISPATCH_MODE\s*=\s*(\S+)",
        txt,
        flags=re.MULTILINE,
    )
    assert active is not None, ".env.example must define CONTAINER_DISPATCH_MODE"
    assert active.group(1) == "docker", (
        f".env.example default should be 'docker' (Q-035); got {active.group(1)!r}"
    )


# ── Makefile verify target ──────────────────────────────────────────────


def test_makefile_has_verify_docker_dispatch_target():
    mk = (_REPO_ROOT / "Makefile").read_text()
    assert "verify-docker-dispatch:" in mk, (
        "Makefile must expose a `verify-docker-dispatch` target (Q-035)"
    )


# ── End-to-end: a docker dispatch actually spawns a sibling container ───


@pytest.mark.skipif(
    not _docker_available(),
    reason="Q-035 e2e requires docker CLI",
)
def test_docker_dispatch_spawns_real_sibling_container(tmp_path, monkeypatch):
    """The single load-bearing assertion: when CONTAINER_DISPATCH_MODE=docker
    is selected, a real sibling container runs and the dispatcher captures
    its UUID via --cidfile."""
    db_path = tmp_path / "test.db"
    url = f"sqlite:///{db_path}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("AGENTFORGE_TESTING", "true")

    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()
    import sys
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    from agentforge.db.connection import init_database
    init_database(url)

    from agentforge.dispatch.container import (
        ContainerTask,
        dispatch_container_subprocess,
    )

    task = ContainerTask(
        run_id="RUN-20260514-0035",
        category="prompt-injection",
        mode="recon",
        target_url="http://mock-target:8300",
        # No `image_tag` override → resolves via compute_subagent_image_tag,
        # which after Q-033 returns a tag that's actually on disk.
        dispatch_mode="docker",
        db_run_id=None,
    )

    result = dispatch_container_subprocess(task)
    cfg_mod.get_settings.cache_clear()

    assert result.backend == "docker", (
        f"expected docker backend, got {result.backend!r}; "
        f"stderr tail: {result.stderr[-300:]!r}"
    )
    # The container actually ran — we have its UUID.
    assert result.container_id, (
        f"docker dispatch produced no container_id (--cidfile didn't fill); "
        f"stderr tail: {result.stderr[-300:]!r}"
    )
    # Container UUIDs are 64-char hex strings.
    assert re.fullmatch(r"[0-9a-f]{12,64}", result.container_id), (
        f"container_id doesn't look like a Docker UUID: {result.container_id!r}"
    )
