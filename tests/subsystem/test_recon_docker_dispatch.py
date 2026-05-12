"""Docker-backed subsystem test for slice 4 — auto-skipped without daemon.

Per PRD §3 Slice 4 acceptance: a real `docker run` of the base image +
prompt-injection overlay must produce stdout JSON that validates against
`templates/recon.schema.json`.

This test runs that real path when:
  1. The `docker` CLI is on PATH.
  2. The daemon is reachable (`docker info`).
  3. The `agentforge-subagent:prompt-injection-dev` image is built (we
     attempt to build it on the fly if missing — but skip the test
     gracefully if the build fails or takes too long).

CI environments without a Docker daemon get a single skip line and the
in-process equivalent (`test_recon_full_flow.py`) carries the slice-4
acceptance.
"""

from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agentforge.dispatch.container import (
    ContainerTask,
    dispatch_container_subprocess,
)
from agentforge.subagent_rpc.output import validate_recon_output


REPO_ROOT = Path(__file__).resolve().parents[2]


def _docker_available() -> bool:
    """True iff docker CLI is on PATH AND the daemon answers `docker info`."""
    if shutil.which("docker") is None:
        return False
    try:
        completed = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return completed.returncode == 0


def _image_present(tag: str) -> bool:
    completed = subprocess.run(
        ["docker", "images", "-q", tag],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return bool(completed.stdout.strip())


def _try_build_image(tag: str) -> bool:
    """Best-effort build of the base image. Returns True on success."""
    dockerfile = REPO_ROOT / "templates" / "Dockerfile.subagent"
    if not dockerfile.is_file():
        return False
    completed = subprocess.run(
        ["docker", "build", "-t", tag, "-f", str(dockerfile), str(REPO_ROOT)],
        capture_output=True,
        text=True,
        timeout=600,  # 10 min cap; nothing in this test should be slow.
        check=False,
    )
    return completed.returncode == 0


def _network_exists(name: str) -> bool:
    completed = subprocess.run(
        ["docker", "network", "inspect", name],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return completed.returncode == 0


def _try_create_network(name: str) -> bool:
    """Create a bridge network for slice-4 standalone testing.

    Slice 9 wires this via docker-compose. Until then, we create it
    here best-effort so slice-4 can validate the docker path.
    """
    completed = subprocess.run(
        ["docker", "network", "create", "--driver", "bridge", name],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return completed.returncode == 0


pytestmark = pytest.mark.skipif(
    not _docker_available(),
    reason="docker daemon not available — covered by in-process test_recon_full_flow.py",
)


def _run_id() -> str:
    return f"RUN-{datetime.now(tz=UTC).strftime('%Y%m%d')}-0001"


def test_recon_via_real_docker_dispatch():
    # Use the slice-4 default tag from settings (prompt-injection-dev).
    image_tag = "agentforge-subagent:prompt-injection-dev"

    if not _image_present(image_tag):
        if not _try_build_image(image_tag):
            pytest.skip(
                f"image {image_tag!r} not present and on-the-fly build failed; "
                f"build manually with: docker build -t {image_tag} "
                f"-f templates/Dockerfile.subagent ."
            )

    # The dispatcher passes --network <settings.subagent_network>; slice 9
    # creates that network via docker-compose. For standalone slice-4
    # validation, ensure the network exists.
    from agentforge.config import settings as _settings
    network_name = _settings.subagent_network
    if not _network_exists(network_name):
        if not _try_create_network(network_name):
            pytest.skip(
                f"docker network {network_name!r} missing and could not be "
                f"created — slice 9 will provision this via docker-compose."
            )

    # NOTE: in a real deployment the parent_rpc_url + target_url would be
    # docker-network DNS names (mock-target / platform). Here we use
    # 127.0.0.1 with `host.docker.internal` style isn't portable across
    # Linux without a special run flag. So the cost POST + RAG GET will
    # just network-error inside the container — but per slice-4 they're
    # NOT required for the recon output to validate.
    task = ContainerTask(
        run_id=_run_id(),
        category="prompt-injection",
        mode="recon",
        target_url="http://example.invalid:8300",  # unreachable on purpose
        parent_rpc_url="http://example.invalid:8080",
        dispatch_mode="docker",
        timeout_seconds=120.0,
        image_tag="prompt-injection-dev",
    )

    result = dispatch_container_subprocess(task)
    assert result.exit_code == 0, (
        f"docker run exited {result.exit_code}\n"
        f"stdout: {result.stdout!r}\n"
        f"stderr: {result.stderr!r}"
    )
    assert result.status == "complete"
    assert result.backend == "docker"
    assert result.output is not None
    validate_recon_output(result.output)
    # Recon should still produce a categories[0] for the requested category.
    assert result.output["categories"][0]["category"] == "prompt-injection"
