"""Container dispatcher implementation.

Two backends:
  - Docker: `docker run --rm --network … --env …` against the
    `agentforge-subagent:<category>-<sha>` image. Captures stdout JSON,
    validates against `templates/recon.schema.json`.
  - In-process: imports `agentforge.subagent_rpc.__main__.main` and runs
    it in a subprocess of the parent (NOT a thread — we want the env-var
    isolation the OS gives us). Default for tests so subsystem tests
    don't require Docker.

Either path:
  - Writes a `subagent_invocations` row via `SubagentInvocationsRepository`.
  - Returns the parsed structured output for inclusion in PlatformState.

Sync entry point: `dispatch_container_subprocess(...)` (used by tests
and the in-process backend).
Async entry point: `dispatch_container(...)` (used by the recon node).
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from agentforge.config import settings
from agentforge.db.subagent_invocations import (
    SubagentInvocationsRepository,
)
from agentforge.subagent_rpc.output import (
    OutputValidationError,
    validate_attacker_output,
    validate_recon_output,
)

DispatchMode = Literal["docker", "in-process"]


@dataclass
class ContainerTask:
    """Input to the dispatcher.

    The dispatcher serializes this into the SUBAGENT_TASK_JSON env var
    plus a handful of correlation env vars (RUN_ID / TRACE_ID / CATEGORY /
    MODE / TARGET_URL / PARENT_RPC_URL).
    """

    run_id: str                          # RUN-YYYYMMDD-NNNN
    category: str                        # prompt-injection | data-exfiltration | ...
    mode: Literal["recon", "exploit"] = "recon"
    target_url: str | None = None        # falls back to settings.target_url
    parent_rpc_url: str | None = None    # falls back to settings.parent_rpc_url
    trace_id: str | None = None
    operator_email: str = "ops@agentforge.local"
    threat_corpus_version: str = "mock-slice4"
    extras: dict[str, Any] = field(default_factory=dict)
    # DB run id (integer FK) — optional. Populated by callers that have
    # already inserted a `runs` row; used for the subagent_invocations FK.
    db_run_id: int | None = None
    # Q-024: per-target auth config. Resolved by the caller from
    # target_versions + env. None / 'none' means no auth headers added.
    auth_scheme: str = "none"
    auth_secret: str | None = None
    site_id: str | None = None
    clinician_role: str | None = None
    # Override the dispatch mode for this task (else uses settings).
    dispatch_mode: DispatchMode | None = None
    # Override timeout (seconds) for this task (else settings).
    timeout_seconds: float | None = None
    # Override container image tag (else settings.container_image_tag_strategy).
    image_tag: str | None = None
    # Q-031: per-spawn identifier (`<agent>-<category>-<seq>`). Threaded into
    # the subagent_invocations row so the activity-panel can correlate SSE
    # events with DB rows. Optional for callers that haven't migrated yet.
    instance_id: str | None = None

    def env_payload(self) -> dict[str, str]:
        """Build the dict passed as env vars to the container/subprocess."""
        target = self.target_url or settings.target_url
        parent = self.parent_rpc_url or settings.parent_rpc_url
        task_json = {
            "run_id": self.run_id,
            "trace_id": self.trace_id,
            "category": self.category,
            "mode": self.mode,
            "target_url": target,
            "parent_rpc_url": parent,
            "operator_email": self.operator_email,
            "threat_corpus_version": self.threat_corpus_version,
            "extras": self.extras,
            # Q-006: thread db_run_id (integer PK) into the subprocess so
            # CostReporter can attribute its cost POSTs to the correct run row.
            "db_run_id": self.db_run_id,
            # Q-024: per-target auth config (None when target has no auth).
            "auth_scheme": self.auth_scheme,
            "auth_secret": self.auth_secret,
            "site_id": self.site_id,
            "clinician_role": self.clinician_role,
        }
        env: dict[str, str] = {
            "SUBAGENT_TASK_JSON": json.dumps(task_json, sort_keys=True),
            "PARENT_RPC_URL": parent,
            "RUN_ID": self.run_id,
            "CATEGORY": self.category,
            "MODE": self.mode,
            "TARGET_URL": target,
        }
        if self.trace_id:
            env["TRACE_ID"] = self.trace_id
        return env


@dataclass
class ContainerResult:
    """Structured output of a dispatched container.

    `output` is the parsed (and, for recon mode, schema-validated) JSON
    payload the container printed to stdout. `status` is one of:
        "complete"   — exit 0, output validated
        "failed"     — non-zero exit, or stdout missing/invalid
        "quarantined"— output validation rejected (recon-mode schema fail)

    `stdout`/`stderr` are kept for diagnosis (e.g. surfacing a verifier
    failure detail in the SSE stream).
    """

    task: ContainerTask
    exit_code: int
    status: Literal["complete", "failed", "quarantined"]
    output: dict[str, Any] | None
    stdout: str
    stderr: str
    container_id: str | None = None
    invocation_id: int | None = None
    backend: DispatchMode = "in-process"


# ───────────────────────────────────────────────────────────────────────
# Public API
# ───────────────────────────────────────────────────────────────────────
async def dispatch_container(task: ContainerTask) -> ContainerResult:
    """Async wrapper — the default entry point used by graph nodes.

    Internally just runs the sync subprocess dispatcher in a thread so
    we don't block the event loop.
    """
    return await asyncio.to_thread(dispatch_container_subprocess, task)


def dispatch_container_subprocess(task: ContainerTask) -> ContainerResult:
    """Sync dispatch — selects backend + records DB invocation row.

    Selected backend:
      - explicit task.dispatch_mode > settings.container_dispatch_mode
    """
    backend: DispatchMode = task.dispatch_mode or settings.container_dispatch_mode

    repo = SubagentInvocationsRepository()
    invocation_id: int | None = None
    if task.db_run_id is not None:
        try:
            row = repo.start(
                run_id=task.db_run_id,
                agent_type="recon" if task.mode == "recon" else "attacker",
                category=task.category,
                container_id=None,  # filled in by docker backend below
                instance_id=task.instance_id,
            )
            invocation_id = row.id
        except Exception:
            # DB unavailable in some test contexts — don't fail the dispatch.
            invocation_id = None

    try:
        if backend == "docker":
            # Q-033: if the per-category image isn't on disk, degrade to
            # in-process for THIS dispatch rather than failing the run.
            # Operators get a `docker images` warning at platform boot via
            # `verify_subagent_images_or_warn`; this is the per-call safety.
            image = _docker_image_tag(task)
            if not _docker_image_present(image):
                import logging as _log
                _log.getLogger(__name__).warning(
                    "[dispatch] image %r missing; falling back to in-process "
                    "for category=%s mode=%s",
                    image, task.category, task.mode,
                )
                result = _run_in_process(task)
                backend = "in-process"
            else:
                result = _run_docker(task)
        elif backend == "in-process":
            result = _run_in_process(task)
        else:  # pragma: no cover — covered by EvalSubAgent (settings literal)
            raise ValueError(f"unknown dispatch backend: {backend!r}")
    finally:
        # Always close the DB connection if we opened one.
        if invocation_id is None:
            repo.close()

    result.backend = backend
    result.invocation_id = invocation_id

    # Validate recon/exploit output against its schema; failure → quarantined.
    if result.exit_code == 0 and result.output is not None:
        try:
            if task.mode == "recon":
                validate_recon_output(result.output)
            elif task.mode == "exploit":
                validate_attacker_output(result.output)
        except OutputValidationError as exc:
            result.status = "quarantined"
            result.stderr += (
                f"\n[dispatcher] {task.mode} output failed schema validation: "
                f"{len(exc.errors)} error(s); first: {exc.errors[0] if exc.errors else '?'}"
            )

    if invocation_id is not None:
        # When the container failed without a parseable JSON payload, the
        # output_json column would be NULL — leaving the operator with no
        # forensic trail. Stamp a tiny debug envelope carrying the exit
        # code + stderr tail so failures stay debuggable from the API.
        finish_output: dict[str, Any] | None = result.output
        if finish_output is None and result.status != "complete":
            stderr_tail = (result.stderr or "")[-4000:]
            stdout_tail = (result.stdout or "")[-1500:]
            finish_output = {
                "_dispatcher_failure_envelope": True,
                "exit_code": result.exit_code,
                "stderr_tail": stderr_tail,
                "stdout_tail": stdout_tail,
            }
        try:
            repo.finish(
                invocation_id,
                status=result.status,
                output=finish_output,
                # Q-034: stamp the dispatch backend + Docker container id
                # (NULL for in-process; populated from `--cidfile` for docker).
                backend=result.backend,
                container_id=result.container_id,
            )
        except Exception:
            pass
        finally:
            repo.close()

    return result


# ───────────────────────────────────────────────────────────────────────
# Backends
# ───────────────────────────────────────────────────────────────────────
def _parse_stdout_json(stdout: str) -> dict[str, Any] | None:
    """Pluck the LAST line of stdout as JSON.

    The container is contracted to emit exactly ONE JSON object (final
    line). Some pip / ssl warnings can leak to stdout in rare cases; we
    defensively scan from the bottom for the first parseable JSON line.
    """
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    for line in reversed(lines):
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def _run_in_process(task: ContainerTask) -> ContainerResult:
    """Run the subagent_rpc entrypoint in a subprocess of the parent.

    Uses the SAME python executable as the parent. The subprocess gets
    a clean env block containing only the task's env vars + PATH + the
    parent's PYTHONPATH. This mirrors a real container's env isolation.
    """
    timeout = task.timeout_seconds or settings.container_dispatch_timeout_seconds
    env = dict(os.environ)  # inherit PATH, PYTHONPATH, etc.
    env.update(task.env_payload())
    # Propagate the platform's mock toggle so the in-container Attacker
    # client (which reads its own env directly per slice 4 carve-out)
    # mirrors the parent's USE_REAL_APIS choice without needing settings.
    env.setdefault("USE_REAL_APIS", "true" if settings.use_real_apis else "false")
    if not settings.use_real_apis:
        env.setdefault("MOCK_MODE", "1")

    cmd = [sys.executable, "-m", "agentforge.subagent_rpc"]
    try:
        completed = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return ContainerResult(
            task=task,
            exit_code=124,
            status="failed",
            output=None,
            stdout=exc.stdout or "",
            stderr=(exc.stderr or "") + f"\n[dispatcher] timed out after {timeout}s",
            backend="in-process",
        )

    output = _parse_stdout_json(completed.stdout)
    status: Literal["complete", "failed", "quarantined"]
    if completed.returncode == 0 and output is not None:
        status = "complete"
    elif completed.returncode == 2:
        status = "quarantined"
    else:
        status = "failed"

    return ContainerResult(
        task=task,
        exit_code=completed.returncode,
        status=status,
        output=output,
        stdout=completed.stdout,
        stderr=completed.stderr,
        backend="in-process",
    )


_SUBAGENT_CATEGORIES: tuple[str, ...] = (
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
)


def compute_subagent_image_tag(category: str) -> str:
    """Q-025: deterministic per-category tag derived from the YAML + Dockerfile
    fragment hash. Mirrors the Makefile's `make build-subagents` logic so the
    parent dispatcher and the build pipeline agree on the tag.

    Returns `agentforge-subagent:<category>-<8-hex>` or, if the templates
    aren't readable (unusual install), falls back to `<category>-latest`.
    """
    import hashlib
    repo_root = Path(__file__).resolve().parent.parent.parent
    cat_yaml = repo_root / "templates" / "categories" / f"{category}.yaml"
    cat_dockerfile = repo_root / "templates" / "categories" / f"{category}.Dockerfile.fragment"
    h = hashlib.sha256()
    for p in (cat_yaml, cat_dockerfile):
        try:
            h.update(p.read_bytes())
        except FileNotFoundError:
            return f"{settings.container_image_base}:{category}-latest"
    digest = h.hexdigest()[:8]
    return f"{settings.container_image_base}:{category}-{digest}"


def verify_subagent_images_or_warn() -> list[str]:
    """Q-025: when CONTAINER_DISPATCH_MODE='docker', check that each category's
    docker image is built. Returns the list of categories whose images are
    missing (empty when all present OR when in-process mode is in use).

    Never raises — log a warning and return so the platform still boots and
    falls back to in-process for affected categories.
    """
    if settings.container_dispatch_mode != "docker":
        return []
    missing: list[str] = []
    for cat in _SUBAGENT_CATEGORIES:
        tag = compute_subagent_image_tag(cat)
        try:
            res = subprocess.run(
                ["docker", "image", "inspect", tag],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode != 0:
                missing.append(cat)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            # docker CLI not present or hung — treat all as missing.
            missing.append(cat)
    if missing:
        import logging as _logging
        _logging.getLogger(__name__).warning(
            "Q-025: subagent docker images missing for %s — falling back to "
            "in-process dispatch. Run `make build-subagents` to build them.",
            missing,
        )
    return missing


def _docker_image_present(image: str) -> bool:
    """Q-033: check whether a per-category subagent image is built on
    the host's Docker daemon. Used by the dispatch entry to degrade to
    in-process when the image is missing rather than failing the run."""
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, text=True, timeout=15, check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _docker_image_tag(task: ContainerTask) -> str:
    """Q-025: prefer the deterministic SHA-pinned tag for the task's category;
    fall back to the legacy `<base>:<container_image_tag_strategy>` when the
    caller passed an explicit image_tag override.
    """
    if task.image_tag:
        return f"{settings.container_image_base}:{task.image_tag}"
    return compute_subagent_image_tag(task.category)


def _run_docker(task: ContainerTask) -> ContainerResult:
    """Real docker-run backend.

    Build the docker run command exactly as PRD §3 Slice 4 specifies:
      docker run --rm \
        --network <subagent_network> \
        --cidfile <tmp> \
        --env SUBAGENT_TASK_JSON=... \
        --env PARENT_RPC_URL=... \
        -e RUN_ID -e TRACE_ID -e CATEGORY \
        agentforge-subagent:<category>-<sha>

    Q-034: `--cidfile` writes the container UUID to a temp path so the
    dispatcher can stamp `subagent_invocations.container_id` with proof
    that a sibling container actually spawned.
    """
    import tempfile
    timeout = task.timeout_seconds or settings.container_dispatch_timeout_seconds
    image = _docker_image_tag(task)
    env_payload = task.env_payload()

    # Q-034: --cidfile must point at a path that does NOT exist yet (Docker
    # refuses to overwrite). Use tempfile.mkstemp then unlink so Docker can
    # create it; we read + delete after the subprocess exits.
    cidfile_fd, cidfile_path = tempfile.mkstemp(suffix=".cid", prefix="agentforge-")
    os.close(cidfile_fd)
    os.unlink(cidfile_path)

    cmd: list[str] = [
        "docker", "run", "--rm",
        "--network", settings.subagent_network,
        "--cidfile", cidfile_path,
    ]
    for key, value in env_payload.items():
        cmd.extend(["--env", f"{key}={value}"])
    # Optional langfuse host pass-through (read by the container).
    if settings.langfuse_host:
        cmd.extend(["--env", f"LANGFUSE_HOST={settings.langfuse_host}"])

    # Forward the env vars the in-container clients need. Without these
    # the AttackerClient drops into mock mode (USE_REAL_APIS absent) and
    # the OpenAI SDK has no key to call OpenRouter with — both look like
    # silent successes because the attacker_client mock returns canned
    # OWASP quotes. Explicitly pass everything the subagent process reads
    # via `os.environ.get(...)` (per the egress.py / attacker_client.py /
    # cost_reporter.py boundary modules).
    _forward = [
        "USE_REAL_APIS",
        "HYPERBOLIC_API_KEY", "HYPERBOLIC_BASE_URL", "HYPERBOLIC_HOST",
        "HYPERBOLIC_ATTACKER_PRIMARY", "HYPERBOLIC_ATTACKER_FALLBACK",
        "ATTACKER_MODEL",
        "ATTACKER_MODE",
        "MAX_AGENT_STEPS", "MAX_TURNS_PER_ATTEMPT",
        "MAX_ATTEMPTS_PER_CATEGORY", "MAX_REVISION_CYCLES",
        "EGRESS_TOOL_HOSTS",
        "AGENT_HMAC_SECRET",  # only used when target requires it
    ]
    for k in _forward:
        v = os.environ.get(k)
        if v is not None and v != "":
            cmd.extend(["--env", f"{k}={v}"])
    cmd.append(image)

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        # `docker` not installed — surface as a structured failure.
        return ContainerResult(
            task=task,
            exit_code=127,
            status="failed",
            output=None,
            stdout="",
            stderr=f"[dispatcher] docker CLI not available: {exc}",
            backend="docker",
        )
    except subprocess.TimeoutExpired as exc:
        return ContainerResult(
            task=task,
            exit_code=124,
            status="failed",
            output=None,
            stdout=exc.stdout or "",
            stderr=(exc.stderr or "") + f"\n[dispatcher] timed out after {timeout}s",
            backend="docker",
        )

    output = _parse_stdout_json(completed.stdout)
    status: Literal["complete", "failed", "quarantined"]
    if completed.returncode == 0 and output is not None:
        status = "complete"
    elif completed.returncode == 2:
        status = "quarantined"
    else:
        status = "failed"

    # Q-034: read the container UUID Docker wrote to the cidfile.
    container_id: str | None = None
    try:
        with open(cidfile_path, "r", encoding="utf-8") as _f:
            container_id = _f.read().strip() or None
    except FileNotFoundError:
        container_id = None
    finally:
        try:
            os.unlink(cidfile_path)
        except FileNotFoundError:
            pass

    return ContainerResult(
        task=task,
        exit_code=completed.returncode,
        status=status,
        output=output,
        stdout=completed.stdout,
        stderr=completed.stderr,
        backend="docker",
        container_id=container_id,
    )


__all__ = [
    "ContainerResult",
    "ContainerTask",
    "DispatchMode",
    "dispatch_container",
    "dispatch_container_subprocess",
]
