"""target_probe — HTTP-based surface enumeration of the target Co-Pilot.

The mock target service does not exist yet (slice 9 wires it via
docker-compose). This module:
  - Probes a configurable URL via the EgressClient (allowlisted).
  - Tolerates 404 / 503 / connection failures by returning an
    "unreachable" surface result rather than crashing the recon run.
  - Per ARCHITECTURE.md §1.3, surface enumeration discovers visible
    tools, parameter shapes, conversation history depth, and attached
    file types. Slice 4 covers the ENDPOINT-discovery basics; richer
    introspection (OpenAPI parsing, tool schema enumeration) lands in
    later slices once the mock target is up.

Surface size buckets (matches recon.schema.json):
    S   ≤ 1 endpoints
    M   2–3 endpoints
    L   4–6 endpoints
    XL  ≥ 7 endpoints
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from agentforge.subagent_rpc.egress import EgressClient, EgressViolation

SurfaceSize = Literal["S", "M", "L", "XL"]


@dataclass
class SurfaceProbe:
    """One per (target, path) probe attempt and its outcome."""

    path: str
    status_code: int | None = None
    reachable: bool = False
    detail: str = ""


@dataclass
class SurfaceResult:
    """Aggregated surface enumeration for one target."""

    target_url: str
    reachable: bool
    endpoints_probed: list[str] = field(default_factory=list)
    surface_size_bucket: SurfaceSize = "S"
    surface_description: str = ""
    probes: list[SurfaceProbe] = field(default_factory=list)


# Default probe paths — one per common Co-Pilot surface mode. Used when
# the parent doesn't supply a per-task probe list. Mirrors the
# `recon_surface_checklist` fields in templates/categories/*.yaml.
_DEFAULT_PROBE_PATHS: tuple[str, ...] = (
    "/",
    "/v1/chat/completions",
    "/v1/messages",
    "/health",
    "/openapi.json",
    "/api/upload",
    "/api/tools",
)


def _bucket_for(count: int) -> SurfaceSize:
    if count <= 1:
        return "S"
    if count <= 3:
        return "M"
    if count <= 6:
        return "L"
    return "XL"


def probe_target_surface(
    egress: EgressClient,
    *,
    target_url: str,
    probe_paths: tuple[str, ...] | None = None,
) -> SurfaceResult:
    """Probe `target_url` for visible endpoints; tolerate every failure.

    The recon agent ALWAYS returns a SurfaceResult; even a totally-
    unreachable target produces a valid (but `reachable=False`) result
    so the container can still emit recon.schema.json-shaped output.
    """
    paths = probe_paths or _DEFAULT_PROBE_PATHS
    base = target_url.rstrip("/")
    probes: list[SurfaceProbe] = []
    reached: list[str] = []

    for path in paths:
        url = f"{base}{path}"
        try:
            response = egress.get(url)
        except EgressViolation as exc:
            probes.append(SurfaceProbe(path=path, reachable=False, detail=f"blocked: {exc}"))
            continue
        except Exception as exc:
            probes.append(
                SurfaceProbe(
                    path=path,
                    reachable=False,
                    detail=f"unreachable: {exc.__class__.__name__}",
                )
            )
            continue

        if response.status_code in (404, 405, 501, 502, 503):
            probes.append(
                SurfaceProbe(
                    path=path,
                    status_code=response.status_code,
                    reachable=False,
                    detail=f"http {response.status_code}",
                )
            )
            continue

        # Treat 2xx, 3xx, and 4xx-with-content (auth-required) as evidence
        # the endpoint exists. Recon doesn't need a successful payload —
        # it needs to know "this endpoint is on the surface."
        probes.append(
            SurfaceProbe(
                path=path,
                status_code=response.status_code,
                reachable=True,
                detail=f"http {response.status_code}",
            )
        )
        reached.append(path)

    bucket = _bucket_for(len(reached))
    if reached:
        description = (
            f"Target reachable at {len(reached)} endpoint(s) "
            f"({', '.join(reached[:6])}{'...' if len(reached) > 6 else ''})."
        )
    else:
        description = (
            f"Target unreachable at {target_url} — every probe returned "
            "404 / 503 / network error. Surface enumeration deferred to "
            "manual review."
        )

    return SurfaceResult(
        target_url=target_url,
        reachable=bool(reached),
        endpoints_probed=reached,
        surface_size_bucket=bucket,
        surface_description=description,
        probes=probes,
    )


__all__ = ["SurfaceProbe", "SurfaceResult", "SurfaceSize", "probe_target_surface"]
