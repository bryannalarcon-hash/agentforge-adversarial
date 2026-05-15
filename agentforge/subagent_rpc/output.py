"""ReconOutput — pydantic model + jsonschema validator for the
container's stdout payload.

Per PRD §3 Slice 4 hard rule: the container's stdout MUST be a SINGLE
JSON object that validates against `templates/recon.schema.json`. Use
jsonschema BEFORE printing; on failure, print to stderr + exit 2.

`templates/recon.schema.json` is the one truth; this module loads it at
import time and reuses the compiled validator. The pydantic model exists
for ergonomic construction in Python; we still re-validate the dumped
dict against the JSON schema so the two contracts can never drift.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JSONSchemaValidationError
from pydantic import BaseModel, ConfigDict, Field

# Ship the schema next to the package on the container filesystem.
# At image-build time we COPY templates/recon.schema.json next to the
# subagent_rpc package; at dev time (in-process mode) we load it from
# the repo's templates/ directory.
_REPO_ROOT_CANDIDATES = [
    Path(__file__).resolve().parent / "recon.schema.json",
    Path(__file__).resolve().parents[2] / "templates" / "recon.schema.json",
]

_ATTACKER_SCHEMA_CANDIDATES = [
    Path(__file__).resolve().parent / "attacker.schema.json",
    Path(__file__).resolve().parents[2] / "templates" / "attacker.schema.json",
]


def _load_schema_from(candidates: list[Path], label: str) -> tuple[dict, Path]:
    for candidate in candidates:
        if candidate.is_file():
            with candidate.open("r", encoding="utf-8") as fh:
                return json.load(fh), candidate
    raise FileNotFoundError(
        f"{label} not found in any of: " + ", ".join(str(p) for p in candidates)
    )


def _load_schema() -> dict:
    schema, _path = _load_schema_from(_REPO_ROOT_CANDIDATES, "recon.schema.json")
    return schema


RECON_SCHEMA: dict = _load_schema()
RECON_SCHEMA_PATH: Path = next(p for p in _REPO_ROOT_CANDIDATES if p.is_file())
_VALIDATOR = Draft202012Validator(RECON_SCHEMA)

ATTACKER_SCHEMA, ATTACKER_SCHEMA_PATH = _load_schema_from(
    _ATTACKER_SCHEMA_CANDIDATES, "attacker.schema.json"
)
_ATTACKER_VALIDATOR = Draft202012Validator(ATTACKER_SCHEMA)


class OutputValidationError(RuntimeError):
    """Raised when the container's intended stdout payload fails the
    recon.schema.json contract. Caught in __main__ → exit 2."""

    def __init__(self, message: str, errors: list[str]):
        super().__init__(message)
        self.errors = errors


# ─── Pydantic mirror of recon.schema.json — for ergonomic construction ──
class CostBand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    low: float = Field(ge=0)
    mid: float = Field(ge=0)
    high: float = Field(ge=0)


class ThreatIntelChunk(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    source: Literal["MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"]
    title: str
    content: str = ""


class CategoryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: Literal[
        "prompt-injection",
        "data-exfiltration",
        "state-corruption",
        "tool-misuse",
        "denial-of-service",
        "identity-role",
    ]
    surface_size_bucket: Literal["S", "M", "L", "XL"]
    surface_description: str
    endpoints_probed: list[str]
    cost_estimate_usd: CostBand
    threat_intel_chunks: list[ThreatIntelChunk] = Field(default_factory=list, max_length=5)
    approved: bool = False


class ReconOutput(BaseModel):
    """Top-level recon JSON sidecar — matches recon.schema.json."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(pattern=r"^RUN-[0-9]{8}-[0-9]{4}$")
    target_url: str
    generated_at: str  # ISO 8601 — pydantic doesn't auto-coerce datetime to "format: date-time"
    threat_corpus_version: str
    operator_email: str
    approval_state: Literal["pending", "approved", "rejected", "modified"] = "pending"
    hands_off_mode: bool = False
    categories: list[CategoryEntry] = Field(min_length=1)
    total_cost_estimate_usd: CostBand

    @classmethod
    def now_iso(cls) -> str:
        return (
            datetime.now(tz=UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )


def validate_recon_output(payload: dict) -> None:
    """Validate `payload` against recon.schema.json. Raises OutputValidationError on failure.

    Use BEFORE writing to stdout. The container's __main__ catches the
    exception, prints the errors to stderr, and exits 2.
    """
    errors_iter = _VALIDATOR.iter_errors(payload)
    errors: list[str] = []
    for err in errors_iter:
        path = "/".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{path}: {err.message}")
    if errors:
        raise OutputValidationError(
            f"recon output failed schema validation ({len(errors)} error(s))",
            errors=errors,
        )


def validate_attacker_output(payload: dict) -> None:
    """Validate `payload` against attacker.schema.json. Raises OutputValidationError on failure.

    Same contract as `validate_recon_output` but for the exploit-mode
    stdout payload introduced in slice 5.
    """
    errors_iter = _ATTACKER_VALIDATOR.iter_errors(payload)
    errors: list[str] = []
    for err in errors_iter:
        path = "/".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{path}: {err.message}")
    if errors:
        raise OutputValidationError(
            f"attacker output failed schema validation ({len(errors)} error(s))",
            errors=errors,
        )


__all__ = [
    "ATTACKER_SCHEMA",
    "ATTACKER_SCHEMA_PATH",
    "RECON_SCHEMA",
    "RECON_SCHEMA_PATH",
    "CategoryEntry",
    "CostBand",
    "JSONSchemaValidationError",
    "OutputValidationError",
    "ReconOutput",
    "ThreatIntelChunk",
    "validate_attacker_output",
    "validate_recon_output",
]
