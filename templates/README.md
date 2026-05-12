# `templates/` — machine-readable artifact templates

This directory holds the templates the platform uses to produce its
artifacts. Every file here is consumed by code at runtime — these are not
docs for graders to read in isolation.

For human-readable examples a grader can skim, see
`../vulnerability-reports/TEMPLATE.md` (companion to `vuln-report.md.j2`).

## Files

| File | Consumed by | Purpose |
|---|---|---|
| `Dockerfile.subagent` | Container build pipeline | Base image for Recon + Attacker sub-agent containers. Per-category overlays are documented as `.fragment` stubs (one per attack category). |
| `recon.md.j2` | Documentor (recon mode) | Jinja template for the recon document presented at the HITL approval gate. |
| `recon.schema.json` | Documentor + frontend approval flow | JSON schema for the machine-readable recon sidecar. |
| `vuln-report.md.j2` | Documentor (filing mode) | Jinja template for `VULN-YYYY-NNN.md` vulnerability reports. |
| `findings.schema.json` | Documentor + `findings` DB row + frontend | JSON schema for finding rows and their `judge_verdict_json` / `payload_json` columns. |
| `eval-case.yaml.j2` | Eval | Jinja template for frozen regression-case YAML. |
| `sse-events.schema.json` | Frontend SSE consumer | One schema per event type emitted on `/api/conversations/:id/stream`. |
| `punt-event.schema.json` | Every agent | Cross-cutting punt event (§6.5 in `ARCHITECTURE.md`). |

## Conventions

- **Schemas** are JSON Schema draft 2020-12.
- **Jinja templates** target the latest stable Jinja2 release; no custom
  extensions; all variables are listed in the file header.
- **Rendering** is done by the Documentor / Eval agent (Python `jinja2`);
  no client-side rendering.

## When to bump

- New SSE event type → extend `sse-events.schema.json` and bump
  `ARCHITECTURE.md` §3.6.
- New finding field → extend `findings.schema.json` AND bump the SQLite
  `findings` table schema in `ARCHITECTURE.md` §2.4 in the same commit.
- New punt reason → extend `punt-event.schema.json` enum AND `ARCHITECTURE.md` §6.5.

## Cross-references

- `ARCHITECTURE.md` §1 (per-agent task lists name which template each agent uses)
- `ARCHITECTURE.md` §2.4 (SQLite schema this directory mirrors)
- `ARCHITECTURE.md` §3.6 (SSE event types)
- `ARCHITECTURE.md` §6.4–§6.6 (defense layers; schemas enforce layer 1)
- `evals/README.md` (eval-case YAML format authority)
- `vulnerability-reports/TEMPLATE.md` (human example of `vuln-report.md.j2` output)
