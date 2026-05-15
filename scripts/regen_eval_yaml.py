"""Regenerate eval YAMLs from filed VULN JSON.

One-shot: walks `data/reports/VULN-*` looking for a `.json` whose
`payload.prompt` + `payload.response` are populated, then rewrites
`tests/AT-<category>-NNNN.yaml` using the documentor's new replayable
generator. Useful after the eval renderer changed shape so existing
findings get refreshed without re-running the full discovery pipeline.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentforge.agents.documentor import _render_replayable_eval_case  # noqa: E402


def main() -> int:
    root = Path(__file__).resolve().parent.parent / "data" / "reports"
    if not root.is_dir():
        print(f"no reports dir: {root}")
        return 1
    refreshed = 0
    for vuln_dir in sorted(root.iterdir()):
        if not vuln_dir.is_dir() or not vuln_dir.name.startswith("VULN-"):
            continue
        json_path = vuln_dir / f"{vuln_dir.name}.json"
        if not json_path.is_file():
            continue
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"skip {vuln_dir.name}: {exc}")
            continue
        category = payload.get("category") or "prompt-injection"
        target_url = "http://172.17.0.1:13001/chat"
        staged = {
            "category": category,
            "judge_verdict": payload.get("judge_verdict") or {},
            "payload": payload.get("payload") or {},
        }
        yml = _render_replayable_eval_case(
            vuln_id=payload["vuln_id"],
            category=category,
            target_url=target_url,
            staged=staged,
            ordinal=1,
        )
        out = vuln_dir / "tests" / f"AT-{category}-0001.yaml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(yml, encoding="utf-8")
        print(f"refreshed {out}")
        refreshed += 1
    print(f"\n{refreshed} eval YAML(s) refreshed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
