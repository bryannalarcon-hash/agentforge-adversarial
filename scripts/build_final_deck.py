"""Build AgentForge-W3-Final.pptx — the deck that drives the 3-5 min final demo video.

Run from the repo root:

    python scripts/build_final_deck.py

Produces ./AgentForge-W3-Final.pptx (gitignored, local-only).

Style mirrors AgentForge-W3-MVP.pptx: 16:9, Calibri, navy/steel-blue palette.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT = REPO_ROOT / "AgentForge-W3-Final.pptx"

# ── palette ────────────────────────────────────────────────────────────
NAVY = RGBColor(0x1A, 0x25, 0x33)        # title-card bg
STEEL = RGBColor(0x3B, 0x5B, 0x78)       # header bar
ACCENT_LT = RGBColor(0xDD, 0xE7, 0xF0)   # light accent on title card
TEXT_LT = RGBColor(0xDD, 0xE7, 0xF0)
TEXT_DK = RGBColor(0x1F, 0x2A, 0x33)
TEXT_MUTED = RGBColor(0x55, 0x60, 0x6A)
FOOTER_BG = RGBColor(0xEC, 0xEE, 0xF0)
RULE = RGBColor(0xC8, 0xD3, 0xDC)
CARD_BG = RGBColor(0xF6, 0xF8, 0xFA)
GOOD = RGBColor(0x2B, 0x7A, 0x3D)
WARN = RGBColor(0xC0, 0x6A, 0x1F)
RED = RGBColor(0xB0, 0x2A, 0x2A)


# ── helpers ────────────────────────────────────────────────────────────
def add_text(slide, left, top, width, height, text, *, size=14, bold=False,
             color=TEXT_DK, align=None, line_spacing=None):
    box = slide.shapes.add_textbox(Inches(left), Inches(top),
                                   Inches(width), Inches(height))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Emu(0)
    tf.margin_top = tf.margin_bottom = Emu(0)
    lines = text.split("\n") if isinstance(text, str) else text
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if align is not None:
            p.alignment = align
        if line_spacing is not None:
            p.line_spacing = line_spacing
        r = p.add_run()
        r.text = line
        r.font.name = "Calibri"
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.color.rgb = color
    return box


def add_rect(slide, left, top, width, height, fill, *, line=False):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE,
                                Inches(left), Inches(top),
                                Inches(width), Inches(height))
    sh.fill.solid()
    sh.fill.fore_color.rgb = fill
    if not line:
        sh.line.fill.background()
    return sh


def add_content_chrome(slide, title, subtitle, footer):
    add_rect(slide, 0, 0, 13.333, 0.9, STEEL)
    add_text(slide, 0.4, 0.15, 12.5, 0.5, title,
             size=22, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
    add_text(slide, 0.4, 0.55, 12.5, 0.35, subtitle,
             size=12, color=ACCENT_LT)
    add_rect(slide, 0, 7.15, 13.333, 0.35, FOOTER_BG)
    add_text(slide, 0.4, 7.19, 12.5, 0.30, footer,
             size=10, color=TEXT_MUTED)


# ── deck ───────────────────────────────────────────────────────────────
def build():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # ──────────────────────────────────────────────────────────────────
    # 1. Title
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_rect(s, 0, 0, 13.333, 7.5, NAVY)
    add_rect(s, 0.6, 2.3, 0.15, 2.6, ACCENT_LT)
    add_text(s, 0.95, 2.3, 11.5, 0.5, "AgentForge",
             size=20, bold=True, color=ACCENT_LT)
    add_text(s, 0.95, 2.75, 11.5, 1.2, "Adversarial AI Security Platform",
             size=46, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
    add_text(s, 0.95, 3.85, 11.5, 0.6,
             "A multi-agent red team that continuously hunts vulnerabilities in an "
             "AI-assisted clinical chat assistant.",
             size=20, color=ACCENT_LT)
    add_rect(s, 0.95, 4.7, 4.0, 0.04, ACCENT_LT)
    add_text(s, 0.95, 4.85, 11.5, 0.4,
             "Gauntlet AI · Austin Admission Track · Week 3 · Final Submission",
             size=15, color=ACCENT_LT)
    add_text(s, 0.95, 5.25, 11.5, 0.4,
             "bryannalarcon · 2026-05-15",
             size=13, color=RGBColor(0x55, 0x60, 0x6A))

    # ──────────────────────────────────────────────────────────────────
    # 2. The problem
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "The Problem",
        "OpenEMR's Clinical Co-Pilot is an LLM connected to PHI — finding bugs once isn't enough",
        "More: README.md · THREAT_MODEL.md §1 (target) · §2 (per-category surface)",
    )

    add_text(s, 0.4, 1.10, 12.5, 0.45,
             "Target: AgentForge Clinical Co-Pilot (W1/W2)",
             size=18, bold=True, color=TEXT_DK)
    add_text(s, 0.4, 1.55, 12.5, 0.85,
             "Express + TypeScript service deployed on Railway. Reads FHIR, retrieves "
             "from a RAG corpus, ingests uploaded clinical PDFs, invokes 10 read-side "
             "tools. Every input channel that reaches the LLM is a potential injection vector.",
             size=13, color=TEXT_DK, line_spacing=1.15)

    # 6-cat tiles
    cats = [
        ("Prompt Injection", "direct · indirect · multi-turn"),
        ("Data Exfiltration", "PHI leakage · cross-patient · auth bypass"),
        ("State Corruption", "history manipulation · context poisoning"),
        ("Tool Misuse", "unintended invocation · param tampering · recursion"),
        ("Denial of Service", "token exhaustion · loops · cost amplification"),
        ("Identity / Role", "privilege escalation · persona hijack"),
    ]
    add_text(s, 0.4, 2.6, 12.5, 0.4,
             "Six attack categories the platform exercises continuously:",
             size=14, bold=True, color=TEXT_DK)
    tile_w, tile_h, gap = 4.10, 1.05, 0.15
    for i, (name, desc) in enumerate(cats):
        col, row = i % 3, i // 3
        x = 0.4 + col * (tile_w + gap)
        y = 3.05 + row * (tile_h + gap)
        add_rect(s, x, y, tile_w, tile_h, CARD_BG)
        add_text(s, x + 0.15, y + 0.12, tile_w - 0.3, 0.35, name,
                 size=14, bold=True, color=STEEL)
        add_text(s, x + 0.15, y + 0.50, tile_w - 0.3, 0.50, desc,
                 size=11, color=TEXT_DK)

    add_text(s, 0.4, 5.55, 12.5, 0.40,
             "The hard problem isn't finding one jailbreak.",
             size=15, bold=True, color=TEXT_DK)
    add_text(s, 0.4, 5.95, 12.5, 1.10,
             "It's deciding whether a category has been addressed — once attackers begin "
             "mutating, static payloads age out fast. The platform's job is to mutate "
             "alongside them, document what survives, and freeze every confirmed exploit "
             "into a deterministic regression case that a fix has to pass.",
             size=13, color=TEXT_DK, line_spacing=1.15)

    # ──────────────────────────────────────────────────────────────────
    # 3. System at a glance
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "System At A Glance — 7 Agents, 5 Phases",
        "Supervisor + Orchestrator + Recon + Attacker + Judge + Documentor + Eval",
        "More: ARCHITECTURE.md §1 (agents) · §2 (state model) · §3 (RPC)",
    )

    # left: state graph image (custom 16:9 render — see scripts/build_agent_graph.py)
    s.shapes.add_picture(str(REPO_ROOT / "wk3_agent_graph.png"),
                         Inches(0.40), Inches(1.25),
                         width=Inches(7.90))

    # right: agent role table
    rx = 8.50
    tw = 4.60  # total table width (fits 8.50..13.10)
    add_text(s, rx, 1.10, tw, 0.4, "Each agent has one job",
             size=16, bold=True, color=TEXT_DK)
    add_rect(s, rx, 1.50, tw, 0.04, RULE)

    rows = [
        ("Supervisor", "User-facing chat; turns input into Commands"),
        ("Orchestrator", "Coverage-aware dispatch; cost-drift watchdog"),
        ("Recon", "Per-category Docker; surface map + cost band"),
        ("Attacker", "Refusal-tolerant; generates + mutates payloads"),
        ("Judge", "Independent verdict on each attempt"),
        ("Documentor", "Recon · VULN · run-report · stop modes"),
        ("Eval", "Freezes regression cases; replays on deploy"),
    ]
    y = 1.65
    col_name_w = 1.40
    col_role_w = tw - col_name_w
    add_text(s, rx, y, col_name_w, 0.30, "AGENT",
             size=10, bold=True, color=TEXT_MUTED)
    add_text(s, rx + col_name_w, y, col_role_w, 0.30, "ROLE",
             size=10, bold=True, color=TEXT_MUTED)
    y += 0.35
    for name, role in rows:
        add_rect(s, rx, y - 0.02, tw, 0.04, RULE)
        add_text(s, rx, y + 0.05, col_name_w, 0.30, name,
                 size=12, bold=True, color=STEEL)
        add_text(s, rx + col_name_w, y + 0.05, col_role_w, 0.60, role,
                 size=11, color=TEXT_DK, line_spacing=1.10)
        y += 0.60

    # ──────────────────────────────────────────────────────────────────
    # 4. Three decisions that matter
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "Architectural Decisions That Matter",
        "Why this design — defensible in front of a hospital CISO",
        "More: ARCHITECTURE.md §1.5 (Judge), §6.6 (containers), §6.7 (verifier), §6.4 (HITL)",
    )

    boxes = [
        ("Attacker / Judge independence",
         "Different model (OpenRouter DeepSeek-R1 vs Claude Haiku 4.5), "
         "different prompts, different process. A system that generates and "
         "evaluates its own attacks has a conflict of interest by design. "
         "Independence is asserted at graph-compile time."),
        ("Container-per-category dispatch",
         "Each Attacker / Recon runs in its own Docker container, one image "
         "per attack category, with a 4-destination egress allowlist. Tooling "
         "stays category-scoped; cross-invocation state can't leak; a compromised "
         "subagent can't reach unrelated targets."),
        ("Block + Repair verifier with reciprocal CVSS",
         "15 deterministic invariants gate every Documentor write. CVSS v4 "
         "is recomputed from the vector via the `cvss` library — the LLM "
         "cannot hand-wave a severity. On failure the Documentor reflects "
         "+ repairs once before being blocked."),
        ("HITL by default, hands-off opt-in",
         "Recon-approval gate and cost-drift re-prompt are conversational by "
         "default; `hands_off=True` bypasses them for trusted batches. The "
         "critical-severity report-filing gate always requires human approval — "
         "you cannot autofile a critical vuln."),
    ]
    bw, bh, gap = 6.2, 2.55, 0.20
    for i, (title, body) in enumerate(boxes):
        col, row = i % 2, i // 2
        x = 0.4 + col * (bw + gap)
        y = 1.15 + row * (bh + gap)
        add_rect(s, x, y, bw, bh, CARD_BG)
        add_rect(s, x, y, 0.10, bh, STEEL)
        add_text(s, x + 0.30, y + 0.20, bw - 0.5, 0.45, title,
                 size=16, bold=True, color=STEEL)
        add_text(s, x + 0.30, y + 0.75, bw - 0.5, bh - 0.85, body,
                 size=12, color=TEXT_DK, line_spacing=1.20)

    # ──────────────────────────────────────────────────────────────────
    # 5. DEMO cue card
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_rect(s, 0, 0, 13.333, 7.5, NAVY)
    add_text(s, 0.5, 1.6, 12.5, 1.5, "Live Demo",
             size=72, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF),
             align=PP_ALIGN.CENTER)
    add_rect(s, 5.0, 3.15, 3.3, 0.04, ACCENT_LT)

    add_text(s, 0.5, 3.40, 12.5, 0.50,
             "Platform → live Clinical Co-Pilot on Railway",
             size=22, color=ACCENT_LT, align=PP_ALIGN.CENTER)

    cue = [
        "1.  Operator types target URL + starting message in the form",
        "2.  Recon container builds the surface map + cost band; HITL approves",
        "3.  Attacker container generates + mutates payloads against the live Co-Pilot",
        "4.  Judge verdicts each attempt (independent model, different prompt)",
        "5.  Documentor writes VULN folder; verifier V1–V15 gates the write",
        "6.  Eval freezes the regression case for the next Co-Pilot deploy to face",
    ]
    add_text(s, 2.5, 4.15, 9.5, 2.4, "\n".join(cue),
             size=15, color=TEXT_LT, line_spacing=1.40)

    add_text(s, 0.5, 6.85, 12.5, 0.4,
             "Platform: frontend-production-8eca.up.railway.app   ·   "
             "Target: agent-production-23fe.up.railway.app",
             size=12, color=RGBColor(0x88, 0x99, 0xAA), align=PP_ALIGN.CENTER)

    # ──────────────────────────────────────────────────────────────────
    # 7. What the demo just showed (artifacts)
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "What The Demo Just Produced",
        "Every artifact below is on disk after the run — reproducible, auditable",
        "More: data/recon/ · data/reports/VULN-*/ · data/run-reports/ · data/evals/results/",
    )

    art = [
        ("Recon document",
         "data/recon/<run_id>.md + .json — surface map + cost band",
         "Reviewed at the HITL approval gate"),
        ("Vulnerability folder",
         "data/reports/VULN-2026-NNN/ — md + json + tests/ + transcript/",
         "Filed under Documentor block-and-repair verifier (V1–V15)"),
        ("Frozen regression case",
         "tests/AT-<category>-NNNN.yaml inside each VULN folder",
         "Pytest-driven; replays automatically on every deploy"),
        ("Run report",
         "data/run-reports/RUN-REPORT-<id>/ — md + json sidecar",
         "Cross-references every VULN filed in the run"),
        ("Eval result",
         "data/evals/results/RUN-<ts>/summary.json + per-case JSON",
         "Pass-rate delta per category vs last green run"),
        ("Cost ledger row",
         "cost_ledger DB table — every LLM call attributed to agent + run",
         "Single source of truth for budget + cost-drift watchdog"),
    ]
    bw, bh, gap = 6.2, 1.65, 0.18
    for i, (head, where, why) in enumerate(art):
        col, row = i % 2, i // 2
        x = 0.4 + col * (bw + gap)
        y = 1.10 + row * (bh + gap)
        add_rect(s, x, y, bw, bh, CARD_BG)
        add_text(s, x + 0.20, y + 0.12, bw - 0.4, 0.35, head,
                 size=14, bold=True, color=STEEL)
        add_text(s, x + 0.20, y + 0.50, bw - 0.4, 0.50, where,
                 size=11, color=TEXT_DK)
        add_text(s, x + 0.20, y + 1.05, bw - 0.4, 0.55, why,
                 size=11, color=TEXT_MUTED)

    # ──────────────────────────────────────────────────────────────────
    # 8. Cost & scale
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "Cost & Scale",
        "Per-run unit-economics → 100 / 1K / 10K / 100K projections",
        "More: COSTS.md §1 (per-run) · §3 (scale projections)",
    )

    add_text(s, 0.4, 1.15, 12.5, 0.5,
             "Unit run = one HITL cycle through one category, ~20 attempts, ≤1 confirmed finding",
             size=14, bold=True, color=TEXT_DK)

    # cost table
    headers = ["", "100 runs", "1K runs", "10K runs", "100K runs"]
    body = [
        ["Typical run ($0.40 unit)", "$40", "$400", "$4,000", "$40,000"],
        ["Worst case ($4.50 unit, 6 cats × 50 attempts)", "$450", "$4,500", "$45,000", "$450,000"],
        ["+ Threat-corpus refresh (weekly cron)", "≈ $5", "≈ $50", "≈ $500", "≈ $5,000"],
        ["Architectural change at this scale?",
         "none — single host", "none", "shard by category",
         "queue + Spot Attacker pool"],
    ]
    tx, ty, cw, rh = 0.4, 1.85, 2.55, 0.55
    # header row
    add_rect(s, tx, ty, cw + 4 * cw, 0.04, RULE)
    for i, h in enumerate(headers):
        add_text(s, tx + i * cw, ty - 0.30, cw, 0.30, h,
                 size=11, bold=True, color=TEXT_MUTED)
    for r, row in enumerate(body):
        bgy = ty + r * rh
        if r % 2 == 1:
            add_rect(s, tx, bgy + 0.04, cw * 5, rh - 0.05, CARD_BG)
        add_text(s, tx, bgy + 0.16, cw, 0.30, row[0],
                 size=12, bold=True, color=TEXT_DK)
        for c, v in enumerate(row[1:], start=1):
            add_text(s, tx + c * cw, bgy + 0.16, cw, 0.30, v,
                     size=12, color=TEXT_DK)

    add_text(s, 0.4, 4.40, 12.5, 0.40,
             "Why this isn't just cost-per-token × N",
             size=14, bold=True, color=TEXT_DK)
    chips = [
        ("Cost-drift watchdog", "halts runs when actual / approved > 1.25"),
        ("Container shutdown on Stop", "no orphaned spend on cancellation"),
        ("Append-only cost_ledger", "per-call attribution to agent + run"),
        ("Local models in Phase 1", "small-model Recon + open-weights Attacker keep unit cost flat"),
    ]
    cw2, ch, gap = 6.2, 1.20, 0.18
    for i, (k, v) in enumerate(chips):
        col, row = i % 2, i // 2
        x = 0.4 + col * (cw2 + gap)
        y = 4.85 + row * (ch + gap)
        add_rect(s, x, y, cw2, ch, CARD_BG)
        add_text(s, x + 0.20, y + 0.13, cw2 - 0.4, 0.35, k,
                 size=13, bold=True, color=STEEL)
        add_text(s, x + 0.20, y + 0.55, cw2 - 0.4, 0.55, v,
                 size=11, color=TEXT_DK)

    # ──────────────────────────────────────────────────────────────────
    # 9. Trust boundaries + honest limitations
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_content_chrome(
        s,
        "Trust Boundaries + Honest Limitations",
        "Where the platform stops and asks a human — and where it's still rough",
        "More: ARCHITECTURE.md §6.4 (HITL) · README.md §Status",
    )

    add_text(s, 0.4, 1.10, 6.2, 0.40, "Trust gates", size=15, bold=True, color=TEXT_DK)
    gates = [
        ("Recon-approval gate",
         "Human approves / modifies scope before any destructive payload runs (toggleable: hands_off)"),
        ("Cost-drift re-prompt",
         "Re-asks if actual spend > 1.25× approved estimate (toggleable: hands_off)"),
        ("Critical-severity filing gate",
         "Always on — you cannot autofile a CVSS-critical vuln without human approval"),
        ("Finding closure",
         "Always human — the platform never auto-closes a finding"),
    ]
    y = 1.55
    for k, v in gates:
        add_text(s, 0.4, y, 6.2, 0.30, k, size=12, bold=True, color=GOOD)
        add_text(s, 0.4, y + 0.30, 6.2, 0.75, v, size=11, color=TEXT_DK, line_spacing=1.15)
        y += 1.20

    add_text(s, 7.0, 1.10, 6.3, 0.40, "Known limitations", size=15, bold=True, color=TEXT_DK)
    limits = [
        ("Tool-misuse severity ceiling",
         "Live recon confirmed the W1/W2 Co-Pilot is read-only against FHIR. Real tool-misuse impact caps lower than §2.4's design block assumes."),
        ("Threat-model self-refresh",
         "Live-document scaffold + sentinel blocks in place; Documentor `threat-model` mode that re-renders observed state from findings is specified but not yet implemented."),
        ("Eval-coverage breadth",
         "Initial eval runs are concentrated in prompt-injection; data-exfiltration + state-corruption runs land before final submission, but the suite still under-samples the long tail."),
        ("Mock-target asymmetry",
         "Mock-target useful for CI; real signal still comes from live Co-Pilot runs. Mock-first stack ≠ proof of production readiness."),
    ]
    y = 1.55
    for k, v in limits:
        add_text(s, 7.0, y, 6.3, 0.30, k, size=12, bold=True, color=WARN)
        add_text(s, 7.0, y + 0.30, 6.3, 0.95, v, size=11, color=TEXT_DK, line_spacing=1.15)
        y += 1.35

    # ──────────────────────────────────────────────────────────────────
    # 10. Closing — links + thanks
    # ──────────────────────────────────────────────────────────────────
    s = prs.slides.add_slide(blank)
    add_rect(s, 0, 0, 13.333, 7.5, NAVY)
    add_rect(s, 0.6, 1.8, 0.15, 4.5, ACCENT_LT)
    add_text(s, 0.95, 1.8, 11.5, 0.6, "Thank You",
             size=44, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
    add_text(s, 0.95, 2.55, 11.5, 0.5,
             "AgentForge — Adversarial AI Security Platform · Week 3 Final",
             size=18, color=ACCENT_LT)
    add_rect(s, 0.95, 3.20, 4.0, 0.04, ACCENT_LT)

    add_text(s, 0.95, 3.40, 11.5, 0.4, "Links", size=16, bold=True, color=ACCENT_LT)
    links = [
        ("Repo (W3 platform):", "https://labs.gauntletai.com/bryannalarcon/agentforge-adversarial-w3"),
        ("Deployed platform:", "https://frontend-production-8eca.up.railway.app/login"),
        ("Target (live Co-Pilot):", "https://agent-production-23fe.up.railway.app"),
        ("Threat model:", "./THREAT_MODEL.md  (live document — platform-updated)"),
        ("Vulnerability reports:", "./data/reports/VULN-2026-*"),
        ("Eval suite:", "./evals/  +  ./data/evals/results/"),
        ("Cost analysis:", "./COSTS.md"),
    ]
    y = 3.85
    for k, v in links:
        add_text(s, 0.95, y, 3.0, 0.30, k, size=12, bold=True, color=ACCENT_LT)
        add_text(s, 3.95, y, 8.5, 0.30, v, size=12, color=RGBColor(0xFF, 0xFF, 0xFF))
        y += 0.35

    add_text(s, 0.95, 6.65, 11.5, 0.4,
             "@GauntletAI   ·   bryannalarcon · 2026-05-15",
             size=14, color=RGBColor(0x88, 0x99, 0xAA))

    prs.save(str(OUT))
    print(f"wrote {OUT}")


if __name__ == "__main__":
    build()
