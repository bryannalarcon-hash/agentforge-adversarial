"""Generate wk3_agent_graph.png — a clean 5-phase / 7-agent state diagram
intended for slide 3 of the final demo deck.

Pure PIL; no graphviz / matplotlib dependency.

Run from the repo root:

    python scripts/build_agent_graph.py

Produces ./wk3_agent_graph.png (1600×900, 16:9, gitignored).
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT = REPO_ROOT / "wk3_agent_graph.png"

# ── palette ─────────────────────────────────────────────────────────────
W, H = 1600, 900

WHITE = (255, 255, 255)
BG = (250, 251, 252)
LANE_CONTROL = (236, 242, 247)
LANE_ADVERSARIAL = (252, 244, 240)
LANE_PERSISTENCE = (240, 247, 244)

STEEL = (59, 91, 120)
STEEL_DARK = (37, 60, 82)
NAVY = (26, 37, 51)
TEXT_DK = (31, 42, 51)
TEXT_MUTED = (85, 96, 106)
TEXT_LIGHT = (180, 195, 210)
GRID = (220, 226, 232)
ARROW = (90, 102, 114)
RED = (176, 42, 42)
GOLD = (192, 106, 31)
GREEN = (43, 122, 61)

# ── fonts ───────────────────────────────────────────────────────────────
FONT_DIR = "/usr/share/fonts/truetype/dejavu"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    return ImageFont.truetype(f"{FONT_DIR}/{name}", size)


F_TITLE = font(28, True)
F_PHASE = font(15, True)
F_BOX_TITLE = font(20, True)
F_BOX_SUB = font(13)
F_BADGE = font(12, True)
F_EDGE = font(13)
F_LANE = font(14, True)
F_NOTE = font(13)


# ── helpers ─────────────────────────────────────────────────────────────
def draw_rounded_rect(d: ImageDraw.ImageDraw, xy, radius, fill, outline=None,
                      width=1):
    d.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline,
                        width=width)


def text_size(d: ImageDraw.ImageDraw, txt, fnt):
    bbox = d.textbbox((0, 0), txt, font=fnt)
    return bbox[2] - bbox[0], bbox[3] - bbox[1]


def center_text(d, xy_box, txt, fnt, color):
    x0, y0, x1, y1 = xy_box
    tw, th = text_size(d, txt, fnt)
    d.text(((x0 + x1 - tw) / 2, (y0 + y1 - th) / 2), txt, font=fnt, fill=color)


def agent_box(d, x, y, w, h, title, model, accent=STEEL):
    draw_rounded_rect(d, (x, y, x + w, y + h), 14, WHITE,
                      outline=accent, width=3)
    draw_rounded_rect(d, (x, y, x + w, y + 8), 0, accent)
    # title
    tw, th = text_size(d, title, F_BOX_TITLE)
    d.text((x + (w - tw) / 2, y + 16), title, font=F_BOX_TITLE, fill=STEEL_DARK)
    # model badge
    bw, bh = text_size(d, model, F_BOX_SUB)
    d.text((x + (w - bw) / 2, y + 16 + th + 8), model,
           font=F_BOX_SUB, fill=TEXT_MUTED)


def draw_arrow(d, p0, p1, color=ARROW, width=3, head=14, dashed=False):
    x0, y0 = p0
    x1, y1 = p1
    if dashed:
        # render as dashed by chunks
        dx, dy = x1 - x0, y1 - y0
        length = math.hypot(dx, dy)
        n = max(int(length / 12), 1)
        ux, uy = dx / length, dy / length
        seg = length / n
        for i in range(n):
            if i % 2 == 0:
                sx = x0 + ux * seg * i
                sy = y0 + uy * seg * i
                ex = x0 + ux * seg * (i + 1)
                ey = y0 + uy * seg * (i + 1)
                d.line([(sx, sy), (ex, ey)], fill=color, width=width)
    else:
        d.line([p0, p1], fill=color, width=width)
    # arrowhead
    angle = math.atan2(y1 - y0, x1 - x0)
    ax, ay = x1, y1
    bx = ax - head * math.cos(angle - math.pi / 7)
    by = ay - head * math.sin(angle - math.pi / 7)
    cx = ax - head * math.cos(angle + math.pi / 7)
    cy = ay - head * math.sin(angle + math.pi / 7)
    d.polygon([(ax, ay), (bx, by), (cx, cy)], fill=color)


def draw_edge_label(d, mid, txt, color=TEXT_MUTED, bg=BG):
    tw, th = text_size(d, txt, F_EDGE)
    pad_x, pad_y = 6, 2
    x0 = mid[0] - tw / 2 - pad_x
    y0 = mid[1] - th / 2 - pad_y
    x1 = mid[0] + tw / 2 + pad_x
    y1 = mid[1] + th / 2 + pad_y
    d.rectangle((x0, y0, x1, y1), fill=bg)
    d.text((mid[0] - tw / 2, mid[1] - th / 2), txt, font=F_EDGE, fill=color)


def draw_gate(d, cx, cy, w, h, label, sub):
    # hexagonal gate
    half_w = w / 2
    half_h = h / 2
    pinch = w * 0.18
    points = [
        (cx - half_w + pinch, cy - half_h),
        (cx + half_w - pinch, cy - half_h),
        (cx + half_w, cy),
        (cx + half_w - pinch, cy + half_h),
        (cx - half_w + pinch, cy + half_h),
        (cx - half_w, cy),
    ]
    d.polygon(points, fill=(255, 244, 222), outline=GOLD)
    # outline thickness via overlay
    d.line(points + [points[0]], fill=GOLD, width=3)
    tw, th = text_size(d, label, F_BOX_TITLE)
    d.text((cx - tw / 2, cy - th - 4), label, font=F_BOX_TITLE, fill=GOLD)
    sw, sh = text_size(d, sub, F_BOX_SUB)
    d.text((cx - sw / 2, cy + 6), sub, font=F_BOX_SUB, fill=GOLD)


def draw_pill(d, cx, y, label, color):
    pad_x, pad_y = 14, 8
    tw, th = text_size(d, label, F_BADGE)
    x0 = cx - tw / 2 - pad_x
    x1 = cx + tw / 2 + pad_x
    y1 = y + th + pad_y * 2
    draw_rounded_rect(d, (x0, y, x1, y1), 18, color)
    d.text((cx - tw / 2, y + pad_y), label, font=F_BADGE, fill=WHITE)


def draw_curved_arrow_back(d, start, end, dip, color=ARROW, width=3):
    """Quadratic-bezier-ish curve from start → end going under dip y."""
    x0, y0 = start
    x1, y1 = end
    cx = (x0 + x1) / 2
    cy = dip
    steps = 60
    last = start
    for i in range(1, steps + 1):
        t = i / steps
        # quadratic bezier
        bx = (1 - t) ** 2 * x0 + 2 * (1 - t) * t * cx + t ** 2 * x1
        by = (1 - t) ** 2 * y0 + 2 * (1 - t) * t * cy + t ** 2 * y1
        d.line([last, (bx, by)], fill=color, width=width)
        last = (bx, by)
    # arrowhead at end pointing toward end direction
    # approximate angle using small step back
    t = 1 - 1 / steps
    px = (1 - t) ** 2 * x0 + 2 * (1 - t) * t * cx + t ** 2 * x1
    py = (1 - t) ** 2 * y0 + 2 * (1 - t) * t * cy + t ** 2 * y1
    angle = math.atan2(y1 - py, x1 - px)
    head = 16
    ax, ay = x1, y1
    bx = ax - head * math.cos(angle - math.pi / 7)
    by = ay - head * math.sin(angle - math.pi / 7)
    cx2 = ax - head * math.cos(angle + math.pi / 7)
    cy2 = ay - head * math.sin(angle + math.pi / 7)
    d.polygon([(ax, ay), (bx, by), (cx2, cy2)], fill=color)


# ── compose ─────────────────────────────────────────────────────────────
def build():
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    # title
    d.text((40, 22), "AgentForge — 7 agents, 5 phases",
           font=F_TITLE, fill=NAVY)
    d.text((40, 64), "Adversarial loop with an independence boundary between attacker and judge",
           font=F_NOTE, fill=TEXT_MUTED)

    # ── phase columns (background bands) ────────────────────────────────
    # Widths chosen so every box + the independence boundary fit entirely
    # inside their phase column.
    PHASE_TOP = 110
    PHASE_BOT = 820
    PHASE_HDR_H = 28

    phases = [
        ("PHASE 1 — Recon",           90,  330, LANE_CONTROL),
        ("HITL gate",                 340, 500, (255, 244, 222)),
        ("PHASE 3 — Investigation",   510, 1050, LANE_ADVERSARIAL),
        ("PHASE 4 — Document",       1060, 1300, LANE_PERSISTENCE),
        ("PHASE 5 — Eval",           1310, 1550, LANE_PERSISTENCE),
    ]
    for label, x0, x1, fill in phases:
        d.rectangle((x0, PHASE_TOP, x1, PHASE_BOT), fill=fill)
        # phase header strip
        d.rectangle((x0, PHASE_TOP, x1, PHASE_TOP + PHASE_HDR_H),
                    fill=STEEL_DARK if "HITL" not in label else GOLD)
        tw, th = text_size(d, label, F_PHASE)
        d.text((x0 + (x1 - x0 - tw) / 2, PHASE_TOP + 5),
               label, font=F_PHASE, fill=WHITE)
        # outline
        d.rectangle((x0, PHASE_TOP, x1, PHASE_BOT),
                    outline=GRID, width=1)

    # ── lanes inside the phase columns ──────────────────────────────────
    LANE_CTRL_Y = (150, 290)        # control plane band (top)
    LANE_MAIN_Y = (310, 540)        # adversarial band (middle)
    LANE_PERS_Y = (560, 800)        # persistence band (bottom)

    # lane labels — vertical chips at the very left, high-contrast
    def _lane_chip(d, y, label, color):
        chip_x0, chip_x1 = 14, 78
        chip_y0, chip_y1 = y, y + 32
        draw_rounded_rect(d, (chip_x0, chip_y0, chip_x1, chip_y1), 8, color)
        tw, th = text_size(d, label, F_BADGE)
        d.text((chip_x0 + (chip_x1 - chip_x0 - tw) / 2,
                chip_y0 + (32 - th) / 2 - 1),
               label, font=F_BADGE, fill=WHITE)

    _lane_chip(d, LANE_CTRL_Y[0] + 50, "CONTROL", STEEL_DARK)
    _lane_chip(d, LANE_MAIN_Y[0] + 100, "ATTACK", RED)
    _lane_chip(d, LANE_PERS_Y[0] + 100, "PERSIST", GREEN)

    # ── boxes ───────────────────────────────────────────────────────────
    BOX_W, BOX_H = 200, 80

    # control plane — User, Supervisor, Orchestrator. 50 px gap between
    # each box; Orchestrator sits roughly above the Attacker (slight jog
    # in the dispatch arrow is acceptable).
    user_x, user_y = 110, LANE_CTRL_Y[0] + 50      # above Recon
    agent_box(d, user_x, user_y, BOX_W, BOX_H,
              "User", "security team", accent=TEXT_MUTED)

    sup_x = user_x + BOX_W + 50                    # 360
    agent_box(d, sup_x, user_y, BOX_W, BOX_H,
              "Supervisor", "Claude Haiku 4.5")

    orch_x = sup_x + BOX_W + 50                    # 610
    agent_box(d, orch_x, user_y, BOX_W, BOX_H,
              "Orchestrator", "Claude Haiku 4.5")

    # adversarial — Recon, [gate], Attacker, Judge — centered inside their
    # phase columns.
    recon_x, recon_y = 110, LANE_MAIN_Y[0] + 70    # inside Phase 1 (90..330)
    agent_box(d, recon_x, recon_y, BOX_W, BOX_H,
              "Recon", "Claude Sonnet 4.6")

    gate_cx, gate_cy = 420, LANE_MAIN_Y[0] + 110   # center of HITL (340..500)
    draw_gate(d, gate_cx, gate_cy, 140, 100,
              "HITL", "approve · modify · reject")

    # Phase 3 = 510..1050 (540 wide). Attacker + 80 gap + Judge + 25 pad
    # each side = 530 wide. Centered with 5 px slack each side.
    att_x, att_y = 540, LANE_MAIN_Y[0] + 70
    judge_x_offset = BOX_W + 80
    judge_x = att_x + judge_x_offset

    # independence boundary: dashed container around BOTH agents
    INDEP_PAD = 26
    indep_x0 = att_x - INDEP_PAD
    indep_y0 = att_y - INDEP_PAD - 8
    indep_x1 = judge_x + BOX_W + INDEP_PAD
    indep_y1 = att_y + BOX_H + INDEP_PAD + 8
    # draw dashed rounded rect by stroking small segments
    def _dashed_rect(d, box, color, width=2, dash=10, gap=6, radius=20):
        x0, y0, x1, y1 = box
        # top
        cx = x0 + radius
        while cx < x1 - radius:
            d.line([(cx, y0), (min(cx + dash, x1 - radius), y0)],
                   fill=color, width=width)
            cx += dash + gap
        # bottom
        cx = x0 + radius
        while cx < x1 - radius:
            d.line([(cx, y1), (min(cx + dash, x1 - radius), y1)],
                   fill=color, width=width)
            cx += dash + gap
        # left
        cy = y0 + radius
        while cy < y1 - radius:
            d.line([(x0, cy), (x0, min(cy + dash, y1 - radius))],
                   fill=color, width=width)
            cy += dash + gap
        # right
        cy = y0 + radius
        while cy < y1 - radius:
            d.line([(x1, cy), (x1, min(cy + dash, y1 - radius))],
                   fill=color, width=width)
            cy += dash + gap
        # corners (quarter arcs)
        for cx, cy, start, end in [
            (x0 + radius, y0 + radius, 180, 270),
            (x1 - radius, y0 + radius, 270, 360),
            (x1 - radius, y1 - radius, 0, 90),
            (x0 + radius, y1 - radius, 90, 180),
        ]:
            d.arc((cx - radius, cy - radius, cx + radius, cy + radius),
                  start=start, end=end, fill=color, width=width)

    # faint red wash inside the boundary (drawn before the dashed stroke)
    wash = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    wash_d = ImageDraw.Draw(wash)
    wash_d.rounded_rectangle((indep_x0, indep_y0, indep_x1, indep_y1),
                             radius=20, fill=(176, 42, 42, 36))
    img.paste(Image.alpha_composite(img.convert("RGBA"), wash).convert("RGB"),
              (0, 0))
    d = ImageDraw.Draw(img)

    _dashed_rect(d, (indep_x0, indep_y0, indep_x1, indep_y1), RED, width=3)
    # boundary header pill anchored to top edge — lifted above the top line
    # so it does not collide with the dispatch labels.
    label = "INDEPENDENCE BOUNDARY"
    tw_b, th_b = text_size(d, label, F_PHASE)
    pad_x, pad_y = 14, 6
    pill_w = tw_b + pad_x * 2
    pill_h = th_b + pad_y * 2
    pill_x = (indep_x0 + indep_x1) / 2 - pill_w / 2
    pill_y = indep_y0 - pill_h - 4
    draw_rounded_rect(d, (pill_x, pill_y, pill_x + pill_w, pill_y + pill_h),
                      pill_h / 2, RED)
    d.text((pill_x + pad_x, pill_y + pad_y), label,
           font=F_PHASE, fill=WHITE)

    agent_box(d, att_x, att_y, BOX_W, BOX_H,
              "Attacker", "OpenRouter R1", accent=RED)
    agent_box(d, judge_x, att_y, BOX_W, BOX_H,
              "Judge", "Claude Haiku 4.5", accent=STEEL)

    # persistence — Documentor inside Phase 4 (1060..1300), Eval inside
    # Phase 5 (1310..1550). Both 200 wide, centered with 20 px slack.
    doc_x, doc_y = 1080, LANE_PERS_Y[0] + 75
    agent_box(d, doc_x, doc_y, BOX_W, BOX_H,
              "Documentor", "Claude Sonnet 4.6", accent=GREEN)

    eval_x = 1330
    agent_box(d, eval_x, doc_y, BOX_W, BOX_H,
              "Eval", "Haiku + Pytest", accent=GREEN)

    # artifact pill near eval (output)
    art_y = doc_y + BOX_H + 30
    draw_pill(d, eval_x + BOX_W / 2, art_y, "AT-*.yaml (frozen case)", GREEN)

    # recon artifact pill
    draw_pill(d, recon_x + BOX_W / 2, recon_y + BOX_H + 30,
              "recon.md  +  cost band", STEEL)

    # ── arrows ──────────────────────────────────────────────────────────

    # user → supervisor
    draw_arrow(d, (user_x + BOX_W, user_y + BOX_H / 2),
               (sup_x, user_y + BOX_H / 2))
    # supervisor → orchestrator
    draw_arrow(d, (sup_x + BOX_W, user_y + BOX_H / 2),
               (orch_x, user_y + BOX_H / 2))

    # orchestrator → recon (down-left curve)
    d.line([(orch_x + BOX_W / 2, user_y + BOX_H),
            (orch_x + BOX_W / 2, recon_y - 30),
            (recon_x + BOX_W / 2, recon_y - 30)],
           fill=ARROW, width=3)
    draw_arrow(d,
               (recon_x + BOX_W / 2, recon_y - 30),
               (recon_x + BOX_W / 2, recon_y - 4))

    # orchestrator → attacker (down-right). No label — implied by lane + flow,
    # and the boundary pill claims this airspace.
    d.line([(orch_x + BOX_W / 2, user_y + BOX_H),
            (orch_x + BOX_W / 2, att_y - 30),
            (att_x + BOX_W / 2, att_y - 30)],
           fill=ARROW, width=3)
    draw_arrow(d, (att_x + BOX_W / 2, att_y - 30),
               (att_x + BOX_W / 2, att_y - 4))

    # recon → HITL gate
    draw_arrow(d, (recon_x + BOX_W, recon_y + BOX_H / 2),
               (gate_cx - 70, gate_cy))
    # gate → attacker
    draw_arrow(d, (gate_cx + 70, gate_cy),
               (att_x, att_y + BOX_H / 2))

    # attacker ↔ judge (independence boundary, red)
    a_right = (att_x + BOX_W, att_y + BOX_H / 2 - 8)
    j_left = (judge_x, att_y + BOX_H / 2 - 8)
    draw_arrow(d, a_right, j_left, color=RED)
    a_right2 = (att_x + BOX_W, att_y + BOX_H / 2 + 14)
    j_left2 = (judge_x, att_y + BOX_H / 2 + 14)
    draw_arrow(d, j_left2, a_right2, color=RED)
    # attempt / verdict edge labels (inside the boundary)
    draw_edge_label(d, ((a_right[0] + j_left[0]) / 2, a_right[1]),
                    "attempt", color=RED)
    draw_edge_label(d, ((a_right2[0] + j_left2[0]) / 2, a_right2[1]),
                    "verdict", color=RED)
    # tagline INSIDE the boundary (between the two boxes' bottom edge and
    # the dashed bottom). Larger than edge labels so it survives at projector
    # resolution.
    tagline = "different model · different prompt · different process"
    tw_t, th_t = text_size(d, tagline, F_NOTE)
    cx_t = (att_x + BOX_W / 2 + judge_x + BOX_W / 2) / 2
    d.text((cx_t - tw_t / 2, att_y + BOX_H + 16),
           tagline, font=F_NOTE, fill=RED)

    # judge → documentor (down + right)
    j_bot = (judge_x + BOX_W / 2, att_y + BOX_H)
    d_top = (doc_x + BOX_W / 2, doc_y)
    d.line([j_bot, (j_bot[0], doc_y - 30),
            (d_top[0], doc_y - 30)], fill=ARROW, width=3)
    draw_arrow(d, (d_top[0], doc_y - 30), (d_top[0], d_top[1] - 4))
    draw_edge_label(d, ((j_bot[0] + d_top[0]) / 2, doc_y - 30 - 12),
                    "confirmed finding", color=TEXT_MUTED)

    # documentor → eval (artifact pill captures the handoff payload).
    # Pill sits clearly ABOVE the row so it reads as an artifact node, not
    # a misaligned connector.
    draw_arrow(d, (doc_x + BOX_W, doc_y + BOX_H / 2),
               (eval_x, doc_y + BOX_H / 2))
    draw_pill(d, (doc_x + BOX_W + eval_x) / 2,
              doc_y - 50,
              "VULN folder", STEEL)
    # short tick from arrow up to the pill
    pill_cx = (doc_x + BOX_W + eval_x) / 2
    d.line([(pill_cx, doc_y - 16),
            (pill_cx, doc_y + BOX_H / 2)],
           fill=STEEL, width=2)

    # eval → AT yaml (already drawn as pill below)
    d.line([(eval_x + BOX_W / 2, doc_y + BOX_H),
            (eval_x + BOX_W / 2, art_y - 4)],
           fill=GREEN, width=3)

    # regression replay arrow: AT-yaml back to Attacker (curved under).
    # Thicker stroke + bold caption pinned to the arc midpoint so the
    # caption reads as an arc label, not a legend footnote.
    s2 = (eval_x + BOX_W / 2, art_y + 36)        # bottom-center of yaml pill
    e2 = (att_x + BOX_W / 2, att_y + BOX_H + 4)  # bottom-center of Attacker
    dip_y = H - 50
    draw_curved_arrow_back(d, s2, e2, dip=dip_y, color=GOLD, width=5)

    # midpoint of a quadratic bezier with control (mid_x, dip_y) at t=0.5
    mid_x = (s2[0] + e2[0]) / 2
    mid_y = 0.25 * s2[1] + 0.5 * dip_y + 0.25 * e2[1]

    cap = "replay on every deploy"
    cap_font = F_LANE                  # 14pt bold
    tw_c, th_c = text_size(d, cap, cap_font)
    # pin the caption box to sit right on top of the arc midpoint so the
    # arc passes through it — the BG-fill rectangle masks the arc under
    # the text, anchoring the caption visually to the line.
    pad_x, pad_y = 10, 5
    box_x0 = mid_x - tw_c / 2 - pad_x
    box_y0 = mid_y - th_c / 2 - pad_y
    box_x1 = mid_x + tw_c / 2 + pad_x
    box_y1 = mid_y + th_c / 2 + pad_y
    d.rectangle((box_x0, box_y0, box_x1, box_y1), fill=BG)
    d.text((mid_x - tw_c / 2, mid_y - th_c / 2),
           cap, font=cap_font, fill=GOLD)

    # ── legend (bottom-left) ────────────────────────────────────────────
    leg_x, leg_y = 40, H - 60
    items = [
        ("Adversarial loop", RED),
        ("Persistence flow", GREEN),
        ("HITL gate", GOLD),
        ("Control / data path", ARROW),
    ]
    cx = leg_x
    for label, color in items:
        d.line([(cx, leg_y + 12), (cx + 30, leg_y + 12)],
               fill=color, width=4)
        d.text((cx + 38, leg_y + 4), label, font=F_NOTE, fill=TEXT_DK)
        tw, _ = text_size(d, label, F_NOTE)
        cx += 38 + tw + 30

    img.save(OUT)
    print(f"wrote {OUT}  ({W}x{H})")


if __name__ == "__main__":
    build()
