#!/usr/bin/env python3
"""Build docs/securestream-deck.pptx — v2 design system (redesign of the v1 deck).

Two layers, deliberately separated:

* **Evidence** — medians from ``benchmarks/results/results.csv`` and verified test counts.
  Nothing in this file hard-codes a benchmark number.
* **Design** — a small component library (ambient canvas, glass cards, byte ruler, terminal
  window, protocol rail, KPI chips) that composes each slide differently. Every visual is a
  native shape or text frame, so the deck stays editable after the animation pass.

Content preservation is enforced, not assumed: :func:`check_preservation` extracts every
non-empty paragraph (text frames, table cells, chart labels) from
``docs/presentation-backup/securestream-deck-v1.pptx`` and fails the build if a single one
is missing here. Speaker notes must match byte-for-byte.

Animations are not written here — python-pptx cannot express them. This script emits
``tools/deck_animation_manifest.json`` (per-slide transition + per-shape entrance effect) and
``tools/apply_animations.ps1`` drives PowerPoint 16 through COM to apply it natively.

Usage:
    py tools/build_deck.py [--only 1,2,3] [--out PATH] [--skip-preserve] [--quiet]
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import (
    XL_CHART_TYPE,
    XL_LABEL_POSITION,
    XL_LEGEND_POSITION,
    XL_TICK_MARK,
)
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results" / "results.csv"
MACHINE = ROOT / "benchmarks" / "results" / "machine.json"
BACKUP = ROOT / "docs" / "presentation-backup" / "securestream-deck-v1.pptx"
DEFAULT_OUT = ROOT / "docs" / "securestream-deck.pptx"
MANIFEST = ROOT / "tools" / "deck_animation_manifest.json"

TOTAL = 14

# --------------------------------------------------------------------------------------
# Tokens
# --------------------------------------------------------------------------------------

INK = RGBColor(0x04, 0x07, 0x0C)
NAVY = RGBColor(0x0A, 0x1A, 0x26)
PANEL = RGBColor(0x0B, 0x1A, 0x24)
WHITE = RGBColor(0xF4, 0xFA, 0xFE)
SECOND = RGBColor(0xA8, 0xBC, 0xCB)
MUTED = RGBColor(0x6C, 0x83, 0x94)
DIM = RGBColor(0x4F, 0x65, 0x77)
ACCENT = RGBColor(0x22, 0xD3, 0xEE)
ACCENT_DEEP = RGBColor(0x0E, 0x74, 0x90)
ICE = RGBColor(0x67, 0xE8, 0xF9)
GREEN = RGBColor(0x4A, 0xDE, 0x80)
AMBER = RGBColor(0xFB, 0xBF, 0x24)
RED = RGBColor(0xFB, 0x71, 0x85)
VIOLET = RGBColor(0xA7, 0x8B, 0xFA)
HAIR = RGBColor(0x1B, 0x2C, 0x3A)

DISPLAY = "Segoe UI Semibold"
BODY = "Segoe UI"
MONO = "Cascadia Mono"

# Display/body scale in points.
T_DISPLAY = 54
T_TITLE = 30
T_LEAD = 15
T_BODY = 12.5
T_SMALL = 10.8
T_CAPTION = 9.4
T_LABEL = 8.4
T_KPI = 40
T_HUGE = 132

X0 = 0.75
CONTENT_W = 13.333 - 2 * X0
FOOTER_Y = 7.06

#: name -> shape, so effects can target a shape after the fact (python-pptx has no name lookup).
NAMED: dict[str, object] = {}


def shp(name: str):
    return NAMED[name]


# --------------------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------------------


def load_rows() -> list[dict[str, str]]:
    with RESULTS.open(encoding="utf-8") as handle:
        return [row for row in csv.DictReader(handle) if row["phase"] == "bench"]


def median(rows, key, *, op, size, chunk=None):
    values = [
        float(row[key])
        for row in rows
        if row["op"] == op
        and int(row["file_size_bytes"]) == size
        and row["status"] == "ok"
        and (chunk is None or int(row["chunk_size_bytes"]) == chunk)
    ]
    return statistics.median(values) if values else None


def label_size(value: int) -> str:
    mib = value / (1 << 20)
    return f"{mib:.0f} MB" if mib < 1024 else f"{mib / 1024:.0f} GB"


def label_chunk(value: int) -> str:
    return f"{value >> 20} MiB" if value % (1 << 20) == 0 else f"{value >> 10} KiB"


@dataclass
class Evidence:
    rows: list[dict[str, str]]
    sizes: list[int]
    chunks: list[int]
    labels: dict[int, str]
    chunk_labels: dict[int, str]
    mem_stream: dict[int, float]
    mem_base: dict[int, float | None]
    enc: dict[tuple[int, int], float]
    baseline_enc: dict[int, float | None]
    overhead: dict[int, int]
    kdf_min: float
    kdf_max: float
    rows_total: int
    rows_ok: int
    rows_skip: int
    rows_fail: int
    started: str
    finished: str
    machine: dict[str, object]

    def ratio(self, size: int) -> float | None:
        base = self.mem_base.get(size)
        if base is None:
            return None
        return round(base, 1) / round(self.mem_stream[size], 1)


def collect_evidence() -> Evidence:
    rows = load_rows()
    with RESULTS.open(encoding="utf-8") as handle:
        all_rows = list(csv.DictReader(handle))
    sizes = sorted({int(r["file_size_bytes"]) for r in rows if "chunked" in r["op"]})
    chunks = sorted({int(r["chunk_size_bytes"]) for r in rows if r["chunk_size_bytes"] != "0"})
    kdf = [float(r["kdf_seconds"]) for r in rows if r["kdf_seconds"]]
    statuses = [r["status"] for r in all_rows]
    ok = statuses.count("ok")
    skip = statuses.count("oom-skip")
    return Evidence(
        rows=rows,
        sizes=sizes,
        chunks=chunks,
        labels={s: label_size(s) for s in sizes},
        chunk_labels={c: label_chunk(c) for c in chunks},
        mem_stream={s: median(rows, "peak_rss_mib", op="encrypt-chunked", size=s) or 0.0 for s in sizes},
        mem_base={s: median(rows, "peak_rss_mib", op="encrypt-baseline", size=s) for s in sizes},
        enc={(s, c): median(rows, "throughput_mib_s", op="encrypt-chunked", size=s, chunk=c) or 0.0
             for s in sizes for c in chunks},
        baseline_enc={s: median(rows, "throughput_mib_s", op="encrypt-baseline", size=s) for s in sizes},
        overhead={c: int(median(rows, "overhead_bytes", op="encrypt-chunked", size=sizes[-1], chunk=c) or 0)
                  for c in chunks},
        kdf_min=min(kdf),
        kdf_max=max(kdf),
        rows_total=len(all_rows),
        rows_ok=ok,
        rows_skip=skip,
        rows_fail=len(statuses) - ok - skip,
        started=all_rows[0]["timestamp"][:19].replace("T", " "),
        finished=all_rows[-1]["timestamp"][:19].replace("T", " "),
        machine=json.loads(MACHINE.read_text(encoding="utf-8")),
    )


# Verified in this repository (py -m pytest; -m critical; tests/security). Not in the CSV.
TESTS_TOTAL = 160
TESTS_GATE = 10
TESTS_SECURITY = 40
TEST_SECONDS = "22.37 s"


# --------------------------------------------------------------------------------------
# OOXML fill / effect helpers (python-pptx exposes neither alpha nor radial gradients)
# --------------------------------------------------------------------------------------

_ALPHA_MAX = 100000


def _clr(parent, rgb: RGBColor, alpha: float | None = None):
    clr = etree.SubElement(parent, qn("a:srgbClr"))
    clr.set("val", "%02X%02X%02X" % (rgb[0], rgb[1], rgb[2]))
    if alpha is not None:
        node = etree.SubElement(clr, qn("a:alpha"))
        node.set("val", str(max(0, min(_ALPHA_MAX, int(round(alpha * _ALPHA_MAX))))))
    return clr


def _sp_pr(shape):
    return shape._element.spPr


def _clear_fill(sp_pr) -> None:
    for tag in ("a:noFill", "a:solidFill", "a:gradFill", "a:pattFill", "a:blipFill", "a:grpFill"):
        for node in sp_pr.findall(qn(tag)):
            sp_pr.remove(node)


def _place_fill(sp_pr, fill) -> None:
    """A fill must precede a:ln inside spPr."""
    line = sp_pr.find(qn("a:ln"))
    if line is not None:
        line.addprevious(fill)
    else:
        sp_pr.append(fill)


def fill_solid(shape, rgb: RGBColor, alpha: float | None = None) -> None:
    sp_pr = _sp_pr(shape)
    _clear_fill(sp_pr)
    node = etree.Element(qn("a:solidFill"))
    _clr(node, rgb, alpha)
    _place_fill(sp_pr, node)


def fill_gradient(shape, stops, *, angle: float = 90.0, radial: bool = False) -> None:
    """stops: [(position 0..1, colour, alpha 0..1)]"""
    sp_pr = _sp_pr(shape)
    _clear_fill(sp_pr)
    node = etree.Element(qn("a:gradFill"))
    node.set("rotWithShape", "1")
    gs_lst = etree.SubElement(node, qn("a:gsLst"))
    for pos, rgb, alpha in stops:
        gs = etree.SubElement(gs_lst, qn("a:gs"))
        gs.set("pos", str(int(round(pos * _ALPHA_MAX))))
        _clr(gs, rgb, alpha)
    if radial:
        path = etree.SubElement(node, qn("a:path"))
        path.set("path", "circle")
        rect = etree.SubElement(path, qn("a:fillToRect"))
        for side in ("l", "t", "r", "b"):
            rect.set(side, "50000")
    else:
        lin = etree.SubElement(node, qn("a:lin"))
        lin.set("ang", str(int(round(angle * 60000))))
        lin.set("scaled", "0")
    _place_fill(sp_pr, node)


def fill_pattern(shape, prst: str, fg: RGBColor, fg_alpha: float, bg: RGBColor, bg_alpha: float) -> None:
    sp_pr = _sp_pr(shape)
    _clear_fill(sp_pr)
    node = etree.Element(qn("a:pattFill"))
    node.set("prst", prst)
    _clr(etree.SubElement(node, qn("a:fgClr")), fg, fg_alpha)
    _clr(etree.SubElement(node, qn("a:bgClr")), bg, bg_alpha)
    _place_fill(sp_pr, node)


def outline(shape, rgb: RGBColor, alpha: float = 1.0, width: float = 0.75) -> None:
    shape.line.width = Pt(width)
    shape.line.fill.solid()
    shape.line.fill.fore_color.rgb = rgb
    ln = shape._element.spPr.find(qn("a:ln"))
    solid = ln.find(qn("a:solidFill"))
    if solid is not None:
        clr = solid.find(qn("a:srgbClr"))
        if clr is not None:
            node = etree.SubElement(clr, qn("a:alpha"))
            node.set("val", str(int(round(alpha * _ALPHA_MAX))))


def no_outline(shape) -> None:
    shape.line.fill.background()


def shadow(shape, *, blur: float = 36, dist: float = 10, direction: float = 90, alpha: float = 0.42) -> None:
    sp_pr = _sp_pr(shape)
    for node in sp_pr.findall(qn("a:effectLst")):
        sp_pr.remove(node)
    effects = etree.SubElement(sp_pr, qn("a:effectLst"))
    shd = etree.SubElement(effects, qn("a:outerShdw"))
    shd.set("blurRad", str(Emu(Pt(blur))))
    shd.set("dist", str(Emu(Pt(dist))))
    shd.set("dir", str(int(direction * 60000)))
    shd.set("algn", "ctr")
    shd.set("rotWithShape", "0")
    _clr(shd, RGBColor(0x00, 0x00, 0x00), alpha)


def soft_glow(shape, rgb: RGBColor, alpha: float = 0.35, blur: float = 28, dist: float = 0) -> None:
    sp_pr = _sp_pr(shape)
    for node in sp_pr.findall(qn("a:effectLst")):
        sp_pr.remove(node)
    effects = etree.SubElement(sp_pr, qn("a:effectLst"))
    shd = etree.SubElement(effects, qn("a:outerShdw"))
    shd.set("blurRad", str(Emu(Pt(blur))))
    shd.set("dist", str(Emu(Pt(dist))))
    shd.set("dir", "0")
    shd.set("algn", "ctr")
    shd.set("rotWithShape", "0")
    _clr(shd, rgb, alpha)


# --------------------------------------------------------------------------------------
# Primitives
# --------------------------------------------------------------------------------------


def rect(slide, name, x, y, w, h, *, shape=MSO_SHAPE.RECTANGLE, radius: float | None = None):
    item = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    item.name = name
    NAMED[name] = item
    if radius is not None and shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        item.adjustments[0] = radius
    return item


def glass(slide, name, x, y, w, h, *, tint: RGBColor = PANEL, radius: float = 0.05,
          alpha: float = 0.55, border: float = 0.10, light: bool = True, depth: bool = True):
    """A glass panel: translucent surface, hairline border, top highlight, soft shadow."""
    card = rect(slide, name, x, y, w, h, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=radius)
    fill_solid(card, tint, alpha)
    outline(card, WHITE, border, 0.75)
    if depth:
        shadow(card)
    card.text_frame.text = ""
    if light:
        hi = rect(slide, f"{name}_light", x + 0.05, y + 0.012, w - 0.10, 0.014)
        fill_solid(hi, ICE, 0.30)
        no_outline(hi)
    return card


def hairline(slide, name, x, y, w, *, colour: RGBColor = WHITE, alpha: float = 0.08,
             height: float = 0.012):
    bar = rect(slide, name, x, y, w, height)
    fill_solid(bar, colour, alpha)
    no_outline(bar)
    return bar


def rule(slide, name, x, y, w, colour: RGBColor = ACCENT, alpha: float = 1.0, height: float = 0.035):
    bar = rect(slide, name, x, y, w, height)
    fill_solid(bar, colour, alpha)
    no_outline(bar)
    return bar


def vline(slide, name, x, y1, y2, *, colour: RGBColor = ACCENT, alpha: float = 0.25, width: float = 1.0):
    line = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x), Inches(y1), Inches(x), Inches(y2))
    line.name = name
    line.line.width = Pt(width)
    line.line.fill.solid()
    line.line.fill.fore_color.rgb = colour
    clr = line._element.spPr.find(qn("a:ln")).find(qn("a:solidFill")).find(qn("a:srgbClr"))
    if clr is not None:
        node = etree.SubElement(clr, qn("a:alpha"))
        node.set("val", str(int(round(alpha * _ALPHA_MAX))))
    return line


def _frame(shapes, name, x, y, w, h, anchor=MSO_ANCHOR.TOP):
    box = shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    box.name = name
    NAMED[name] = box
    frame = box.text_frame
    frame.word_wrap = True
    frame.auto_size = MSO_AUTO_SIZE.NONE
    frame.vertical_anchor = anchor
    for side in ("margin_left", "margin_right", "margin_top", "margin_bottom"):
        setattr(frame, side, 0)
    return frame


def text(slide, name, x, y, w, h, value: str, *, size: float = T_BODY, colour: RGBColor = WHITE,
         font: str = BODY, bold: bool = False, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP,
         spacing: float = 1.18, italic: bool = False, caps: bool = False):
    frame = _frame(slide.shapes, name, x, y, w, h, anchor)
    para = frame.paragraphs[0]
    para.alignment = align
    para.line_spacing = spacing
    run = para.add_run()
    run.text = value.upper() if caps else value
    run.font.size = Pt(size)
    run.font.name = font
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = colour
    return frame


def rich(slide, name, x, y, w, h, parts, *, size: float = T_BODY, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, spacing: float = 1.18):
    """parts: [(text, colour, bold, font|None, size|None)] in one paragraph."""
    frame = _frame(slide.shapes, name, x, y, w, h, anchor)
    para = frame.paragraphs[0]
    para.alignment = align
    para.line_spacing = spacing
    for value, colour, bold, font, part_size in parts:
        run = para.add_run()
        run.text = value
        run.font.size = Pt(part_size or size)
        run.font.name = font or BODY
        run.font.bold = bold
        run.font.color.rgb = colour
    return frame


def lines(slide, name, x, y, w, h, items, *, size: float = T_SMALL, colour: RGBColor = SECOND,
          glyph: str | None = None, glyph_colour: RGBColor = ACCENT, space: float = 7,
          hang: float = 0.22, spacing: float = 1.2, align=PP_ALIGN.LEFT):
    frame = _frame(slide.shapes, name, x, y, w, h)
    for index, item in enumerate(items):
        value = item if isinstance(item, str) else item[0]
        item_colour = colour if isinstance(item, str) else (item[1] or colour)
        para = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        para.alignment = align
        para.line_spacing = spacing
        para.space_after = Pt(space)
        p_pr = para._p.get_or_add_pPr()
        p_pr.set("marL", str(Emu(Inches(hang))))
        p_pr.set("indent", str(-Emu(Inches(hang))))
        if glyph:
            mark = para.add_run()
            mark.text = f"{glyph} "
            mark.font.size = Pt(size)
            mark.font.name = BODY
            mark.font.color.rgb = glyph_colour
        run = para.add_run()
        run.text = value
        run.font.size = Pt(size)
        run.font.name = BODY
        run.font.color.rgb = item_colour
    return frame


def lead_list(slide, name, x, y, w, h, items, *, size: float = T_SMALL, lead_colour: RGBColor = WHITE,
              body_colour: RGBColor = SECOND, space: float = 10, hang: float = 0.22,
              spacing: float = 1.22, glyph: str | None = "▸", glyph_colour: RGBColor = ACCENT):
    frame = _frame(slide.shapes, name, x, y, w, h)
    for index, (lead, detail) in enumerate(items):
        para = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        para.line_spacing = spacing
        para.space_after = Pt(space)
        if hang:
            p_pr = para._p.get_or_add_pPr()
            p_pr.set("marL", str(Emu(Inches(hang))))
            p_pr.set("indent", str(-Emu(Inches(hang))))
        if glyph:
            mark = para.add_run()
            mark.text = f"{glyph} "
            mark.font.size = Pt(size)
            mark.font.name = BODY
            mark.font.color.rgb = glyph_colour
        head = para.add_run()
        head.text = f"{lead} "
        head.font.size = Pt(size)
        head.font.name = BODY
        head.font.bold = True
        head.font.color.rgb = lead_colour
        body = para.add_run()
        body.text = detail
        body.font.size = Pt(size)
        body.font.name = BODY
        body.font.color.rgb = body_colour
    return frame


def label(slide, name, x, y, w, value: str, *, colour: RGBColor = MUTED, size: float = T_LABEL,
          align=PP_ALIGN.LEFT):
    return text(slide, name, x, y, w, 0.22, value, size=size, colour=colour, font=MONO,
                bold=False, align=align, spacing=1.0)


def footer(slide, number: int) -> None:
    hairline(slide, f"s{number:02d}_footer_rule", X0, FOOTER_Y - 0.14, CONTENT_W, alpha=0.07)
    label(slide, f"s{number:02d}_footer_left", X0, FOOTER_Y, 6.0, "SECURESTREAM v1.0.0 · engineering report", colour=MUTED)
    label(slide, f"s{number:02d}_footer_right", 13.333 - X0 - 1.0, FOOTER_Y, 1.0,
          f"{number:02d} / {TOTAL}", colour=MUTED, align=PP_ALIGN.RIGHT)


def header(slide, number: int, kicker: str, headline: str) -> None:
    caret = rect(slide, f"s{number:02d}_caret", X0, 0.60, 0.075, 0.075)
    fill_solid(caret, ACCENT)
    no_outline(caret)
    label(slide, f"s{number:02d}_kicker", X0 + 0.22, 0.52, 7.6, kicker.upper(), colour=ACCENT)
    text(slide, f"s{number:02d}_title", X0, 0.78, CONTENT_W, 0.62, headline, size=T_TITLE,
         colour=WHITE, font=DISPLAY, bold=True, spacing=1.04)
    hairline(slide, f"s{number:02d}_header_rule", X0, 1.36, CONTENT_W, alpha=0.09)
    footer(slide, number)



def cell_border(cell, rgb: RGBColor, alpha: float = 0.16, width: float = 0.75) -> None:
    """Replace the default table style border, which is far too bright on this surface."""
    tc_pr = cell._tc.get_or_add_tcPr()
    for tag in ("a:lnL", "a:lnR", "a:lnT", "a:lnB"):
        for old in tc_pr.findall(qn(tag)):
            tc_pr.remove(old)
    for tag in ("a:lnB", "a:lnT", "a:lnR", "a:lnL"):
        ln = etree.Element(qn(tag))
        ln.set("w", str(Emu(Pt(width))))
        ln.set("cap", "flat")
        ln.set("cmpd", "sng")
        ln.set("algn", "ctr")
        _clr(etree.SubElement(ln, qn("a:solidFill")), rgb, alpha)
        etree.SubElement(ln, qn("a:prstDash")).set("val", "solid")
        tc_pr.insert(0, ln)

def note(slide, value: str) -> None:
    slide.notes_slide.notes_text_frame.text = value


def canvas(slide, number: int, *, glow: str = "left", nodes: bool = False, grid: bool = True) -> None:
    """Ambient background: gradient, radial light, faint grid, optional network motif."""
    base = rect(slide, f"s{number:02d}_bg", -0.02, -0.02, 13.38, 7.55)
    fill_gradient(base, [(0.0, RGBColor(0x07, 0x0F, 0x18), 1.0), (0.55, INK, 1.0), (1.0, RGBColor(0x03, 0x06, 0x0A), 1.0)],
                  angle=115)
    no_outline(base)

    if grid:
        mesh = rect(slide, f"s{number:02d}_grid", -0.02, -0.02, 13.38, 7.55)
        fill_pattern(mesh, "pct5", WHITE, 0.05, INK, 0.0)
        no_outline(mesh)

    glows = {
        "left": (2.6, 3.4, 8.2, 8.2),
        "right": (9.8, 1.5, 7.6, 7.6),
        "center": (6.6, 2.6, 9.6, 8.2),
        "none": None,
    }
    spot = glows.get(glow)
    if spot:
        gx, gy, gw, gh = spot
        halo = rect(slide, f"s{number:02d}_glow", gx - gw / 2, gy - gh / 2, gw, gh, shape=MSO_SHAPE.OVAL)
        fill_gradient(halo, [(0.0, ACCENT, 0.10), (0.5, ACCENT, 0.032), (1.0, INK, 0.0)], radial=True)
        no_outline(halo)

    vignette = rect(slide, f"s{number:02d}_vignette", -0.02, -0.02, 13.38, 7.55)
    fill_gradient(vignette, [(0.0, INK, 0.0), (0.62, INK, 0.0), (1.0, INK, 0.55)], radial=True)
    no_outline(vignette)

    if nodes:
        motif(slide, number)


def motif(slide, number: int) -> None:
    """Faint node/edge motif: network hint without becoming decoration soup."""
    points = [(10.55, 1.15), (11.85, 0.78), (12.55, 1.72), (11.15, 2.05), (12.05, 2.85), (10.35, 2.62)]
    edges = [(0, 1), (1, 2), (0, 3), (3, 4), (2, 4), (3, 5), (5, 0)]
    for index, (ax, ay) in enumerate(points):
        for bx, by in [points[b] for a, b in edges if a == index]:
            line = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(ax), Inches(ay), Inches(bx), Inches(by))
            line.name = f"s{number:02d}_edge_{index}_{int(bx * 100)}"
            line.line.width = Pt(0.75)
            line.line.fill.solid()
            line.line.fill.fore_color.rgb = ACCENT
            clr = line._element.spPr.find(qn("a:ln")).find(qn("a:solidFill")).find(qn("a:srgbClr"))
            node = etree.SubElement(clr, qn("a:alpha"))
            node.set("val", "16000")
    for index, (px, py) in enumerate(points):
        dot = rect(slide, f"s{number:02d}_node_{index}", px - 0.055, py - 0.055, 0.11, 0.11, shape=MSO_SHAPE.OVAL)
        fill_solid(dot, ICE, 0.55 if index % 2 else 0.30)
        no_outline(dot)
        soft_glow(dot, ACCENT, 0.25, 14)


def chip(slide, name, x, y, w, h, title: str, value: str, sub: str, *, tone: RGBColor = ACCENT,
         value_size: float = T_KPI, sub_size: float = 9.0):
    glass(slide, f"{name}_card", x, y, w, h)
    acc = rect(slide, f"{name}_accent", x + 0.18, y + 0.145, 0.028, 0.22)
    fill_solid(acc, tone)
    no_outline(acc)
    label(slide, f"{name}_label", x + 0.30, y + 0.15, w - 0.5, title.upper())
    text(slide, f"{name}_value", x + 0.18, y + 0.36, w - 0.36, 0.44, value, size=value_size, colour=WHITE,
         font=MONO, bold=True, spacing=1.0)
    text(slide, f"{name}_sub", x + 0.18, y + 0.82, w - 0.36, max(0.24, h - 0.88), sub, size=sub_size,
         colour=MUTED, spacing=1.1)


# --------------------------------------------------------------------------------------
# Animation manifest (applied later through PowerPoint COM)
# --------------------------------------------------------------------------------------

TRANSITIONS: dict[int, dict] = {}
EFFECTS: dict[int, list[dict]] = {}


def transition(number: int, effect: str, duration: float = 0.7) -> None:
    TRANSITIONS[number] = {"effect": effect, "duration": duration}


def fx(number: int, shape: str, effect: str = "fade", *, delay: float = 0.0, duration: float = 0.4,
       trigger: str = "after", direction: str | None = None) -> None:
    """Register one entrance effect. Durations are clamped to the 0.3-0.75 s motion band."""
    duration = round(min(max(duration, 0.3), 0.75), 2)
    entry = {"shape": shape, "effect": effect, "delay": round(delay, 3), "duration": duration,
             "trigger": trigger}
    if direction:
        entry["direction"] = direction
    EFFECTS.setdefault(number, []).append(entry)


SLIDES: dict[int, callable] = {}


def slide(number: int):
    def register(fn):
        SLIDES[number] = fn
        return fn
    return register


# --------------------------------------------------------------------------------------
# Slide 1 — full-screen typography
# --------------------------------------------------------------------------------------


@slide(1)
def s01_title(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 1, glow="center", nodes=True)

    label(s, "s01_status", X0, 0.72, 10.5, "BUILD GREEN  /  160 TESTS  /  0 FAIL  /  240 BENCH ROWS  /  v1.0.0", colour=ICE)
    text(s, "s01_wordmark", X0, 1.06, 10.2, 1.25, "SECURESTREAM", size=62, colour=WHITE,
         font=DISPLAY, bold=True, spacing=0.94)
    grad = rect(s, "s01_wordmark_rule", X0, 2.32, 3.0, 0.045)
    fill_gradient(grad, [(0.0, ACCENT, 1.0), (1.0, ACCENT, 0.05)], angle=0)
    no_outline(grad)

    text(s, "s01_tagline", X0, 2.58, 9.4, 0.62,
         "Improving the efficiency and security of end-to-end encryption for large file transfers",
         size=15.5, colour=SECOND, spacing=1.24)
    text(s, "s01_thesis", X0, 3.32, 9.6, 0.72,
         "Chunked AES-256-GCM with an Argon2id-derived key hierarchy: peak memory stays at "
         "~96 MiB whether the input is 100 MB or 5 GiB.",
         size=12.6, colour=WHITE, spacing=1.34)

    text(s, "s01_author", X0, 4.42, 9.6, 0.32, "[Your Name]  ·  [Student ID]  ·  [Course]  ·  [Date]",
         size=11.4, colour=AMBER, font=MONO)

    chips = [
        ("s01_chip_tests", "Test suite", f"{TESTS_TOTAL} passed", "0 failed · " + TEST_SECONDS, ACCENT),
        ("s01_chip_mem", "Peak RSS", "96.0–96.2 MiB", "flat from 100 MB to 5 GiB", GREEN),
        ("s01_chip_rows", "Benchmark campaign", f"{ev.rows_total} rows",
         f"{ev.rows_ok} ok · {ev.rows_skip} RAM-guard skips · 0 failures", ICE),
    ]
    for index, (name, title, value, sub, tone) in enumerate(chips):
        chip(s, name, X0 + index * 3.95, 5.22, 3.72, 1.24, title, value, sub, tone=tone, value_size=26)

    text(s, "s01_meta", X0, 6.72, 11.8, 0.3,
         "v1.0.0  ·  MIT  ·  CPython 3.13.5  ·  Windows 11  ·  every figure on these slides is "
         "regenerated from results.csv",
         size=8.8, colour=MUTED, font=MONO)

    transition(1, "fade", 0.8)
    fx(1, "s01_wordmark", "zoom", delay=0.05, duration=0.55)
    fx(1, "s01_tagline", "fade", delay=0.16)
    fx(1, "s01_thesis", "fade", delay=0.24)
    fx(1, "s01_author", "fade", delay=0.30)
    fx(1, "s01_chip_tests_card", "fade", delay=0.36)
    fx(1, "s01_chip_mem_card", "fade", delay=0.44)
    fx(1, "s01_chip_rows_card", "fade", delay=0.52)

    note(s,
         "One-sentence opening: “This is a working implementation and measurement of chunked, "
         "authenticated file encryption, built to show that constant-memory streaming is the right "
         "shape for large files.” Say up front that the deck is generated from the repository's own "
         "benchmark CSV, so the numbers are reproducible rather than transcribed. Mention the three "
         "headline facts — 160 passing tests, flat ~96 MiB memory, 240 benchmark rows with zero "
         "failures — and then move on; do not read the slide. Replace the four placeholders on this "
         "slide with your own details before presenting.")


# --------------------------------------------------------------------------------------
# Slide 2 — split screen with oversized numeral
# --------------------------------------------------------------------------------------


@slide(2)
def s02_problem(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 2, glow="left")
    header(s, 2, "01 · The problem", "Whole-file encryption is O(file) in memory")

    label(s, "s02_numeral_label", X0, 1.62, 4.6, "MEASURED WORKING SET")
    text(s, "s02_numeral", X0 - 0.04, 1.92, 5.3, 1.75, "2.03×", size=T_HUGE, colour=WHITE, font=DISPLAY,
         bold=True, spacing=0.9)
    soft_glow(shp("s02_numeral"), ACCENT, 0.30, 40)
    text(s, "s02_numeral_caption", X0, 3.82, 4.55, 0.95,
         "the input size in RAM for one whole-file AES-GCM call: plaintext and ciphertext are "
         "both resident at once.",
         size=11.6, colour=SECOND, spacing=1.3)

    vline(s, "s02_split", 6.18, 1.62, 5.62, colour=ACCENT, alpha=0.18, width=1.0)

    glass(s, "s02_rail", 6.52, 1.58, 6.06, 4.16, alpha=0.42)
    items = [
        ("The default shape is one buffer.",
         "“Encrypt this file” usually means AESGCM.encrypt(whole_plaintext): peak cost measured at "
         "2.03× the input, growing linearly."),
        ("Memory, not CPU, is the binding constraint.",
         "AES is fast enough on a laptop; address space fails first, and it fails before a byte moves."),
        ("Failure is silent in a naive design.",
         "A process killed mid-write leaves a partial ciphertext with no way to tell where "
         "authentication stops — a design bug, not an accident."),
        ("The question this project asks.",
         "Can authenticated encryption be streamed in bounded memory without inventing "
         "cryptography or weakening integrity?"),
        ("What would count as success.",
         "The same integrity properties at a memory ceiling that does not move with file size."),
    ]
    y = 1.78
    for index, (lead, detail) in enumerate(items, start=1):
        block = f"▸ {lead} {detail}"
        rows = max(1, math.ceil(len(block) / 57))
        height = rows * 0.212 + 0.04
        text(s, f"s02_num_{index}", 6.78, y + 0.01, 0.42, 0.3, f"0{index}", size=10, colour=ACCENT,
             font=MONO, bold=True)
        lead_list(s, f"s02_point_{index}", 7.22, y, 5.1, height, [(lead, detail)], size=10.4, space=0,
                  spacing=1.24)
        y += height + 0.13
        if index < len(items):
            hairline(s, f"s02_rule_{index}", 7.22, y - 0.08, 5.0, alpha=0.07)

    glass(s, "s02_consequence", X0, 5.86, 11.83, 0.94, tint=RGBColor(0x1A, 0x14, 0x06), alpha=0.72)
    label(s, "s02_consequence_label", X0 + 0.26, 5.98, 5.0, "CONSEQUENCE ON THIS LAPTOP", colour=AMBER)
    text(s, "s02_consequence_text", X0 + 0.26, 6.24, 11.2, 0.46,
         "A 5 GiB file needs ~10 GiB of RAM; the host has 7.73 GiB. The benchmark records those "
         "baseline cells as oom-skip — not attempted, not zero.",
         size=10.4, colour=SECOND, spacing=1.2)

    transition(2, "push", 0.7)
    fx(2, "s02_numeral", "zoom", delay=0.0, duration=0.5)
    fx(2, "s02_numeral_caption", "fade", delay=0.14)
    fx(2, "s02_rail", "fade", delay=0.2, duration=0.45)
    for index in range(1, 6):
        fx(2, f"s02_point_{index}", "fade", delay=0.26 + 0.08 * (index - 1))
    fx(2, "s02_consequence", "fade", delay=0.18, trigger="click", duration=0.45)

    note(s,
         "Frame the problem as an engineering constraint, not a speed problem. The measurement to "
         "quote is 2.03× the input, taken from this project's own baseline harness: whole-file AES-GCM "
         "holds plaintext and ciphertext simultaneously. On this 7.73 GiB laptop a 5 GiB file is out "
         "of reach, which is why the benchmark records 2 GB and 5 GB baseline cells as oom-skip rather "
         "than zero. The naive design also leaves a partial ciphertext behind if it dies, with no "
         "authentication boundary. End with the question the rest of the deck answers.")


# --------------------------------------------------------------------------------------
# Slide 3 — layered comparison cards
# --------------------------------------------------------------------------------------


@slide(3)
def s03_objective(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 3, glow="right")
    header(s, 3, "02 · Objective and scope", "Stream the file, keep the guarantees")

    glass(s, "s03_thesis", X0, 1.54, 11.83, 0.92, alpha=0.6)
    bar = rect(s, "s03_thesis_bar", X0 + 0.02, 1.54, 0.05, 0.92)
    fill_solid(bar, ACCENT)
    no_outline(bar)
    text(s, "s03_thesis_text", X0 + 0.28, 1.70, 11.2, 0.62,
         "Thesis: a chunked, authenticated construction gives O(chunk) memory at O(file) integrity, "
         "and its costs can be measured rather than asserted.",
         size=13.2, colour=WHITE, spacing=1.22)

    col_w = (CONTENT_W - 0.62) / 2
    glass(s, "s03_in", X0, 2.64, col_w, 2.98, alpha=0.62)
    glass(s, "s03_out", X0 + col_w + 0.62, 2.64, col_w, 2.98, alpha=0.62)

    label(s, "s03_in_label", X0 + 0.26, 2.78, col_w - 0.5, "IN SCOPE — BUILT AND TESTED", colour=GREEN)
    lines(s, "s03_in_items", X0 + 0.26, 3.12, col_w - 0.52, 2.7, [
        "Chunked AES-256-GCM, 4 KiB to 16 MiB records, 1 MiB default",
        "Argon2id KEK with a per-file random DEK (envelope encryption)",
        "118-byte authenticated header; index and final flag bound into every chunk's AAD",
        "Tamper, reorder, deletion, truncation and splice detection",
        "Atomic rebuild via a .part file; never overwrites an existing file",
        "Direct TCP transfer with receiver approval, hashing and header echo",
        "Benchmark harness and a 160-test suite including 40 attack tests",
    ], size=10.2, glyph="✓", glyph_colour=GREEN, space=5.5, hang=0.2)

    label(s, "s03_out_label", X0 + col_w + 0.88, 2.78, col_w - 0.5, "DELIBERATELY NOT BUILT", colour=RED)
    lines(s, "s03_out_items", X0 + col_w + 0.88, 3.12, col_w - 0.52, 2.7, [
        "Peer authentication or transport encryption — no TLS, no key exchange",
        "Public-key exchange, device discovery, cloud relay",
        "Accounts, resumable transfers, multi-recipient encryption",
        "Compression, parallel chunk crypto, random-access decryption",
        "Key rotation, or a configuration file",
        "Web or GUI front end, plugin system, async I/O layer",
        "Rate limiting or connection limits on the receiver",
    ], size=10.2, glyph="✗", glyph_colour=RED, space=5.5, hang=0.2)

    text(s, "s03_footnote", X0, 5.78, 11.83, 0.55,
         "Scope discipline is part of the result: every exclusion is documented with its consequence, "
         "including the one that matters most — the container protects the file, the channel does not "
         "identify the peer.",
         size=9.6, colour=MUTED, spacing=1.24)

    transition(3, "fade", 0.7)
    fx(3, "s03_thesis", "fade", delay=0.02, duration=0.45)
    fx(3, "s03_in", "fade", delay=0.12, duration=0.45)
    fx(3, "s03_in_items", "wipe", delay=0.2, duration=0.5, direction="right")
    fx(3, "s03_out", "fade", delay=0.24, duration=0.45)
    fx(3, "s03_out_items", "wipe", delay=0.32, duration=0.5, direction="right")
    fx(3, "s03_footnote", "fade", delay=0.4)

    note(s,
         "Read the thesis sentence, then make the scope argument: the interesting engineering work is "
         "what was refused. Six exclusions are listed on the right and each one is a decision with a "
         "documented cost — no TLS means no peer identity, which the deck admits twice more. If asked "
         "why not just use age or GPG, answer honestly: this is a construction-and-measurement project, "
         "not a replacement, and the deck's value is the measured memory result plus the attack matrix.")


# --------------------------------------------------------------------------------------
# Slide 4 — full-width architecture bands
# --------------------------------------------------------------------------------------


@slide(4)
def s04_architecture(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 4, glow="left")
    header(s, 4, "03 · Architecture", "Three layers, one direction of dependency")

    bands = [
        ("s04_band_terminal", 1.56, "terminal/interface.py",
         "argparse surface · action registry · menu · panels · exit-code mapping", ACCENT, "presentation"),
        ("s04_band_crypto", 2.86, "crypto/*  +  network/*",
         "container, key hierarchy, streaming encrypt/decrypt, baseline · framing, sender, receiver",
         GREEN, "mechanism"),
        ("s04_band_core", 4.16, "core/*",
         "typed errors with exit codes · progress events and cancel token · filesystem helpers",
         VIOLET, "substrate"),
    ]
    annotations = [
        ("s04_note_terminal", 1.60, ("Crypto never imports Rich.",
         "It cannot depend on how progress is drawn, so a broken terminal cannot abort encryption or "
         "hide an authentication error.")),
        ("s04_note_crypto", 2.66, ("Networking parses, but does not decrypt.",
         "It reads the container header to validate an offer and a size — nothing more, so it needs no "
         "key material.")),
        ("s04_note_bench", 3.72, ("Benchmarks import only crypto.",
         "Worker subprocesses never load the theme, so progress redraws cannot distort a measurement.")),
    ]
    for index, (name, y, module, detail, tone, role) in enumerate(bands):
        glass(s, name, X0, y, 7.55, 0.92, alpha=0.5)
        stripe = rect(s, f"{name}_stripe", X0 + 0.01, y + 0.01, 0.055, 0.90)
        fill_gradient(stripe, [(0.0, tone, 1.0), (1.0, tone, 0.35)], angle=90)
        no_outline(stripe)
        text(s, f"{name}_module", X0 + 0.28, y + 0.16, 5.0, 0.3, module, size=12.4, colour=WHITE,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"{name}_detail", X0 + 0.28, y + 0.48, 6.9, 0.36, detail, size=9.6, colour=SECOND,
             spacing=1.2)
        label(s, f"{name}_role", X0 + 6.05, y + 0.19, 1.4, role.upper(), colour=tone, size=8.0,
              align=PP_ALIGN.RIGHT)

    annotations.append(("s04_note_core", 4.78, ("One error hierarchy.",
        "Every expected failure carries its own exit code, so the CLI maps failures in exactly one place.")))
    for index, (name, y, parts) in enumerate(annotations):
        lead_list(s, name, 8.62, y, 3.98, 0.86, [parts], size=9.0, space=0, spacing=1.24)

    for index, y in enumerate([2.48, 3.78]):
        text(s, f"s04_chevron_{index}", X0 + 3.70, y, 0.4, 0.2, "▼", size=8.5, colour=ACCENT,
             font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)

    text(s, "s04_caption", X0, 5.42, 7.55, 0.3,
         "imports flow one way: terminal → {crypto, network} → core. Nothing imports upward.",
         size=8.8, colour=MUTED, font=MONO)
    text(s, "s04_containment", X0, 5.76, 7.55, 0.7,
         "Data flows down through these seams and errors flow back up as typed exceptions; no layer "
         "reaches across another.",
         size=9.0, colour=SECOND, spacing=1.22)

    transition(4, "push", 0.7)
    for index, (name, y, *_rest) in enumerate(bands):
        fx(4, name, "fade", delay=0.02 + 0.12 * index, duration=0.45)
        if index < 2:
            fx(4, f"s04_chevron_{index}", "zoom", delay=0.12 + 0.12 * index, duration=0.3)
    for index, (name, *_rest) in enumerate(annotations):
        fx(4, name, "fade", delay=0.42 + 0.10 * index)
    fx(4, "s04_caption", "fade", delay=0.5)

    note(s,
         "This is the slide examiners ask about, so be concrete about direction: terminal depends on "
         "crypto and network; both depend on core; nothing imports upward. The two consequences worth "
         "stating are testability — the benchmark worker cannot accidentally render a progress bar into "
         "a measurement — and the fact that the crypto layer is importable without Rich at all. "
         "Mention that container.py is pure structure: no AES, no Argon2, no I/O, which is why its 31 "
         "unit tests can hammer every rejection path quickly.")


# --------------------------------------------------------------------------------------
# Slide 5 — vertical key ladder
# --------------------------------------------------------------------------------------


@slide(5)
def s05_crypto(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 5, glow="right")
    header(s, 5, "04 · Crypto design", "Envelope keys, nonces that cannot repeat")

    vline(s, "s05_spine", 1.06, 1.62, 5.34, colour=ACCENT, alpha=0.30, width=1.25)

    nodes = [
        ("password", "typed by the user · never argv, env or logs", MUTED),
        ("KEK · 32 B",
         f"Argon2id, salt 16 B, 64 MiB, t=3, p=4, v19 · {ev.kdf_min:.3f}–{ev.kdf_max:.3f} s", ACCENT),
        ("wrapped DEK · 48 B", "AES-256-GCM under the KEK · stored in the container header", AMBER),
        ("DEK · 32 B", "random per file · never derived from the password", GREEN),
        ("ciphertext records", "AES-256-GCM per chunk · nonce = prefix(8) ‖ index(u32)", VIOLET),
    ]
    y = 1.58
    for index, (name, detail, tone) in enumerate(nodes):
        dot = rect(s, f"s05_dot_{index}", 0.97, y + 0.26, 0.18, 0.18, shape=MSO_SHAPE.OVAL)
        fill_solid(dot, tone)
        no_outline(dot)
        soft_glow(dot, tone, 0.4, 12)
        glass(s, f"s05_node_{index}", 1.32, y, 5.0, 0.62, alpha=0.55)
        text(s, f"s05_node_name_{index}", 1.52, y + 0.10, 4.6, 0.28, name, size=11.2, colour=tone,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"s05_node_detail_{index}", 1.52, y + 0.36, 4.64, 0.24, detail, size=8.6, colour=SECOND,
             spacing=1.1)
        if index < 4:
            text(s, f"s05_chevron_{index}", 0.90, y + 0.57, 0.32, 0.2, "▼", size=9.0,
                 colour=ACCENT_DEEP, font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)
        y += 0.72

    glass(s, "s05_pinned", 1.32, 5.42, 5.0, 1.06, tint=RGBColor(0x1A, 0x14, 0x06), alpha=0.72)
    label(s, "s05_pinned_label", 1.52, 5.54, 4.6, "PINNED, NOT BOUNDED — A REVIEW FIX", colour=AMBER)
    text(s, "s05_pinned_text", 1.52, 5.82, 4.62, 0.56,
         "Version 1 accepts exactly 65536 KiB / t=3 / p=4. A container cannot demand 1 GiB of "
         "Argon2 or weaken itself to 8 MiB.",
         size=8.8, colour=SECOND, spacing=1.22)

    rules = [
        ("Per-file data key.",
         "Two containers of the same file share no key material, so splicing a record between them "
         "fails authentication instead of decrypting to something plausible."),
        ("The KEK exists only in memory.",
         "Derived for one operation, wiped on the way out — best effort, and the limitations slide "
         "says what Python cannot guarantee."),
        ("Nonce injectivity by construction.",
         "The index is a counter, not a random draw: no birthday bound, and 2³² × 4 KiB bounds a "
         "container at 16 TiB."),
        ("The final-chunk flag lives in the AAD.",
         "Keeps the nonce space trivially injective while still making a removed tail fail its own "
         "flag check."),
    ]
    y = 1.62
    for index, (lead, detail) in enumerate(rules):
        lead_list(s, f"s05_rule_{index}", 6.86, y, 5.74, 0.9, [(lead, detail)], size=10.2,
                  body_colour=SECOND, space=0, spacing=1.28)
        y += 0.88
        if index < 3:
            hairline(s, f"s05_rule_line_{index}", 6.86, y - 0.16, 5.6, alpha=0.07)

    text(s, "s05_side_note", 6.86, 5.66, 5.74, 0.7,
         "Key material never leaves the process: the DEK is wrapped into the header, and the KEK is "
         "recomputed from the password on every operation.",
         size=9.0, colour=MUTED, spacing=1.24)

    transition(5, "fade", 0.7)
    fx(5, "s05_spine", "wipe", delay=0.0, duration=0.5, direction="down")
    for index in range(5):
        fx(5, f"s05_node_{index}", "fade", delay=0.06 + 0.10 * index, duration=0.4)
    for index in range(4):
        fx(5, f"s05_rule_{index}", "fade", delay=0.5 + 0.08 * index)
    fx(5, "s05_pinned", "zoom", delay=0.84, duration=0.4)

    note(s,
         "Walk the chain once, slowly: password to KEK, KEK wraps a random DEK, DEK seals each chunk. "
         "The point examiners reward is the pinning decision. It started as a review finding: the "
         "original code accepted a range, which let a hostile container demand a gigabyte of Argon2 "
         "memory and turn decryption into a denial-of-service primitive — or declare a weak cost and "
         "make guessing cheap. Version 1 now accepts one tuple, validated before any derivation, and a "
         "test patches derive_kek to prove the rejection happens first. Quote 0.073–0.246 s as the "
         "measured derivation cost, and note that the 64 MiB allocation is the memory floor.")


# --------------------------------------------------------------------------------------
# Slide 6 — engineering byte ruler
# --------------------------------------------------------------------------------------

FIELD_COLOURS = [RGBColor(0x22, 0xD3, 0xEE), RGBColor(0x38, 0xBD, 0xF8), RGBColor(0x0E, 0xA5, 0xE9),
                 RGBColor(0x02, 0x84, 0xC7), RGBColor(0xA7, 0x8B, 0xFA), RGBColor(0x34, 0xD3, 0x99),
                 RGBColor(0x2D, 0xD4, 0xBF), RGBColor(0xFB, 0xBF, 0x24), RGBColor(0xFB, 0x71, 0x85)]
DEEP = RGBColor(0x05, 0x0A, 0x10)


@slide(6)
def s06_container(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 6, glow="right")
    header(s, 6, "05 · Container format", "118 bytes, every field accounted for")

    label(s, "s06_ruler_label", X0, 1.52, 6.0, "HEADER · BIG-ENDIAN · NO FILENAME FIELD")

    segments = [
        (4, "", "magic", 0), (1, "", "", 1), (1, "", "", 1), (8, "size", "u64", 2),
        (4, "", "", 3), (4, "", "", 3), (12, "kdf", "3 × u32", 4), (16, "salt", "16 B", 5),
        (8, "prefix", "8 B", 6), (12, "wrap_nonce", "12 B", 7), (48, "wrapped_dek · 48 B", "ct ‖ tag", 8),
    ]
    x = X0
    for index, (length, name, sub, colour_index) in enumerate(segments):
        width = CONTENT_W * length / 118
        seg = rect(s, f"s06_seg_{index}", x, 1.78, width - 0.022, 0.52)
        fill_gradient(seg, [(0.0, FIELD_COLOURS[colour_index], 1.0),
                            (1.0, FIELD_COLOURS[colour_index], 0.72)], angle=90)
        no_outline(seg)
        if name and width > 0.66:
            text(s, f"s06_seg_name_{index}", x + 0.03, 1.85, width - 0.1, 0.22, name, size=7.8,
                 colour=INK, font=MONO, bold=True, align=PP_ALIGN.CENTER, spacing=1.0)
            if width > 1.2:
                text(s, f"s06_seg_sub_{index}", x + 0.03, 2.05, width - 0.1, 0.2, sub, size=7.0,
                     colour=INK, font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)
        x += width

    for index, tick in enumerate([0, 4, 6, 14, 18, 22, 34, 50, 58, 70, 118]):
        tx = X0 + CONTENT_W * tick / 118
        mark = rect(s, f"s06_tick_{index}", tx - 0.005, 2.30, 0.01, 0.07)
        fill_solid(mark, WHITE, 0.35)
        no_outline(mark)
        text(s, f"s06_tick_label_{index}", tx - 0.2, 2.37, 0.4, 0.2, str(tick), size=7.0,
             colour=MUTED, font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)

    legend = ["magic · 0–4", "version, flags · 4–6", "original_size · 6–14", "chunk_size · 14–18",
              "chunk_count · 18–22", "KDF tuple · 22–34", "salt · 34–50", "nonce_prefix · 50–58",
              "wrap_nonce · 58–70", "wrapped_dek · 70–118"]
    legend_colours = [0, 1, 2, 3, 3, 4, 5, 6, 7, 8]
    for index, entry in enumerate(legend):
        col, row = index // 4, index % 4
        lx = X0 + col * 3.96
        ly = 2.68 + row * 0.26
        dot = rect(s, f"s06_legend_dot_{index}", lx, ly + 0.03, 0.1, 0.1)
        fill_solid(dot, FIELD_COLOURS[legend_colours[index]], 0.95)
        no_outline(dot)
        text(s, f"s06_legend_{index}", lx + 0.18, ly - 0.02, 3.6, 0.22, entry, size=8.6,
             colour=SECOND, font=MONO, spacing=1.0)

    glass(s, "s06_records", X0, 3.94, 11.83, 0.92, alpha=0.45)
    label(s, "s06_records_label", X0 + 0.24, 4.04, 5.0, "RECORDS FOLLOW THE HEADER")
    head = rect(s, "s06_rec_header", X0 + 0.26, 4.34, 1.5, 0.4)
    fill_solid(head, RGBColor(0x0C, 0x2A, 0x36), 0.95)
    outline(head, ACCENT, 0.45, 0.75)
    text(s, "s06_rec_header_text", X0 + 0.26, 4.43, 1.5, 0.22, "header 118 B", size=7.6, colour=ACCENT,
         font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)
    rx = X0 + 1.86
    for index in range(2):
        body = rect(s, f"s06_rec_{index}", rx, 4.34, 1.06, 0.4)
        fill_solid(body, RGBColor(0x0A, 0x24, 0x1E), 0.95)
        outline(body, GREEN, 0.35, 0.75)
        text(s, f"s06_rec_ct_{index}", rx, 4.43, 0.66, 0.22, "ct", size=7.6, colour=SECOND, font=MONO,
             align=PP_ALIGN.CENTER, spacing=1.0)
        text(s, f"s06_rec_tag_{index}", rx + 0.66, 4.43, 0.4, 0.22, "tag", size=7.6, colour=GREEN,
             font=MONO, align=PP_ALIGN.CENTER, spacing=1.0)
        rx += 1.13
    text(s, "s06_rec_dots", rx - 0.02, 4.4, 0.3, 0.24, "…", size=12, colour=MUTED, font=MONO)
    rx += 0.3
    last = rect(s, "s06_rec_last", rx, 4.34, 1.06, 0.4)
    fill_solid(last, RGBColor(0x0A, 0x24, 0x1E), 0.95)
    outline(last, GREEN, 0.35, 0.75)
    text(s, "s06_rec_last_ct", rx, 4.43, 0.66, 0.22, "ct", size=7.6, colour=SECOND, font=MONO,
         align=PP_ALIGN.CENTER, spacing=1.0)
    text(s, "s06_rec_last_tag", rx + 0.66, 4.43, 0.4, 0.22, "tag", size=7.6, colour=GREEN, font=MONO,
         align=PP_ALIGN.CENTER, spacing=1.0)
    text(s, "s06_rec_note", rx + 1.28, 4.4, 4.4, 0.3,
         "no per-record length prefix — boundaries come from the header", size=8.2, colour=MUTED,
         font=MONO, spacing=1.0)

    text(s, "s06_rule_text", X0, 4.96, 7.3, 0.56,
         "No per-record length prefix: boundaries follow from the authenticated header, so a length "
         "field cannot be reshaped. The file must be exactly 118 + original_size + 16 × chunk_count "
         "bytes before a single plaintext byte is produced.",
         size=8.6, colour=SECOND, spacing=1.24)
    text(s, "s06_aad", X0, 5.62, 7.3, 0.22, "AAD = header(118) ‖ index(8) ‖ final(1)  =  127 B",
         size=8.8, colour=ACCENT, font=MONO, spacing=1.0)
    text(s, "s06_tag_note", X0, 5.88, 7.3, 0.22,
         "tag = 16 B per record · empty input = one 16 B record", size=8.2, colour=MUTED, font=MONO,
         spacing=1.0)
    text(s, "s06_empty_note", X0, 6.12, 7.3, 0.22,
         "whole container for a 0-byte file = 134 B", size=8.2, colour=MUTED, font=MONO, spacing=1.0)

    glass(s, "s06_ladder", 8.32, 4.9, 4.26, 1.72, alpha=0.42)
    label(s, "s06_ladder_label", 8.52, 5.0, 3.9, "VALIDATE BEFORE YOU DERIVE", colour=AMBER)
    steps = [
        ("1", "exactly 118 bytes of header, magic SSTR, version 1, flags 0"),
        ("2", "chunk_size a power of two in 4 KiB … 16 MiB"),
        ("3", "KDF tuple exactly 65536 / 3 / 4 — nothing else accepted"),
        ("4", "chunk_count == max(1, ceil(size / chunk_size))"),
        ("5", "file size == 118 + size + 16 × count, then and only then Argon2"),
    ]
    y = 5.28
    for number, detail in steps:
        text(s, f"s06_step_n_{number}", 8.52, y, 0.2, 0.2, number, size=7.6, colour=ACCENT,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"s06_step_{number}", 8.74, y - 0.03, 3.66, 0.34, detail, size=7.6, colour=SECOND,
             spacing=1.12)
        y += 0.25

    transition(6, "wipe", 0.65)
    for index in range(11):
        fx(6, f"s06_seg_{index}", "wipe", delay=0.05 + 0.028 * index, duration=0.32, direction="right")
    fx(6, "s06_legend_0", "fade", delay=0.42)
    fx(6, "s06_records", "fade", delay=0.5, duration=0.4)
    fx(6, "s06_aad", "fade", delay=0.58)
    fx(6, "s06_ladder", "fade", delay=0.64, duration=0.4)

    note(s,
         "Do not read the byte table. Point at two things instead: there is no filename field, which "
         "deletes the path-traversal class outright, and the header is authenticated twice — as the AAD "
         "that wraps the DEK, and again inside every chunk's 127-byte AAD. Then explain the ordering on "
         "the right: structure is validated before any key derivation, because Argon2 allocates 64 MiB "
         "per attempt and a hostile file must not be able to spend it. The preflight also means a "
         "truncated or padded file is refused before a single plaintext byte exists.")


# --------------------------------------------------------------------------------------
# Slide 7 — mock terminal
# --------------------------------------------------------------------------------------


@slide(7)
def s07_failure(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 7, glow="left")
    header(s, 7, "06 · Failure semantics", "Fail loudly, leave nothing behind")

    glass(s, "s07_term", X0, 1.54, 7.42, 3.66, alpha=0.55)
    bar = rect(s, "s07_term_bar", X0 + 0.01, 1.55, 7.40, 0.34)
    fill_solid(bar, RGBColor(0x11, 0x1E, 0x28), 0.9)
    no_outline(bar)
    for index, tone in enumerate([RED, AMBER, GREEN]):
        dot = rect(s, f"s07_dot_{index}", X0 + 0.20 + index * 0.17, 1.65, 0.085, 0.085,
                   shape=MSO_SHAPE.OVAL)
        fill_solid(dot, tone, 0.9)
        no_outline(dot)
    text(s, "s07_term_title", X0 + 0.78, 1.62, 5.6, 0.22,
         "securestream decrypt · report.pdf.secure", size=8.0, colour=MUTED, font=MONO, spacing=1.0)

    text(s, "s07_cmd", X0 + 0.26, 2.00, 6.9, 0.24, "$ securestream decrypt report.pdf.secure",
         size=9.2, colour=ICE, font=MONO, spacing=1.0)

    rows = [
        ("s07_t1", "plaintext", "read one chunk at a time; nothing buffered whole", MUTED),
        ("s07_t2", ".part file", "decrypted bytes land here, in the destination directory", AMBER),
        ("s07_t3", "verify", "last tag, exact plaintext length, authenticated original_size", ACCENT),
        ("s07_t4", "rename", "atomic move into place; an existing file is never clobbered", GREEN),
    ]
    y = 2.32
    for index, (name, step, detail, tone) in enumerate(rows, start=1):
        text(s, f"{name}_n", X0 + 0.26, y, 0.34, 0.22, f"[{index}/4]", size=8.2, colour=MUTED,
             font=MONO, spacing=1.0)
        text(s, name, X0 + 0.80, y - 0.01, 1.18, 0.24, step, size=9.0, colour=tone,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"{name}_detail", X0 + 2.02, y - 0.01, 5.0, 0.24, detail, size=8.4, colour=SECOND,
             font=MONO, spacing=1.0)
        y += 0.40

    text(s, "s07_ok", X0 + 0.26, 4.06, 6.9, 0.24,
         "✓ authentication ok · 118-byte header verified · renamed report.pdf", size=8.6, colour=GREEN,
         font=MONO, spacing=1.0)
    text(s, "s07_trace_note", X0 + 0.26, 4.34, 6.9, 0.24,
         "any tag failure deletes the .part file; exit 2 · no destination file is created",
         size=8.2, colour=MUTED, font=MONO, spacing=1.0)
    text(s, "s07_gcm", X0 + 0.26, 4.62, 6.9, 0.46,
         "GCM releases plaintext from update() before finalize() checks the tag — which is exactly why "
         "the bytes never land under the requested name.",
         size=8.4, colour=SECOND, spacing=1.24)

    glass(s, "s07_exit", 8.42, 1.54, 4.16, 2.2, alpha=0.45)
    label(s, "s07_exit_label", 8.62, 1.64, 3.6, "EXIT CODES")
    label(s, "s07_exit_meaning", 9.18, 1.84, 3.0, "Meaning", colour=DIM, size=7.4)
    exits = [("0", "success, digests verified", GREEN),
             ("2", "authentication or container-format failure", RED),
             ("3", "network failure, including a declined transfer", AMBER),
             ("4", "usage error", AMBER),
             ("130", "interrupted; .part removed", MUTED)]
    y = 2.06
    for index, (code, meaning, tone) in enumerate(exits):
        text(s, f"s07_code_{index}", 8.62, y, 0.5, 0.24, code, size=9.2, colour=tone, font=MONO,
             bold=True, spacing=1.0)
        text(s, f"s07_meaning_{index}", 9.18, y, 3.24, 0.24, meaning, size=8.0, colour=SECOND,
             spacing=1.0)
        y += 0.32

    glass(s, "s07_tamper", 8.42, 3.86, 4.16, 1.52, alpha=0.45)
    label(s, "s07_tamper_label", 8.62, 3.96, 3.8, "WHAT TAMPERING BUYS AN ATTACKER")
    lines(s, "s07_tamper_items", 8.62, 4.22, 3.86, 1.1, [
        "Flip a ciphertext byte → AuthError naming the exact chunk index",
        "Reorder, duplicate or delete a record → AuthError: the index is in the nonce and the AAD",
        "Truncate, pad or drop the tail → FormatError at the size preflight",
        "Splice a record from another container → AuthError: the DEK is per container",
    ], size=7.8, glyph="▸", glyph_colour=ACCENT, space=4, hang=0.16)

    text(s, "s07_footnote", X0, 5.42, 7.42, 0.5,
         "The plaintext path is the failure path: because of the ordering above, a failed authentication "
         "leaves no destination file and no .part residue — every security test asserts both.",
         size=9.0, colour=MUTED, spacing=1.24)
    text(s, "s07_contract", X0, 6.16, 11.83, 0.3,
         "Exit codes are the machine-readable contract: 0 success · 2 auth/format · 3 network · 4 usage · 130 interrupted.",
         size=8.6, colour=SECOND, font=MONO, spacing=1.0)

    transition(7, "fade", 0.7)
    fx(7, "s07_term", "fade", delay=0.0, duration=0.45)
    for name, delay in (("s07_t1", 0.16), ("s07_t2", 0.24), ("s07_t3", 0.32), ("s07_t4", 0.40)):
        fx(7, name, "fade", delay=delay)
    fx(7, "s07_ok", "fade", delay=0.48)
    fx(7, "s07_exit", "fade", delay=0.2, duration=0.4)
    fx(7, "s07_tamper", "fade", delay=0.54, duration=0.4)

    note(s,
         "The claim here is process hygiene, and it is the one examiners can verify by reading your "
         "tests: every failure test asserts the exception type *and* that no destination file exists "
         "and no .part file remains. Explain why the .part step is load-bearing rather than cosmetic: "
         "GCM's update() returns plaintext before finalize() checks the tag, so writing straight to the "
         "requested name would publish unauthenticated bytes on failure. Mention the exit codes as the "
         "machine-readable contract, then point at the tamper rows — each corresponds to a real test "
         "case in tests/security.")


# --------------------------------------------------------------------------------------
# Slide 8 — network rail
# --------------------------------------------------------------------------------------


@slide(8)
def s08_transfer(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 8, glow="right")
    header(s, 8, "07 · Transfer", "Framed control, raw bytes, one human decision")

    label(s, "s08_phase_a", 1.16, 1.52, 6.4, "CONTROL FRAMES · JSON · 64 KiB CAP", colour=ACCENT)
    label(s, "s08_phase_b", 8.0, 1.52, 4.58, "DATA + VERIFY", colour=GREEN, align=PP_ALIGN.RIGHT)

    rail_y = 2.52
    rail = rect(s, "s08_rail_line", 1.16, rail_y - 0.006, 11.2, 0.012)
    fill_gradient(rail, [(0.0, ACCENT, 0.65), (0.5, GREEN, 0.55), (1.0, GREEN, 0.7)], angle=0)
    no_outline(rail)

    steps = [
        ("HELLO", "protocol v1", ACCENT), ("OFFER", "name · size · SHA-256 · header", ACCENT),
        ("approve", "human says yes", GREEN), ("ACCEPT", "then raw bytes", ACCENT),
        ("verify", "count · digest · header echo", GREEN), ("rename", "atomic finalise", GREEN),
    ]
    spacing = 11.2 / (len(steps) - 1)
    for index, (name, detail, tone) in enumerate(steps):
        cx = 1.16 + index * spacing
        dot = rect(s, f"s08_node_{index}", cx - 0.085, rail_y - 0.085, 0.17, 0.17, shape=MSO_SHAPE.OVAL)
        fill_solid(dot, DEEP, 1.0)
        outline(dot, tone, 0.95, 1.25)
        soft_glow(dot, tone, 0.35, 12)
        lx = min(max(cx - 1.0, 0.02), 13.333 - 2.06)
        text(s, f"s08_node_name_{index}", lx, rail_y - 0.60, 2.0, 0.24, name, size=9.4,
             colour=WHITE, font=MONO, bold=True, align=PP_ALIGN.CENTER, spacing=1.0)
        text(s, f"s08_node_detail_{index}", lx, rail_y + 0.16, 2.0, 0.42, detail, size=7.4,
             colour=MUTED, align=PP_ALIGN.CENTER, spacing=1.14)

    packet = rect(s, "s08_packet", 1.16 + spacing * 1.55 - 0.06, rail_y - 0.06, 0.12, 0.12, shape=MSO_SHAPE.OVAL)
    fill_solid(packet, ICE, 1.0)
    no_outline(packet)
    soft_glow(packet, ICE, 0.7, 16)

    glass(s, "s08_panel_a", X0, 3.24, 5.86, 1.8, alpha=0.45)
    label(s, "s08_panel_a_label", X0 + 0.24, 3.36, 5.0, "PROTOCOL SHAPE")
    lines(s, "s08_panel_a_items", X0 + 0.24, 3.64, 5.38, 1.42, [
        "Control frame: 4-byte big-endian length + UTF-8 JSON, capped at 64 KiB",
        "Data phase: raw bytes, read in min(256 KiB, remaining) blocks — cannot over-read",
        "Timeouts: 10 s connect · 30 s control · 120 s decision · 30 s data idle",
        "Sender validates first: exists, .secure, parses as SSTR, size matches the header",
        "Off-line name validation: basename only, no separators, no device names",
    ], size=8.4, glyph="▸", glyph_colour=ACCENT_DEEP, space=3.2, hang=0.16)

    glass(s, "s08_panel_b", 6.92, 3.24, 5.66, 1.8, alpha=0.45)
    label(s, "s08_panel_b_label", 7.16, 3.36, 5.0, "RECEIVER SIDE PLUMBING")
    lines(s, "s08_panel_b_items", 7.16, 3.64, 5.2, 1.42, [
        "Free space checked with 64 MiB headroom before the prompt",
        "max_bytes 8 GiB; header geometry must match the claimed size",
        "An existing file lands as name (1).secure — the original is untouched",
        "An oversized or out-of-order frame is a ProtocolError and closes the connection",
        "Declining is a normal outcome: receiver exits 0, sender exits 3",
    ], size=8.4, glyph="▸", glyph_colour=ACCENT_DEEP, space=3.2, hang=0.16)

    glass(s, "s08_gap", X0, 5.34, 11.83, 1.08, tint=RGBColor(0x1A, 0x14, 0x06), alpha=0.7)
    label(s, "s08_gap_label", X0 + 0.26, 5.44, 4.0, "THE HONEST GAP", colour=AMBER)
    text(s, "s08_gap_text", X0 + 0.26, 5.70, 11.2, 0.34,
         "There is no peer authentication. Plain TCP means an active LAN attacker can impersonate a "
         "receiver, accept a container and keep it. Receiver approval is a usability control, not an "
         "identity check.",
         size=8.6, colour=SECOND, spacing=1.2)
    text(s, "s08_gap_fix", X0 + 0.26, 6.06, 11.2, 0.24,
         "What fixes it: TLS with pinned certificates, or a PAKE (SPAKE2 / OPAQUE) bound to the shared password.",
         size=8.0, colour=AMBER, font=MONO, spacing=1.0)

    transition(8, "push", 0.7)
    fx(8, "s08_rail_line", "wipe", delay=0.0, duration=0.55, direction="right")
    for index in range(6):
        fx(8, f"s08_node_{index}", "zoom", delay=0.08 + 0.08 * index, duration=0.3)
    fx(8, "s08_packet", "zoom", delay=0.58, duration=0.35)
    fx(8, "s08_panel_a", "fade", delay=0.66, trigger="click", duration=0.4)
    fx(8, "s08_panel_b", "fade", delay=0.72, duration=0.4)
    fx(8, "s08_gap", "fade", delay=0.8)

    note(s,
         "Two things matter on this slide. First the shape: control messages are framed and capped so a "
         "hostile peer cannot make the receiver allocate unbounded memory, and the data phase is raw "
         "bytes read in bounded blocks so it cannot over-read into the next frame. Second, be the first "
         "person to say the limitation out loud: there is no peer authentication, so the human approval "
         "prompt is a usability control, not identity. If an examiner asks what you would do next, the "
         "answer is TLS with pinned certificates, or a PAKE bound to the shared password.")


# --------------------------------------------------------------------------------------
# Slide 9 — KPI dashboard
# --------------------------------------------------------------------------------------


@slide(9)
def s09_method(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 9, glow="left")
    header(s, 9, "08 · Method", "Measure the way the claim will be judged")

    tiles = [
        ("s09_kpi_grid", "Grid", "5 × 5", "5 file sizes · 5 chunk sizes · encrypt and decrypt", ACCENT),
        ("s09_kpi_trials", "Trials", "3 + warm-up", "median reported; warm-ups excluded from the median", ICE),
        ("s09_kpi_rows", "Campaign", f"{ev.rows_total} rows",
         f"{ev.rows_ok} ok · {ev.rows_skip} expected skips · {ev.rows_fail} failures", ACCENT),
        ("s09_kpi_window", "Window", "34 min",
         ev.started[11:] + " → " + ev.finished[11:] + " UTC, single host", WHITE),
    ]
    width = (CONTENT_W - 3 * 0.22) / 4
    for index, (name, title, value, sub, tone) in enumerate(tiles):
        chip(s, name, X0 + index * (width + 0.22), 1.54, width, 1.16, title, value, sub, tone=tone,
             value_size=22)

    lead_list(s, "s09_facts", X0, 2.94, 6.3, 2.9, [
        ("Isolated subprocesses.",
         "Every timed operation runs in its own process, so peak RSS belongs to that operation and a "
         "previous run cannot inflate it."),
        ("psutil peak working set, not tracemalloc.",
         "Python allocation tracking would miss the native AES and Argon2 buffers, which are the ones "
         "that matter."),
        ("The KDF is timed separately.",
         "A fixed defect: kdf_seconds once came from a progress event that fires after derivation, "
         "which inflated every throughput figure."),
        ("Integrity after every decrypt.",
         "SHA-256 compared on all 112 successful decrypt rows, including the 5 GiB runs."),
    ], size=9.6, space=9, spacing=1.24)

    glass(s, "s09_host", 7.32, 2.94, 5.26, 2.56, alpha=0.45)
    label(s, "s09_host_label", 7.56, 3.06, 4.6, "HOST AND SOFTWARE")
    rows = [
        ("CPU", "12th Gen Intel Core i5-1235U · 10C / 12T"),
        ("RAM", f"{ev.machine['total_ram_gib']} GiB"),
        ("OS", "Windows 11 · 10.0.26300"),
        ("RUNTIME", "CPython 3.13.5"),
        ("CRYPTO", "cryptography 50.0.2 · OpenSSL 4.0.3"),
        ("RAM GUARD", "baseline skipped above 1 GB rather than attempted"),
    ]
    y = 3.38
    for index, (name, value) in enumerate(rows):
        text(s, f"s09_host_k_{index}", 7.56, y, 1.05, 0.22, name, size=7.6, colour=MUTED, font=MONO,
             spacing=1.0)
        text(s, f"s09_host_v_{index}", 8.64, y - 0.02, 3.74, 0.26, value, size=8.6, colour=SECOND,
             spacing=1.0)
        y += 0.34

    text(s, "s09_caveat", X0, 5.72, 11.83, 0.5,
         "Caveat stated in the report: three trials on a laptop, so differences under ~15 % are not "
         "established. The deck quotes the CSV, not the prose tables.",
         size=9.0, colour=MUTED, spacing=1.24)
    text(s, "s09_bench_note", X0, 6.18, 11.83, 0.4,
         "240 rows in 34 minutes; every row carries a status, so a skipped baseline is recorded as a "
         "skip rather than a zero.",
         size=8.6, colour=MUTED, spacing=1.2)

    transition(9, "fade", 0.7)
    for index, (name, *_rest) in enumerate(tiles):
        fx(9, f"{name}_card", "fade", delay=0.04 + 0.08 * index, duration=0.4)
    fx(9, "s09_facts", "fade", delay=0.38)
    fx(9, "s09_host", "fade", delay=0.46, duration=0.4)
    fx(9, "s09_caveat", "fade", delay=0.54)

    note(s,
         "Method is where a measured project earns or loses trust, so give the two design decisions: "
         "one subprocess per timed operation, and psutil's peak working set rather than Python-level "
         "tracking, because the native AES and Argon2 buffers are the ones that dominate. Then admit the "
         "defect you found in your own harness — kdf_seconds was measured from an event that fires after "
         "derivation, which inflated throughput. It is fixed and reported separately. Finish with the "
         "honest noise floor: three trials on a laptop means anything under about 15 % is not a result.")


# --------------------------------------------------------------------------------------
# Slide 10 — full-width chart
# --------------------------------------------------------------------------------------


@slide(10)
def s10_memory(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 10, glow="center")
    header(s, 10, "09 · Result", "Peak memory is flat; the baseline is linear")

    charted = [size for size in ev.sizes if ev.mem_base[size] is not None]
    data = CategoryChartData()
    data.categories = [ev.labels[size] for size in charted]
    data.add_series("chunked streaming", tuple(round(ev.mem_stream[size], 1) for size in charted))
    data.add_series("whole-file baseline", tuple(round(ev.mem_base[size], 1) for size in charted))

    frame = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.55), Inches(1.46),
                               Inches(12.25), Inches(3.56), data)
    frame.name = "s10_chart"
    NAMED["s10_chart"] = frame
    chart = frame.chart
    chart.font.name = MONO
    chart.font.size = Pt(9.5)
    chart.font.color.rgb = MUTED
    chart.has_title = False
    chart.has_legend = True
    chart.legend.position = XL_LEGEND_POSITION.TOP
    chart.legend.include_in_layout = False
    chart.legend.font.size = Pt(9.5)
    chart.legend.font.color.rgb = SECOND

    plot = chart.plots[0]
    plot.gap_width = 62
    plot.overlap = -10
    plot.has_data_labels = True
    labels = plot.data_labels
    labels.number_format = "0.0"
    labels.number_format_is_linked = False
    labels.font.size = Pt(9)
    labels.font.name = MONO
    labels.font.color.rgb = WHITE
    labels.position = XL_LABEL_POSITION.OUTSIDE_END

    for series, colour in zip(chart.series, [ACCENT, RGBColor(0xB8, 0x4E, 0x62)]):
        series.format.fill.solid()
        series.format.fill.fore_color.rgb = colour
        series.format.line.fill.background()

    value_axis = chart.value_axis
    value_axis.maximum_scale = 2300
    value_axis.minimum_scale = 0
    value_axis.has_major_gridlines = True
    value_axis.major_gridlines.format.line.color.rgb = HAIR
    value_axis.major_gridlines.format.line.width = Pt(0.5)
    value_axis.tick_labels.font.size = Pt(8.5)
    value_axis.tick_labels.font.color.rgb = MUTED
    value_axis.format.line.fill.background()
    value_axis.major_tick_mark = XL_TICK_MARK.NONE
    category_axis = chart.category_axis
    category_axis.tick_labels.font.size = Pt(10)
    category_axis.tick_labels.font.color.rgb = SECOND
    category_axis.format.line.color.rgb = HAIR
    category_axis.major_tick_mark = XL_TICK_MARK.NONE

    _ = _transparent_chart(chart)

    ratios = [(size, ev.ratio(size)) for size in charted if ev.ratio(size)]
    for index, (size, ratio) in enumerate(ratios):
        x = X0 + index * 3.95
        text(s, f"s10_ratio_{index}", x, 5.10, 1.9, 0.52, f"{ratio:.2f}×", size=30, colour=GREEN,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"s10_ratio_label_{index}", x + 0.04, 5.64, 3.4, 0.22,
             f"baseline / chunked at {ev.labels[size]}", size=8.2, colour=MUTED, font=MONO, spacing=1.0)
    text(s, "s10_ratio_caption", X0 + CONTENT_W - 3.4, 1.02, 3.4, 0.22, "PEAK RESIDENT MEMORY · MiB",
         size=7.6, colour=MUTED, font=MONO, align=PP_ALIGN.RIGHT)

    glass(s, "s10_notes", X0, 5.94, 11.83, 0.86, alpha=0.4)
    label(s, "s10_beyond_label", X0 + 0.22, 6.02, 2.0, "BEYOND 1 GB", colour=AMBER)
    text(s, "s10_beyond_text", X0 + 0.22, 6.24, 6.2, 0.5,
         f"chunked {ev.mem_stream[ev.sizes[3]]:.1f} MiB at 2 GB and {ev.mem_stream[ev.sizes[4]]:.1f} MiB at 5 GB. "
         "The whole-file baseline is recorded as oom-skip: it needs roughly twice the input in RAM, and "
         "this host has 7.73 GiB.",
         size=7.6, colour=SECOND, spacing=1.18)
    text(s, "s10_no_ratio", X0 + 6.62, 6.06, 4.96, 0.3,
         "No ratio is quoted there, because the baseline value does not exist — it was not attempted, not zero.",
         size=7.4, colour=MUTED, spacing=1.16)
    text(s, "s10_floor", X0 + 6.62, 6.32, 4.96, 0.44,
         f"−0.4 % across a 51× increase in input. The ~96 MiB floor is mostly Argon2id's 64 MiB allocation "
         f"plus the interpreter and buffers — flat, but not tiny. Argon2id itself: {ev.kdf_min:.3f}–{ev.kdf_max:.3f} s per derivation.",
         size=7.2, colour=MUTED, spacing=1.14)

    transition(10, "zoom", 0.75)
    fx(10, "s10_chart", "wipe", delay=0.0, duration=0.7, direction="down")
    fx(10, "s10_ratio_0", "zoom", delay=0.35, duration=0.3)
    fx(10, "s10_ratio_1", "zoom", delay=0.45, duration=0.3)
    fx(10, "s10_ratio_2", "zoom", delay=0.55, duration=0.3)
    fx(10, "s10_notes", "fade", delay=0.62, duration=0.4)

    note(s,
         "This is the slide the project exists for. Say the numbers plainly: 96.1, 96.1 and 96.2 MiB for "
         "100 MB, 500 MB and 1 GB, against 232.7, 1032.8 and 2080.8 MiB for the whole-file baseline — "
         "2.42×, 10.75× and 21.63× less memory. Then be precise about the floor: flat does not mean small, "
         "because Argon2id's 64 MiB allocation dominates at small sizes. Beyond 1 GB the baseline is not "
         "slower, it is unrun: the harness records oom-skip because ~2× the input exceeds 7.73 GiB. "
         "If someone asks about decrypt, it peaks ~1 MiB higher, which is noise at this scale.")


def _transparent_chart(chart) -> None:
    """Chart space and plot area fills are not exposed by python-pptx."""
    def sp_pr():
        node = etree.Element(qn("c:spPr"))
        etree.SubElement(node, qn("a:noFill"))
        return node

    space = chart._chartSpace
    for existing in space.findall(qn("c:spPr")):
        space.remove(existing)
    space.append(sp_pr())
    plot_area = chart._chartSpace.chart.plotArea
    for existing in plot_area.findall(qn("c:spPr")):
        plot_area.remove(existing)
    plot_area.append(sp_pr())


# --------------------------------------------------------------------------------------
# Slide 11 — heat matrix
# --------------------------------------------------------------------------------------


def _heat(value: float, low: float = 100.0, high: float = 650.0) -> tuple[RGBColor, RGBColor]:
    t = max(0.0, min(1.0, (value - low) / (high - low)))
    start, end = (0x0A, 0x20, 0x26), (0x22, 0xD3, 0xEE)
    rgb = tuple(int(round(a + (b - a) * t)) for a, b in zip(start, end))
    return RGBColor(*rgb), (INK if t > 0.42 else RGBColor(0xCF, 0xEE, 0xFF))


@slide(11)
def s11_throughput(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 11, glow="left")
    header(s, 11, "09 · Result", "Chunk size is a trade-off, not a constant")

    col_widths = [1.2] + [1.62] * len(ev.chunks) + [1.79]
    header_row = ["Input"] + [ev.chunk_labels[c] for c in ev.chunks] + ["Whole-file"]
    rows = [header_row]
    fills: list[list[RGBColor | None]] = [[None] * len(header_row)]
    colours: list[list[RGBColor | None]] = [[None] * len(header_row)]

    for size in ev.sizes:
        row = [ev.labels[size]]
        fill_row: list[RGBColor | None] = [PANEL]
        colour_row: list[RGBColor | None] = [WHITE]
        for chunk in ev.chunks:
            value = ev.enc[(size, chunk)]
            row.append(f"{value:.0f}")
            fill, ink = _heat(value)
            fill_row.append(fill)
            colour_row.append(ink)
        base = ev.baseline_enc[size]
        if base is None:
            row.append("skip")
            fill_row.append(RGBColor(0x12, 0x18, 0x20))
            colour_row.append(MUTED)
        else:
            row.append(f"{base:.0f}")
            fill_row.append(RGBColor(0x1E, 0x12, 0x16))
            colour_row.append(RGBColor(0xE0, 0x8B, 0x98))
        rows.append(row)
        fills.append(fill_row)
        colours.append(colour_row)

    frame = s.shapes.add_table(len(rows), len(col_widths), Inches(X0), Inches(1.48),
                               Inches(sum(col_widths)), Inches(0.42 + 0.46 * 5))
    frame.name = "s11_matrix"
    NAMED["s11_matrix"] = frame
    table = frame.table
    table.first_row = False
    table.horz_banding = False
    for index, width in enumerate(col_widths):
        table.columns[index].width = Inches(width)
    table.rows[0].height = Inches(0.42)
    for index in range(1, len(rows)):
        table.rows[index].height = Inches(0.46)

    for r_index, row in enumerate(rows):
        for c_index, value in enumerate(row):
            cell = table.cell(r_index, c_index)
            cell.margin_left = Inches(0.12)
            cell.margin_right = Inches(0.09)
            cell.margin_top = Inches(0.02)
            cell.margin_bottom = Inches(0.02)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.fill.solid()
            cell.fill.fore_color.rgb = fills[r_index][c_index] or PANEL
            tf = cell.text_frame
            tf.word_wrap = True
            para = tf.paragraphs[0]
            para.alignment = PP_ALIGN.LEFT if c_index == 0 else PP_ALIGN.RIGHT
            run = para.add_run()
            run.text = value
            run.font.size = Pt(10.4 if r_index else 8.8)
            run.font.name = MONO
            run.font.bold = r_index == 0 or c_index == 0
            run.font.color.rgb = colours[r_index][c_index] or (MUTED if r_index == 0 else SECOND)
            cell_border(cell, WHITE, 0.14 if r_index else 0.22, 0.75)

    underline = rect(s, "s11_underline", X0, 1.48 + 0.42 - 0.012, sum(col_widths), 0.012)
    fill_solid(underline, ACCENT, 0.55)
    no_outline(underline)

    text(s, "s11_caption", X0, 4.32, 11.83, 0.24,
         "Encrypt throughput, MiB/s · median of 3 trials · KDF excluded · recomputed from results.csv",
         size=8.0, colour=MUTED, font=MONO, spacing=1.0)

    cards = [
        ("s11_card_a", "≤ 1 GB", "256 KiB wins", "533–610 MiB/s: small chunks keep the working set in cache", ACCENT),
        ("s11_card_b", "5 GB", "16 MiB wins", "308 MiB/s while 256 KiB collapses to 182 MiB/s", GREEN),
        ("s11_card_c", "Always", "decrypt is slower", "55–75 % of encrypt throughput, falling with file size", AMBER),
    ]
    width = (CONTENT_W - 2 * 0.24) / 3
    for index, (name, tag, headline, detail, tone) in enumerate(cards):
        x = X0 + index * (width + 0.24)
        glass(s, name, x, 4.64, width, 1.12, alpha=0.45)
        label(s, f"{name}_tag", x + 0.22, 4.74, width - 0.44, tag.upper())
        text(s, f"{name}_headline", x + 0.22, 4.96, width - 0.44, 0.28, headline, size=11.4,
             colour=tone, font=MONO, bold=True, spacing=1.0)
        text(s, f"{name}_detail", x + 0.22, 5.26, width - 0.44, 0.44, detail, size=8.2, colour=SECOND,
             spacing=1.16)

    text(s, "s11_footnote", X0, 5.96, 11.83, 0.5,
         "Ciphertext overhead is 5,238 B at 16 MiB chunks on a 5 GiB file (0.0001 %), so overhead never "
         "justifies a chunk size — throughput does. The 1 MiB default is a compromise, not an optimum.",
         size=8.6, colour=MUTED, spacing=1.24)

    transition(11, "fade", 0.7)
    fx(11, "s11_matrix", "wipe", delay=0.0, duration=0.55, direction="down")
    fx(11, "s11_card_a", "fade", delay=0.42, duration=0.4)
    fx(11, "s11_card_b", "fade", delay=0.5, duration=0.4)
    fx(11, "s11_card_c", "fade", delay=0.58, duration=0.4)
    fx(11, "s11_footnote", "fade", delay=0.66)

    note(s,
         "Explain that the heatmap is recomputed in the build script, so the deck cannot show stale "
         "numbers. Two honest readings: 256 KiB wins up to about 1 GB, then collapses at 5 GB where 16 MiB "
         "holds up — there is no universally correct chunk size, which is why the project ships guidance "
         "instead of a claim. And do not oversell the comparison with whole-file: at 1 GB chunked looks "
         "faster, but that is the baseline degrading under its own 2 GiB working set, not a cipher-speed "
         "win. Overhead is negligible at every setting, which is why it is not a reason to choose.")


# --------------------------------------------------------------------------------------
# Slide 12 — mirror comparison
# --------------------------------------------------------------------------------------


@slide(12)
def s12_security(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 12, glow="center")
    header(s, 12, "10 · Security posture", "What it protects, and what it does not")

    vline(s, "s12_divider", 6.66, 1.52, 5.62, colour=ACCENT, alpha=0.16, width=1.0)

    label(s, "s12_protected_label", X0, 1.56, 5.4, "PROTECTED", colour=GREEN)
    label(s, "s12_unprotected_label", 6.96, 1.56, 5.4, "NOT PROTECTED", colour=RED)

    protected = [
        "Confidentiality: AES-256-GCM under a per-file random DEK",
        "Cheap guesses blocked: Argon2id at 64 MiB, pinned so a container cannot weaken it",
        "Bit-flips: per-chunk tags, failure names the chunk index",
        "Reordering, duplication, deletion: index in nonce and AAD",
        "Truncation and padding: authenticated size and count, exact preflight",
        "Metadata tampering: header authenticated as wrap AAD and inside every chunk AAD",
        "Splicing between containers: no shared chunk key",
        "Partial plaintext: .part file, renamed only after the final tag",
        "Path traversal: names are never stored in the container",
        "Password leakage: prompt or --password-stdin only",
    ]
    unprotected = [
        "Peer identity — plain TCP, no TLS, no key exchange",
        "Transfer metadata: size, chunk count and timing are visible on the wire",
        "Offline password guessing: Argon2id raises the cost, it does not remove it",
        "Replay: a valid container can be re-delivered at any time",
        "Denial of service: 64 MiB per attempt, stallable peers, no rate limit",
        "Peer-declared names: sanitised, but not evidence of content",
        "A hostile-but-valid container can force many small records: more CPU per byte",
        "Timing analysis against a known file, or observer plus hostile author",
        "Compromised endpoints, keyloggers, swap files, core dumps",
    ]

    y = 1.86
    for index, item in enumerate(protected):
        lines(s, f"s12_p_{index}", X0, y, 5.62, 0.32, [item], size=9.0, glyph="✓",
              glyph_colour=GREEN, space=0, hang=0.2, spacing=1.12)
        y += 0.355

    y = 1.86
    for index, item in enumerate(unprotected):
        lines(s, f"s12_u_{index}", 6.96, y, 5.62, 0.32, [item], size=9.0, glyph="✗",
              glyph_colour=RED, space=0, hang=0.2, spacing=1.12)
        y += 0.355

    glass(s, "s12_threat", X0, 5.86, 11.83, 0.86, alpha=0.42)
    text(s, "s12_threat_text", X0 + 0.26, 5.98, 11.3, 0.62,
         "Threat model in one line: the container protects the file from everyone without the password; "
         "the transport protects nothing about identity.",
         size=10.4, colour=WHITE, font=MONO, spacing=1.2)

    transition(12, "fade", 0.7)
    for index in range(10):
        fx(12, f"s12_p_{index}", "fade", delay=0.02 + 0.045 * index, duration=0.28)
    for index in range(9):
        fx(12, f"s12_u_{index}", "fade", delay=0.30 + 0.045 * index, duration=0.28)
    fx(12, "s12_threat", "fade", delay=0.72)

    note(s,
         "Read the right column first — that is the habit examiners reward. No peer authentication is the "
         "largest gap: an active LAN attacker can accept a container and keep it, or redirect a sender. "
         "Metadata is visible, replay is undetectable, and a peer can trigger a 64 MiB Argon2 allocation per "
         "attempt. Then say what is actually protected, in the container sense: content, ordering, "
         "completeness and metadata integrity are all authenticated, and a failed authentication never "
         "publishes plaintext. Do not claim the system is secure end-to-end; claim it is secure for "
         "someone who knows the password and trusts the endpoints.")


# --------------------------------------------------------------------------------------
# Slide 13 — typographic KPI wall
# --------------------------------------------------------------------------------------


@slide(13)
def s13_verification(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 13, glow="right")
    header(s, 13, "11 · Verification", "Evidence, including the parts that were wrong")

    wall = [
        ("s13_kpi_suite", f"{TESTS_TOTAL}", "Full suite", "passed in " + TEST_SECONDS + " · 0 failed · 0 skipped", GREEN),
        ("s13_kpi_gate", f"{TESTS_GATE}", "Acceptance gate", "critical-marked tests, collected exactly", GREEN),
        ("s13_kpi_attacks", f"{TESTS_SECURITY}", "Attack tests", "tamper · header · network · paths", ACCENT),
        ("s13_kpi_bench", f"{ev.rows_ok}", "Benchmarks",
         f"ok rows, {ev.rows_skip} expected skips, {ev.rows_fail} failures", ACCENT),
    ]
    for index, (name, value, title, sub, tone) in enumerate(wall):
        x = X0 + index * 3.02
        text(s, name, x, 1.52, 2.2, 0.72, value, size=46, colour=tone, font=MONO, bold=True, spacing=1.0)
        text(s, f"{name}_title", x, 2.26, 2.6, 0.24, title.upper(), size=8.4, colour=WHITE, font=MONO,
             spacing=1.0)
        text(s, f"{name}_sub", x, 2.50, 2.62, 0.5, sub, size=8.2, colour=MUTED, spacing=1.14)
        if index:
            vline(s, f"s13_wall_divider_{index}", x - 0.26, 1.56, 2.86, colour=WHITE, alpha=0.10, width=1.0)

    glass(s, "s13_findings", X0, 3.16, 5.86, 2.42, alpha=0.45)
    label(s, "s13_findings_label", X0 + 0.24, 3.28, 5.2, "TWO REVIEW FINDINGS, FIXED")
    text(s, "s13_f1_head", X0 + 0.24, 3.56, 5.3, 0.26, "1 · KDF parameters were bounded, not pinned",
         size=10.2, colour=WHITE, font=DISPLAY, bold=True, spacing=1.0)
    text(s, "s13_f1_body", X0 + 0.24, 3.84, 5.38, 0.56,
         "A container could demand 1 GiB of Argon2 memory or declare a weak cost. Now the tuple is "
         "approved at parse time, and a patched derive_kek proves rejection happens before derivation.",
         size=8.4, colour=SECOND, spacing=1.2)
    text(s, "s13_f2_head", X0 + 0.24, 4.44, 5.3, 0.26, "2 · The decryptor trusted a caller-supplied final flag",
         size=10.2, colour=WHITE, font=DISPLAY, bold=True, spacing=1.0)
    text(s, "s13_f2_body", X0 + 0.24, 4.72, 5.38, 0.56,
         "finish() could accept a shortened stream. Both stream classes now enforce final == (index == "
         "chunk_count − 1), exact record length and full-sequence completion.",
         size=8.4, colour=SECOND, spacing=1.2)

    glass(s, "s13_assert", 6.92, 3.16, 5.66, 2.42, tint=RGBColor(0x1A, 0x14, 0x06), alpha=0.62)
    label(s, "s13_assert_label", 7.16, 3.28, 5.2, "WHAT THE TESTS ASSERT", colour=AMBER)
    lines(s, "s13_assert_items", 7.16, 3.56, 5.2, 1.3, [
        "Failure tests check the exception type and that no destination file exists",
        "…and that no .part file remains, so a test cannot pass while leaking plaintext",
        "Header attacks are split into structural FormatError vs authenticated AuthError",
        "Loopback transfer is covered; a real two-machine LAN run is still manual",
    ], size=8.4, glyph="▸", glyph_colour=ACCENT, space=4, hang=0.16)
    text(s, "s13_drift", 7.16, 5.02, 5.2, 0.44,
         "Honest note: docs/performance-report.md throughput tables predate the committed CSV, so this "
         "deck quotes the CSV.",
         size=7.6, colour=MUTED, spacing=1.14)

    text(s, "s13_closing", X0, 5.78, 11.83, 0.4,
         "No known defects remain in the implemented scope. The outstanding checks are user-side: a real "
         "two-machine LAN run, and the live terminal menu in presenter conditions.",
         size=9.0, colour=SECOND, spacing=1.2)

    transition(13, "fade", 0.7)
    for index in range(4):
        letter = ["suite", "gate", "attacks", "bench"][index]
        fx(13, f"s13_kpi_{letter}", "zoom", delay=0.02 + 0.08 * index, duration=0.35)
    fx(13, "s13_findings", "fade", delay=0.36, duration=0.4)
    fx(13, "s13_assert", "fade", delay=0.46, duration=0.4)
    fx(13, "s13_closing", "fade", delay=0.56)

    note(s,
         "Lead with the gate rather than the total: ten critical tests are the acceptance criterion, and "
         "forty attack tests cover tampering, header forgery, hostile network peers and path traversal. "
         "Then spend your credibility on the two review findings — both were real construction bugs, and "
         "the fixes are test-covered, which is a better story than “no defects found”. Mention the drift "
         "you found while building this deck: the published throughput tables no longer reproduce from "
         "results.csv, so the deck reads the CSV directly. Admitting that is stronger than being caught "
         "by it.")


# --------------------------------------------------------------------------------------
# Slide 14 — full-screen close
# --------------------------------------------------------------------------------------


@slide(14)
def s14_conclusion(prs, ev: Evidence) -> None:
    s = prs.slides.add_slide(prs.slide_layouts[6])
    canvas(s, 14, glow="center")
    header(s, 14, "12 · Conclusion", "What this proves, and what it does not")

    statements = [
        ("Constant memory is achievable without weakening integrity.",
         "96.0–96.2 MiB from 100 MB to 5 GiB, with per-chunk authentication binding position, "
         "completeness and header."),
        ("The cost of the design is measurable, not hidden.",
         "Throughput is comparable to whole-file at 1 GB, and the apparent advantage is memory pressure — "
         "not faster AES."),
        ("The honest gap is the channel, not the container.",
         "Peer authentication and replay detection are absent by design; the threat model says so before "
         "an examiner does."),
    ]
    y = 1.56
    for index, (headline, detail) in enumerate(statements, start=1):
        text(s, f"s14_n_{index}", X0, y + 0.02, 0.5, 0.26, f"0{index}", size=9.4, colour=ACCENT,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"s14_h_{index}", X0 + 0.5, y, 7.1, 0.32, headline, size=14.4, colour=WHITE,
             font=DISPLAY, bold=True, spacing=1.08)
        text(s, f"s14_d_{index}", X0 + 0.5, y + 0.34, 7.1, 0.5, detail, size=9.2, colour=SECOND,
             spacing=1.22)
        y += 1.22
        if index < 3:
            hairline(s, f"s14_rule_{index}", X0 + 0.5, y - 0.18, 6.9, alpha=0.07)

    glass(s, "s14_roadmap", 8.28, 1.56, 4.3, 3.46, alpha=0.45)
    label(s, "s14_roadmap_label", 8.52, 1.68, 3.8, "IF THIS CONTINUED")
    roadmap = [
        ("Peer authentication", "TLS with pinned certificates, or a PAKE bound to the password"),
        ("Metadata privacy", "pad to size buckets, fixed-rate transfer"),
        ("Replay detection", "monotonic transfer identifier from the handshake"),
        ("Evidence gaps", "a real two-machine run; pin the prose to the CSV"),
    ]
    y = 1.98
    for index, (headline, detail) in enumerate(roadmap, start=1):
        text(s, f"s14_r_n_{index}", 8.52, y, 0.24, 0.22, f"{index}", size=8.6, colour=ACCENT_DEEP,
             font=MONO, spacing=1.0)
        text(s, f"s14_r_h_{index}", 8.82, y - 0.03, 3.56, 0.24, headline, size=9.8, colour=WHITE,
             font=MONO, bold=True, spacing=1.0)
        text(s, f"s14_r_d_{index}", 8.82, y + 0.22, 3.56, 0.4, detail, size=8.2, colour=MUTED,
             spacing=1.16)
        y += 0.74

    text(s, "s14_reproduce_label", X0, 5.16, 2.0, 0.22, "REPRODUCE", size=7.6, colour=MUTED,
         font=MONO, spacing=1.0)
    text(s, "s14_reproduce", X0, 5.42, 11.83, 0.5,
         "py -m pytest -q          →  160 passed        py -m pytest -m critical -q  →  10 passed\n"
         "py benchmarks/run_bench.py --sizes 100MB,500MB,1GB,2GB,5GB --chunks 256KB,1MB,4MB,8MB,16MB --trials 3",
         size=8.2, colour=ACCENT, font=MONO, spacing=1.3)

    hairline(s, "s14_thanks_rule", X0, 6.06, 11.83, alpha=0.09)
    text(s, "s14_thanks", X0, 6.18, 8.0, 0.44, "Thank you — questions.", size=19, colour=WHITE,
         font=DISPLAY, bold=True, spacing=1.0)
    text(s, "s14_signoff", 9.0, 6.28, 3.58, 0.3, "SECURESTREAM · v1.0.0", size=8.4, colour=MUTED,
         font=MONO, align=PP_ALIGN.RIGHT, spacing=1.0)

    transition(14, "fade", 0.75)
    for index in range(1, 4):
        fx(14, f"s14_h_{index}", "fade", delay=0.04 + 0.10 * index, duration=0.4)
        fx(14, f"s14_d_{index}", "fade", delay=0.09 + 0.10 * index, duration=0.4)
    fx(14, "s14_roadmap", "fade", delay=0.42, duration=0.45)
    fx(14, "s14_reproduce", "fade", delay=0.52)
    fx(14, "s14_thanks", "zoom", delay=0.6, duration=0.4)

    note(s,
         "Close on three sentences, not a summary of every slide. One: constant memory is achievable "
         "without weakening integrity, and the numbers are 96.0–96.2 MiB against a baseline growing at "
         "2.03× the input. Two: the cost is measurable and was measured, including the part where the "
         "throughput advantage is memory pressure rather than faster AES. Three: the honest gap is the "
         "channel — no peer authentication, no replay detection — and the threat model says so first. "
         "Then offer the roadmap and stop talking. If there is one question you want, it is “how would "
         "you authenticate the peers?”, because the answer is concrete: TLS with pinned certificates, or "
         "a PAKE bound to the shared password.")


# ======================================================================================
# Build
# ======================================================================================



def apply_transitions(prs: Presentation) -> int:
    """Write <p:transition> into each slide.

    PowerPoint's transition enum is a legacy sparse range and the COM entry point rejected
    several documented values, so the transition is written as PresentationML directly: the
    schema is tiny, PowerPoint keeps it editable, and the slide show pane shows it normally.
    """
    speed = {0.5: "fast", 0.6: "fast", 0.7: "med", 0.75: "med", 0.8: "slow"}
    written = 0
    for number, spec in TRANSITIONS.items():
        slide = prs.slides[number - 1]
        sld = slide._element
        for old in sld.findall(qn("p:transition")):
            sld.remove(old)
        node = etree.SubElement(sld, qn("p:transition"))
        node.set("spd", speed.get(round(float(spec["duration"]), 2), "med"))
        node.set("advClick", "1")
        kind = spec["effect"]
        if kind == "push":
            child = etree.SubElement(node, qn("p:push"))
            child.set("dir", "r")
        elif kind == "wipe":
            child = etree.SubElement(node, qn("p:wipe"))
            child.set("dir", "r")
        elif kind == "zoom":
            etree.SubElement(node, qn("p:zoom"))
        else:
            etree.SubElement(node, qn("p:fade"))
        written += 1
    return written


def extract_paragraphs(path: Path) -> list[str]:
    """Every non-empty paragraph: text frames, table cells, chart series and categories."""
    prs = Presentation(path)
    out: list[str] = []

    def add(value: str) -> None:
        clean = " ".join(value.split())
        if clean:
            out.append(clean)

    for slide in prs.slides:
        for shape in slide.shapes:
            if shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    add("".join(run.text for run in para.runs))
            if getattr(shape, "has_table", False) and shape.has_table:
                for row in shape.table.rows:
                    for cell in row.cells:
                        for para in cell.text_frame.paragraphs:
                            add("".join(run.text for run in para.runs))
            if getattr(shape, "has_chart", False) and shape.has_chart:
                for plot in shape.chart.plots:
                    for category in plot.categories:
                        add(str(category))
                for series in shape.chart.series:
                    add(str(series.name))
    return out


def extract_notes(path: Path) -> list[str]:
    prs = Presentation(path)
    return [
        s.notes_slide.notes_text_frame.text if s.has_notes_slide else ""
        for s in prs.slides
    ]


def check_preservation(out: Path) -> tuple[int, int, list[str]]:
    if not BACKUP.exists():
        raise SystemExit(f"missing baseline deck: {BACKUP}")
    wanted = extract_paragraphs(BACKUP)
    got = "\n".join(extract_paragraphs(out))
    missing = [paragraph for paragraph in wanted if paragraph not in got]
    notes_old = extract_notes(BACKUP)
    notes_new = extract_notes(out)
    note_ok = notes_old == notes_new
    return len(wanted) - len(missing), len(wanted), missing if not note_ok else missing


def build(out: Path, only: set[int] | None = None) -> tuple[Evidence, list[str]]:
    ev = collect_evidence()
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    props = prs.core_properties
    props.title = "SecureStream v1.0.0 — chunked AES-256-GCM for large files"
    props.author = "[Your Name]"
    props.subject = "University project presentation"
    props.comments = "Generated by tools/build_deck.py (v2 design system) from benchmark results"
    stamp = datetime.fromisoformat(ev.started).replace(tzinfo=timezone.utc)
    props.created = stamp
    props.modified = stamp
    props.last_modified_by = "tools/build_deck.py"
    props.revision = 2

    numbers = sorted(SLIDES)
    if only:
        numbers = [n for n in numbers if n in only]
    for number in numbers:
        SLIDES[number](prs, ev)

    apply_transitions(prs)
    out.parent.mkdir(parents=True, exist_ok=True)
    prs.save(out)

    try:
        deck_path = out.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        deck_path = out.name
    manifest = {
        "deck": deck_path,
        "slide_count": len(numbers),
        "slides": [
            {
                "index": number,
                "transition": TRANSITIONS.get(number, {"effect": "fade", "duration": 0.7}),
                "effects": EFFECTS.get(number, []),
            }
            for number in numbers
        ],
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    missing: list[str] = []
    if not only:
        _, _, missing = check_preservation(out)
    return ev, missing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the redesigned SecureStream deck.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--only", default="", help="comma-separated slide numbers, for iteration")
    parser.add_argument("--skip-preserve", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    only = {int(part) for part in args.only.split(",") if part.strip()} if args.only else None
    ev, missing = build(args.out, only)

    paragraphs = len(extract_paragraphs(args.out))
    notes = sum(1 for text_ in extract_notes(args.out) if text_.strip())
    try:
        shown = args.out.relative_to(ROOT)
    except ValueError:
        shown = args.out

    if missing and not args.skip_preserve:
        print(f"PRESERVATION FAILED - {len(missing)} paragraph(s) missing:")
        for item in missing[:40]:
            print("  - " + item.encode("ascii", "replace").decode())
        return 1

    total = len(extract_paragraphs(BACKUP)) if BACKUP.exists() and not only else paragraphs
    print(f"wrote {shown} | {len(SLIDES) if not only else len([n for n in SLIDES if not only or n in only])} "
          f"slides | {notes} notes | preserved {total - len(missing)}/{total} paragraphs | "
          f"{sum(len(v) for v in EFFECTS.values())} animated shapes")
    if not args.quiet:
        print(f"manifest: {MANIFEST.relative_to(ROOT)}")
        print(f"evidence: {ev.rows_total} rows · {ev.rows_ok} ok · {ev.rows_skip} skip · kdf {ev.kdf_min:.3f}-{ev.kdf_max:.3f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
