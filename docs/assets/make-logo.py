#!/usr/bin/env python3
"""Regenerate Mintmark's logo SVGs.

Usage: python3 make-logo.py IBMPlexSans-SemiBold.ttf [output-dir]

The font must be IBM Plex Sans at weight 600 (SemiBold). Its letters are
converted to outlines, so the SVGs need no font to display. Needs fontTools
(`pip install fonttools`). Output is deterministic: the same font gives the
same files.

The coin's edge ticks encode the first 128 bits of SHA-256("mintmark"): see
README.md beside this script.
"""

import hashlib
import math
import pathlib
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

THEMES = {
    "light": {"ink": "#1F4D3F", "paper": "#F7F6F2", "tint": "#E1E5E0", "text": "#1F4D3F"},
    "dark": {"ink": "#D3E4DA", "paper": "#0D1117", "tint": "#15231E", "text": "#E6EDF3"},
}
WORDMARK = "Mintmark"
TRACKING = -0.015  # em


def n(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


class Font:
    def __init__(self, path):
        self.font = TTFont(path)
        self.glyphs = self.font.getGlyphSet()
        self.cmap = self.font.getBestCmap()
        self.upm = self.font["head"].unitsPerEm
        self.cap = self.font["OS/2"].sCapHeight

    def advance(self, ch):
        return self.font["hmtx"][self.cmap[ord(ch)]][0]

    def text(self, s, x, baseline, size, tracking=0.0):
        """Outline `s` with its left edge at x; return (path data, width)."""
        k = size / self.upm
        pen = SVGPathPen(self.glyphs, ntos=n)
        cx = x
        for i, ch in enumerate(s):
            name = self.cmap[ord(ch)]
            self.glyphs[name].draw(TransformPen(pen, (k, 0, 0, -k, cx, baseline)))
            cx += self.advance(ch) * k
            if i < len(s) - 1:
                cx += tracking * size
        return pen.getCommands(), cx - x

    def cap_baseline(self, centre_y, size):
        """Baseline that centres the cap height on centre_y."""
        return centre_y + self.cap * size / self.upm / 2


def edge_ticks():
    digest = hashlib.sha256(b"mintmark").digest()
    return [(b >> s) & 3 for b in digest[:16] for s in (6, 4, 2, 0)]


def coin(font, c):
    """The coin in a 120 x 120 box."""
    out = [f'<circle cx="60" cy="60" r="55" fill="{c["tint"]}" stroke="{c["ink"]}" stroke-width="3"/>']
    d = ""
    for i in range(96):
        a = 2 * math.pi * i / 96
        d += f"M{n(60 + 53.2 * math.cos(a))} {n(60 + 53.2 * math.sin(a))}"
        d += f"L{n(60 + 49.8 * math.cos(a))} {n(60 + 49.8 * math.sin(a))}"
    out.append(f'<path d="{d}" stroke="{c["ink"]}" stroke-width="0.8"/>')
    out.append(f'<circle cx="60" cy="60" r="48" fill="none" stroke="{c["ink"]}" stroke-width="1.4"/>')
    # 64 ticks, two bits each, most significant pair first, clockwise from the gap at the top.
    d = ""
    r, gap = 45.5, 24
    step = (360 - gap) / 63
    for i, v in enumerate(edge_ticks()):
        a = math.radians(-90 + gap / 2 + i * step)
        length = (2.5, 4.5, 6.5, 8.5)[v]
        d += f"M{n(60 + r * math.cos(a))} {n(60 + r * math.sin(a))}"
        d += f"L{n(60 + (r - length) * math.cos(a))} {n(60 + (r - length) * math.sin(a))}"
    out.append(f'<path d="{d}" stroke="{c["ink"]}" stroke-width="1.2"/>')
    out.append(f'<circle cx="60" cy="16.5" r="1.6" fill="{c["ink"]}"/>')
    size = 40
    width = font.advance("M") * size / font.upm
    m, _ = font.text("M", 60 - width / 2, font.cap_baseline(60, size), size)
    out.append(f'<path d="{m}" fill="{c["ink"]}"/>')
    return "".join(out)


def receipt(c, x, y, w, h):
    teeth, tw, b = 12, w / 12, y + h
    z = f"M{n(x)} {n(y)}H{n(x + w)}V{n(b)}"
    z += "".join(f"L{n(x + w - tw * (i + 1))} {n(b - 4 if i % 2 == 0 else b)}" for i in range(teeth)) + "Z"
    lx, rx = x + 0.15 * w, x + 0.85 * w
    ink = c["ink"]
    return "".join([
        f'<path d="{z}" fill="{c["paper"]}" stroke="{ink}" stroke-width="2.2" stroke-linejoin="round"/>',
        f'<path d="M{n(lx)} {n(y + 0.1 * h)}h{n(0.42 * w)}v{n(0.055 * h)}h{n(-0.42 * w)}Z" fill="{ink}"/>',
        f'<path d="M{n(lx)} {n(y + 0.24 * h)}H{n(rx)}M{n(lx)} {n(y + 0.48 * h)}H{n(rx)}" stroke="{ink}" stroke-width="1.5"/>',
        f'<path d="M{n(lx)} {n(y + 0.32 * h)}H{n(rx)}M{n(lx)} {n(y + 0.40 * h)}H{n(rx - 0.12 * w)}" '
        f'stroke="{ink}" stroke-width="2.1" stroke-dasharray="3 1.6"/>',
        f'<path d="M{n(lx)} {n(y + 0.64 * h)}c3-7 6-7 6-1.5s3 5.5 6-1 5-4.5 6 0" fill="none" stroke="{ink}" '
        f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
    ])


def logo(font, c):
    """Receipt with the coin pinned at its corner, in a 120 x 120 box."""
    cx, cy, radius = 80, 82, 26
    s = radius * 120 / 55
    return (
        receipt(c, 12, 6, 62, 88)
        + f'<circle cx="{cx}" cy="{cy}" r="{radius + 3}" fill="{c["paper"]}"/>'
        + f'<g transform="translate({n(cx - s / 2)} {n(cy - s / 2)}) scale({n(s / 120)})">{coin(font, c)}</g>'
    )


def svg(width, height, body, title):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n(width)} {n(height)}" '
        f'width="{n(width)}" height="{n(height)}" role="img" aria-label="{title}">'
        f"<title>{title}</title>{body}</svg>\n"
    )


def main():
    font = Font(sys.argv[1])
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else pathlib.Path(__file__).parent)
    for theme, c in THEMES.items():
        suffix = "" if theme == "light" else "-dark"
        (out / f"mintmark-icon{suffix}.svg").write_text(svg(120, 120, coin(font, c), "Mintmark"))
        (out / f"mintmark-logo{suffix}.svg").write_text(svg(120, 120, logo(font, c), "Mintmark"))
        size, gap = 76, 20
        text, width = font.text(WORDMARK, 120 + gap, font.cap_baseline(60, size), size, TRACKING)
        body = logo(font, c) + f'<path d="{text}" fill="{c["text"]}"/>'
        (out / f"mintmark-lockup{suffix}.svg").write_text(svg(120 + gap + width + 4, 120, body, "Mintmark"))


if __name__ == "__main__":
    main()
