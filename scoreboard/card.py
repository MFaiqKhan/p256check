"""Draw docs/card.svg: the day's headline numbers, shown at the top of the README.

  python scoreboard/card.py            # reads docs/data/top.json and top_history.json

Runs after `top.py scan` in the daily Action, so the picture on the repo page always matches the
survey. Plain SVG with system fonts: no dependencies, and GitHub shows it as an ordinary image.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import date
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(os.path.dirname(HERE), "docs")
SITE = "mfaiqkhan.github.io/p256check"

INK, MUTE, LINE, RED, AMBER, SOFT = "#16181d", "#5d6470", "#e3e6eb", "#b3261e", "#8a5300", "#f6f7f9"
FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
W, H = 1200, 420


def _n(x: int) -> str:
    return f"{x:,}"


def _text(x, y, s, size, color=INK, weight=400, anchor="start"):
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{escape(s)}</text>')


def _spark(history, x, y, w, h):
    """Share of answering sites with a P-256 CA, one point per day (only once there are 2+ days)."""
    pts = [(e["date"], e["p256_ca"] / e["answered"]) for e in history if e.get("answered")]
    if len(pts) < 2:
        return ""
    lo, hi = min(v for _, v in pts), max(v for _, v in pts)
    span = max(hi - lo, 0.01)
    xy = [(x + w * i / (len(pts) - 1), y + h - h * (v - lo) / span) for i, (_, v) in enumerate(pts)]
    path = " ".join(f"{'M' if i == 0 else 'L'}{px:.1f},{py:.1f}" for i, (px, py) in enumerate(xy))
    return (f'<path d="{path}" fill="none" stroke="{RED}" stroke-width="3" stroke-linejoin="round"/>'
            f'<circle cx="{xy[-1][0]:.1f}" cy="{xy[-1][1]:.1f}" r="5" fill="{RED}"/>'
            + _text(x + w, y + h + 26, f"share since {date.fromisoformat(pts[0][0]):%-d %b}", 16, MUTE, anchor="end"))


def build(top: dict, history: list) -> str:
    s = top["summary"]
    day = top["generated"][:10]
    cutoff, win = date.fromisoformat(top["cutoff"]), date.fromisoformat(top["windows_cutoff"])
    left = (cutoff - date.fromisoformat(day)).days
    answered, p256 = s["answered"], s["p256_ca"]
    blocked = s["chrome"].get("blocked", 0)
    windows = s["windows_p256_root"]
    gts = sum(v for k, v in s["by_p256_ca"].items() if "Google Trust Services" in k)
    when = "today" if left == 0 else ("passed" if left < 0 else f"in {left} days")

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
           f'role="img" aria-label="{escape(_n(p256))} of {escape(_n(answered))} top sites chain through a P-256 CA">',
           f'<title>Chrome P-256 CA cutoff: {_n(p256)} of {_n(answered)} top sites at risk ({day})</title>',
           f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="18" fill="#ffffff" stroke="{LINE}" stroke-width="2"/>',
           _text(48, 70, f"Chrome and Edge distrust P-256 CAs {when}", 33, INK, 750),
           _text(48, 106, f"15 March {cutoff.year}. Windows drops P-256 roots on {win.day} February {win.year}.", 21, MUTE)]

    cols = [(48, _n(p256), RED, [f"of {_n(answered)} top-10,000 sites", f"chain through a P-256 CA ({p256 / answered:.1%})"]),
            (440, _n(blocked), RED, ["already hold a certificate", "valid past 15 March: blocked"]),
            (820, _n(windows), AMBER, ["chain to a P-256 root that", f"Windows drops on {win.day} February"])]
    for x, big, color, lines in cols:
        out.append(_text(x, 220, big, 76, color, 800))
        out += [_text(x, 258 + 27 * i, line, 20, MUTE) for i, line in enumerate(lines)]

    out.append(f'<line x1="48" y1="336" x2="{W - 48}" y2="336" stroke="{LINE}" stroke-width="2"/>')
    share = f"{gts / p256:.0%} issued by Google Trust Services · " if p256 else ""
    out.append(_text(48, 378, f"Updated {day} · Tranco top 10,000 · {share}{SITE}", 18, MUTE))
    spark = _spark(history, 1020, 40, 130, 46)
    if spark:
        out.append(spark)
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv=None):
    with open(os.path.join(DOCS, "data", "top.json")) as fh:
        top = json.load(fh)
    hist_path = os.path.join(DOCS, "data", "top_history.json")
    history = []
    if os.path.exists(hist_path):
        with open(hist_path) as fh:
            history = json.load(fh)
    svg = build(top, history)
    with open(os.path.join(DOCS, "card.svg"), "w") as fh:
        fh.write(svg)
    print(f"wrote docs/card.svg ({len(svg)} bytes)")


if __name__ == "__main__":
    sys.exit(main())
