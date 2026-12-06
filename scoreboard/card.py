"""Draw the day's headline numbers as pictures, in the website's style.

  python scoreboard/card.py            # reads docs/data/top.json and top_history.json

Writes
  docs/card.svg     1200x420, shown at the top of the README
  docs/social.svg   1200x630, the link preview for X, LinkedIn, Slack ...
  docs/social.png   the same as PNG (link previews need a PNG), drawn by headless Chrome if one is
                    installed; skipped with a message otherwise
and points the page's og:image at social.png?d=<date>, because X and others cache a preview
image by its URL for days.

Runs after `top.py scan` in the daily Action, so the pictures always match the survey. Plain SVG
with system fonts: no dependencies.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.join(os.path.dirname(HERE), "docs")
SITE = "mfaiqkhan.github.io/p256check"

INK, MUTE, LINE, BG, RED = "#1a1a1a", "#6b6b6b", "#d9d6cf", "#fdfcf8", "#a3161a"
FONT = "Charter, 'Iowan Old Style', 'Palatino Linotype', Georgia, 'DejaVu Serif', 'Times New Roman', serif"
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December"]


def _n(x: int) -> str:
    return f"{x:,}"


def _long(d: date) -> str:
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}"


def _text(x, y, parts, size, color=INK, weight=400, anchor="start"):
    """parts: a string, or a list of strings and (string, {attr: value}) pairs drawn as tspans."""
    if isinstance(parts, str):
        parts = [parts]
    body = "".join(escape(p) if isinstance(p, str) else
                   "<tspan" + "".join(f' {k}="{v}"' for k, v in p[1].items()) + f">{escape(p[0])}</tspan>"
                   for p in parts)
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{body}</text>')


def _facts(top: dict) -> dict:
    s = top["summary"]
    day = date.fromisoformat(top["generated"][:10])
    cutoff = date.fromisoformat(top["cutoff"])
    return {"day": day, "cutoff": cutoff, "win": date.fromisoformat(top["windows_cutoff"]),
            "left": (cutoff - day).days, "answered": s["answered"], "p256": s["p256_ca"],
            "blocked": s["chrome"].get("blocked", 0), "windows": s["windows_p256_root"],
            "gts": sum(v for k, v in s["by_p256_ca"].items() if "Google Trust Services" in k)}


def _left(f) -> str:
    return "today" if f["left"] == 0 else ("passed" if f["left"] < 0 else
                                          f"{f['left']} day{'s' if f['left'] != 1 else ''} left")


def _spark(history, x, y, w, h):
    """Share of answering sites with a P-256 CA, one point per day (only once there are 2+ days)."""
    pts = [(e["date"], e["p256_ca"] / e["answered"]) for e in history if e.get("answered")]
    if len(pts) < 2:
        return ""
    lo, hi = min(v for _, v in pts), max(v for _, v in pts)
    span = max(hi - lo, 0.01)
    xy = [(x + w * i / (len(pts) - 1), y + h - h * (v - lo) / span) for i, (_, v) in enumerate(pts)]
    path = " ".join(f"{'M' if i == 0 else 'L'}{px:.1f},{py:.1f}" for i, (px, py) in enumerate(xy))
    first = date.fromisoformat(pts[0][0])
    return (f'<path d="{path}" fill="none" stroke="{RED}" stroke-width="3" stroke-linejoin="round"/>'
            f'<circle cx="{xy[-1][0]:.1f}" cy="{xy[-1][1]:.1f}" r="5" fill="{RED}"/>'
            + _text(x + w, y + h + 26, f"share since {first.day} {MONTHS[first.month - 1][:3]}", 16, MUTE, anchor="end"))


def _frame(w, h, label, title):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'role="img" aria-label="{escape(label)}">',
            f"<title>{escape(title)}</title>",
            f'<rect x="1" y="1" width="{w - 2}" height="{h - 2}" fill="{BG}" stroke="{LINE}" stroke-width="2"/>']


def build(top: dict, history: list) -> str:
    """The README card, 1200x420."""
    f = _facts(top)
    W, H = 1200, 420
    label = f"{_n(f['p256'])} of {_n(f['answered'])} top sites chain through a P-256 CA"
    out = _frame(W, H, label, f"Chrome P-256 CA cutoff: {label} ({f['day']})")
    out += [_text(48, 72, f"Chrome and Edge distrust P-256 CAs: {_left(f)}", 34, INK, 700),
            _text(48, 108, f"15 March {f['cutoff'].year}. Windows drops P-256 roots on {f['win'].day} February {f['win'].year}.", 21, MUTE)]
    cols = [(48, _n(f["p256"]), RED, [f"of {_n(f['answered'])} top-10,000 sites",
                                      f"chain through a P-256 CA ({f['p256'] / f['answered']:.1%})"]),
            (440, _n(f["blocked"]), RED, ["already hold a certificate", "valid past 15 March: blocked"]),
            (820, _n(f["windows"]), INK, ["chain to a P-256 root that", f"Windows drops on {f['win'].day} February"])]
    for x, big, color, lines in cols:
        out.append(_text(x, 222, big, 76, color, 700))
        out += [_text(x, 260 + 27 * i, line, 20, MUTE) for i, line in enumerate(lines)]
    out.append(f'<line x1="48" y1="336" x2="{W - 48}" y2="336" stroke="{LINE}" stroke-width="2"/>')
    share = f"{f['gts'] / f['p256']:.0%} issued by Google Trust Services · " if f["p256"] else ""
    out.append(_text(48, 378, f"Updated {f['day']} · Tranco top 10,000 · {share}{SITE}", 18, MUTE))
    spark = _spark(history, 1020, 40, 130, 46)
    if spark:
        out.append(spark)
    out.append("</svg>")
    return "\n".join(out) + "\n"


def build_social(top: dict) -> str:
    """The link preview, 1200x630 (the 1.91:1 size X, LinkedIn and Slack show in full)."""
    f = _facts(top)
    W, H = 1200, 630
    label = f"{_n(f['p256'])} of {_n(f['answered'])} top sites get certificates from a CA Chrome will distrust"
    out = _frame(W, H, label, f"Will Chrome block your site on 15 March {f['cutoff'].year}? {label}")
    out += [_text(72, 112, "Will Chrome block your site", 60, INK, 700),
            _text(72, 184, f"on 15 March {f['cutoff'].year}?", 60, INK, 700),
            _text(72, 330, _n(f["p256"]), 120, RED, 700),
            _text(72, 386, f"of the {_n(f['answered'])} most popular sites that answered get their", 30, INK),
            _text(72, 426, "certificates from a CA that Chrome will distrust.", 30, INK),
            _text(72, 486, [(_n(f["blocked"]), {"font-weight": "700", "fill": RED}),
                            " already hold a certificate it will block. ",
                            (_n(max(f["left"], 0)), {"font-weight": "700"}),
                            " days left." if f["left"] != 1 else " day left."], 30, INK),
            f'<line x1="72" y1="534" x2="{W - 72}" y2="534" stroke="{LINE}" stroke-width="2"/>',
            _text(72, 580, f"Check your site: {SITE}", 26, INK),
            _text(W - 72, 580, f"Updated {_long(f['day'])}", 22, MUTE, anchor="end"),
            "</svg>"]
    return "\n".join(out) + "\n"


def render_png(svg_path: str, png_path: str, w: int, h: int) -> bool:
    """Draw an SVG to PNG with headless Chrome or Chromium; False if none is installed."""
    exe = next((shutil.which(n) for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")
                if shutil.which(n)), None)
    if not exe:
        return False
    with tempfile.TemporaryDirectory() as prof:
        subprocess.run([exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
                        f"--user-data-dir={prof}", f"--window-size={w},{h}", f"--screenshot={png_path}",
                        "file://" + os.path.abspath(svg_path)], capture_output=True, timeout=120)
    return os.path.exists(png_path) and os.path.getsize(png_path) > 1000


def point_page_at(day: date, page: str):
    """Give the page's preview image URL today's date, so link previews fetch the new picture."""
    with open(page) as fh:
        html = fh.read()
    new = re.sub(r"social\.png(\?d=[0-9-]+)?", f"social.png?d={day}", html)
    if new != html:
        with open(page, "w") as fh:
            fh.write(new)


def main(argv=None):
    with open(os.path.join(DOCS, "data", "top.json")) as fh:
        top = json.load(fh)
    hist_path = os.path.join(DOCS, "data", "top_history.json")
    history = []
    if os.path.exists(hist_path):
        with open(hist_path) as fh:
            history = json.load(fh)
    for name, svg in (("card.svg", build(top, history)), ("social.svg", build_social(top))):
        with open(os.path.join(DOCS, name), "w") as fh:
            fh.write(svg)
        print(f"wrote docs/{name} ({len(svg)} bytes)")
    png = os.path.join(DOCS, "social.png")
    tmp = os.path.join(DOCS, "social.new.png")   # Chrome picks the format from the extension
    if render_png(os.path.join(DOCS, "social.svg"), tmp, 1200, 630):
        os.replace(tmp, png)
        print(f"wrote docs/social.png ({os.path.getsize(png)} bytes)")
    else:
        if os.path.exists(tmp):
            os.remove(tmp)
        print("no headless Chrome found: docs/social.png not redrawn")
    point_page_at(_facts(top)["day"], os.path.join(DOCS, "index.html"))


if __name__ == "__main__":
    sys.exit(main())
