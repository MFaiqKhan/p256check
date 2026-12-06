"""The top-sites survey: every domain in a pinned Tranco list, checked for Chrome, Edge and Windows.

  python scoreboard/top.py pin [--size 10000]          # write scoreboard/top.txt from the latest Tranco list
  python scoreboard/top.py scan [--workers 32] [--limit N]

The list is pinned on purpose: day-to-day changes then come from certificates, not from the
ranking. For each domain the apex is tried first, then www. One TLS handshake reads the chain;
a second offers only ML-KEM groups. Missing intermediates come from AIA, as in `p256check HOST`.

For every site at risk, one more TLS 1.2 handshake asks for a certificate of the other kind (RSA next
to ECDSA): many servers hold both, and a safe second certificate is the quickest fix.

Writes docs/data/top.json (summary plus one compact row per domain), docs/data/top.csv and
docs/data/summary.json (for citing and downloading), and adds one entry per day to
docs/data/top_history.json (counts, counts per P-256 CA, and one status letter per domain in list order).
Status letters: B blocked, R renewal at risk, A depends on path, O not affected, N no root, X no answer.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from p256check import advice, p256  # noqa: E402

LIST = os.path.join(HERE, "top.txt")
OUT = os.path.join(os.path.dirname(HERE), "docs", "data")
CODE = {"blocked": "B", "renewal-at-risk": "R", "alt-path": "A", "ok": "O", "no-chrome-root": "N",
        "no-root": "N", "error": "X"}
NAME = {v: k for k, v in CODE.items() if k not in ("no-root",)}
UA = {"User-Agent": "p256check-survey"}


def pin(size: int):
    meta = json.load(urllib.request.urlopen(urllib.request.Request(
        "https://tranco-list.eu/api/lists/date/latest", headers=UA), timeout=60))
    raw = urllib.request.urlopen(urllib.request.Request(
        f"https://tranco-list.eu/download/{meta['list_id']}/{size}", headers=UA), timeout=120).read().decode()
    rows = [line.strip().split(",", 1) for line in raw.splitlines() if "," in line]
    with open(LIST, "w") as fh:
        fh.write(f"# Tranco list {meta['list_id']} (https://tranco-list.eu/list/{meta['list_id']}), created "
                 f"{meta['created_on'][:10]}, top {len(rows)}. Cite: Le Pochat et al., NDSS 2019.\n")
        for rank, dom in rows:
            fh.write(f"{rank},{dom}\n")
    print(f"pinned {len(rows)} domains from Tranco {meta['list_id']}")


def read_list(path=LIST):
    meta, rows = "", []
    with open(path) as fh:
        lines = fh.read().splitlines()
    for line in lines:
        if line.startswith("#"):
            meta = line[1:].strip()
        elif line.strip():
            rank, dom = line.strip().split(",", 1)
            rows.append((int(rank), dom))
    return meta, rows


RULE_DAY = "2026-12-03"          # Chrome's announcement: a P-256 chain issued since then was issued knowingly
OTHER = {"ok": "S", "blocked": "B", "renewal-at-risk": "R", "alt-path": "A"}   # S = safe second certificate


def one(dom: str, timeout: float, chrome, ms):
    errs = []
    for host in (dom, "www." + dom):
        try:
            r = p256.check(host, timeout, public_only=True, store=chrome, ms_store=ms)
        except p256.CheckError as e:
            errs.append(str(e))
            continue
        if p256.worst(r) in p256.AT_RISK:
            try:
                r["other_cert"] = p256.other_cert(host, 443, r["ip"], r["leaf"], chrome, ms,
                                                  lambda u: p256.http_get(u, True), timeout)
            except Exception as e:      # never lose the main verdict over the extra probe
                r["other_cert"] = {"error": str(e)}
        return host, r
    return None, errs[-1]


def compact(rank, dom, host, r):
    """[rank, domain, host_if_www, chrome, edge, windows, p256_ca, leaf_expires, pq, leaf_issued, other, cdn]
    other: S safe second certificate, B/R/A an at-risk one, - none, ? unknown, null not probed.
    cdn: 'cf' for a Cloudflare Universal certificate (Cloudflare picks its CA), else null."""
    if host is None:
        return [rank, dom, None, "X", "X", "X", None, None, None, None, None, None]
    ms = r.get("microsoft") or {}
    ca = (r.get("p256_ca") or ms.get("edge", {}).get("p256_ca") or [None])[0]
    oc = r.get("other_cert")
    other = None if oc is None else (OTHER.get(oc.get("worst"), "?") if oc.get("present") else
                                     "-" if oc.get("present") is False else "?")
    cf = bool(ca) and ("Cloudflare TLS Issuing" in ca or
                       (advice.on_cloudflare(r.get("ip")) and ca.startswith(("WE1 ", "WE2 "))))
    return [rank, dom, None if host == dom else host, CODE[r["status"]],
            CODE[ms.get("edge", {}).get("status", "error")], CODE[ms.get("windows", {}).get("status", "error")],
            ca, r["leaf"]["not_after"], (r.get("key_exchange") or {}).get("pq"), r["leaf"].get("not_before"),
            other, "cf" if cf else None]


def tally(rows, col):
    out = {}
    for r in rows:
        k = NAME[r[col]] if r[col] != "N" or col == 3 else "no-microsoft-root"
        out[k] = out.get(k, 0) + 1
    return out


def scan(workers: int, timeout: float, limit: int | None, out_dir: str):
    meta, lst = read_list()
    if limit:
        lst = lst[:limit]
    chrome, ms = p256.load_store(), p256.load_ms_store()
    t0 = time.time()
    with ThreadPoolExecutor(workers) as ex:
        res = list(ex.map(lambda rd: one(rd[1], timeout, chrome, ms), lst))
    rows = [compact(rank, dom, h, r) for (rank, dom), (h, r) in zip(lst, res)]
    seconds = round(time.time() - t0)
    now = datetime.now(timezone.utc)
    ok = [r for r in rows if r[3] != "X"]
    by_ca, by_ca_status, since = {}, {}, {}
    for r in rows:
        if r[3] in "BRA" and r[6]:
            by_ca[r[6]] = by_ca.get(r[6], 0) + 1
            st = by_ca_status.setdefault(r[6], {})
            st[r[3]] = st.get(r[3], 0) + 1
        if r[3] == "B" and r[9] and r[9] >= RULE_DAY:
            since[r[6]] = since.get(r[6], 0) + 1
    risk = [r for r in ok if r[3] in "BR"]
    bands = {}
    for lo, hi in ((1, 1000), (1001, 10000), (10001, 100000), (100001, 1000000)):
        sel = [r for r in ok if lo <= r[0] <= hi]
        if sel:
            bands[f"{lo}-{hi}"] = {"answered": len(sel), "p256_ca": sum(r[3] in "BR" for r in sel)}
    summary = {"domains": len(rows), "answered": len(ok), "no_answer": len(rows) - len(ok),
               "chrome": tally(ok, 3), "edge": tally(ok, 4), "windows": tally(ok, 5),
               "p256_ca": sum(r[3] in "BR" for r in ok), "windows_p256_root": sum(r[5] in "BR" for r in ok),
               "pq": sum(bool(r[8]) for r in ok), "by_p256_ca": dict(sorted(by_ca.items(), key=lambda kv: -kv[1])),
               "by_p256_ca_status": by_ca_status,
               "blocked_issued_since_rule": {"since": RULE_DAY, "total": sum(since.values()),
                                             "by_ca": dict(sorted(since.items(), key=lambda kv: -kv[1]))},
               "second_cert": {"at_risk": len(risk), "safe": sum(r[10] == "S" for r in risk),
                               # outside Cloudflare's Universal SSL a safe second certificate is a fix in the
                               # operator's hands (stop serving the ECDSA one); Cloudflare serves ECDSA first
                               "safe_operator_fixable": sum(r[10] == "S" and r[11] != "cf" for r in risk),
                               "at_risk_too": sum(r[10] in ("B", "R", "A") for r in risk),
                               "none": sum(r[10] == "-" for r in risk), "unknown": sum(r[10] in ("?", None) for r in risk)},
               "cloudflare_universal": sum(r[11] == "cf" for r in risk),
               "by_rank": bands, "seconds": seconds}

    os.makedirs(out_dir, exist_ok=True)
    hist_path = os.path.join(out_dir, "top_history.json")
    history = json.load(open(hist_path)) if os.path.exists(hist_path) else []
    day = now.strftime("%Y-%m-%d")
    prev = next((h for h in reversed(history) if h["date"] != day and h.get("list") == meta), None)
    chrome_s = "".join(r[3] for r in rows)
    win_s = "".join(r[5] for r in rows)
    if prev:   # a domain that did not answer keeps yesterday's letter in the history
        chrome_s = "".join(o if n == "X" and i < len(prev["chrome"]) and (o := prev["chrome"][i]) else n
                           for i, n in enumerate(chrome_s))
        win_s = "".join(o if n == "X" and i < len(prev["windows"]) and (o := prev["windows"][i]) else n
                        for i, n in enumerate(win_s))
    changes = []
    if prev and not limit:
        for i, r in enumerate(rows):
            for col, key, s in ((3, "chrome", chrome_s), (5, "windows", win_s)):
                old = prev[key][i] if i < len(prev[key]) else "X"
                if "X" not in (old, s[i]) and old != s[i]:
                    changes.append({"rank": r[0], "domain": r[1], "for": key, "from": NAME[old], "to": NAME[s[i]],
                                    "ca": r[6]})
    if not limit:
        history = [h for h in history if h["date"] != day] + [
            {"date": day, "list": meta, "answered": len(ok), "p256_ca": summary["p256_ca"],
             "windows_p256_root": summary["windows_p256_root"], "blocked": summary["chrome"].get("blocked", 0),
             "pq": summary["pq"], "by_ca": summary["by_p256_ca"],
             "blocked_since_rule": summary["blocked_issued_since_rule"]["total"], "chrome": chrome_s, "windows": win_s}]
    doc = {"generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "list": meta, "cutoff": p256.CUTOFF.strftime("%Y-%m-%d"),
           "windows_cutoff": p256.WINDOWS_CUTOFF.strftime("%Y-%m-%d"), "chrome_store_version": chrome.version,
           "microsoft_store_fetched": ms.fetched, "summary": summary,
           "changes_since": prev["date"] if prev else None, "changes": changes,
           "columns": COLUMNS, "rows": rows}
    name = "top.json" if not limit else f"top-sample-{limit}.json"
    with open(os.path.join(out_dir, name), "w") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    if not limit:
        with open(hist_path, "w") as fh:
            json.dump(history, fh, separators=(",", ":"))
        write_exports(doc, out_dir)
    print(json.dumps(summary, indent=1))
    for c in changes[:50]:
        print(f"changed: #{c['rank']} {c['domain']} ({c['for']}) {c['from']} -> {c['to']}")


COLUMNS = ["rank", "domain", "host_if_www", "chrome", "edge", "windows", "p256_ca", "leaf_expires", "pq",
           "leaf_issued", "second_cert", "cdn"]


def write_exports(doc: dict, out_dir: str):
    """top.csv (one line per domain, statuses spelled out) and summary.json (the numbers to cite)."""
    import csv
    with open(os.path.join(out_dir, "top.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        for r in doc["rows"]:
            r = list(r) + [None] * (len(COLUMNS) - len(r))
            w.writerow([NAME.get(x, x) if i in (3, 4, 5) else ("" if x is None else x) for i, x in enumerate(r)])
    with open(os.path.join(out_dir, "summary.json"), "w") as fh:
        json.dump({k: doc[k] for k in ("generated", "list", "cutoff", "windows_cutoff", "chrome_store_version",
                                       "microsoft_store_fetched", "summary", "changes_since", "changes")}
                  | {"rows_in": "top.json / top.csv", "statuses": {v: k for k, v in CODE.items() if k != "no-root"},
                     "rule": p256.ANNOUNCEMENT}, fh, indent=1)


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pin")
    p.add_argument("--size", type=int, default=10000)
    s = sub.add_parser("scan")
    s.add_argument("--workers", type=int, default=32)
    s.add_argument("--timeout", type=float, default=6.0)
    s.add_argument("--limit", type=int)
    s.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    if a.cmd == "pin":
        pin(a.size)
    else:
        scan(a.workers, a.timeout, a.limit, a.out)


if __name__ == "__main__":
    main()
