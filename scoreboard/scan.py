"""Check every host in scoreboard/domains.txt and write the public scoreboard data.

  python scoreboard/scan.py [--domains FILE] [--out docs/data] [--workers 8]

Writes latest.json (one row per host) and appends one entry per day to
history.json (status per host), so the page can show who moved since the last
run. A host that fails twice is recorded as an error and keeps its last
known result in the history.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from p256check import p256  # noqa: E402

AT_RISK = ("blocked", "renewal-at-risk")


def read_domains(path):
    groups, cur = [], None
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line.startswith("# Group:"):
            cur = {"name": line.split(":", 1)[1].strip(), "hosts": []}
            groups.append(cur)
        elif line and not line.startswith("#"):
            if cur is None:
                cur = {"name": "Sites", "hosts": []}
                groups.append(cur)
            cur["hosts"].append(line)
    return groups


def one(host, timeout):
    last = None
    for attempt in range(2):
        try:
            return p256.row(p256.check(host, timeout, public_only=True, extras=True))
        except p256.CheckError as e:
            last = str(e)
            time.sleep(2)
    return {"host": host, "status": "error", "error": last}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--domains", default=os.path.join(HERE, "domains.txt"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(HERE), "docs", "data"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args(argv)
    groups = read_domains(a.domains)
    hosts = [h for g in groups for h in g["hosts"]]
    with ThreadPoolExecutor(a.workers) as ex:
        rows = dict(zip(hosts, ex.map(lambda h: one(h, a.timeout), hosts)))
    now = datetime.now(timezone.utc)
    counts = {}
    for r in rows.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    by_ca = {}
    for r in rows.values():
        for ca in r.get("p256_ca", [])[:1]:
            by_ca[ca] = by_ca.get(ca, 0) + 1
    judged = [r for r in rows.values() if r["status"] != "error"]
    summary = {"checked": len(judged), "errors": counts.get("error", 0),
               "p256_ca": sum(r["status"] in AT_RISK for r in judged),
               "blocked": counts.get("blocked", 0), "renewal_at_risk": counts.get("renewal-at-risk", 0),
               "alt_path": counts.get("alt-path", 0), "ok": counts.get("ok", 0),
               "no_chrome_root": counts.get("no-chrome-root", 0),
               "edge_p256_ca": sum((r.get("edge") or {}).get("status") in AT_RISK for r in judged),
               "windows_p256_root": sum((r.get("windows") or {}).get("status") in AT_RISK for r in judged),
               "windows_blocked": sum((r.get("windows") or {}).get("status") == "blocked" for r in judged),
               "pq": sum(bool(r.get("pq")) for r in judged), "site_key_p256": sum(bool(r.get("site_key_p256")) for r in judged),
               "by_p256_ca": dict(sorted(by_ca.items(), key=lambda kv: -kv[1]))}

    os.makedirs(a.out, exist_ok=True)
    hist_path = os.path.join(a.out, "history.json")
    history = json.load(open(hist_path)) if os.path.exists(hist_path) else []
    day = now.strftime("%Y-%m-%d")
    prev = next((h for h in reversed(history) if h["date"] != day), None)
    statuses = {h: (r["status"] if r["status"] != "error" else
                    (prev or {}).get("status", {}).get(h, "error")) for h, r in rows.items()}
    win = {h: (r.get("windows") or {}).get("status", "error") for h, r in rows.items()}
    win = {h: (s if s != "error" else (prev or {}).get("windows", {}).get(h, "ok")) for h, s in win.items()}
    changes = []
    if prev:
        for h, s in statuses.items():
            old = prev["status"].get(h)
            if old and old != s and "error" not in (old, s):
                changes.append({"host": h, "from": old, "to": s})
        for h, s in win.items():
            old = prev.get("windows", {}).get(h, "ok")
            if "windows" in prev and old != s and "error" not in (old, s):
                changes.append({"host": h, "from": old, "to": s, "for": "windows"})
    history = [h for h in history if h["date"] != day] + [
        {"date": day, "p256_ca": summary["p256_ca"], "checked": summary["checked"], "pq": summary["pq"],
         "windows_p256_root": summary["windows_p256_root"], "status": statuses,
         "windows": {h: s for h, s in win.items() if s != "ok"}}]

    latest = {"generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "cutoff": p256.CUTOFF.strftime("%Y-%m-%d"),
              "rule": p256.ANNOUNCEMENT, "store_version": p256.load_store().version, "summary": summary,
              "changes_since": prev["date"] if prev else None, "changes": changes,
              "groups": [{"name": g["name"], "sites": [rows[h] for h in g["hosts"]]} for g in groups]}
    with open(os.path.join(a.out, "latest.json"), "w") as fh:
        json.dump(latest, fh, indent=1)
    with open(hist_path, "w") as fh:
        json.dump(history, fh, separators=(",", ":"))
    print(json.dumps(summary, indent=1))
    for c in changes:
        print(f"changed: {c['host']} {c['from']} -> {c['to']}")
    errs = [r for r in rows.values() if r["status"] == "error"]
    for r in errs:
        print(f"error: {r['host']}: {r['error']}", file=sys.stderr)


if __name__ == "__main__":
    main()
