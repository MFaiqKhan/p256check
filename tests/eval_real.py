"""Precision of p256check on real open-source projects.

Steps (each writes into tests/real/):
  fetch   shallow-clone the pinned projects in projects.json into a cache folder
          (P256CHECK_EVAL_CACHE, default ~/.cache/p256check-eval); records the commit ids
  scan    run the scanner on every project -> scan.json (all findings, per project)
  sample  draw a seeded random sample, the same number per project -> sample.json
          and a blind copy for the labeller -> to_label.json (no scanner evidence, no ranking)
  score   read labels.json (written by someone who has not seen the scanner) -> printed
          results and score.json
  recall-files  pick files that mention a scored algorithm, the same number per project, seeded
          -> recall_files.json (for a blind labeller, who writes recall_labels.json)
  recall-score  compare a run's scan with recall_labels.json

Every file but recall_files/recall_labels carries the run: scan_run2.json, sample_run2.json ...
A later run samples only findings no earlier run sampled.

A finding is "right" when the code at that line really uses, configures or names for use the
stated algorithm family. Parameter (key size, curve) and role (signature / key exchange) are
scored separately, only where the scanner stated one.

  python tests/eval_real.py fetch|scan|sample|score|recall-files|recall-score [--run N] [--show-wrong]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from p256check import catalog as C  # noqa: E402
from p256check.scan import scan_path  # noqa: E402

REAL = os.path.join(HERE, "real")
CACHE = os.environ.get("P256CHECK_EVAL_CACHE", os.path.expanduser("~/.cache/p256check-eval"))
CTX = 6


def _load(name):
    with open(os.path.join(REAL, name), encoding="utf-8") as fh:
        return json.load(fh)


def _save(name, obj):
    with open(os.path.join(REAL, name), "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


def _dir(p):
    return os.path.join(CACHE, f"{p['name']}@{p['ref']}")


def fetch(_a):
    cfg = _load("projects.json")
    os.makedirs(CACHE, exist_ok=True)
    got = {}
    for p in cfg["projects"]:
        d = _dir(p)
        if not os.path.isdir(os.path.join(d, ".git")):
            print(f"clone {p['name']} {p['ref']}", flush=True)
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", p["ref"], p["repo"], d], check=True,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        sha = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True,
                             check=True).stdout.strip()
        got[p["name"]] = {"ref": p["ref"], "commit": sha}
    _save("fetched.json", got)
    print(json.dumps(got, indent=1))


def _r(name, a):
    return f"{name}_run{a.run}.json"


def scan(a):
    cfg = _load("projects.json")
    out = {}
    for p in cfg["projects"]:
        found, stats = scan_path(_dir(p))
        out[p["name"]] = {"stats": stats, "findings": [f.to_dict() for f in found]}
        by = {}
        for f in found:
            by[f.context] = by.get(f.context, 0) + 1
        print(f"{p['name']:18} {stats['files']:6} files {len(found):5} findings {by} {stats['seconds']} s", flush=True)
    _save(_r("scan", a), out)


def _snippet(p, path, line):
    fp = os.path.join(_dir(p), path)
    if line is None or not os.path.isfile(fp):
        return None
    with open(fp, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().split("\n")
    lo, hi = max(1, line - CTX), min(len(lines), line + CTX)
    return "\n".join(f"{'>>' if i == line else '  '} {i:5} | {lines[i - 1][:240]}" for i in range(lo, hi + 1))


ROLE_WORDS = {C.SIG: "signature", C.KEX: "key exchange / key encryption", C.HASH: "hash or MAC",
              C.CIPHER: "cipher", C.UNKNOWN: None}


def _earlier_ids(a):
    seen = set()
    for n in range(1, int(a.run)):
        try:
            seen |= {r["id"] for r in _load(f"sample_run{n}.json")}
        except FileNotFoundError:
            pass
    return seen


def _sid(p, f):
    return hashlib.sha256(f"{p['name']}|{f['path']}|{f['line']}|{f['family']}|{f.get('param')}"
                          .encode()).hexdigest()[:10]


def sample(a):
    cfg = _load("projects.json")
    scanned = _load(_r("scan", a))
    seen = _earlier_ids(a)
    rows, blind = [], []
    for p in cfg["projects"]:
        fs = sorted((f for f in scanned[p["name"]]["findings"] if _sid(p, f) not in seen),
                    key=lambda f: (f["path"], f["line"] or 0, f["family"], f.get("param") or ""))
        rng = random.Random(f"{cfg['seed']}:{p['name']}" if a.run == "1" else f"{cfg['seed']}:run{a.run}:{p['name']}")
        pick = sorted(rng.sample(range(len(fs)), min(cfg["per_project"], len(fs))))
        for i in pick:
            f = fs[i]
            sid = _sid(p, f)
            rows.append({"id": sid, "project": p["name"], "population": len(fs), **f})
            blind.append({"id": sid, "project": p["name"], "language": p["lang"], "path": f["path"],
                          "line": f["line"], "layer": f["layer"],
                          "claim": {"algorithm": f["family"], "parameter": f.get("param"),
                                    "used_for": ROLE_WORDS.get(f.get("role"), f.get("role"))},
                          "snippet": _snippet(p, f["path"], f["line"])})
    _save(_r("sample", a), rows)
    _save(_r("to_label", a), blind)
    print(f"{len(rows)} findings sampled from {len(cfg['projects'])} projects")


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def _fmt(k, n):
    p, lo, hi = wilson(k, n)
    return f"{k}/{n} = {p:.2f} (95% CI {lo:.2f}-{hi:.2f})" if n else "n/a"


def score(a):
    rows = {r["id"]: r for r in _load(_r("sample", a))}
    labels = {x["id"]: x for x in _load(_r("labels", a))}
    missing = set(rows) - set(labels)
    if missing:
        print(f"unlabelled: {len(missing)}", file=sys.stderr)
    res = {"overall": [0, 0], "code_only": [0, 0], "param": [0, 0], "role": [0, 0], "unclear": 0,
           "by_project": {}, "by_layer": {}, "by_family": {}, "wrong": []}
    strata = {}
    for sid, r in rows.items():
        lab = labels.get(sid)
        if not lab:
            continue
        v = lab["verdict"]
        if v == "unclear":
            res["unclear"] += 1
            continue
        ok = v == "right"
        for key, bucket in (("by_project", r["project"]), ("by_layer", r["layer"]), ("by_family", r["family"])):
            res[key].setdefault(bucket, [0, 0])
            res[key][bucket][0] += ok
            res[key][bucket][1] += 1
        res["overall"][0] += ok
        res["overall"][1] += 1
        if r["context"] == "code":
            res["code_only"][0] += ok
            res["code_only"][1] += 1
        s = strata.setdefault(r["project"], [0, 0, r["population"]])
        s[0] += ok
        s[1] += 1
        if ok and r.get("param") and lab.get("param_ok") is not None:
            res["param"][0] += bool(lab["param_ok"])
            res["param"][1] += 1
        if ok and r.get("role") not in (None, C.UNKNOWN) and lab.get("role_ok") is not None:
            res["role"][0] += bool(lab["role_ok"])
            res["role"][1] += 1
        if not ok:
            res["wrong"].append({"id": sid, "project": r["project"], "path": r["path"], "line": r["line"],
                                 "family": r["family"], "reason": lab.get("reason")})
    # population-weighted estimate (stratified by project)
    N = sum(s[2] for s in strata.values())
    est = sum(s[2] / N * s[0] / s[1] for s in strata.values())
    var = sum((s[2] / N) ** 2 * (s[0] / s[1]) * (1 - s[0] / s[1]) / s[1] * (1 - s[1] / s[2]) for s in strata.values()
              if s[2] > 1)
    res["weighted"] = {"precision": round(est, 3), "ci95": [round(max(0, est - 1.96 * math.sqrt(var)), 3),
                                                            round(min(1, est + 1.96 * math.sqrt(var)), 3)],
                       "population": N}
    print("Precision, every sampled finding counts once:", _fmt(*res["overall"]))
    print("Precision, weighted by findings per project: "
          f"{est:.2f} (95% CI {res['weighted']['ci95'][0]:.2f}-{res['weighted']['ci95'][1]:.2f}, {N} findings)")
    print("Precision, non-test code only:              ", _fmt(*res["code_only"]))
    print("Parameter right (where stated, finding right):", _fmt(*res["param"]))
    print("Role right (where stated, finding right):     ", _fmt(*res["role"]))
    print("Unclear (left out):", res["unclear"])
    for key in ("by_project", "by_layer", "by_family"):
        print(f"\n{key.replace('_', ' ')}:")
        for b, (k, n) in sorted(res[key].items(), key=lambda x: (x[1][0] / x[1][1], x[0])):
            print(f"  {b:20} {k}/{n}")
    if a.show_wrong:
        print("\nwrong:")
        for w in res["wrong"]:
            print(f"  {w['project']}:{w['path']}:{w['line']} {w['family']}: {w['reason']}")
    _save(_r("score", a), res)


RECALL_PER_PROJECT = 4
RECALL_MAX_LINES = 800
RECALL_WORDS = re.compile(
    r"(?i)rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|curve25519|secp\d|nistp|prime256|p-?256|p-?384|p-?521|\bdsa\b|"
    r"\bdss\b|diffie|\bdh\b|md5|sha-?1(?!\d)|\bdes\b|3des|des-?ede|triple.?des|\brc4\b|arcfour|blowfish|kyber|ml-?kem|"
    r"dilithium|ml-?dsa|sphincs|slh-?dsa|falcon")
# the families recall is scored on (as in eval_heldout.py)
SCORED = {"RSA", "ECDSA", "ECDH", "EdDSA", "X25519", "X448", "DH", "DSA", "ML-KEM", "ML-DSA", "SLH-DSA",
          "HYBRID-KEM", "HYBRID-SIG", "MD5", "SHA1", "DES", "3DES", "RC4", "Blowfish", "ECC"}


def recall_files(a):
    """Pick files that mention a scored algorithm: the same number per project, seeded. Written once."""
    from p256check import source
    from p256check.scan import SKIP_DIRS, VENDOR_DIRS
    cfg = _load("projects.json")
    picked = []
    for p in cfg["projects"]:
        root = _dir(p)
        cands = []
        for d, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and x not in VENDOR_DIRS)
            for f in sorted(files):
                ext = f.rsplit(".", 1)[-1].lower() if "." in f else ""
                if ext not in source.CODE:
                    continue
                fp = os.path.join(d, f)
                try:
                    text = open(fp, encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                if text.count("\n") <= RECALL_MAX_LINES and RECALL_WORDS.search(text):
                    cands.append(os.path.relpath(fp, root).replace(os.sep, "/"))
        rng = random.Random(f"{cfg['seed']}:recall:{p['name']}")
        for path in sorted(rng.sample(cands, min(RECALL_PER_PROJECT, len(cands)))):
            picked.append({"project": p["name"], "ref": p["ref"], "language": p["lang"], "path": path,
                           "candidates_in_project": len(cands)})
    _save("recall_files.json", picked)
    print(f"{len(picked)} files picked")


def _fam_match(found, want):
    if found == want:
        return True
    if found == "ECC" and want in ("ECDSA", "ECDH"):
        return True
    return False


def recall_score(a):
    files = _load("recall_files.json")
    labels = _load("recall_labels.json")
    scanned = _load(_r("scan", a))
    want = [x for x in labels if x["family"] in SCORED]
    res = {"run": a.run, "positives": len(want), "strict": 0, "loose": 0, "by_project": {}, "misses": []}
    for x in want:
        fs = [f for f in scanned[x["project"]]["findings"] if f["path"] == x["path"] and f["line"]]
        strict = any(_fam_match(f["family"], x["family"]) and f["line"] == x["line"] for f in fs)
        loose = strict or any(_fam_match(f["family"], x["family"]) and abs(f["line"] - x["line"]) <= 2 for f in fs)
        res["strict"] += strict
        res["loose"] += loose
        b = res["by_project"].setdefault(x["project"], [0, 0])
        b[0] += loose
        b[1] += 1
        if not loose:
            res["misses"].append(x)
    # coarser: does the inventory list this algorithm for this file at all?
    units = {(x["project"], x["path"], x["family"]) for x in want}
    hit_units = set()
    for proj, path, fam in units:
        if any(f["path"] == path and _fam_match(f["family"], fam) for f in scanned[proj]["findings"]):
            hit_units.add((proj, path, fam))
    res["file_family"] = [len(hit_units), len(units)]
    res["file_family_missed"] = sorted(map(list, units - hit_units))
    by_fam = {}
    for x in want:
        b = by_fam.setdefault(x["family"], [0, 0])
        b[1] += 1
        b[0] += x not in res["misses"]
    res["by_family"] = by_fam
    n = res["positives"]
    print(f"run {a.run}: {len(files)} files, {n} labelled uses")
    print("  algorithm listed for the file:", _fmt(len(hit_units), len(units)))
    print("  recall, same line:   ", _fmt(res["strict"], n))
    print("  recall, within 2 lines:", _fmt(res["loose"], n))
    for proj, (k, m) in sorted(res["by_project"].items()):
        print(f"    {proj:20} {k}/{m}")
    print("  by family (within 2 lines):", ", ".join(f"{k} {v[0]}/{v[1]}" for k, v in sorted(by_fam.items())))
    if a.show_wrong:
        for u in res["file_family_missed"]:
            print("  file-level miss:", " ".join(u))
        for x in res["misses"]:
            print(f"  miss {x['project']}:{x['path']}:{x['line']} {x['family']}: {x.get('what', '')}")
    _save(_r("recall_score", a), res)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["fetch", "scan", "sample", "score", "recall-files", "recall-score"])
    ap.add_argument("--run", default="1")
    ap.add_argument("--show-wrong", action="store_true")
    a = ap.parse_args()
    {"fetch": fetch, "scan": scan, "sample": sample, "score": score, "recall-files": recall_files,
     "recall-score": recall_score}[a.step](a)


if __name__ == "__main__":
    main()
