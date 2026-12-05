"""Score p256check against the independently written corpus in tests/heldout/.

Split (fixed before the first run): files in sorted order, even index = tuning
set, odd index = held-out set. Only the tuning set may be read while changing
rules. Scoring:
  recall      a labeled positive counts as found if a finding in the same file
              has a matching family within +-TOL lines (strict: 0, loose: 2).
              An EC key of unseen use (scanner family ECC) matches ECDSA or ECDH.
  false hits  findings on a line labeled as a negative (trap).
  extra       findings on lines that are neither labeled nor traps (unscored;
              the corpus does not label imports, type names, key-file paths).

  python tests/eval_heldout.py [--split all|tune|held] [--show-misses] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from p256check.scan import scan_path  # noqa: E402

CORPUS = os.path.join(HERE, "heldout")
SCORED = {"RSA", "ECDSA", "ECDH", "EdDSA", "X25519", "X448", "DH", "DSA", "ML-KEM", "ML-DSA", "SLH-DSA",
          "HYBRID-KEM", "MD5", "SHA1", "DES", "3DES", "RC4", "ECC"}


def compatible(found, label):
    if found == label:
        return True
    return found == "ECC" and label in ("ECDSA", "ECDH")


def norm_param(p):
    return str(p).lower().replace("-", "").replace("_", "").replace("p256", "p256") if p is not None else None


def split_files():
    files = sorted(os.path.relpath(os.path.join(d, f), CORPUS).replace(os.sep, "/")
                   for d, _, fs in os.walk(os.path.join(CORPUS, "src")) for f in fs)
    return {f: ("tune" if i % 2 == 0 else "held") for i, f in enumerate(files)}


def evaluate(split="all", tol_loose=2):
    with open(os.path.join(CORPUS, "labels.json")) as fh:
        labels = json.load(fh)
    which = split_files()
    keep = lambda f: split == "all" or which.get(f) == split
    findings, _ = scan_path(os.path.join(CORPUS, "src"))
    for f in findings:
        f.path = "src/" + f.path
    findings = [f for f in findings if keep(f.path) and f.family in SCORED]
    pos = [p for p in labels["positives"] if keep(p["file"])]
    neg = [n for n in labels["negatives"] if keep(n["file"])]

    res = {"split": split, "files": sum(1 for f in which if keep(f)), "positives": len(pos), "negatives": len(neg)}
    misses = []
    for tol, name in ((0, "strict"), (tol_loose, "loose")):
        hit = 0
        param_ok = param_n = role_ok = role_n = 0
        for p in pos:
            m = [f for f in findings if f.path == p["file"] and f.line is not None
                 and abs(f.line - p["line"]) <= tol and compatible(f.family, p["algorithm"])]
            if m:
                hit += 1
                if tol == 0:
                    if p.get("param") is not None:
                        param_n += 1
                        if any(norm_param(f.param) == norm_param(p["param"]) for f in m):
                            param_ok += 1
                    if p.get("role") not in (None, "unknown"):
                        role_n += 1
                        if any(f.role == p["role"] for f in m):
                            role_ok += 1
            elif tol == tol_loose:
                misses.append(p)
        res[f"recall_{name}"] = round(hit / len(pos), 3) if pos else None
        res[f"found_{name}"] = hit
        if tol == 0:
            res["param_correct"] = f"{param_ok}/{param_n}"
            res["role_correct"] = f"{role_ok}/{role_n}"
    neg_lines = {(n["file"], n["line"]) for n in neg}
    false_hits = [f for f in findings if (f.path, f.line) in neg_lines]
    res["traps_hit"] = len({(f.path, f.line) for f in false_hits})
    res["trap_rate"] = round(res["traps_hit"] / len(neg), 3) if neg else None
    pos_lines = {(p["file"], p["line"] + d) for p in labels["positives"] for d in range(-tol_loose, tol_loose + 1)}
    extra = [f for f in findings if (f.path, f.line) not in pos_lines and (f.path, f.line) not in neg_lines]
    res["extra_unscored"] = len(extra)
    return res, misses, false_hits, extra


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="all", choices=["all", "tune", "held"])
    ap.add_argument("--show-misses", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.show_misses and a.split != "tune":
        sys.exit("--show-misses only on the tuning split (the held-out files stay unread)")
    res, misses, false_hits, extra = evaluate(a.split)
    print(json.dumps(res, indent=1))
    if a.show_misses:
        for p in misses:
            print("MISS ", p["file"], p["line"], p["algorithm"], p.get("param"), p.get("role"))
        for f in false_hits:
            print("TRAP ", f.path, f.line, f.family, "|", f.evidence[:80])
        for f in extra:
            print("EXTRA", f.path, f.line, f.family, f.param, "|", f.evidence[:80])


if __name__ == "__main__":
    main()
