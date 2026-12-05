"""Refresh p256check/data/chrome_root_store.json from Chromium's source tree.

  python tools/update_root_store.py [--from-dir DIR]

Reads root_store.textproto (which roots, their constraints) and root_store.certs
(the PEM bodies) from chromium/src net/data/ssl/chrome_root_store, keeps only
trust_anchors, and records the store version (version_major).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

BASE = "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/"
OUT = os.path.join(os.path.dirname(__file__), "..", "p256check", "data", "chrome_root_store.json")
UA = {"User-Agent": "p256check-root-store-updater"}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read()


def parse_textproto(text: str) -> list[dict]:
    anchors = []
    for block in re.finditer(r"(?ms)^trust_anchors \{\n(.*?)^\}", text):
        body = block.group(1)
        sha = re.search(r'sha256_hex: "([0-9a-f]{64})"', body).group(1)
        rid = re.search(r"crs_root_id: (\d+)", body)
        cons = []
        for c in re.finditer(r"constraints: \{(.*?)\}", body, re.S):
            d = {}
            for k, v in re.findall(r'(\w+): "?([^"\n]+)"?', c.group(1)):
                d[k] = int(v) if v.isdigit() else v
            cons.append(d)
        anchors.append({"sha256": sha, "crs_root_id": int(rid.group(1)) if rid else None, "constraints": cons})
    return anchors


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-dir", help="read root_store.textproto/.certs from this folder instead of the network")
    a = ap.parse_args(argv)
    if a.from_dir:
        text = open(os.path.join(a.from_dir, "root_store.textproto")).read()
        pem = open(os.path.join(a.from_dir, "root_store.certs")).read()
    else:
        text = base64.b64decode(fetch(BASE + "root_store.textproto?format=TEXT")).decode()
        pem = base64.b64decode(fetch(BASE + "root_store.certs?format=TEXT")).decode()
    ders = {}
    for b64 in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S):
        der = base64.b64decode("".join(b64.split()))
        ders[hashlib.sha256(der).hexdigest()] = base64.b64encode(der).decode()
    anchors = parse_textproto(text)
    missing = [x["sha256"] for x in anchors if x["sha256"] not in ders]
    if missing:
        sys.exit(f"root_store.certs lacks {len(missing)} anchors: {missing[:3]}")
    for x in anchors:
        x["der"] = ders[x["sha256"]]
    version = re.search(r"^version_major: (\d+)", text, re.M)
    out = {"source": BASE, "version_major": int(version.group(1)) if version else None,
           "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "anchors": anchors}
    with open(OUT, "w") as fh:
        json.dump(out, fh, indent=0)
        fh.write("\n")
    print(f"{len(anchors)} trust anchors, version {out['version_major']}")


if __name__ == "__main__":
    main()
