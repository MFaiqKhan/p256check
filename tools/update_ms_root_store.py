"""Refresh p256check/data/microsoft_root_store.json: the roots Windows and Edge trust for TLS servers.

  python tools/update_ms_root_store.py [--csv FILE]

The list comes from CCADB's Microsoft report (IncludedCACertificateReportForMSFTCSV): roots with
Microsoft status "Included" or "NotBefore" and the Server Authentication EKU. The certificates come
from Microsoft's own download point (ctldl.windowsupdate.com, by SHA-1, as Windows fetches them)
and are checked against the SHA-256 fingerprint in the report.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

REPORT = "https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV"
CERT = "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/{}.crt"
OUT = os.path.join(os.path.dirname(__file__), "..", "p256check", "data", "microsoft_root_store.json")
UA = {"User-Agent": "p256check-root-store-updater"}


def fetch(url: str, tries=3) -> bytes:
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return r.read()
        except OSError:
            if i == tries - 1:
                raise
            time.sleep(2 * (i + 1))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="read the CCADB report from this file instead of the network")
    a = ap.parse_args(argv)
    text = open(a.csv, encoding="utf-8-sig").read() if a.csv else fetch(REPORT).decode("utf-8-sig")
    rows = [r for r in csv.DictReader(io.StringIO(text))
            if r["Microsoft Status"] in ("Included", "NotBefore") and "Server Authentication" in r["Microsoft EKUs"]]
    if len(rows) < 100:
        sys.exit(f"only {len(rows)} server-auth roots in the report: refusing to write")

    def one(r):
        der = fetch(CERT.format(r["SHA-1 Fingerprint"].upper()))
        if hashlib.sha256(der).hexdigest().upper() != r["SHA-256 Fingerprint"].upper():
            raise SystemExit(f"{r['CA Common Name or Certificate Name']}: downloaded certificate does not match "
                             "the report's SHA-256")
        return {"sha256": r["SHA-256 Fingerprint"].lower(), "ms_status": r["Microsoft Status"],
                "owner": r["CA Owner"], "der": base64.b64encode(der).decode()}

    with ThreadPoolExecutor(4) as ex:
        anchors = list(ex.map(one, rows))
    out = {"source": REPORT, "certs_from": CERT.format("<SHA-1>"),
           "fetched": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "anchors": anchors}
    with open(OUT, "w") as fh:
        json.dump(out, fh, indent=0)
        fh.write("\n")
    print(f"{len(anchors)} Microsoft server-auth roots "
          f"({sum(1 for x in anchors if x['ms_status'] == 'NotBefore')} with a NotBefore date)")


if __name__ == "__main__":
    main()
