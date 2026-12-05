"""p256check: will Chrome, Edge or Windows stop trusting your site's certificate chain in 2027?

  p256check HOST [HOST ...]             the P-256 CA rules (Chrome and Edge 15 March 2027, Windows 23 Feb 2027)
                                        plus post-quantum (ML-KEM) key exchange; same as `p256check check`
  p256check scan [PATH ...] [--tls host[:port]] [--ssh host[:port]] [--jwks URL|domain]
                 [--dnssec zone] [--domain example.com] [--profile dec2026|pqc] [-o DIR] [--json]
                 [--fail-on LEVEL]      cryptography inventory (CBOM) for the post-quantum move
  p256check mcp                         MCP server on stdio for coding agents
  p256check serve [DIR] [--port N]      the scoreboard page plus the live checker API
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime

from . import __version__, cbom, profiles, report
from .model import merge, PRIORITY_ORDER
from .scan import scan_path


def check_main(argv):
    """p256check HOST [HOST ...]: Chrome's 15 March 2027 P-256 CA rule plus post-quantum key exchange."""
    from . import p256
    ap = argparse.ArgumentParser(prog="p256check", description="Will Chrome, Edge or Windows stop trusting this site in 2027? "
                                 "Builds the certificate path to a Chrome root and reads every CA key on it; also "
                                 "checks whether the server accepts an ML-KEM (post-quantum) key exchange.")
    ap.add_argument("hosts", nargs="+", metavar="HOST[:PORT]")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--no-pq", action="store_true", help="skip the key exchange probe")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--exit-zero", action="store_true", help="exit 0 even when a site is blocked")
    a = ap.parse_args(argv)
    results = []
    for h in a.hosts:
        try:
            results.append(p256.check(h, a.timeout, pq=not a.no_pq))
        except p256.CheckError as e:
            results.append({"target": h, "error": str(e)})
        if not a.json:
            print(p256.render(results[-1], color=sys.stdout.isatty()) + "\n")
    if a.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=1))
    else:
        print(f"Rule: {p256.ANNOUNCEMENT}  (Chrome Root Store version {p256.load_store().version})")
    if any("error" in r for r in results):
        return 2
    if not a.exit_zero and any(r["status"] in ("blocked", "renewal-at-risk") for r in results):
        return 1
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0 if argv else 2
    if argv[0] == "--version":
        print(f"p256check {__version__}")
        return 0
    if argv[0] == "check":
        return check_main(argv[1:])
    if argv[0] == "scan":
        return scan_main(argv[1:])
    if argv[0] == "mcp":
        from . import mcp
        return mcp.serve()
    if argv[0] == "serve":
        from . import web
        sp = argparse.ArgumentParser(prog="p256check serve", description="Serve the scoreboard page and the "
                                     "live checker (/api/check) on one port.")
        sp.add_argument("site", nargs="?", default="docs", help="folder with index.html (default: docs)")
        sp.add_argument("--port", type=int, default=8080)
        sp.add_argument("--bind", default="127.0.0.1")
        x = sp.parse_args(argv[1:])
        return web.serve(os.path.abspath(x.site), x.port, x.bind)
    return check_main(argv)


def scan_main(argv):
    """p256check scan PATH ...: the cryptography inventory and post-quantum ranking."""
    ap = argparse.ArgumentParser(prog="p256check scan", description="Find the cryptography a project uses and rank it "
                                 "for the post-quantum move. Writes cbom.json (CycloneDX 1.6) and report.html.")
    ap.add_argument("paths", nargs="*", help="folders, files, archives (.jar .whl .zip .tgz) or binaries")
    ap.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                    help="probe a TLS server: key exchange groups and certificate chain (~12 handshakes)")
    ap.add_argument("--ssh", action="append", default=[], metavar="HOST[:PORT]",
                    help="probe an SSH server: offered key exchange and host key algorithms, host keys")
    ap.add_argument("--jwks", action="append", default=[], metavar="URL|DOMAIN",
                    help="read an OpenID provider's discovery document and JSON Web Key Set")
    ap.add_argument("--dnssec", action="append", default=[], metavar="ZONE",
                    help="read a zone's DNSSEC keys (DNSKEY) through the system resolver")
    ap.add_argument("--resolver", help="DNS server for --dnssec (default: from /etc/resolv.conf)")
    ap.add_argument("--domain", action="append", default=[], metavar="DOMAIN",
                    help="shortcut: --tls DOMAIN --jwks DOMAIN --dnssec DOMAIN (SSH stays explicit)")
    ap.add_argument("--profile", choices=profiles.PROFILES, default="dec2026",
                    help="ranking: dec2026 (default; 256-bit curves suspect after the 2 Dec 2026 NSA advisory) "
                         "or pqc (quantum-only timeline, NIST IR 8547)")
    ap.add_argument("-o", "--out", default="p256check-out", help="output folder (default: p256check-out)")
    ap.add_argument("--json", action="store_true", help="print findings as JSON instead of the summary")
    ap.add_argument("--vendored", action="store_true", help="also scan node_modules, vendor, .venv, target ...")
    ap.add_argument("--no-binaries", action="store_true", help="skip compiled files")
    ap.add_argument("--no-write", action="store_true", help="do not write cbom.json/report.html")
    ap.add_argument("--fail-on", choices=["fix-now", "suspect-now", "high", "medium"], help="exit 1 if anything at this level or "
                    "worse is found in non-test code (for CI)")
    ap.add_argument("--limit", type=int, default=12, help="rows per section in the terminal (default 12)")
    ap.add_argument("--version", action="version", version=f"p256check {__version__}")
    a = ap.parse_args(argv)
    profiles.set_profile(a.profile)
    for d in a.domain:
        a.tls.append(d)
        a.jwks.append(d)
        a.dnssec.append(d)
    probes = a.tls or a.ssh or a.jwks or a.dnssec
    if not a.paths and not probes:
        a.paths = ["."]

    opts = {"vendored": a.vendored, "binaries": not a.no_binaries}
    findings, stats = [], {"files": 0, "bytes": 0, "seconds": 0.0}
    for p in a.paths:
        if not os.path.exists(p):
            print(f"p256check: {p}: no such file or folder", file=sys.stderr)
            return 2
        f, s = scan_path(p, opts)
        if len(a.paths) > 1:
            for x in f:
                x.path = f"{os.path.basename(os.path.abspath(p))}/{x.path}"
        findings += f
        for k in ("files", "bytes", "seconds"):
            stats[k] = round(stats[k] + s.get(k, 0), 2)
    from . import anchors, tls
    tls_reports = []
    runs = [(tls.probe, t, "tls") for t in a.tls] + [(anchors.probe_ssh, t, "ssh") for t in a.ssh] \
        + [(anchors.probe_jwks, t, "jwks") for t in a.jwks] \
        + [(lambda z: anchors.probe_dnssec(z, a.resolver), t, "dnssec") for t in a.dnssec]
    for fn, t, kind in runs:
        f, r = fn(t)
        r.setdefault("kind", kind)
        findings += f
        tls_reports.append(r)
    findings = merge(findings)
    target = ", ".join(a.paths + [f"{k}://{t}" for _, t, k in runs])

    if a.json:
        print(json.dumps({"target": target, "profile": a.profile, "stats": stats, "probes": tls_reports,
                          "findings": [f.to_dict() for f in findings]}, indent=1, default=str))
    else:
        print(report.terminal(findings, stats, target, tls_reports, a.limit, color=sys.stdout.isatty()))

    if not a.no_write:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "cbom.json"), "w") as fh:
            json.dump(cbom.build(findings, target, stats), fh, indent=1, default=str)
        with open(os.path.join(a.out, "report.html"), "w") as fh:
            fh.write(report.html_report(findings, stats, target, tls_reports,
                                        datetime.now().strftime("%Y-%m-%d %H:%M")))
        if not a.json:
            print(f"\nWrote {a.out}/cbom.json and {a.out}/report.html")

    if a.fail_on:
        worst = PRIORITY_ORDER.index(a.fail_on)
        if any(PRIORITY_ORDER.index(f.priority) <= worst and f.context == "code" for f in findings):
            return 1
    return 0


def entry():
    sys.exit(main())


if __name__ == "__main__":
    entry()
