"""MCP server on stdio (JSON-RPC 2.0, one message per line) for coding agents.

  claude mcp add p256check -- uvx p256check mcp

Tools:
  chrome_p256_check   will Chrome block these sites on 15 March 2027 (P-256 CA rule), plus ML-KEM key exchange
  scan_code           cryptography inventory of a folder, archive or binary, ranked for the post-quantum move
  probe_endpoints     TLS / SSH / OpenID (JWKS) / DNSSEC keys of live servers, ranked the same way
"""
from __future__ import annotations

import contextlib
import json
import os
import sys

from . import __version__, p256, profiles
from .model import PRIORITY_ORDER, merge

SUPPORTED = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

TOOLS = [
    {"name": "chrome_p256_check",
     "description": "Check whether Chrome and Edge (15 March 2027: any CA certificate with an ECDSA P-256 key) "
                    "or Windows (23 February 2027: P-256 roots) will stop trusting a site's certificate chain. "
                    "Builds the path to a trusted root (fetching missing intermediates, checking signatures), reads "
                    "every CA key on it, looks for a second certificate of the other kind (RSA next to ECDSA), "
                    "reads HSTS and CAA for sites at risk, and returns concrete steps ('advice') that cite the "
                    "CA's own notices. With subdomains=true, also checks every host name under each domain found "
                    "in Certificate Transparency logs.",
     "inputSchema": {"type": "object", "properties": {
         "hosts": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 50,
                   "description": "host names, optionally host:port"},
         "subdomains": {"type": "boolean", "description": "treat each host as a domain and check every name "
                        "under it from Certificate Transparency (crt.sh, Cert Spotter)"},
         "max_hosts": {"type": "integer", "minimum": 1, "maximum": 300,
                       "description": "with subdomains: names checked per domain (default 100)"}},
         "required": ["hosts"]}},
    {"name": "scan_code",
     "description": "Inventory the cryptography in a local folder, file, archive (.jar .whl .zip .tgz) or binary: "
                    "source code in many languages, dependencies, keys and certificates, config files and compiled "
                    "code. Each finding has an algorithm, parameter, location and a priority (fix-now, "
                    "suspect-now, high, medium, ready, info) with the reason.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "folder or file to scan (default: current folder)"},
         "profile": {"type": "string", "enum": list(profiles.PROFILES),
                     "description": "dec2026 (default; 256-bit curves suspect after the 2 Dec 2026 NSA advisory) "
                                    "or pqc (quantum-only timeline)"},
         "include_tests": {"type": "boolean", "description": "also list findings in tests and vendored code"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "max findings (default 100)"}}}},
    {"name": "probe_endpoints",
     "description": "Read the keys live servers use: TLS (key exchange groups and the certificate chain, with the "
                    "Chrome 15 March 2027 P-256 CA verdict), SSH (key exchange and host keys), OpenID Connect "
                    "token-signing keys (JWKS) and DNSSEC zone keys. 'domain' is a shortcut for tls + jwks + dnssec.",
     "inputSchema": {"type": "object", "properties": {
         "domain": {"type": "array", "items": {"type": "string"}},
         "tls": {"type": "array", "items": {"type": "string"}},
         "ssh": {"type": "array", "items": {"type": "string"}},
         "jwks": {"type": "array", "items": {"type": "string"}},
         "dnssec": {"type": "array", "items": {"type": "string"}},
         "profile": {"type": "string", "enum": list(profiles.PROFILES)}}}},
]


def _findings_text(findings, limit):
    rows = [f.to_dict() for f in findings[:limit]]
    counts = {}
    for f in findings:
        counts[f.priority] = counts.get(f.priority, 0) + 1
    order = {p: counts[p] for p in PRIORITY_ORDER if p in counts}
    return order, rows


def tool_chrome_p256_check(args):
    hosts = args.get("hosts") or []
    if isinstance(hosts, str):
        hosts = [hosts]
    out, text = [], []
    if args.get("subdomains"):
        import argparse
        from .__main__ import render_subdomains, subdomain_report
        opts = argparse.Namespace(ct_source="auto", max_hosts=int(args.get("max_hosts") or 100), timeout=6.0,
                                  no_pq=True, quick=False, workers=8)
        for h in hosts[:10]:
            rep = subdomain_report(h, opts)
            text.append(render_subdomains(rep))
            out.append({k: v for k, v in rep.items() if k != "results"} | {"results": [
                p256.row(r) | {"port": r["port"]} if "status" in r else {"host": r.get("target"), "status": "error",
                                                                         "error": r.get("error")}
                for r in rep["results"]]})
        return "\n\n".join(text), {"domains": out}
    for h in hosts[:50]:
        try:
            r = p256.check(h, extras=True)
            out.append(p256.row(r) | {"port": r["port"]})
            text.append(p256.render(r))
        except p256.CheckError as e:
            out.append({"host": h, "status": "error", "error": str(e)})
            text.append(f"{h}: error: {e}")
    text.append(f"Rule: {p256.ANNOUNCEMENT} (Chrome Root Store version {p256.load_store().version}). "
                "Statuses: blocked = valid past the cutoff with a P-256 CA key; renewal-at-risk = P-256 CA key, "
                "certificate expires first (the next one must come from a CA without a P-256 key); alt-path = "
                "another path avoids it; ok; no-chrome-root.")
    return "\n\n".join(text), {"results": out}


def tool_scan_code(args):
    from .scan import scan_path
    path = os.path.abspath(os.path.expanduser(args.get("path") or "."))
    if not os.path.exists(path):
        raise ValueError(f"{path}: no such file or folder")
    profiles.set_profile(args.get("profile") or "dec2026")
    findings, stats = scan_path(path, {"vendored": False, "binaries": True})
    findings = merge(findings)
    if not args.get("include_tests"):
        findings = [f for f in findings if f.context == "code"]
    counts, rows = _findings_text(findings, int(args.get("limit") or 100))
    head = (f"Scanned {stats.get('files')} files in {path} ({stats.get('seconds')} s), profile "
            f"{profiles.current()}. Findings by priority: {json.dumps(counts)}. Showing {len(rows)}.")
    lines = [head] + [f"[{r['priority']}] {r['family']}{' ' + r['param'] if r.get('param') else ''} "
                      f"{r['path']}:{r.get('line') or ''} {r.get('role') or ''} - {r['why']}" for r in rows]
    return "\n".join(lines), {"path": path, "stats": stats, "counts": counts, "findings": rows}


def tool_probe_endpoints(args):
    from . import anchors, tls
    profiles.set_profile(args.get("profile") or "dec2026")
    lists = {k: list(args.get(k) or []) for k in ("tls", "ssh", "jwks", "dnssec")}
    for d in args.get("domain") or []:
        for k in ("tls", "jwks", "dnssec"):
            lists[k].append(d)
    runs = [(tls.probe, t, "tls") for t in lists["tls"]] + [(anchors.probe_ssh, t, "ssh") for t in lists["ssh"]] \
        + [(anchors.probe_jwks, t, "jwks") for t in lists["jwks"]] \
        + [(anchors.probe_dnssec, t, "dnssec") for t in lists["dnssec"]]
    if not runs:
        raise ValueError("give at least one of domain, tls, ssh, jwks, dnssec")
    findings, reports = [], []
    for fn, t, kind in runs[:40]:
        f, r = fn(t)
        r.setdefault("kind", kind)
        findings += f
        reports.append(r)
    findings = merge(findings)
    from .report import probe_line
    counts, rows = _findings_text(findings, 200)
    lines = [f"{r['kind'].upper()} {r.get('target')}: {probe_line(r)}" for r in reports]
    lines += [f"Findings by priority: {json.dumps(counts)}"]
    lines += [f"[{r['priority']}] {r['family']}{' ' + r['param'] if r.get('param') else ''} {r['path']} "
              f"{r.get('evidence') or ''} - {r['why']}" for r in rows]
    return "\n".join(lines), {"probes": reports, "counts": counts, "findings": rows}


HANDLERS = {"chrome_p256_check": tool_chrome_p256_check, "scan_code": tool_scan_code,
            "probe_endpoints": tool_probe_endpoints}


def handle(msg: dict):
    """One JSON-RPC message -> response dict, or None for notifications."""
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        want = params.get("protocolVersion")
        result = {"protocolVersion": want if want in SUPPORTED else SUPPORTED[1],
                  "capabilities": {"tools": {"listChanged": False}},
                  "serverInfo": {"name": "p256check", "version": __version__},
                  "instructions": "Use chrome_p256_check for 'will Chrome block my site on 15 March 2027', "
                                  "scan_code for the cryptography in a repository, probe_endpoints for live "
                                  "servers' keys. Results are measurements; base fixes on them."}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        if name not in HANDLERS:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
        try:
            with contextlib.redirect_stdout(sys.stderr):    # stdout carries only protocol messages
                text, data = HANDLERS[name](args)
            result = {"content": [{"type": "text", "text": text}], "structuredContent": data, "isError": False}
        except Exception as e:
            result = {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            if isinstance(msg, list):
                resp = [r for r in (handle(m) for m in msg) if r] or None
            else:
                resp = handle(msg)
        if resp:
            stdout.write(json.dumps(resp, default=str) + "\n")
            stdout.flush()
    return 0
