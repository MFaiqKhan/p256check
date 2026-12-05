"""Terminal summary and a one-file HTML report."""
from __future__ import annotations

import html
from collections import Counter

from . import catalog as C
from .model import NOW, SUSPECT, HIGH, MEDIUM, READY, INFO, PRIORITY_ORDER
from . import profiles

ADVICE = {
    "RSA": "Key transport/encryption: move to ML-KEM-768 (hybrid X25519MLKEM768 in TLS). Signatures: ML-DSA-65, "
           "or keep RSA during the transition behind an algorithm switch.",
    "ECDH": "Use a hybrid KEM (X25519MLKEM768 / SecP256r1MLKEM768) so security holds if either part holds.",
    "X25519": "Use the hybrid X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (OpenSSH 9.9+).",
    "DH": "Finite-field DH: replace with a hybrid KEM.",
    "ECDSA": "Plan ML-DSA-65 (FIPS 204); certificates follow your CA's PQC roadmap.",
    "EdDSA": "Plan ML-DSA; for SSH keys, follow OpenSSH's PQ signature support as it lands.",
    "DSA": "DSA is already withdrawn (FIPS 186-5): replace now with ECDSA/Ed25519, then ML-DSA.",
    "ECC": "EC key with unseen use: check whether it signs (ECDSA → ML-DSA) or agrees keys (ECDH → hybrid KEM).",
    "MD5": "Replace with SHA-256 or SHA-3 (non-security checksums can stay but should be labelled).",
    "SHA1": "Replace with SHA-256 or SHA-3.",
    "DES": "Replace with AES-256-GCM.", "3DES": "Replace with AES-256-GCM.", "RC4": "Replace with AES-GCM or ChaCha20-Poly1305.",
    "ML-KEM": "Check the parameter set (768 or 1024) and that it is FIPS 203 ML-KEM, not draft Kyber.",
    "HYBRID-KEM": "Good. Drop draft Kyber (0x6399) groups if any are listed.",
    "HYBRID-SIG": "Good: a composite ML-DSA signature holds if either part holds.",
}

# dec2026: the advice changes because a move to a 256-bit curve is now a move into the suspect set
ADVICE_DEC2026 = {
    "RSA": "Do not migrate RSA to P-256, ES256, X25519 or Ed25519: those are the curves the advisory flags. "
           "Key exchange: hybrid X25519MLKEM768 / mlkem768x25519-sha256. Signatures: ML-DSA-65, or RSA-3072 / "
           "P-384 as a stopgap. RSA-2048 roots: reissue at 3072+.",
    "ECDSA": "P-256 / ES256: move signatures to ML-DSA (or a composite ML-DSA + classical), stopgap P-384 (ES384) "
             "or RSA-3072. JWT: publish the new key next to the old one in the JWKS, sign with it, retire the old.",
    "EdDSA": "Ed25519: SSH keys to ssh-mldsa44-ed25519 (OpenSSH 10.6+, rotate host keys with UpdateHostKeys); "
             "elsewhere ML-DSA or Ed448/P-384 as a stopgap.",
    "ECDH": "Small-curve ECDH: hybrid X25519MLKEM768 or SecP384r1MLKEM1024. The ML-KEM half carries the security "
            "if the curve half is weak.",
    "X25519": "Plain X25519: move to X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (OpenSSH 9.9+).",
    "ECC": "EC key with unseen use: check the curve. 256-bit curves are suspect; P-384/P-521 are the stopgap.",
}


def advice(fam):
    if profiles.current() == "dec2026" and fam in ADVICE_DEC2026:
        return ADVICE_DEC2026[fam]
    return ADVICE.get(fam)


def summarize(findings):
    main = [f for f in findings if f.context in ("code",)]
    other = [f for f in findings if f.context not in ("code",)]
    return Counter(f.priority for f in main), main, other


def _short(f):
    loc = f.path + (f":{f.line}" if f.line else "")
    alg = f.family + (f" {f.param}" if f.param and f.param.lower() != f.family.lower() else "")
    return alg, loc


def terminal(findings, stats, target, tls_reports=(), limit=12, color=True):
    def c(code, s):
        return f"\033[{code}m{s}\033[0m" if color else s
    counts, main, other = summarize(findings)
    lines = [c("1", f"p256check: {target}") + f"  ({stats.get('files', 0)} files, {stats.get('seconds', 0)} s)", ""]
    shown = (NOW, SUSPECT, HIGH, MEDIUM, READY) if profiles.current() == "dec2026" else (NOW, HIGH, MEDIUM, READY)
    tile = "  ".join(f"{profiles.titles()[p][0]}: {c('1', counts.get(p, 0))}" for p in shown)
    lines.append(tile + f"   (+{len(other)} in tests/vendored/libraries)")
    colors = {NOW: "31", SUSPECT: "35", HIGH: "31", MEDIUM: "33", READY: "32", INFO: "2"}
    lines[0] += c("2", f"  profile {profiles.current()}")
    for p in shown:
        items = [f for f in main if f.priority == p]
        if not items:
            continue
        lines += ["", c(colors[p] + ";1", profiles.titles()[p][0].upper()) + c("2", "  " + profiles.titles()[p][1][:110])]
        for f in items[:limit]:
            alg, loc = _short(f)
            role = "" if f.role in (C.UNKNOWN, None) else f" [{f.role}]"
            lines.append(f"  {alg + role:<34} {loc:<48} {c('2', (f.evidence or '')[:60])}")
        if len(items) > limit:
            lines.append(c("2", f"  … {len(items) - limit} more (see the HTML report or --json)"))
    libs = sorted({(f.extra or {}).get("package", "") + " " + str((f.extra or {}).get("version") or "")
                   for f in findings if f.layer == "dependency" and f.family == "LIB"})
    if libs:
        lines += ["", c("1", "Crypto libraries: ") + ", ".join(x.strip() for x in libs[:15])
                  + (f" … +{len(libs) - 15}" if len(libs) > 15 else "")]
    for r in tls_reports:
        lines += ["", c("1", f"{r.get('kind', 'tls').upper()} {r['target']}: ") + probe_line(r)]
    return "\n".join(lines)


def probe_line(r):
    """One line per probe for the terminal and the HTML table."""
    if r.get("error"):
        return f"error: {r['error']}"
    k = r.get("kind", "tls")
    if k == "tls":
        s = (f"accepts {', '.join(r.get('supported', [])) or 'none of the probed groups'}; "
             f"prefers {r.get('preferred') or '?'}")
        if r.get("chain"):
            s += f"; chain: {' > '.join(r['chain'])}"
        if r.get("chrome_p256"):
            s += f"; Chrome 15 March 2027 P-256 CA rule: {r['chrome_p256']}"
        return s
    if k == "ssh":
        pq = [x for x in r.get("kex", []) if "mlkem" in x or "sntrup" in x]
        s = f"{r.get('banner', '')}; PQ key exchange: {', '.join(pq) or 'none'}"
        if r.get("host_keys"):
            s += f"; host keys: {', '.join(r['host_keys'])}"
        return s
    if k == "jwks":
        if r.get("not_found"):
            return "no OpenID provider or JWKS here (" + "; ".join(r.get("tried", [])) + ")"
        return f"{len(r.get('keys', []))} keys at {r.get('jwks_uri')}: {', '.join(r.get('keys', [])[:6])}"
    if k == "dnssec":
        if not r.get("signed"):
            return "not signed (no DNSKEY records)"
        return "; ".join(sorted(set(r.get("keys", []))))
    return ""


CSS = """
:root{--bg:#fff;--fg:#1d1d1f;--mute:#6e6e73;--line:#e5e5ea;--now:#c62828;--high:#d84315;--med:#b26a00;
--ready:#2e7d32;--info:#607d8b;--chip:#f2f2f7}
@media (prefers-color-scheme:dark){:root{--bg:#141416;--fg:#f2f2f7;--mute:#a1a1a6;--line:#2c2c30;
--chip:#232327;--now:#ff6b6b;--high:#ff8a50;--med:#ffb74d;--ready:#66bb6a;--info:#90a4ae}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;
background:var(--bg);color:var(--fg)}main{max-width:1100px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 6px}.mute{color:var(--mute)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.tile{border:1px solid var(--line);border-radius:12px;padding:14px 16px}.tile b{display:block;font-size:30px;
font-variant-numeric:tabular-nums}.tile span{color:var(--mute);font-size:13px}
.p-fix-now b{color:var(--now)}.p-suspect-now b{color:#8e24aa}.p-high b{color:var(--high)}.p-medium b{color:var(--med)}.p-ready b{color:var(--ready)}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:7px 8px;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mute);font-weight:600}
td code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.chip{display:inline-block;background:var(--chip);border-radius:6px;padding:1px 7px;font-size:12px;margin-right:4px}
.adv{border-left:3px solid var(--line);padding:4px 12px;margin:8px 0;color:var(--mute)}
details{margin-top:10px}summary{cursor:pointer;color:var(--mute)}
"""


def html_report(findings, stats, target, tls_reports=(), generated=""):
    counts, main, other = summarize(findings)
    e = html.escape
    out = [f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport "
           f"content='width=device-width,initial-scale=1'><title>Crypto inventory: {e(target)}</title>"
           f"<style>{CSS}</style></head><body><main>",
           f"<h1>Cryptography inventory and post-quantum readiness</h1>",
           f"<div class=mute>{e(target)} · {stats.get('files', 0)} files scanned · profile {e(profiles.current())} · {e(generated)}</div>",
           "<div class=tiles>"]
    shown = (NOW, SUSPECT, HIGH, MEDIUM, READY) if profiles.current() == "dec2026" else (NOW, HIGH, MEDIUM, READY)
    for p in shown:
        out.append(f"<div class='tile p-{p}'><b>{counts.get(p, 0)}</b><span>{e(profiles.titles()[p][0])}</span></div>")
    out.append(f"<div class='tile'><b>{len(other)}</b><span>in tests, vendored code, libraries</span></div></div>")

    fams = Counter(f.family for f in main if f.priority in (NOW, SUSPECT, HIGH, MEDIUM))
    if fams:
        out.append("<h2>What to change</h2>")
        for fam, n in fams.most_common():
            if advice(fam):
                out.append(f"<div class=adv><b>{e(fam)}</b> ({n} place{'s' if n != 1 else ''}): {e(advice(fam))}</div>")

    def table(items):
        rows = ["<table><tr><th>Algorithm</th><th>Use</th><th>Where</th><th>Evidence</th></tr>"]
        for f in items:
            alg, loc = _short(f)
            chips = f"<span class=chip>{e(f.layer)}</span>" + (
                f"<span class=chip>{e(f.confidence)} confidence</span>" if f.confidence != "high" else "")
            note = f"<div class=mute>{e(f.note)}</div>" if f.note else ""
            note += f"<div class=mute><i>{e(f.why)}</i></div>"
            rows.append(f"<tr><td><b>{e(alg)}</b></td><td>{e(f.role or '')}</td><td><code>{e(loc)}</code>"
                        f"<div>{chips}</div></td><td><code>{e(f.evidence or '')}</code>{note}</td></tr>")
        rows.append("</table>")
        return "".join(rows)

    for p in PRIORITY_ORDER:
        items = [f for f in main if f.priority == p]
        if items:
            out.append(f"<h2>{e(profiles.titles()[p][0])} · {len(items)}</h2><div class=mute>{e(profiles.titles()[p][1])}</div>")
            out.append(table(items))
    if tls_reports:
        out.append("<h2>Live endpoints</h2><table><tr><th>Probe</th><th>Endpoint</th><th>Result</th></tr>")
        for r in tls_reports:
            out.append(f"<tr><td>{e(r.get('kind', 'tls').upper())}</td><td><code>{e(r['target'])}</code></td>"
                       f"<td>{e(probe_line(r))}</td></tr>")
        out.append("</table>")
    if other:
        out.append(f"<details><summary>{len(other)} findings in tests, vendored code and libraries</summary>")
        out.append(table(other) + "</details>")
    out.append("<p class=mute style='margin-top:40px'>Generated by p256check. Pattern-based: confirm high-priority "
               "items by reading the code. Absence of findings is not proof of absence (algorithms chosen at "
               "runtime, from config files outside this tree, or inside stripped binaries can be missed).</p>")
    out.append("</main></body></html>")
    return "".join(out)
