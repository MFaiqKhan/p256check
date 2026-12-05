"""Network layer: which key exchange groups a TLS server accepts, and its certificate.

Group support is probed with a TLS 1.3 ClientHello that offers one group and
an empty key_share list. A server that supports the group must answer with a
HelloRetryRequest naming it (RFC 8446 4.1.4); one that does not sends an
alert. No key material is generated, so the probe needs no crypto library.
"""
from __future__ import annotations

import os
import socket
import ssl
import struct

from . import catalog as C
from .artifacts import _cert_findings
from .catalog import TLS_GROUPS, classify
from .model import Finding

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

PROBE_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399, 0x001D, 0x0017, 0x0018, 0x001E]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808,
            0x0904, 0x0905, 0x0906]


def _ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


def client_hello(host: str, groups: list[int]) -> bytes:
    exts = b""
    if host and not host.replace(".", "").isdigit():
        name = host.encode("idna")
        sni = struct.pack(">BH", 0, len(name)) + name
        exts += _ext(0x0000, struct.pack(">H", len(sni)) + sni)
    g = b"".join(struct.pack(">H", x) for x in groups)
    exts += _ext(0x000A, struct.pack(">H", len(g)) + g)
    s = b"".join(struct.pack(">H", x) for x in SIG_ALGS)
    exts += _ext(0x000D, struct.pack(">H", len(s)) + s)
    exts += _ext(0x002B, b"\x02\x03\x04")          # supported_versions: TLS 1.3 only
    exts += _ext(0x0033, b"\x00\x00")              # key_share: no shares -> server must HRR
    exts += _ext(0x002D, b"\x01\x01")              # psk_key_exchange_modes
    suites = b"\x13\x01\x13\x02\x13\x03"
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + struct.pack(">H", len(suites)) + suites
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _recv(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def probe_groups(host: str, port: int, groups: list[int], timeout=6.0, connect: str | None = None) -> dict:
    """Send one ClientHello offering `groups`. Returns {'result': 'hrr'|'alert'|..., 'group': int|None}.
    `connect` is an address to dial instead of resolving `host` (the name still goes in SNI)."""
    try:
        with socket.create_connection((connect or host, port), timeout=timeout) as sock:
            sock.sendall(client_hello(host, groups))
            head = _recv(sock, 5)
            if len(head) < 5:
                return {"result": "closed"}
            ctype, _, ln = head[0], head[1:3], struct.unpack(">H", head[3:5])[0]
            body = _recv(sock, ln)
    except (OSError, socket.timeout) as e:
        return {"result": "error", "error": str(e)}
    if ctype == 0x15:
        return {"result": "alert", "alert": body[1] if len(body) > 1 else None}
    if ctype != 0x16 or not body or body[0] != 0x02:
        return {"result": "other"}
    try:
        i = 4 + 2
        random = body[i:i + 32]
        i += 32
        sid_len = body[i]
        i += 1 + sid_len
        i += 2 + 1  # cipher, compression
        ext_len = struct.unpack(">H", body[i:i + 2])[0]
        i += 2
        end = i + ext_len
        version, group = None, None
        while i + 4 <= end:
            t, ln = struct.unpack(">HH", body[i:i + 4])
            v = body[i + 4:i + 4 + ln]
            if t == 0x002B:
                version = struct.unpack(">H", v[:2])[0]
            elif t == 0x0033 and len(v) >= 2:
                group = struct.unpack(">H", v[:2])[0]
            i += 4 + ln
    except (IndexError, struct.error):
        return {"result": "other"}
    if version != 0x0304:
        return {"result": "tls12"}
    return {"result": "hrr" if random == HRR_RANDOM else "serverhello", "group": group}


def probe(target: str, timeout=6.0) -> tuple[list[Finding], dict]:
    host, _, port = target.partition(":")
    port = int(port or 443)
    label = f"tls://{host}:{port}"
    report = {"target": f"{host}:{port}", "supported": [], "not_supported": [], "preferred": None, "tls13": True}
    findings = []

    pref = probe_groups(host, port, PROBE_GROUPS, timeout)
    if pref["result"] in ("tls12", "alert") and pref.get("alert") == 70 or pref["result"] == "tls12":
        report["tls13"] = False
    if pref["result"] == "error":
        report["error"] = pref.get("error")
        return [], report
    if pref.get("group") is not None:
        report["preferred"] = TLS_GROUPS.get(pref["group"], hex(pref["group"]))

    for g in PROBE_GROUPS:
        r = probe_groups(host, port, [g], timeout)
        name = TLS_GROUPS.get(g, hex(g))
        (report["supported"] if r["result"] in ("hrr", "serverhello") and r.get("group") == g
         else report["not_supported"]).append(name)

    hybrid = any(C.status_of(h.family) in (C.HYBRID, C.PQ) and "Kyber" not in name
                 for name in report["supported"] for h in classify(name))
    for name in report["supported"]:
        for h in classify(name):
            fam = "ECDH" if h.family == "ECC" else h.family
            note = "server's first choice" if name == report["preferred"] else None
            if hybrid and C.status_of(fam) == C.VULNERABLE and not note:
                note = "classical fallback next to a PQ hybrid: clients without ML-KEM still use it"
            if fam == "ML-KEM" and h.param and h.param.startswith("Kyber"):
                note = "draft Kyber hybrid (0x6399): deprecated, being removed by browsers"
                fam = "HYBRID-KEM"
            findings.append(Finding(fam, "network", label, None, name, C.KEX, f"TLS 1.3 group {name}",
                                    "high", "code", note))
    if not any(f.status in (C.HYBRID, C.PQ) and f.param != "X25519Kyber768Draft00" for f in findings):
        findings.append(Finding("ECDH" if report["supported"] else "LIB", "network", label, None, None, C.KEX,
                                "no post-quantum or hybrid group accepted", "high",
                                "code" if report["supported"] else "library-capability",
                                "recorded sessions can be decrypted later (harvest now, decrypt later)"))

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                report["negotiated"] = tls.version()
                chain = []
                if hasattr(tls, "get_unverified_chain"):
                    chain = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER)
                             for c in (tls.get_unverified_chain() or [])]
                if not chain:
                    chain = [tls.getpeercert(binary_form=True)]
        report["chain"] = []
        per_cert = [_cert_findings(label, der, None) for der in chain]
        subjects = {f.extra.get("subject") for fs in per_cert for f in fs
                    if f.extra.get("kind") == "certificate" and f.extra.get("subject")}
        for i, fs in enumerate(per_cert):
            pos = "leaf" if i == 0 else "intermediate"
            for f in fs:
                # a signature's strength is the issuer's key: when the issuer is in the chain its key row says it
                if f.extra.get("kind") == "certificate-signature":
                    if f.extra.get("issuer") in subjects:
                        continue
                    f.note = (f"signed by {f.extra.get('issuer') or '?'}, which the server does not send "
                              "(usually a root in the client's trust store): that root's key decides")
                if f.extra.get("subject") and f.extra.get("subject") == f.extra.get("issuer") and i > 0:
                    pos = "root"
                f.layer = "network"
                f.evidence = f"{pos} certificate: " + f.evidence.replace("X.509 certificate ", "")
                f.extra = dict(f.extra, position=pos)
                if pos != "leaf":
                    f.note = (f.note + "; " if f.note else "") + f"{pos}: a trust anchor clients must replace too"
                findings.append(f)
            report["chain"].append(pos)
    except (OSError, ssl.SSLError) as e:
        report["cert_error"] = str(e)
        return findings, report
    findings += _chrome_p256(host, port, label, chain, report)
    return findings, report


def _chrome_p256(host, port, label, chain, report) -> list[Finding]:
    """Chrome's 15 March 2027 P-256 CA rule, judged on the whole path to a Chrome root."""
    from . import p256
    try:
        v = p256.judge(host, port, chain, p256.load_store(), lambda u: p256.http_get(u, False),
                       chain_read=hasattr(ssl.SSLSocket, "get_unverified_chain"))
    except (p256.CheckError, OSError, ValueError) as e:
        report["chrome_p256"] = f"not judged: {e}"
        return []
    report["chrome_p256"] = p256.LABEL[v["status"]].lower()
    if v["status"] not in ("blocked", "renewal-at-risk"):
        return []
    return [Finding("ECDSA", "network", label, None, "P-256", C.SIG,
                    f"CA key in the chain: {', '.join(v['p256_ca'])}", "high", "code", v["headline"],
                    extra={"kind": "chrome-p256-ca", "chrome_p256_block":
                           "Chrome blocks chains with a P-256 CA key from 2027-03-15 (Chrome Root Program, 3 Dec 2026)",
                           "path": [r["name"] for r in v["path"]]})]
