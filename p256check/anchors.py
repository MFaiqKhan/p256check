"""Probes for authentication anchors on live systems: SSH servers, OIDC/JWT key sets, DNSSEC zones.

All three read public data only:
  SSH     the server's KEXINIT message (sent in the clear before any key exchange) lists the key
          exchange and host key algorithms it offers; ssh-keyscan, when installed, adds the host
          keys themselves (RSA size, curve).
  JWKS    the OpenID discovery document and the JSON Web Key Set it points to.
  DNSSEC  the zone's DNSKEY records, asked of the system resolver (or --resolver).
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from . import catalog as C
from .artifacts import scan_ssh_pubkeys
from .catalog import classify
from .model import Finding

UA = f"p256check/{__version__}"

# ---------------------------------------------------------------- SSH


def _ssh_kexinit(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        buf = b""
        while b"\n" not in buf or not re.search(rb"(?m)^SSH-", buf):
            chunk = s.recv(4096)
            if not chunk:
                raise ConnectionError("closed before banner")
            buf += chunk
            if len(buf) > 16384:
                raise ConnectionError("no SSH banner")
        m = re.search(rb"(?m)^(SSH-[^\r\n]*)\r?\n", buf)
        banner = m.group(1).decode("ascii", "replace")
        rest = buf[m.end():]
        s.sendall(f"SSH-2.0-p256check_{__version__}\r\n".encode())
        while len(rest) < 5:
            rest += s.recv(4096)
        length = struct.unpack(">I", rest[:4])[0]
        if length > 256 * 1024:
            raise ConnectionError("oversized packet")
        while len(rest) < 4 + length:
            chunk = s.recv(65536)
            if not chunk:
                break
            rest += chunk
    pad = rest[4]
    payload = rest[5:4 + length - pad]
    if not payload or payload[0] != 20:
        raise ConnectionError("first packet is not KEXINIT")
    i = 17
    lists = []
    for _ in range(10):
        n = struct.unpack(">I", payload[i:i + 4])[0]
        lists.append(payload[i + 4:i + 4 + n].decode("ascii", "replace").split(",") if n else [])
        i += 4 + n
    keys = ("kex", "hostkey", "enc_cs", "enc_sc", "mac_cs", "mac_sc")
    return banner, dict(zip(keys, lists[:6]))


_SSH_PSEUDO = re.compile(r"^(?:ext-info-[cs]|kex-strict-[cs]-v00@openssh\.com|kex-strict-[cs]|none)$")


def probe_ssh(target: str, timeout=6.0):
    host, _, port = target.rpartition(":") if target.count(":") == 1 else (target, "", "22")
    host = host or target
    port = int(port or 22)
    label = f"ssh://{host}:{port}"
    rep = {"target": f"{host}:{port}", "kind": "ssh"}
    try:
        banner, alg = _ssh_kexinit(host, port, timeout)
    except (OSError, ConnectionError, struct.error, IndexError) as e:
        rep["error"] = str(e)
        return [], rep
    rep.update(banner=banner, kex=alg["kex"], hostkey=alg["hostkey"])
    out = []
    kex = [k for k in alg["kex"] if not _SSH_PSEUDO.match(k)]
    has_pq = any(h.family == "HYBRID-KEM" or C.status_of(h.family) == C.PQ for k in kex for h in classify(k))
    for name in kex:
        for h in classify(name):
            note = None
            if has_pq and C.status_of(h.family) == C.VULNERABLE:
                note = "offered as a fallback next to a PQ hybrid; old clients will pick it"
            out.append(Finding(h.family, "network", label, None, h.param or name, C.KEX,
                               f"SSH key exchange offered: {name}", "high", "code", note))
    offered = []
    for name in alg["hostkey"]:
        for h in classify(name):
            offered.append(Finding(h.family, "network", label, None, h.param, C.SIG,
                                   f"SSH host key algorithm offered: {name}", "high", "code", h.note))
    weak = [c for c in set(alg["enc_cs"] + alg["enc_sc"]) if any(
        h.family in ("3DES", "DES", "RC4", "Blowfish") for h in classify(c))]
    for c in weak:
        out.append(Finding(classify(c)[0].family, "network", label, None, c, C.CIPHER, f"SSH cipher offered: {c}"))

    # actual host keys (sizes, curves) if ssh-keyscan is installed
    if shutil.which("ssh-keyscan"):
        try:
            r = subprocess.run(["ssh-keyscan", "-T", str(int(timeout)), "-p", str(port), "-t",
                                "rsa,ecdsa,ed25519", host], capture_output=True, text=True, timeout=timeout * 4)
            keys = scan_ssh_pubkeys(label, r.stdout)
            rep["host_keys"] = [f"{k.family} {k.param}" for k in keys]
            for k in keys:
                k.layer, k.evidence, k.line = "network", f"SSH host key ({k.evidence.split('(')[-1].rstrip(')')})", None
                out.append(k)
        except (OSError, subprocess.SubprocessError):
            pass
    # the real keys (size, curve) replace the offered algorithm names of the same family
    have = {k.family for k in out if k.evidence.startswith("SSH host key (")}
    out += [f for f in offered if f.family not in have]
    return out, rep


# ---------------------------------------------------------------- JWKS / OIDC


def _get_json(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(2 * 1024 * 1024)
    return json.loads(data.decode("utf-8", "replace"))


def _b64u_len_bits(s):
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    return len(raw.lstrip(b"\x00")) * 8


def jwk_finding(key: dict, label: str):
    kty, crv, alg, use = key.get("kty"), key.get("crv"), key.get("alg"), key.get("use")
    kid = key.get("kid", "?")
    role = C.KEX if use == "enc" else C.SIG
    ev = f"JWK kid={kid} kty={kty}" + (f" crv={crv}" if crv else "") + (f" alg={alg}" if alg else "")
    if kty == "RSA" and key.get("n"):
        try:
            bits = str(_b64u_len_bits(key["n"]))
        except (ValueError, TypeError):
            bits = None
        return Finding("RSA", "network", label, None, bits, role, ev)
    if kty == "EC":
        param = {"P-256": "P-256", "P-384": "P-384", "P-521": "P-521", "secp256k1": "secp256k1"}.get(crv, crv)
        return Finding("ECDH" if use == "enc" else "ECDSA", "network", label, None, param, role, ev)
    if kty == "OKP":
        if crv in ("Ed25519", "Ed448"):
            return Finding("EdDSA", "network", label, None, crv, C.SIG, ev)
        if crv in ("X25519", "X448"):
            return Finding(crv, "network", label, None, crv, C.KEX, ev)
    if kty in ("AKP", "ML-DSA", "ML-KEM") or (alg and re.match(r"ML-(DSA|KEM)", alg)):
        hits = classify(alg or "")
        if hits:
            return Finding(hits[0].family, "network", label, None, hits[0].param, hits[0].role, ev)
    if alg:
        hits = classify(alg)
        if hits:
            return Finding(hits[0].family, "network", label, None, hits[0].param, role, ev)
    return None


def probe_jwks(target: str, timeout=8.0):
    """target: a domain, an issuer URL, a discovery URL or a JWKS URL."""
    rep = {"target": target, "kind": "jwks"}
    out = []
    t = target if re.match(r"https?://", target) else f"https://{target}"
    u = urllib.parse.urlparse(t)
    tries = []
    if u.path.endswith(("jwks.json", "/jwks", "/certs", "/keys")) or "jwks" in u.path:
        tries.append(("jwks", t))
    else:
        base = t.rstrip("/")
        tries.append(("discovery", base + "/.well-known/openid-configuration"
                      if "/.well-known/" not in base else base))
        tries.append(("jwks", f"{u.scheme}://{u.netloc}/.well-known/jwks.json"))
    jwks_url, disco = None, None
    advertised = []   # algorithms the discovery document lists; kept only when no key of that family is published
    for kind, url in tries:
        try:
            doc = _get_json(url, timeout)
        except (urllib.error.URLError, ValueError, OSError) as e:
            rep.setdefault("tried", []).append(f"{url}: {getattr(e, 'code', '') or type(e).__name__}")
            continue
        if kind == "discovery" and isinstance(doc, dict) and doc.get("jwks_uri"):
            disco, jwks_url = url, doc["jwks_uri"]
            rep["issuer"] = doc.get("issuer")
            label = f"oidc://{urllib.parse.urlparse(url).netloc}"
            for field in ("id_token_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported",
                          "request_object_signing_alg_values_supported", "userinfo_signing_alg_values_supported"):
                for a in doc.get(field) or []:
                    for h in classify(str(a)):
                        if C.status_of(h.family) in (C.VULNERABLE, C.PQ, C.HYBRID):
                            advertised.append(Finding(h.family, "network", label, None, h.param, C.SIG,
                                               f"discovery {field}: {a}", "medium", "code",
                                               "advertised; the keys below are what is actually used"))
            break
        if kind == "jwks" and isinstance(doc, dict) and "keys" in doc:
            jwks_url = url
            break
    if not jwks_url:
        rep["not_found"] = True
        return advertised, rep
    try:
        doc = _get_json(jwks_url, timeout)
    except (urllib.error.URLError, ValueError, OSError) as e:
        rep["error"] = f"{jwks_url}: {e}"
        return out, rep
    rep["jwks_uri"] = jwks_url
    label = f"jwks://{urllib.parse.urlparse(jwks_url).netloc}{urllib.parse.urlparse(jwks_url).path}"
    keys = doc.get("keys") or []
    rep["keys"] = []
    for k in keys:
        if not isinstance(k, dict):
            continue
        f = jwk_finding(k, label)
        if f:
            out.append(f)
            rep["keys"].append(f"{k.get('kid', '?')}: {f.family} {f.param or ''}".strip())
    have = {f.family for f in out}
    out += [f for f in advertised if f.family not in have]
    if disco:
        rep["discovery"] = disco
    return out, rep


# ---------------------------------------------------------------- DNSSEC

DNSSEC_ALGS = {
    1: ("RSA", "RSAMD5", ["MD5"]), 3: ("DSA", "DSA", ["SHA1"]), 5: ("RSA", "RSASHA1", ["SHA1"]),
    6: ("DSA", "DSA-NSEC3-SHA1", ["SHA1"]), 7: ("RSA", "RSASHA1-NSEC3-SHA1", ["SHA1"]), 8: ("RSA", "RSASHA256", []),
    10: ("RSA", "RSASHA512", []), 12: ("ECDSA", "ECC-GOST", []), 13: ("ECDSA", "P-256", []),
    14: ("ECDSA", "P-384", []), 15: ("EdDSA", "Ed25519", []), 16: ("EdDSA", "Ed448", []),
}


def _resolver():
    try:
        for line in open("/etc/resolv.conf"):
            p = line.split()
            if len(p) >= 2 and p[0] == "nameserver":
                return p[1]
    except OSError:
        pass
    return None


def dns_query(name: str, qtype: int, server: str, timeout=4.0, port=53) -> bytes:
    qid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    labels = [p.encode("idna") for p in name.rstrip(".").split(".") if p]
    q = b"".join(bytes([len(p)]) + p for p in labels) + b"\x00"
    q += struct.pack(">HH", qtype, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0x00008000, 0)   # EDNS0, DO bit
    msg = header + q + opt
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(msg, (server, port))
        while True:
            data, _ = s.recvfrom(65535)
            if data[:2] == msg[:2]:
                break
    if data[2] & 0x02:   # truncated: ask again over TCP
        with socket.create_connection((server, port), timeout=timeout) as s:
            s.sendall(struct.pack(">H", len(msg)) + msg)
            ln = struct.unpack(">H", s.recv(2))[0]
            data = b""
            while len(data) < ln:
                chunk = s.recv(ln - len(data))
                if not chunk:
                    break
                data += chunk
    return data


def _skip_name(buf, i):
    while True:
        ln = buf[i]
        if ln == 0:
            return i + 1
        if ln & 0xC0 == 0xC0:
            return i + 2
        i += 1 + ln


def parse_dnskeys(buf: bytes):
    qd, an = struct.unpack(">HH", buf[4:8])
    rcode = buf[3] & 0x0F
    i = 12
    for _ in range(qd):
        i = _skip_name(buf, i) + 4
    keys = []
    for _ in range(an):
        i = _skip_name(buf, i)
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        rd = buf[i:i + rdlen]
        i += rdlen
        if rtype != 48 or len(rd) < 4:
            continue
        flags, proto, alg = struct.unpack(">HBB", rd[:4])
        pub = rd[4:]
        bits = None
        if alg in (1, 5, 7, 8, 10) and pub:
            if pub[0] == 0:
                elen = struct.unpack(">H", pub[1:3])[0]
                mod = pub[3 + elen:]
            else:
                mod = pub[1 + pub[0]:]
            bits = len(mod.lstrip(b"\x00")) * 8
        keys.append({"flags": flags, "alg": alg, "bits": bits, "role": "KSK" if flags & 1 else "ZSK"})
    return rcode, keys


def probe_dnssec(zone: str, resolver: str | None = None, timeout=4.0, port=53):
    server = resolver or _resolver() or "127.0.0.53"
    label = f"dns://{zone.rstrip('.') or '.'}"
    rep = {"target": zone, "kind": "dnssec", "resolver": server}
    try:
        rcode, keys = parse_dnskeys(dns_query(zone, 48, server, timeout, port))
    except (OSError, struct.error, IndexError) as e:
        rep["error"] = str(e)
        return [], rep
    rep["rcode"] = rcode
    if not keys:
        rep["signed"] = False
        return [], rep
    rep["signed"] = True
    rep["keys"] = []
    out = []
    seen = set()
    for k in keys:
        fam, name, weak = DNSSEC_ALGS.get(k["alg"], (None, f"alg {k['alg']}", []))
        param = str(k["bits"]) if k["bits"] else (name if fam != "RSA" else None)
        rep["keys"].append(f"{k['role']} {name}" + (f" {k['bits']} bits" if k["bits"] else ""))
        if not fam or (k["role"], fam, param) in seen:
            continue
        seen.add((k["role"], fam, param))
        out.append(Finding(fam, "network", label, None, param, C.SIG,
                           f"DNSSEC {k['role']} algorithm {k['alg']} ({name})", "high", "code",
                           "zone signing key; changing it is an algorithm rollover" if k["role"] == "KSK" else None))
        for w in weak:
            out.append(Finding(w, "network", label, None, name, C.HASH, f"DNSSEC algorithm {k['alg']} ({name})"))
    return out, rep
