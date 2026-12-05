"""Keys, certificates and config files.

Reads only the algorithm, size, curve and validity of keys and certificates.
Never prints key material. A private key found in a scanned tree is reported
as such, because that is worth knowing too.
"""
from __future__ import annotations

import base64
import re
import struct
from datetime import datetime, timezone

from . import catalog as C
from .catalog import classify, classify_suite, OIDS, CURVE_OIDS
from .model import Finding

# ---------- minimal DER reader ----------


class DERError(ValueError):
    pass


def _tlv(buf: bytes, i: int):
    if i + 2 > len(buf):
        raise DERError("short")
    tag = buf[i]
    ln = buf[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or j + n > len(buf):
            raise DERError("length")
        ln = int.from_bytes(buf[j:j + n], "big")
        j += n
    if j + ln > len(buf):
        raise DERError("overrun")
    return tag, buf[j:j + ln], j + ln


def _children(buf: bytes):
    i, out = 0, []
    while i < len(buf):
        tag, val, i = _tlv(buf, i)
        out.append((tag, val))
    return out


def _oid(val: bytes) -> str:
    if not val:
        raise DERError("oid")
    first = val[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    n = 0
    for b in val[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(n))
            n = 0
    return ".".join(parts)


def _time(tag, val):
    s = val.decode("ascii", "replace")
    try:
        if tag == 0x17:  # UTCTime
            return datetime.strptime(s, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        return datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _name_cn(val: bytes):
    try:
        for _, rdn in _children(val):
            for _, atv in _children(rdn):
                parts = _children(atv)
                if _oid(parts[0][1]) == "2.5.4.3":
                    return parts[1][1].decode("utf-8", "replace")
    except (DERError, IndexError):
        pass
    return None


def spki_info(spki: bytes):
    """SubjectPublicKeyInfo -> (family, param)."""
    alg, key = _children(spki)[:2]
    alg_parts = _children(alg[1])
    oid = _oid(alg_parts[0][1])
    fam, param = OIDS.get(oid, (None, None))
    if fam is None:
        return None, oid
    if fam == "RSA" and not param:
        try:
            bits = key[1][1:]  # skip unused-bits byte
            n = _children(_children(bits)[0][1])[0][1]
            param = str((len(n.lstrip(b"\x00"))) * 8)
        except (DERError, IndexError):
            pass
    if fam == "ECC" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
        param = CURVE_OIDS.get(_oid(alg_parts[1][1]), _oid(alg_parts[1][1]))
    return fam, param


def parse_certificate(der: bytes) -> dict:
    cert = _children(_children(der)[0][1])
    tbs = _children(cert[0][1])
    k = 1 if tbs[0][0] == 0xA0 else 0
    sig_alg_oid = _oid(_children(tbs[k + 1][1])[0][1])
    issuer = _name_cn(tbs[k + 2][1])
    validity = _children(tbs[k + 3][1])
    not_after = _time(*validity[1])
    subject = _name_cn(tbs[k + 4][1])
    fam, param = spki_info(tbs[k + 5][1])
    return {"key_family": fam, "key_param": param, "sig_oid": sig_alg_oid,
            "sig": OIDS.get(sig_alg_oid, (None, sig_alg_oid)), "subject": subject, "issuer": issuer,
            "not_after": not_after}


# ---------- PEM / DER files ----------

_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)-----END \1-----", re.S)


def _cert_findings(path, der, line):
    out = []
    try:
        c = parse_certificate(der)
    except (DERError, IndexError, ValueError):
        return [Finding("LIB", "artifact", path, line, evidence="certificate (could not parse)",
                        confidence="low", context="library-capability")]
    who = c["subject"] or "certificate"
    exp = c["not_after"]
    note = f"subject {who}; expires {exp:%Y-%m-%d}" if exp else f"subject {who}"
    if exp and exp.year >= 2030 and C.status_of(c["key_family"] or "") == C.VULNERABLE:
        note += " (valid past 2030 with a quantum-vulnerable key)"
    if c["key_family"]:
        role = C.SIG if c["key_family"] in ("RSA", "ECC", "ECDSA", "EdDSA", "DSA", "ML-DSA", "SLH-DSA") else None
        fam = "ECDSA" if c["key_family"] == "ECC" else c["key_family"]
        out.append(Finding(fam, "artifact", path, line, c["key_param"], role,
                           evidence="X.509 certificate public key", note=note,
                           extra={"kind": "certificate", "subject": c["subject"], "issuer": c["issuer"],
                                  "not_after": exp.isoformat() if exp else None}))
    sfam, sname = c["sig"]
    if sfam:
        out.append(Finding("ECDSA" if sfam == "ECC" else sfam, "artifact", path, line, sname, C.SIG,
                           evidence="X.509 certificate signature", note=f"signed by {c['issuer'] or '?'}",
                           extra={"kind": "certificate-signature", "subject": c["subject"], "issuer": c["issuer"]}))
        if sname and ("sha1" in sname.lower() or "SHA1" in sname):
            out.append(Finding("SHA1", "artifact", path, line, sname, C.HASH, evidence="certificate signature hash"))
        if sname and "md5" in sname.lower():
            out.append(Finding("MD5", "artifact", path, line, sname, C.HASH, evidence="certificate signature hash"))
    return out


def _pkcs8_alg(der):
    parts = _children(_children(der)[0][1])
    alg = _children(parts[1][1])
    oid = _oid(alg[0][1])
    fam, param = OIDS.get(oid, (None, oid))
    if fam == "ECC" and len(alg) > 1 and alg[1][0] == 0x06:
        param = CURVE_OIDS.get(_oid(alg[1][1]))
    return fam, param


def _openssh_private(blob):
    if not blob.startswith(b"openssh-key-v1\x00"):
        return None
    i = len(b"openssh-key-v1\x00")

    def string(i):
        n = struct.unpack(">I", blob[i:i + 4])[0]
        return blob[i + 4:i + 4 + n], i + 4 + n
    cipher, i = string(i)
    _, i = string(i)       # kdf name
    _, i = string(i)       # kdf options
    i += 4                 # number of keys
    pub, i = string(i)
    n = struct.unpack(">I", pub[:4])[0]
    ktype = pub[4:4 + n].decode("ascii", "replace")
    bits = None
    if ktype == "ssh-rsa":
        e_len = struct.unpack(">I", pub[4 + n:8 + n])[0]
        k = 8 + n + e_len
        m_len = struct.unpack(">I", pub[k:k + 4])[0]
        bits = (m_len - (1 if pub[k + 4] == 0 else 0)) * 8
    return ktype, bits, cipher.decode("ascii", "replace")


def _ssh_pub_bits(b64):
    try:
        blob = base64.b64decode(b64)
        n = struct.unpack(">I", blob[:4])[0]
        if blob[4:4 + n] != b"ssh-rsa":
            return None
        e_len = struct.unpack(">I", blob[4 + n:8 + n])[0]
        k = 8 + n + e_len
        m_len = struct.unpack(">I", blob[k:k + 4])[0]
        return str((m_len - (1 if blob[k + 4] == 0 else 0)) * 8)
    except (ValueError, struct.error, IndexError):
        return None


def scan_pem(path: str, data: bytes) -> list[Finding]:
    out = []
    for m in _PEM.finditer(data):
        label = m.group(1).decode()
        line = data.count(b"\n", 0, m.start()) + 1
        body = re.sub(rb"^[A-Za-z-]+:.*$", b"", m.group(2), flags=re.M)  # drop Proc-Type headers
        try:
            der = base64.b64decode(re.sub(rb"\s+", b"", body))
        except ValueError:
            continue
        try:
            if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                out += _cert_findings(path, der, line)
            elif label == "PUBLIC KEY":
                fam, param = spki_info(_children(der)[0][1])
                if fam:
                    out.append(Finding("ECDSA" if fam == "ECC" else fam, "artifact", path, line, param,
                                       evidence="public key (PEM)"))
            elif label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"):
                fam, param = _pkcs8_alg(der) if label == "PRIVATE KEY" else (None, None)
                out.append(Finding(fam or "LIB", "artifact", path, line, param,
                                   evidence=f"{label.lower()} (PEM)", note="private key stored in this tree",
                                   context="code" if fam else "library-capability"))
            elif label in ("RSA PRIVATE KEY", "RSA PUBLIC KEY"):
                seq = _children(_children(der)[0][1])
                n = seq[1][1] if label == "RSA PRIVATE KEY" else seq[0][1]
                out.append(Finding("RSA", "artifact", path, line, str(len(n.lstrip(b"\x00")) * 8),
                                   evidence=f"{label.lower()} (PEM)",
                                   note="private key stored in this tree" if "PRIVATE" in label else None))
            elif label == "EC PRIVATE KEY":
                curve = None
                for tag, val in _children(_children(der)[0][1]):
                    if tag == 0xA0:
                        curve = CURVE_OIDS.get(_oid(_children(val)[0][1]))
                out.append(Finding("ECC", "artifact", path, line, curve, evidence="EC private key (PEM)",
                                   note="private key stored in this tree"))
            elif label in ("DSA PRIVATE KEY",):
                out.append(Finding("DSA", "artifact", path, line, evidence="DSA private key (PEM)",
                                   note="private key stored in this tree"))
            elif label == "DH PARAMETERS":
                p = _children(_children(der)[0][1])[0][1]
                out.append(Finding("DH", "artifact", path, line, str(len(p.lstrip(b"\x00")) * 8),
                                   evidence="DH parameters (PEM)"))
            elif label == "OPENSSH PRIVATE KEY":
                info = _openssh_private(der)
                if info:
                    ktype, bits, cipher = info
                    hits = classify(ktype)
                    for h in hits:
                        out.append(Finding(h.family, "artifact", path, line, str(bits) if bits else h.param,
                                           C.SIG, evidence=f"OpenSSH private key ({ktype})",
                                           note="private key stored in this tree" +
                                                ("" if cipher != "none" else ", not passphrase-protected")))
        except (DERError, IndexError, ValueError, struct.error):
            continue
    return out


def scan_der(path, data):
    try:
        return _cert_findings(path, data, None)
    except Exception:  # noqa: BLE001 - arbitrary binary input
        return []


_SSH_PUB = re.compile(r"(?m)^(?:[^\s#]+\s+)?((?:ssh|ecdsa|sk)-[\w@.-]+)\s+(AAAA[0-9A-Za-z+/=]+)")


def scan_ssh_pubkeys(path: str, text: str) -> list[Finding]:
    out = []
    for m in _SSH_PUB.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        for h in classify(m.group(1)):
            param = _ssh_pub_bits(m.group(2)) if h.family == "RSA" else h.param
            out.append(Finding(h.family, "artifact", path, line, param, C.SIG,
                               evidence=f"SSH public key ({m.group(1)})"))
    return out


# ---------- config files ----------

# directive -> how its value is read
_CONFIG_KEYS = re.compile(
    r"(?im)^\s*(?:[\w-]+\.)*(?P<key>KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes"
    r"|HostbasedAcceptedAlgorithms|CASignatureAlgorithms|Ciphers|MACs|ssl_ecdh_curve|ssl_ciphers|ssl_conf_command"
    r"|SSLOpenSSLConfCmd|SSLCipherSuite|Groups|Curves|SignatureAlgorithms|CipherString|Ciphersuites"
    r"|ssl_ecdh_curves|tls[-_]?groups|tls[-_]?curves|curve[-_]?preferences|ecdh[-_]?curves?|kex[-_]?algorithms"
    r"|cipher[-_]?suites?|ciphers|ssl[-_]?ciphers|jwt[-_]?alg(?:orithm)?|signing[-_]?alg(?:orithm)?s?|alg(?:orithm)?s?"
    r"|signature[-_]?alg(?:orithm)?s?|(?:password[-_]?)?hash(?:[-_]?alg(?:orithm)?)?|digest"
    r"|key[-_]?algorithm|key[-_]?type|keyAlgorithm|signatureAlgorithm|hash[-_]?algorithm|digest[-_]?algorithm)"
    r"(?P<sep>\s*[=:]\s*|\s+)(?P<val>[^\n#;]+)")

CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "openssl.cnf", "httpd.conf", "ssl.conf",
                "haproxy.cfg", "apache2.conf", "default.conf"}
CONFIG_EXT = {"conf", "cnf", "cfg", "ini", "yaml", "yml", "toml", "properties", "env", "json"}


def scan_config(path: str, text: str) -> list[Finding]:
    out = []
    for m in _CONFIG_KEYS.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        key = m.group("key").lower()
        val = m.group("val").strip().strip(",").strip("\"'[]{}")
        if key in ("ssl_conf_command", "sslopensslconfcmd"):
            parts = val.split(None, 1)
            if len(parts) < 2 or parts[0].lower() not in ("groups", "curves", "ciphersuites", "signaturealgorithms"):
                continue
            val = parts[1]
        tokens = [t for t in re.split(r"[\s:,'\"\[\]]+", val) if t]
        for tok in tokens:
            tok_clean = tok.lstrip("+-^!")
            if tok.startswith("!"):
                continue  # explicitly disabled
            hits = classify_suite(tok_clean) or classify(tok_clean, strict=key.startswith(("alg", "key")))
            if key in ("ssl_ecdh_curve", "groups", "curves", "ssl_ecdh_curves") or "curve" in key or "group" in key:
                hits = [C.Hit("ECDH", h.param, C.KEX) if h.family == "ECC" else h for h in hits]
            for h in hits:
                if h.family in ("AES", "ChaCha20", "SHA2", "SHA3", "HMAC") and "hash" not in key and "digest" not in key:
                    continue
                note = h.note
                if tok.startswith("-"):
                    continue  # removed from the default list (OpenSSH -alg syntax)
                out.append(Finding(h.family, "config", path, line, h.param, h.role,
                                   evidence=f"{m.group('key')} {tok_clean}"[:160], note=note))
    return out
