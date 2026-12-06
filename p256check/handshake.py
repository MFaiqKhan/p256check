"""Read the certificate chain a server sends, without the ssl module's help.

Two jobs need this:

* Python before 3.13 has no way to get the intermediates a server sends (only the leaf).
* A server can hold an ECDSA and an RSA certificate and pick one per client. The ssl module
  cannot ask for one kind, so it cannot see the other.

In TLS 1.2 the Certificate message travels in clear text, so one ClientHello is enough: offer
only ECDHE_ECDSA cipher suites to get the ECDSA certificate, only ECDHE_RSA / RSA suites to get
the RSA one. No key exchange is finished and no key material is made. A server that speaks
only TLS 1.3 encrypts its certificate; for that case `openssl_chain` asks the openssl tool,
when it is installed, with a signature algorithm list of one kind.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import time

ECDSA_SUITES = [0xC02B, 0xC02C, 0xCCA9, 0xC023, 0xC024, 0xC009, 0xC00A]
RSA_SUITES = [0xC02F, 0xC030, 0xCCA8, 0xC027, 0xC028, 0xC013, 0xC014, 0x009C, 0x009D, 0x003C, 0x002F, 0x0035]
# every algorithm a chain may be signed with: the suite decides the certificate's kind, the list only says
# which chain signatures the client can check (RFC 5246 7.4.2)
SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0203, 0x0201]
GROUPS = [0x001D, 0x0017, 0x0018, 0x0019]
KINDS = {"ecdsa": ECDSA_SUITES, "rsa": RSA_SUITES, "any": ECDSA_SUITES + RSA_SUITES}
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 112: "unrecognized_name"}
OPENSSL_SIGALGS = {
    "ecdsa": "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512",
    "rsa": "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:"
           "rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
}


class HandshakeError(Exception):
    def __init__(self, msg, alert: int | None = None):
        super().__init__(msg)
        self.alert = alert


def _ext(t: int, body: bytes) -> bytes:
    return struct.pack(">HH", t, len(body)) + body


def _u16s(xs) -> bytes:
    b = b"".join(struct.pack(">H", x) for x in xs)
    return struct.pack(">H", len(b)) + b


def client_hello12(host: str, suites: list[int]) -> bytes:
    """A TLS 1.2 ClientHello (no supported_versions, so the server cannot pick TLS 1.3)."""
    exts = b""
    if host and not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", host):
        name = host.encode("idna")
        sni = struct.pack(">BH", 0, len(name)) + name
        exts += _ext(0x0000, struct.pack(">H", len(sni)) + sni)
    exts += _ext(0x000A, _u16s(GROUPS))
    exts += _ext(0x000B, b"\x01\x00")                       # ec_point_formats: uncompressed
    exts += _ext(0x000D, _u16s(SIGALGS))
    exts += _ext(0x0017, b"")                               # extended_master_secret
    exts += _ext(0xFF01, b"\x00")                           # renegotiation_info (empty)
    exts += _ext(0x0010, b"\x00\x09\x08http/1.1")           # ALPN, as a browser sends it
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + _u16s(suites + [0x00FF]) + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _recv_exact(sock, n: int, deadline: float) -> bytes:
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise HandshakeError("timed out")
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise HandshakeError("connection closed by the server")
        buf += chunk
    return buf


def tls12_chain(host: str, port: int, ip: str | None = None, kind: str = "any", timeout=6.0) -> dict:
    """{'chain': [DER, ...], 'suite': int} for the certificate a TLS 1.2 server sends for `kind`
    ('ecdsa', 'rsa' or 'any'). Raises HandshakeError (with .alert when the server sent one)."""
    deadline = time.monotonic() + timeout
    try:
        sock = socket.create_connection((ip or host, port), timeout=timeout)
    except OSError as e:
        raise HandshakeError(f"cannot connect: {e}")
    with sock:
        try:
            sock.sendall(client_hello12(host, KINDS[kind]))
            hs, suite = b"", None
            while True:
                head = _recv_exact(sock, 5, deadline)
                ctype, ln = head[0], struct.unpack(">H", head[3:5])[0]
                if ln > 1 << 15:
                    raise HandshakeError("record too long")
                body = _recv_exact(sock, ln, deadline)
                if ctype == 0x15:
                    code = body[1] if len(body) > 1 else None
                    raise HandshakeError(f"server alert {ALERTS.get(code, code)}", code)
                if ctype != 0x16:
                    raise HandshakeError(f"unexpected record type {ctype}")
                hs += body
                if len(hs) > 1 << 20:
                    raise HandshakeError("handshake larger than 1 MB")
                while len(hs) >= 4:
                    mlen = int.from_bytes(hs[1:4], "big")
                    if len(hs) < 4 + mlen:
                        break
                    mtype, msg, hs = hs[0], hs[4:4 + mlen], hs[4 + mlen:]
                    if mtype == 2:                          # ServerHello
                        if msg[:2] != b"\x03\x03":
                            raise HandshakeError(f"server chose version {msg[:2].hex()}")
                        sid = msg[34]
                        suite = struct.unpack(">H", msg[35 + sid:37 + sid])[0]
                    elif mtype == 11:                       # Certificate
                        total = int.from_bytes(msg[:3], "big")
                        i, chain = 3, []
                        while i < 3 + total:
                            n = int.from_bytes(msg[i:i + 3], "big")
                            chain.append(msg[i + 3:i + 3 + n])
                            i += 3 + n
                        if not chain:
                            raise HandshakeError("the server sent no certificate")
                        return {"chain": chain, "suite": suite}
                    elif mtype in (12, 14):                 # ServerKeyExchange / ServerHelloDone first
                        raise HandshakeError("no certificate (anonymous or PSK suite)")
        except (OSError, socket.timeout) as e:
            raise HandshakeError(str(e) or type(e).__name__)
        except (IndexError, struct.error):
            raise HandshakeError("malformed handshake message")


def openssl_chain(host: str, port: int, ip: str | None = None, kind: str = "any", timeout=8.0) -> dict | None:
    """The chain through the openssl tool (any TLS version), or None when openssl is missing or fails."""
    exe = shutil.which("openssl")
    if not exe:
        return None
    target = f"[{ip}]:{port}" if ip and ":" in ip else f"{ip or host}:{port}"
    cmd = [exe, "s_client", "-connect", target, "-servername", host, "-showcerts"]
    if kind in OPENSSL_SIGALGS:
        cmd += ["-sigalgs", OPENSSL_SIGALGS[kind]]
    try:
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    import base64
    chain = [base64.b64decode(b"".join(m.split()))
             for m in re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", p.stdout, re.S)]
    if not chain:
        return None
    m = re.search(rb"Protocol\s*:\s*(TLSv[0-9.]+)|New, (TLSv[0-9.]+),", p.stdout)
    return {"chain": chain, "suite": None, "version": (m.group(1) or m.group(2)).decode() if m else None,
            "via": "openssl"}


def chain_of_kind(host: str, port: int, ip: str | None, kind: str, timeout=6.0) -> dict:
    """The chain a server sends to a client that accepts only `kind` certificates.
    {'chain': [...], 'via': 'tls1.2'|'openssl'} or {'error': ..., 'none': bool}: 'none' means the server
    refused that kind (it has no such certificate)."""
    try:
        r = tls12_chain(host, port, ip, kind, timeout)
        r["via"] = "tls1.2"
        return r
    except HandshakeError as e:
        err = e
    # handshake_failure / insufficient_security to a TLS 1.2 hello that offered only one kind: either no
    # certificate of that kind, or TLS 1.3 only. protocol_version: TLS 1.3 only. Ask openssl in both cases.
    r = openssl_chain(host, port, ip, kind, timeout + 2)
    if r:
        return r
    none = err.alert in (40, 71) and kind != "any"
    return {"error": str(err), "none": none, "openssl": shutil.which("openssl") is not None}
