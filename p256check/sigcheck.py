"""Check an X.509 certificate's signature with its issuer's public key, in pure Python.

Path building links a certificate to a candidate issuer by name and key identifier; this
module confirms the link the way a verifier does: the issuer's key must have made the
signature. Covered: RSA PKCS#1 v1.5 and RSASSA-PSS (SHA-1/224/256/384/512), ECDSA on P-256,
P-384 and P-521. Anything else (Ed25519, DSA, MD5) returns None: "not checked", never a pass.

Only public data is used: no secret, no constant-time concern.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache

from .artifacts import DERError, _children, _oid, _tlv

_HASH = {"sha1": hashlib.sha1, "sha224": hashlib.sha224, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
         "sha512": hashlib.sha512}
_HASH_OID = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
             "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
SIG_ALGS = {   # signature algorithm OID -> (scheme, hash)
    "1.2.840.113549.1.1.5": ("rsa", "sha1"), "1.2.840.113549.1.1.14": ("rsa", "sha224"),
    "1.2.840.113549.1.1.11": ("rsa", "sha256"), "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"), "1.2.840.113549.1.1.10": ("pss", None),
    "1.2.840.10045.4.1": ("ecdsa", "sha1"), "1.2.840.10045.4.3.1": ("ecdsa", "sha224"),
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256"), "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512"),
}
# DER DigestInfo prefixes for PKCS#1 v1.5 (RFC 8017 9.2, note 1)
_DIGEST_INFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


class Curve:
    def __init__(self, name, p, b, n, gx, gy):
        self.name, self.p, self.b, self.n, self.g = name, p, b, n, (gx, gy)
        self.bits = n.bit_length()


# NIST curves (FIPS 186-5 / SP 800-186), all with a = -3
P256 = Curve("P-256", 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
             0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
             0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
             0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
P384 = Curve("P-384", int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF", 16),
             int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
             int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16),
             int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7", 16),
             int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F", 16))
P521 = Curve("P-521", 2 ** 521 - 1,
             int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF0"
                 "73573DF883D2C34F1EF451FD46B503F00", 16),
             int("01FF" + "FFFFFFFF" * 7 + "FFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16),
             int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3"
                 "348B3C1856A429BF97E7E31C2E5BD66", 16),
             int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761"
                 "353C7086A272C24088BE94769FD16650", 16))
CURVES = {"1.2.840.10045.3.1.7": P256, "1.3.132.0.34": P384, "1.3.132.0.35": P521}


# ---------------------------------------------------------------- elliptic curve arithmetic (Jacobian, a = -3)

def _dbl(P, p):
    X, Y, Z = P
    if not Y:
        return (0, 1, 0)
    ZZ = Z * Z % p
    M = 3 * (X - ZZ) * (X + ZZ) % p
    YY = Y * Y % p
    S = 4 * X * YY % p
    X3 = (M * M - 2 * S) % p
    return X3, (M * (S - X3) - 8 * YY * YY) % p, 2 * Y * Z % p


def _add(P, Q, p):
    if not P[2]:
        return Q
    if not Q[2]:
        return P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1, Z2Z2 = Z1 * Z1 % p, Z2 * Z2 % p
    U1, U2 = X1 * Z2Z2 % p, X2 * Z1Z1 % p
    S1, S2 = Y1 * Z2 * Z2Z2 % p, Y2 * Z1 * Z1Z1 % p
    H, R = (U2 - U1) % p, (S2 - S1) % p
    if not H:
        return _dbl(P, p) if not R else (0, 1, 0)
    HH = H * H % p
    HHH = H * HH % p
    V = U1 * HH % p
    X3 = (R * R - HHH - 2 * V) % p
    return X3, (R * (V - X3) - S1 * HHH) % p, Z1 * Z2 * H % p


def _affine_x(P, p):
    if not P[2]:
        return None
    zi = pow(P[2], -1, p)
    return P[0] * zi * zi % p


def _on_curve(c: Curve, x, y) -> bool:
    return 0 <= x < c.p and 0 <= y < c.p and (y * y - (x * x * x - 3 * x + c.b)) % c.p == 0


def _decode_point(c: Curve, data: bytes):
    size = (c.p.bit_length() + 7) // 8
    if data[:1] == b"\x04" and len(data) == 1 + 2 * size:
        x, y = int.from_bytes(data[1:1 + size], "big"), int.from_bytes(data[1 + size:], "big")
    elif data[:1] in (b"\x02", b"\x03") and len(data) == 1 + size:
        x = int.from_bytes(data[1:], "big")
        y = pow((x * x * x - 3 * x + c.b) % c.p, (c.p + 1) // 4, c.p)   # p = 3 mod 4 for all three curves
        if (y & 1) != (data[0] & 1):
            y = c.p - y
    else:
        return None
    return (x, y) if _on_curve(c, x, y) else None


def ecdsa_verify(c: Curve, point, digest: bytes, r: int, s: int) -> bool:
    if not (0 < r < c.n and 0 < s < c.n):
        return False
    e = int.from_bytes(digest, "big")
    if len(digest) * 8 > c.bits:
        e >>= len(digest) * 8 - c.bits
    w = pow(s, -1, c.n)
    u1, u2 = e * w % c.n, r * w % c.n
    G, Q = (c.g[0], c.g[1], 1), (point[0], point[1], 1)
    GQ = _add(G, Q, c.p)
    table = {(1, 0): G, (0, 1): Q, (1, 1): GQ}
    R = (0, 1, 0)
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):   # Shamir's trick
        R = _dbl(R, c.p)
        bits = ((u1 >> i) & 1, (u2 >> i) & 1)
        if bits != (0, 0):
            R = _add(R, table[bits], c.p)
    x = _affine_x(R, c.p)
    return x is not None and x % c.n == r


# ---------------------------------------------------------------- RSA

def _mgf1(seed: bytes, length: int, h) -> bytes:
    out, i = b"", 0
    while len(out) < length:
        out += h(seed + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:length]


def rsa_verify(n: int, e: int, sig: bytes, msg: bytes, hash_name: str, pss: dict | None = None) -> bool:
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em_int = pow(s, e, n)
    if pss is None:
        em = em_int.to_bytes(k, "big")
        h = _HASH[hash_name](msg).digest()
        t = _DIGEST_INFO[hash_name] + h
        return em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    # RSASSA-PSS (RFC 8017 9.1.2)
    h = _HASH[pss["hash"]]
    mgf_h = _HASH[pss["mgf_hash"]]
    hlen, slen = h().digest_size, pss["salt"]
    embits = n.bit_length() - 1
    emlen = (embits + 7) // 8
    if em_int.bit_length() > embits:
        return False
    em = em_int.to_bytes(emlen, "big")
    if emlen < hlen + slen + 2 or em[-1] != 0xBC:
        return False
    masked, hh = em[:emlen - hlen - 1], em[emlen - hlen - 1:-1]
    zero_bits = 8 * emlen - embits
    if masked[0] >> (8 - zero_bits) if zero_bits else 0:
        return False
    db = bytes(a ^ b for a, b in zip(masked, _mgf1(hh, len(masked), mgf_h)))
    db = bytes([db[0] & (0xFF >> zero_bits)]) + db[1:]
    ps_len = emlen - hlen - slen - 2
    if db[:ps_len].strip(b"\x00") or db[ps_len] != 0x01:
        return False
    salt = db[ps_len + 1:]
    return h(b"\x00" * 8 + h(msg).digest() + salt).digest() == hh


def _pss_params(params: bytes) -> dict | None:
    """RSASSA-PSS-params; defaults SHA-1, MGF1-SHA-1, salt 20 (RFC 8017 A.2.3)."""
    out = {"hash": "sha1", "mgf_hash": "sha1", "salt": 20}
    for tag, val in _children(params):
        if tag == 0xA0:
            out["hash"] = _HASH_OID.get(_oid(_children(_children(val)[0][1])[0][1]))
        elif tag == 0xA1:
            mgf = _children(_children(val)[0][1])
            if _oid(mgf[0][1]) != "1.2.840.113549.1.1.8":
                return None
            out["mgf_hash"] = _HASH_OID.get(_oid(_children(mgf[1][1])[0][1]))
        elif tag == 0xA2:
            out["salt"] = int.from_bytes(_children(val)[0][1], "big")
        elif tag == 0xA3 and int.from_bytes(_children(val)[0][1], "big") != 1:
            return None
    return out if out["hash"] and out["mgf_hash"] else None


# ---------------------------------------------------------------- certificates

def signed_parts(der: bytes):
    """(tbsCertificate bytes as signed, signature algorithm OID, its parameters, signature bytes)."""
    _, body, _ = _tlv(der, 0)
    _, _, j = _tlv(body, 0)
    tbs = body[:j]
    rest = _children(body[j:])
    alg = _children(rest[0][1])
    params = alg[1][1] if len(alg) > 1 and alg[1][0] == 0x30 else b""
    return tbs, _oid(alg[0][1]), params, rest[1][1][1:]


@lru_cache(maxsize=4096)
def _public_key(spki: bytes):
    alg, key = _children(spki)[:2]
    parts = _children(alg[1])
    oid = _oid(parts[0][1])
    bits = key[1][1:]
    if oid == "1.2.840.113549.1.1.1":
        n, e = _children(_children(bits)[0][1])[:2]
        return ("rsa", int.from_bytes(n[1], "big"), int.from_bytes(e[1], "big"))
    if oid == "1.2.840.10045.2.1" and len(parts) > 1 and parts[1][0] == 0x06:
        c = CURVES.get(_oid(parts[1][1]))
        if c:
            pt = _decode_point(c, bits)
            return ("ecdsa", c, pt) if pt else ("bad",)
    return ("other", oid)


@lru_cache(maxsize=65536)
def verify(child_der: bytes, issuer_spki: bytes) -> bool | None:
    """True: the key in `issuer_spki` (the SubjectPublicKeyInfo contents) signed this certificate.
    False: it did not. None: the algorithm is not one this module checks."""
    try:
        tbs, oid, params, sig = signed_parts(child_der)
        scheme, hname = SIG_ALGS.get(oid, (None, None))
        if scheme is None:
            return None
        key = _public_key(issuer_spki)
        if key[0] == "bad":
            return False
        if scheme in ("rsa", "pss"):
            if key[0] != "rsa":
                return False
            pss = None
            if scheme == "pss":
                pss = _pss_params(params)
                if pss is None:
                    return None
                hname = pss["hash"]
            return rsa_verify(key[1], key[2], sig, tbs, hname, pss)
        if key[0] != "ecdsa":
            return False
        r, s = (int.from_bytes(v, "big") for _, v in _children(_children(sig)[0][1])[:2])
        return ecdsa_verify(key[1], key[2], _HASH[hname](tbs).digest(), r, s)
    except (DERError, IndexError, ValueError, KeyError, TypeError):
        return False
