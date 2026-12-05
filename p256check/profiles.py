"""Ranking profiles. The threat reading is disputed, so the ranking is switchable.

dec2026 (default): the reading of the NSA advisory of 2 Dec 2026 ("Immediate Actions to Push Toward
    Post-Quantum"). Its inventory step flags every elliptic curve except P-384 and P-521, and EdDSA,
    and it asks for RSA-3072 or P-384 roots. Filippo Valsorda reads it as "256-bit elliptic curves
    (P-256 and Curve25519/X25519/Ed25519) are likely broken or significantly weaker than we thought",
    possibly by a classical attack, with RSA and P-384 as stopgaps. The NSA has not confirmed that
    reading, and Rob Joyce (ex-NSA) says elliptic curves are "still solid". So small curves are ranked
    "suspect-now", never "fix-now" (which stays for algorithms broken in public: MD5, SHA-1, DES, RC4).

pqc: the earlier quantum-only timeline (NIST IR 8547: deprecated after 2030, disallowed after 2035).
"""
from __future__ import annotations

import re

from . import catalog as C

PROFILES = ("dec2026", "pqc")
_current = ["dec2026"]

NOW = "fix-now"
SUSPECT = "suspect-now"
HIGH = "high"
MEDIUM = "medium"
READY = "ready"
INFO = "info"
PRIORITY_ORDER = [NOW, SUSPECT, HIGH, MEDIUM, READY, INFO]

SMALL_CURVES = {"P-192", "P-224", "P-256", "secp256k1", "brainpoolP256r1", "X25519", "Ed25519", "Curve25519"}
BIG_CURVES = {"P-384", "P-521", "brainpoolP384r1", "brainpoolP512r1", "X448", "Ed448"}


def set_profile(name: str):
    if name not in PROFILES:
        raise ValueError(f"unknown profile {name!r}; choose from {', '.join(PROFILES)}")
    _current[0] = name


def current() -> str:
    return _current[0]


def rsa_bits(param):
    if param is None:
        return None
    m = re.fullmatch(r"(\d{3,5})", str(param))
    return int(m.group(1)) if m else None


def curve_size(family: str, param):
    """'small' (256-bit or less), 'big', or None when the curve is not known."""
    if family == "X25519":
        return "small"
    if family == "X448":
        return "big"
    if family == "EdDSA":
        return "big" if param == "Ed448" else "small"    # unnamed EdDSA is Ed25519 in practice
    if family in ("ECC", "ECDSA", "ECDH"):
        if param in SMALL_CURVES:
            return "small"
        if param in BIG_CURVES:
            return "big"
        p = str(param or "")
        if re.search(r"(?:nistp|p-?)(256|224|192)\b|es256\b|secp256", p, re.I):
            return "small"
        if re.search(r"(?:nistp|p-?)(384|521)\b|es384|es512", p, re.I):
            return "big"
    return None


def rank(f) -> tuple[str, str]:
    """(priority, reason) for a Finding under the current profile."""
    st = f.status
    if f.context in ("library-capability", "non-security"):
        return INFO, "capability or non-security use"
    if st == C.WEAK:
        return NOW, "broken today without a quantum computer"
    if st in (C.PQ, C.HYBRID):
        return READY, "post-quantum or hybrid"
    if st != C.VULNERABLE:
        return INFO, "symmetric or hash: fine at current sizes"
    if f.extra.get("chrome_p256_block"):
        return NOW, f.extra["chrome_p256_block"]
    kex = f.role != C.SIG
    if current() == "pqc":
        return (HIGH, "quantum-vulnerable key exchange: recorded traffic can be decrypted later") if kex else \
            (MEDIUM, "quantum-vulnerable signature: deprecated after 2030, disallowed after 2035 (NIST IR 8547)")

    # dec2026
    fam = f.family
    if fam == "DSA":
        return NOW, "DSA is withdrawn (FIPS 186-5) and flagged by the advisory"
    if fam in ("ECC", "ECDSA", "ECDH", "EdDSA", "X25519", "X448"):
        size = curve_size(fam, f.param)
        if size == "small":
            extra = " (secp256k1 is not discussed by the advisory or Valsorda)" if f.param == "secp256k1" else ""
            return SUSPECT, "256-bit curve: suspect after the 2 Dec 2026 NSA advisory" + extra
        if size is None:
            return HIGH, "curve not visible: if it is 256-bit, treat as suspect-now"
        return (HIGH, "P-384/P-521 class curve: stopgap; key exchange still needs a PQ hybrid") if kex else \
            (MEDIUM, "P-384/P-521 class curve: acceptable stopgap until ML-DSA")
    if fam in ("RSA", "DH"):
        bits = rsa_bits(f.param)
        if bits is not None and bits < 2048:
            return NOW, f"{fam}-{bits}: too small even today"
        if bits is None:
            return HIGH, f"{fam} size not visible: the advisory wants 3072-bit roots"
        if bits < 3072:
            return HIGH, f"{fam}-{bits}: below the advisory's 3072-bit base for roots (2048 only for legacy)"
        return (HIGH, f"{fam}-{bits}: stopgap; key exchange still needs a PQ hybrid") if kex else \
            (MEDIUM, f"{fam}-{bits}: acceptable stopgap until ML-DSA")
    return HIGH, "quantum-vulnerable"


TITLES = {
    "dec2026": {
        NOW: ("Fix now", "Broken in public today: MD5, SHA-1, DES, 3DES, RC4, DSA, RSA under 2048 bits."),
        SUSPECT: ("Suspect now", "256-bit elliptic curves (P-256, X25519, Ed25519, secp256k1). The 2 Dec 2026 NSA "
                                 "advisory flags every curve except P-384/P-521 and EdDSA; Filippo Valsorda reads it "
                                 "as these curves being likely weakened, possibly without a quantum computer. Not "
                                 "confirmed by the NSA. Move key exchange to X25519MLKEM768 and signatures to ML-DSA "
                                 "(or RSA-3072/P-384 as a stopgap)."),
        HIGH: ("High", "Quantum-vulnerable key exchange at stopgap sizes, RSA-2048, and keys whose size or curve "
                       "is not visible."),
        MEDIUM: ("Medium", "Stopgap signatures (RSA-3072+, P-384, P-521): fine for now, move to ML-DSA."),
        READY: ("Ready", "Post-quantum (ML-KEM, ML-DSA, SLH-DSA) or hybrid (X25519MLKEM768, mlkem768x25519)."),
        INFO: ("Inventory", "Strong symmetric crypto, hashes and crypto libraries (capabilities, not choices)."),
    },
    "pqc": {
        NOW: ("Fix now", "Broken today, no quantum computer needed (MD5, SHA-1, DES, 3DES, RC4)."),
        SUSPECT: ("Suspect now", "(not used by this profile)"),
        HIGH: ("High", "Quantum-vulnerable key exchange or encryption. Traffic recorded today can be decrypted "
                       "once a large quantum computer exists, so these move first. Key pairs whose use is not "
                       "visible are counted here until checked."),
        MEDIUM: ("Medium", "Quantum-vulnerable signatures. NIST IR 8547 deprecates RSA/ECC after 2030 and "
                           "disallows them after 2035; long-lived roots and firmware keys first."),
        READY: ("Ready", "Post-quantum (ML-KEM, ML-DSA, SLH-DSA) or hybrid already in use."),
        INFO: ("Inventory", "Strong symmetric crypto, hashes and crypto libraries (capabilities, not choices)."),
    },
}


def titles():
    return TITLES[current()]
