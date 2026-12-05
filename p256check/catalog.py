"""Algorithm catalog: one place that turns any spelling of an algorithm name
(JCA, JWT, WebCrypto, Node, OpenSSL, SSH, TLS group, curve name) into a
family, a parameter and a hint about what the algorithm is used for.

Every scanner layer uses classify(); nothing else knows algorithm names.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# --- families -------------------------------------------------------------

# status values
VULNERABLE = "quantum-vulnerable"   # broken by Shor's algorithm
PQ = "post-quantum"                 # NIST PQC standard (or its pre-standard form)
HYBRID = "hybrid"                   # classical + post-quantum combined
WEAK = "weak-now"                   # broken or deprecated today, no quantum computer needed
OK = "quantum-ok"                   # symmetric / hash, fine at current sizes
LIBRARY = "library"                 # a crypto library: capability, not a chosen algorithm

# role values
KEX = "key-exchange"     # key agreement, KEM, RSA encryption / key transport
SIG = "signature"
HASH = "hash"
CIPHER = "cipher"
UNKNOWN = "unknown"      # a key pair whose use is not visible

FAMILIES = {
    # family:        (status,     CycloneDX primitive, default role)
    "RSA":           (VULNERABLE, "pke",        UNKNOWN),
    "ECDSA":         (VULNERABLE, "signature",  SIG),
    "ECDH":          (VULNERABLE, "key-agree",  KEX),
    "ECC":           (VULNERABLE, "other",      UNKNOWN),   # EC key, use not visible
    "EdDSA":         (VULNERABLE, "signature",  SIG),
    "X25519":        (VULNERABLE, "key-agree",  KEX),
    "X448":          (VULNERABLE, "key-agree",  KEX),
    "DH":            (VULNERABLE, "key-agree",  KEX),
    "DSA":           (VULNERABLE, "signature",  SIG),
    "ML-KEM":        (PQ,         "kem",        KEX),
    "ML-DSA":        (PQ,         "signature",  SIG),
    "SLH-DSA":       (PQ,         "signature",  SIG),
    "FN-DSA":        (PQ,         "signature",  SIG),
    "LMS/XMSS":      (PQ,         "signature",  SIG),
    "HYBRID-KEM":    (HYBRID,     "kem",        KEX),
    "HYBRID-SIG":    (HYBRID,     "signature",  SIG),       # ML-DSA composed with a classical signature
    "MD5":           (WEAK,       "hash",       HASH),
    "SHA1":          (WEAK,       "hash",       HASH),
    "DES":           (WEAK,       "block-cipher", CIPHER),
    "3DES":          (WEAK,       "block-cipher", CIPHER),
    "RC4":           (WEAK,       "stream-cipher", CIPHER),
    "Blowfish":      (WEAK,       "block-cipher", CIPHER),
    "AES":           (OK,         "block-cipher", CIPHER),
    "ChaCha20":      (OK,         "stream-cipher", CIPHER),
    "SHA2":          (OK,         "hash",       HASH),
    "SHA3":          (OK,         "hash",       HASH),
    "HMAC":          (OK,         "mac",        HASH),
}

# NIST quantum security level of the PQ parameter sets (FIPS 203/204/205)
PQ_LEVEL = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
}


def status_of(family: str) -> str:
    return FAMILIES.get(family, (LIBRARY,))[0]


def primitive_of(family: str) -> str:
    return FAMILIES.get(family, (None, "other"))[1]


def default_role(family: str) -> str:
    return FAMILIES.get(family, (None, None, UNKNOWN))[2]


@dataclass(frozen=True)
class Hit:
    family: str
    param: str | None = None
    role: str | None = None      # None = family default
    note: str | None = None


# --- curve names ----------------------------------------------------------

_CURVES = {
    "p-256": "P-256", "p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256",
    "nistp256": "P-256", "x9_62_prime256v1": "P-256",
    "p-384": "P-384", "p384": "P-384", "secp384r1": "P-384", "nistp384": "P-384",
    "p-521": "P-521", "p521": "P-521", "secp521r1": "P-521", "nistp521": "P-521",
    "secp256k1": "secp256k1", "k256": "secp256k1",
    "secp224r1": "P-224", "p-224": "P-224",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}


def curve_name(s: str) -> str | None:
    return _CURVES.get(s.strip().lower().replace("nid_", ""))


# --- the classifier -------------------------------------------------------

# Names too short or too common outside crypto to trust as a bare string
# ("EC" is Ecuador, "des" is French). They count only inside a crypto API call.
AMBIGUOUS = {"ec", "dh", "dsa", "des", "rsa", "xdh", "dhe", "ecc", "none", "sha", "md",
             # ordinary words, product names and acronyms (falcon, LMS = learning management system)
             "falcon", "dilithium", "kyber", "lms", "hss", "xmss", "bf", "sphincs", "curve25519"}

_HASH_SIZES = r"(?:224|256|384|512|512/224|512/256)"

# ordered: first match wins. Each entry: (regex, function(match) -> [Hit])
_RULES: list[tuple[re.Pattern, object]] = []


def _r(pattern):
    def deco(fn):
        _RULES.append((re.compile(pattern), fn))
        return fn
    return deco


def _pq_param(prefix, size):
    return f"{prefix}-{size}" if size else None


_HYBRID_CANON = {n.lower(): n for n in (
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00", "X448MLKEM1024",
    "X25519MLKEM512")}
_HYBRID_CANON.update({"x25519kyber768": "X25519Kyber768Draft00", "x25519_kyber768": "X25519Kyber768Draft00",
                      "x25519_mlkem768": "X25519MLKEM768", "p256_mlkem768": "SecP256r1MLKEM768",
                      "p256mlkem768": "SecP256r1MLKEM768", "p384_mlkem1024": "SecP384r1MLKEM1024",
                      "p384mlkem1024": "SecP384r1MLKEM1024", "mlkem768x25519": "mlkem768x25519-sha256",
                      "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512"})


# hybrids first (they contain classical names)
@_r(r"^(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|x25519_?kyber768(?:draft00)?"
    r"|x25519kyber768draft00|x25519_mlkem768|p256_?mlkem768|p384_?mlkem1024"
    r"|mlkem768x25519(?:-sha256)?|mlkem1024nistp384(?:-sha384)?|mlkem768nistp256(?:-sha256)?"
    r"|sntrup761x25519-sha512(?:@openssh\.com)?|x25519mlkem512|x448mlkem1024)$")
def _hybrid(m):
    s = m.group(0)
    return [Hit("HYBRID-KEM", _HYBRID_CANON.get(s, s), KEX)]


@_r(r"^(?:ssh-)?(?:ml-?dsa|mldsa)[-_]?(44|65|87)[-_](ed25519|ed448|es256|es384|nistp256|nistp384|p256|p384"
    r"|ecdsa-p256|ecdsa-p384|rsa\d*(?:-pss|-pkcs15)?)(?:-sha\d+)?(?:@openssh\.com)?$|^id-mldsa(44|65|87)-[\w-]+$")
def _hybrid_sig(m):
    size = m.group(1) or m.group(3)
    return [Hit("HYBRID-SIG", f"ML-DSA-{size} + {m.group(2) or 'classical'}", SIG)]


@_r(r"^(?:ml-?kem|mlkem|kyber)[-_]?(512|768|1024)?$")
def _mlkem(m):
    if m.group(0).startswith("kyber"):
        return [Hit("ML-KEM", f"Kyber{m.group(1) or ''}", KEX,
                    "pre-standard Kyber: not wire-compatible with FIPS 203 ML-KEM")]
    return [Hit("ML-KEM", _pq_param("ML-KEM", m.group(1)), KEX)]


@_r(r"^(?:ml-?dsa|mldsa|dilithium)[-_]?(44|65|87|2|3|5)?$")
def _mldsa(m):
    if m.group(0).startswith("dilithium"):
        return [Hit("ML-DSA", f"Dilithium{m.group(1) or ''}", SIG,
                    "pre-standard Dilithium: not compatible with FIPS 204 ML-DSA")]
    return [Hit("ML-DSA", _pq_param("ML-DSA", m.group(1)), SIG)]


@_r(r"^(?:slh-?dsa|sphincs\+?)(?:[-_].*)?$")
def _slh(m):
    return [Hit("SLH-DSA", m.group(0).upper() if len(m.group(0)) > 7 else None, SIG)]


@_r(r"^(?:fn-?dsa|falcon)[-_]?(512|1024)?$")
def _fndsa(m):
    return [Hit("FN-DSA", m.group(1) and f"FN-DSA-{m.group(1)}", SIG)]


@_r(r"^(?:lms|hss|xmss|xmssmt)(?:[-_].*)?$")
def _lms(m):
    return [Hit("LMS/XMSS", None, SIG)]


# --- RSA ---
@_r(r"^(?:rsa/.*|rsa-oaep(?:-\d+)?|rsaes-oaep|rsaes-pkcs1-v1_5|rsa1_5|rsa-oaep-256|rsa_pkcs1_oaep)$")
def _rsa_enc(m):
    return [Hit("RSA", None, KEX)]


@_r(r"^(md5|sha-?1|sha-?" + _HASH_SIZES + r"|sha3-?\d+)with(rsa|ecdsa|dsa|rsa/pss|rsaandmgf1|rsaencryption|plainecdsa|cvc-ecdsa)$")
def _jca_sig(m):
    hash_hits = classify(m.group(1))
    fam = {"rsa": "RSA", "rsa/pss": "RSA", "rsaandmgf1": "RSA", "rsaencryption": "RSA",
           "ecdsa": "ECDSA", "plainecdsa": "ECDSA", "cvc-ecdsa": "ECDSA", "dsa": "DSA"}[m.group(2)]
    return [Hit(fam, None, SIG)] + [h for h in hash_hits if h.family in ("MD5", "SHA1")]


@_r(r"^(?:rsa-pss|rsassa-pss|rsassa-pkcs1-v1_5|rsa-sha\d+|rsa-md5|rsa-sha1|ssh-rsa(?:-cert-v01@openssh\.com)?"
    r"|rsa-sha2-(?:256|512)(?:-cert-v01@openssh\.com)?|rs(?:256|384|512)|ps(?:256|384|512)"
    r"|sha\d+withrsaencryption|md5withrsaencryption|rsa_pss_rsae_sha\d+|rsa_pkcs1_sha\d+|rsa_pss_pss_sha\d+)$")
def _rsa_sig(m):
    out = [Hit("RSA", None, SIG)]
    if "md5" in m.group(0):
        out.append(Hit("MD5", None, HASH))
    elif m.group(0).endswith(("sha1", "sha1withrsaencryption")) or m.group(0) == "ssh-rsa":
        if m.group(0) != "ssh-rsa":
            out.append(Hit("SHA1", None, HASH))
    return out


@_r(r"^(?:rsa|rsaencryption|evp_pkey_rsa|evp_pkey_rsa_pss|rsa-?(\d{3,5}))$")
def _rsa(m):
    return [Hit("RSA", m.group(1), UNKNOWN)]


# --- elliptic curves ---
@_r(r"^(?:ecdsa|es(?:256|384|512|256k)|ecdsa-sha2-nistp(256|384|521)(?:-cert-v01@openssh\.com)?"
    r"|sk-ecdsa-sha2-nistp256@openssh\.com|ecdsa-with-sha\d+|ecdsa_secp(256|384|521)r1_sha\d+|sha\d+withecdsa)$")
def _ecdsa(m):
    s = m.group(0)
    curve = None
    if s in ("es256",):
        curve = "P-256"
    elif s == "es384":
        curve = "P-384"
    elif s == "es512":
        curve = "P-521"
    elif s == "es256k":
        curve = "secp256k1"
    elif m.group(1) or m.group(2):
        curve = "P-" + (m.group(1) or m.group(2))
    return [Hit("ECDSA", curve, SIG)]


@_r(r"^(?:ecdh|ecdhc|ecdh-es(?:\+a\d+kw)?|ecdh-sha2-nistp(256|384|521)|ecdh_p(256|384|521))$")
def _ecdh(m):
    size = m.group(1) or m.group(2)
    return [Hit("ECDH", size and f"P-{size}", KEX)]


@_r(r"^(?:ec|evp_pkey_ec|id-ecpublickey|ecc)$")
def _ec(m):
    return [Hit("ECC", None, UNKNOWN)]


@_r(r"^(?:ed25519|ed448|eddsa|ssh-ed25519(?:-cert-v01@openssh\.com)?|sk-ssh-ed25519@openssh\.com"
    r"|evp_pkey_ed25519|evp_pkey_ed448|ed25519ph|ed25519ctx)$")
def _eddsa(m):
    s = m.group(0)
    return [Hit("EdDSA", "Ed448" if "448" in s else ("Ed25519" if "25519" in s else None), SIG)]


@_r(r"^(?:x25519|curve25519|curve25519-sha256(?:@libssh\.org)?|evp_pkey_x25519|xdh)$")
def _x25519(m):
    return [Hit("X25519", "X25519" if m.group(0) != "xdh" else None, KEX)]


@_r(r"^(?:x448|curve448|curve448-sha512|evp_pkey_x448)$")
def _x448(m):
    return [Hit("X448", "X448", KEX)]


_DH_GROUPS = {"1": "1024", "14": "2048", "15": "3072", "16": "4096", "17": "6144", "18": "8192"}


@_r(r"^(?:dh|dhx|diffiehellman|diffie-hellman|evp_pkey_dh|evp_pkey_dhx|ffdhe(\d{4})|modp(\d{4})"
    r"|diffie-hellman-group(?:\d+|-exchange)-sha\d+|dhe)$")
def _dh(m):
    size = m.group(1) or m.group(2)
    g = re.match(r"diffie-hellman-group(\d+)-", m.group(0))
    if g:
        size = _DH_GROUPS.get(g.group(1))
    return [Hit("DH", size, KEX)]


@_r(r"^(?:dsa|ssh-dss|evp_pkey_dsa|dsa-sha1)$")
def _dsa(m):
    return [Hit("DSA", None, SIG)]


# --- weak symmetric / hash ---
@_r(r"^(?:md5|md-5|md5-sha1|hmac-md5)$")
def _md5(m):
    return [Hit("MD5", None, HASH)]


@_r(r"^(?:sha-?1|sha1|sha_1|hmac-sha1)$")
def _sha1(m):
    if m.group(0) == "hmac-sha1":
        return [Hit("HMAC", "HMAC-SHA1", HASH, "HMAC-SHA1 is not broken, but SHA-1 is being retired")]
    return [Hit("SHA1", None, HASH)]


@_r(r"^(?:des|des-(?:cbc|ecb|cfb|ofb)|des/.*|single-des)$")
def _des(m):
    return [Hit("DES", None, CIPHER)]


@_r(r"^(?:3des|tripledes|desede(?:/.*)?|des-ede3(?:-cbc|-ecb)?|des-ede(?:-cbc)?|des3|triple-des|3des-cbc|tdea)$")
def _3des(m):
    return [Hit("3DES", None, CIPHER)]


@_r(r"^(?:rc4|arc4|arcfour(?:128|256)?|rc4-\d+)$")
def _rc4(m):
    return [Hit("RC4", None, CIPHER)]


@_r(r"^(?:blowfish|bf-cbc|bf-ecb|bf)$")
def _bf(m):
    return [Hit("Blowfish", None, CIPHER)]


# --- strong symmetric / hash (inventory only) ---
@_r(r"^(?:aes(?:-?(128|192|256))?(?:[-/_].*)?|aes\d{3}(?:-?gcm|-?cbc|-?ctr)?(?:@openssh\.com)?|a(128|192|256)(?:gcm|cbc-hs\d+|kw|gcmkw))$")
def _aes(m):
    size = m.group(1) or m.group(2)
    if not size:
        size_m = re.search(r"(128|192|256)", m.group(0))
        size = size_m and size_m.group(1)
    note = None
    if "/ecb" in m.group(0) or m.group(0).endswith("-ecb"):
        note = "ECB mode leaks patterns in the data"
    return [Hit("AES", size and f"AES-{size}", CIPHER, note)]


@_r(r"^(?:chacha20(?:-poly1305)?(?:@openssh\.com)?|xchacha20(?:-poly1305)?)$")
def _chacha(m):
    return [Hit("ChaCha20", None, CIPHER)]


@_r(r"^(?:sha-?" + _HASH_SIZES + r"|sha2-\d+)$")
def _sha2(m):
    return [Hit("SHA2", m.group(0).upper(), HASH)]


@_r(r"^(?:sha3-?\d+|shake(?:128|256))$")
def _sha3(m):
    return [Hit("SHA3", m.group(0).upper(), HASH)]


@_r(r"^(?:hs(?:256|384|512)|hmac-?sha-?\d+|hmacsha\d+|hmac-sha2-\d+(?:-etm@openssh\.com)?)$")
def _hmac(m):
    return [Hit("HMAC", m.group(0).upper(), HASH)]


def _norm(name: str) -> str:
    s = name.strip().strip("\"'`").strip().lower()
    s = s.replace(" ", "")
    return s


def classify(name: str, strict: bool = False) -> list[Hit]:
    """Return the algorithms a name stands for ([] if it is not a crypto name).

    strict=True refuses names in AMBIGUOUS (used for bare string literals).
    """
    s = _norm(name)
    if not s or len(s) > 80:
        return []
    if "+" in s and not s.startswith(("ecdh-es+", "sphincs+")):
        s = s.split("+")[0]              # OpenSSL sigalg syntax: ECDSA+SHA256
    if strict and s in AMBIGUOUS:
        return []
    # curve names alone
    c = curve_name(s)
    if c:
        return [Hit("ECC", c, UNKNOWN)]
    for rx, fn in _RULES:
        m = rx.match(s)
        if m:
            return fn(m)
    return []


# TLS cipher suite names: "ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
_SUITE = re.compile(r"^(?:tls_)?(ecdhe|dhe|ecdh|dh|rsa|psk)?[-_]?(rsa|ecdsa|dss|psk)?[-_]?(?:with[-_])?"
                    r"(aes(?:128|256|_128|_256)?|chacha20|3des|des|rc4|camellia\w*|null|seed)[-_]?(.*)$")


def classify_suite(name: str) -> list[Hit]:
    s = _norm(name)
    if not (s.startswith("tls_") or s.count("-") >= 2):
        return []
    m = _SUITE.match(s)
    if not m or not (m.group(1) or m.group(2)):
        return []
    kex, auth, cipher = m.group(1), m.group(2), m.group(3)
    out = []
    if kex in ("ecdhe", "ecdh"):
        out.append(Hit("ECDH", None, KEX))
    elif kex in ("dhe", "dh"):
        out.append(Hit("DH", None, KEX))
    elif kex == "rsa" and auth is None:
        out.append(Hit("RSA", None, KEX, "static RSA key transport: no forward secrecy"))
    if auth == "rsa" or (kex == "rsa" and auth is None):
        out.append(Hit("RSA", None, SIG))
    elif auth == "ecdsa":
        out.append(Hit("ECDSA", None, SIG))
    elif auth == "dss":
        out.append(Hit("DSA", None, SIG))
    if cipher in ("3des", "des"):
        out.append(Hit("3DES" if cipher == "3des" else "DES", None, CIPHER))
    elif cipher == "rc4":
        out.append(Hit("RC4", None, CIPHER))
    return out


# TLS named groups (IANA codepoints), for the network probe and configs
TLS_GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448", 0x0100: "ffdhe2048",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

# OIDs seen in certificates and keys
OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", None),
    "1.2.840.113549.1.1.10": ("RSA", "RSASSA-PSS"),
    "1.2.840.113549.1.1.5": ("RSA", "sha1WithRSAEncryption"),
    "1.2.840.113549.1.1.4": ("RSA", "md5WithRSAEncryption"),
    "1.2.840.113549.1.1.11": ("RSA", "sha256WithRSAEncryption"),
    "1.2.840.113549.1.1.12": ("RSA", "sha384WithRSAEncryption"),
    "1.2.840.113549.1.1.13": ("RSA", "sha512WithRSAEncryption"),
    "1.2.840.10045.2.1": ("ECC", None),
    "1.2.840.10045.4.1": ("ECDSA", "ecdsa-with-SHA1"),
    "1.2.840.10045.4.3.2": ("ECDSA", "ecdsa-with-SHA256"),
    "1.2.840.10045.4.3.3": ("ECDSA", "ecdsa-with-SHA384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "ecdsa-with-SHA512"),
    "1.2.840.10040.4.1": ("DSA", None),
    "1.2.840.10040.4.3": ("DSA", "dsa-with-SHA1"),
    "1.2.840.113549.1.3.1": ("DH", None),
    "1.2.840.10046.2.1": ("DH", None),
    "1.3.101.110": ("X25519", "X25519"),
    "1.3.101.111": ("X448", "X448"),
    "1.3.101.112": ("EdDSA", "Ed25519"),
    "1.3.101.113": ("EdDSA", "Ed448"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA", "ML-DSA-87"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM", "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM", "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM", "ML-KEM-1024"),
}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = ("SLH-DSA", f"SLH-DSA-{_n}")

CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1", "1.3.132.0.33": "P-224",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
}
