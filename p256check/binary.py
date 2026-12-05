"""Compiled code: ELF/PE/Mach-O files, Java classes, archives.

Three kinds of evidence:
  1. constant tables, computed here from their definitions (never pasted):
     ML-KEM and ML-DSA NTT roots in the usual storage forms, AES S-box,
     SHA-256/512 and MD5 tables, SHA-1 round constants, curve primes, Ed25519 d,
     Keccak round constants;
  2. names: library sonames, exported/imported symbols, Go package paths,
     Rust crate paths, algorithm strings;
  3. Java class constant pools (string literals passed to the JCA).
"""
from __future__ import annotations

import io
import math
import re
import struct
import tarfile
import zipfile

from . import catalog as C
from .catalog import classify
from .model import Finding

# ---------- constant tables ----------


def _brv(x, bits):
    return int(format(x, f"0{bits}b")[::-1], 2)


def _icbrt(n):
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _primes(k):
    out, n = [], 2
    while len(out) < k:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def _aes_sbox():
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if a & 0x80 else (a << 1)
            b >>= 1
        return r
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if mul(a, b) == 1:
                inv[a] = b
                break
    box = []
    for a in range(256):
        x = inv[a]
        s = x
        for k in range(1, 5):
            s ^= ((x << k) | (x >> (8 - k))) & 0xFF
        box.append(s ^ 0x63)
    return bytes(box)


def _centered(x, q):
    x %= q
    return x - q if x > q // 2 else x


def _pack(values, fmt):
    return b"".join(struct.pack(fmt, v) for v in values)


def zeta_tables():
    """ML-KEM / ML-DSA NTT roots in the storage forms seen in real implementations (as int lists)."""
    out = {}
    q = 3329
    z = [pow(17, _brv(i, 7), q) for i in range(128)]
    mont = [(v * (1 << 16)) % q for v in z]
    out["ML-KEM"] = [z, [_centered(v, q) for v in mont], mont]
    q = 8380417
    z = [pow(1753, _brv(i, 8), q) for i in range(256)]
    mont = [(v * (1 << 32)) % q for v in z]
    out["ML-DSA"] = [z, [_centered(v, q) for v in mont], mont]
    return out


def _signatures():
    sigs = []   # (family, param, label, [needles]) ; a hit needs any one needle

    # ML-KEM (FIPS 203): 128 NTT roots 17^brv7(i) mod 3329
    q = 3329
    z = [pow(17, _brv(i, 7), q) for i in range(128)]
    mont = [(v * (1 << 16)) % q for v in z]
    w = slice(1, 9)
    sigs.append(("ML-KEM", None, "ML-KEM/Kyber NTT roots", [
        _pack(z[w], "<H"), _pack(z[w], ">H"), _pack(z[w], "<I"),
        _pack([_centered(v, q) for v in mont[w]], "<h"), _pack(mont[w], "<H"),
        _pack([_centered(v, q) for v in mont[w]], "<i"), _pack([_centered(v, q) for v in z[w]], "<h"),
    ]))

    # ML-DSA (FIPS 204): 256 NTT roots 1753^brv8(i) mod 8380417
    q = 8380417
    z = [pow(1753, _brv(i, 8), q) for i in range(256)]
    mont = [(v * (1 << 32)) % q for v in z]
    w = slice(2, 8)
    sigs.append(("ML-DSA", None, "ML-DSA/Dilithium NTT roots", [
        _pack(z[w], "<I"), _pack(z[w], ">I"),
        _pack([_centered(v, q) for v in mont[w]], "<i"), _pack(mont[w], "<I"),
        _pack([_centered(v, q) for v in z[w]], "<i"), _pack(z[w], "<Q"),
    ]))

    # AES S-box
    sigs.append(("AES", None, "AES S-box", [_aes_sbox()[:32]]))

    # SHA-256 K (cube roots of the first 64 primes) and SHA-512 K
    k256 = [_icbrt(p << 96) & 0xFFFFFFFF for p in _primes(8)]
    k512 = [_icbrt(p << 192) & 0xFFFFFFFFFFFFFFFF for p in _primes(4)]
    sigs.append(("SHA2", "SHA-256", "SHA-256 round constants", [_pack(k256[:6], "<I"), _pack(k256[:6], ">I")]))
    sigs.append(("SHA2", "SHA-512", "SHA-512 round constants", [_pack(k512[:3], "<Q"), _pack(k512[:3], ">Q")]))

    # MD5 T table: floor(|sin(i+1)| * 2^32)
    t = [int(abs(math.sin(i + 1)) * 2 ** 32) & 0xFFFFFFFF for i in range(64)]
    sigs.append(("MD5", None, "MD5 sine table", [_pack(t[:4], "<I"), _pack(t[:4], ">I")]))

    # Keccak round constants (SHA-3 / SHAKE): LFSR from FIPS 202
    def rc(t):
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1
    kec = []
    for ir in range(4):
        v = 0
        for j in range(7):
            if rc(j + 7 * ir):
                v |= 1 << ((1 << j) - 1)
        kec.append(v)
    sigs.append(("SHA3", None, "Keccak round constants", [_pack(kec[1:4], "<Q")]))

    # curves: field primes as big-endian bytes and little-endian limbs
    p256 = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
    p384 = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
    p521 = 2 ** 521 - 1
    k1 = 2 ** 256 - 2 ** 32 - 977
    for fam, param, p, nbytes in (("ECC", "P-256", p256, 32), ("ECC", "P-384", p384, 48),
                                  ("ECC", "secp256k1", k1, 32)):
        sigs.append((fam, param, f"{param} field prime",
                     [p.to_bytes(nbytes, "big"), p.to_bytes(nbytes, "little")]))
    sigs.append(("ECC", "P-521", "P-521 field prime", [p521.to_bytes(66, "big")[:40]]))

    # Ed25519 d = -121665/121666 mod 2^255-19: bytes, radix-2^51 limbs, ref10 radix-2^25.5 limbs
    p = 2 ** 255 - 19
    d = (-121665 * pow(121666, -1, p)) % p
    limbs51 = [(d >> (51 * i)) & (2 ** 51 - 1) for i in range(5)]
    ref10, shift = [], 0
    for i in range(10):
        bits = 26 if i % 2 == 0 else 25
        v = (d >> shift) & ((1 << bits) - 1)
        ref10.append(v)
        shift += bits
    sigs.append(("EdDSA", "Ed25519", "Ed25519 constant d",
                 [d.to_bytes(32, "little"), _pack(limbs51, "<Q"), _pack(ref10[:6], "<i")]))
    return sigs


SIGNATURES = _signatures()

# SHA-1 round constants usually sit in instructions, not tables: need all four
_SHA1_K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]

# ---------- names ----------

CRYPTO_LIBS = re.compile(rb"\b(lib(?:crypto|ssl|gnutls|nettle|hogweed|gcrypt|sodium|oqs|mbedcrypto|mbedtls|wolfssl"
                         rb"|botan-\d|nss3|freebl\d*|softokn3|bcrypt|aws-lc|ssl3)(?:[-.][\w.]*)?\.(?:so|dylib|dll)"
                         rb"(?:\.\d+)*)\b", re.I)

_SYMBOLS = [
    (r"^RSA_(?:generate_key(?:_ex)?|public_encrypt|private_decrypt|padding_add_PKCS1_OAEP\w*)$", "RSA", C.KEX),
    (r"^RSA_(?:sign|verify)$", "RSA", C.SIG),
    (r"^(?:EC_KEY_generate_key|EC_KEY_new_by_curve_name)$", "ECC", C.UNKNOWN),
    (r"^ECDSA_(?:do_)?(?:sign|verify)\w*$", "ECDSA", C.SIG),
    (r"^ECDH_compute_key$", "ECDH", C.KEX),
    (r"^DH_(?:generate_key|compute_key)$", "DH", C.KEX),
    (r"^DSA_(?:generate_key|sign|do_sign)$", "DSA", C.SIG),
    (r"^(?:MD5_Init|MD5|EVP_md5)$", "MD5", None),
    (r"^(?:SHA1_Init|EVP_sha1)$", "SHA1", None),
    (r"^(?:DES_ecb_encrypt|DES_set_key\w*|EVP_des_\w+)$", "DES", None),
    (r"^(?:RC4_set_key|EVP_rc4)$", "RC4", None),
    (r"^OQS_KEM_(?:new|keypair|encaps)\w*$", "ML-KEM", C.KEX),
    (r"^OQS_SIG_(?:new|sign)\w*$", "ML-DSA", C.SIG),
    (r"^PQCLEAN_(?:MLKEM|KYBER)\w+$", "ML-KEM", C.KEX),
    (r"^PQCLEAN_(?:MLDSA|DILITHIUM)\w+$", "ML-DSA", C.SIG),
    (r"^nettle_rsa_\w+$", "RSA", C.UNKNOWN), (r"^nettle_ecdsa_\w+$", "ECDSA", C.SIG),
    (r"^nettle_(?:curve25519_mul\w*)$", "X25519", C.KEX), (r"^nettle_ed25519_\w+$", "EdDSA", C.SIG),
    (r"^mbedtls_rsa_\w+$", "RSA", C.UNKNOWN), (r"^mbedtls_ecdsa_\w+$", "ECDSA", C.SIG),
    (r"^mbedtls_ecdh_\w+$", "ECDH", C.KEX), (r"^mbedtls_dhm_\w+$", "DH", C.KEX),
    (r"^wc_(?:MakeRsaKey|Rsa\w+)$", "RSA", C.UNKNOWN), (r"^wc_ecc_(?:sign|verify)\w*$", "ECDSA", C.SIG),
    (r"^wc_ecc_shared_secret\w*$", "ECDH", C.KEX), (r"^wc_ed25519_\w+$", "EdDSA", C.SIG),
    (r"^wc_curve25519_\w+$", "X25519", C.KEX), (r"^wc_MlKem\w*$", "ML-KEM", C.KEX),
    (r"^crypto_box_(?:keypair|easy|seal)\w*$", "X25519", C.KEX),
    (r"^crypto_sign_ed25519\w*$", "EdDSA", C.SIG), (r"^crypto_scalarmult_curve25519\w*$", "X25519", C.KEX),
    (r"^gcry_pk_(?:encrypt|sign|genkey)$", "LIB", None),
]
_SYMBOLS = [(re.compile(a), f, r) for a, f, r in _SYMBOLS]

_GO_PKGS = {
    "crypto/rsa": "RSA", "crypto/ecdsa": "ECDSA", "crypto/ecdh": "ECDH", "crypto/ed25519": "EdDSA",
    "crypto/dsa": "DSA", "crypto/mlkem": "ML-KEM", "crypto/internal/fips140/mlkem": "ML-KEM",
    "crypto/md5": "MD5", "crypto/sha1": "SHA1", "crypto/des": "DES", "crypto/rc4": "RC4",
    "golang.org/x/crypto/curve25519": "X25519", "golang.org/x/crypto/ed25519": "EdDSA",
    "github.com/cloudflare/circl/kem/mlkem": "ML-KEM", "github.com/cloudflare/circl/sign/mldsa": "ML-DSA",
    "filippo.io/mlkem768": "ML-KEM",
}
_GO_FUNC = re.compile(rb"((?:crypto|golang\.org/x/crypto|github\.com/cloudflare/circl|filippo\.io)"
                      rb"(?:/[\w.]+)+)\.(\(?\*?[A-Za-z_][\w]*\)?(?:\.[A-Za-z_]\w*)?)")
_RUST_CRATE = re.compile(rb"(?:index\.crates\.io-[0-9a-f]+|crates\.io-[0-9a-f]+|github\.com-[0-9a-f]+)/"
                         rb"([a-z0-9_-]+?)-(\d+\.\d+\.\d+[\w.+-]*)/")
_PRINTABLE = re.compile(rb"[\x21-\x7e]{4,120}")
_OPENSSL_VER = re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)")


def _plausible_name(s: str, ends_cleanly: bool) -> bool:
    """A bare string in a compiled file counts as an algorithm name only if it looks like one.

    Random bytes (compressed data, images, keys) hold many short printable runs: in 2 MB of noise
    about 3% of samples had a run such as "lmS-", "HsS_", "rsA/", "Des3" or "SHA1" that the name
    rules accept; 1,000 more samples still gave 2 at five characters ("LMs-A", "MldSA"). Real names
    never end in a separator, and short ones (under 8 characters) end with the C string terminator
    (or a space, in messages); the 4-character ones (SHA1, ecdh, X448, 3DES) are also in one case.
    Real names often mix cases (EdDSA, brainpoolP256r1, SLH-DSA-SHA2-128f), so case is checked only at 4.
    """
    if s[-1] in "-_./+@" or not re.fullmatch(r"[\w@.+/-]+", s):
        return False
    if len(s) < 8 and not ends_cleanly:
        return False
    if len(s) == 4:
        letters = "".join(c for c in s if c.isalpha())
        return letters.islower() or letters.isupper()
    return True

LIB_NAME = re.compile(r"(?:^|/)lib(?:crypto|ssl|gnutls|nettle|hogweed|gcrypt|sodium|oqs|mbedcrypto|mbedtls|wolfssl"
                      r"|botan|nss3|freebl|softokn|aws-lc)", re.I)

MAGIC = {b"\x7fELF": "ELF", b"MZ": "PE", b"\xcf\xfa\xed\xfe": "Mach-O", b"\xce\xfa\xed\xfe": "Mach-O",
         b"\xca\xfe\xba\xbe": "Mach-O/Java", b"\xfe\xed\xfa\xcf": "Mach-O"}


def binary_kind(head: bytes) -> str | None:
    for m, k in MAGIC.items():
        if head.startswith(m):
            return k
    return None


def scan_binary(path: str, data: bytes) -> list[Finding]:
    is_lib = bool(LIB_NAME.search(path.rsplit("!", 1)[-1]))
    found: dict = {}   # (family, param) -> [evidence, role]

    def add(fam, param, ev, role=None, conf="medium"):
        k = (fam, param)
        if k not in found:
            found[k] = [[], role, conf]
        if len(found[k][0]) < 4 and ev not in found[k][0]:
            found[k][0].append(ev)
        if found[k][1] in (None, C.UNKNOWN) and role:
            found[k][1] = role
        if conf == "high":
            found[k][2] = "high"

    for fam, param, label, needles in SIGNATURES:
        if any(n in data for n in needles):
            add(fam, param, f"constant table: {label}", conf="high")
    sha1 = [struct.pack("<I", k) in data or struct.pack(">I", k) in data for k in _SHA1_K]
    if all(sha1):
        add("SHA1", None, "SHA-1 round constants", conf="high")

    linked = sorted({m.group(1).decode() for m in CRYPTO_LIBS.finditer(data)})
    for lib in linked:
        add("LIB", None, f"links {lib}")
    ver = _OPENSSL_VER.search(data)

    go_funcs = {}
    for m in _GO_FUNC.finditer(data):
        pkg = m.group(1).decode(errors="replace")
        fam = _GO_PKGS.get(pkg)
        if fam:
            go_funcs.setdefault((fam, pkg), set()).add(m.group(2).decode(errors="replace"))
    for (fam, pkg), funcs in go_funcs.items():
        role = None
        names = " ".join(funcs)
        if fam == "RSA":
            role = C.KEX if re.search(r"Encrypt|Decrypt", names) else (C.SIG if re.search(r"Sign|Verify", names)
                                                                        else C.UNKNOWN)
        add(fam, None, f"Go package {pkg} ({len(funcs)} functions)", role, conf="high")

    for m in _RUST_CRATE.finditer(data):
        crate = m.group(1).decode()
        from .deps import PACKAGES
        info = PACKAGES["cargo"].get(crate)
        if info:
            for fam in info[0]:
                add(fam, None, f"Rust crate {crate} {m.group(2).decode()}", conf="high")

    for m in _PRINTABLE.finditer(data):
        s = m.group(0).decode("ascii")
        for rx, fam, role in _SYMBOLS:
            if rx.match(s):
                add(fam, None, f"symbol {s}", role)
                break
        else:
            if len(s) <= 40 and _plausible_name(s, data[m.end():m.end() + 1] in (b"\0", b" ")):
                for h in classify(s, strict=True):
                    if h.family in ("AES", "ChaCha20", "SHA2", "SHA3", "HMAC"):
                        continue
                    if h.family in ("MD5", "SHA1", "DES", "RC4", "3DES") and not re.fullmatch(r"[A-Za-z0-9-]+", s):
                        continue
                    add(h.family, h.param, f"string {s}", h.role)

    out = []
    note = None
    embedded = bool(ver) and b"EVP_PKEY_" in data and not is_lib
    if is_lib:
        note = "crypto library: these are capabilities, not choices"
    elif embedded:
        note = (f"contains a statically linked OpenSSL {ver.group(1).decode()}: capabilities of the embedded "
                f"library; the program's own choices cannot be told apart in a binary")
    for (fam, param), (evs, role, conf) in found.items():
        if fam == "LIB" or is_lib or embedded:
            ctx = "library-capability"
        else:
            ctx = "code"
        out.append(Finding(fam, "binary", path, None, param, role, "; ".join(evs), conf, ctx, note))
    return out


# ---------- Java classes ----------

JCA_CLASSES = ("java/security/KeyPairGenerator", "javax/crypto/Cipher", "java/security/Signature",
               "javax/crypto/KeyAgreement", "java/security/KeyFactory", "javax/crypto/KEM",
               "java/security/MessageDigest", "java/security/spec/ECGenParameterSpec")


def class_strings(data: bytes):
    """Parse a class file's constant pool: (utf8 entries, string literals)."""
    if not data.startswith(b"\xca\xfe\xba\xbe"):
        return [], []
    count = struct.unpack(">H", data[8:10])[0]
    i, k = 10, 1
    utf8, strings = {}, []
    while k < count and i < len(data):
        tag = data[i]
        if tag == 1:
            n = struct.unpack(">H", data[i + 1:i + 3])[0]
            utf8[k] = data[i + 3:i + 3 + n].decode("utf-8", "replace")
            i += 3 + n
        elif tag in (3, 4):
            i += 5
        elif tag in (5, 6):
            i += 9
            k += 1
        elif tag == 8:
            strings.append(struct.unpack(">H", data[i + 1:i + 3])[0])
            i += 3
        elif tag in (7, 16, 19, 20):
            i += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            i += 5
        elif tag == 15:
            i += 4
        else:
            break
        k += 1
    return list(utf8.values()), [utf8.get(s, "") for s in strings]


def scan_class(path: str, data: bytes) -> list[Finding]:
    names, literals = class_strings(data)
    uses_jca = any(n in JCA_CLASSES for n in names)
    out = []
    for lit in literals:
        for h in classify(lit, strict=not uses_jca):
            if h.family in ("AES", "ChaCha20", "SHA2", "SHA3", "HMAC"):
                continue
            out.append(Finding(h.family, "binary", path, None, h.param, h.role, f'string literal "{lit}"',
                               "high" if uses_jca else "medium"))
    return out


# ---------- archives ----------

ARCHIVE_EXT = (".jar", ".war", ".ear", ".aar", ".apk", ".whl", ".zip", ".nupkg", ".tgz", ".tar.gz", ".tar")
MAX_MEMBER = 64 * 1024 * 1024


def iter_archive(path: str, data: bytes):
    """Yield (member_path, bytes) for members of a zip or tar archive."""
    try:
        if data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.is_dir() or info.file_size > MAX_MEMBER:
                        continue
                    yield f"{path}!/{info.filename}", z.read(info)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
                for m in t:
                    if not m.isfile() or m.size > MAX_MEMBER:
                        continue
                    f = t.extractfile(m)
                    if f:
                        yield f"{path}!/{m.name}", f.read()
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError):
        return
