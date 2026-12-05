"""Source code layer: find where code chooses or uses an algorithm.

Each rule is (languages, regex, handler). Handlers return (Hit, position)
pairs. Comments are blanked first (lexer.strip), so "RSA" in a comment never
counts. Bare string literals count only for unambiguous names.
"""
from __future__ import annotations

import re

from . import catalog as C
from .catalog import Hit, classify, classify_suite, curve_name
from .lexer import strip, line_starts, line_of
from .model import Finding

PY = {"py"}
JS = {"js", "mjs", "cjs", "jsx", "ts", "tsx"}
JAVA = {"java", "kt", "kts", "scala", "groovy"}
GO = {"go"}
C_ = {"c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm"}
RS = {"rs"}
CS = {"cs"}
PHP = {"php"}
RB = {"rb"}
CODE = PY | JS | JAVA | GO | C_ | RS | CS | PHP | RB | {"swift", "dart"}

ARG = r"""(?P<arg>"[^"\n]{1,80}"|'[^'\n]{1,80}'|`[^`\n]{1,80}`|[A-Za-z_][\w.]*(?:::\w+)*)"""
SIZE = r"(?P<size>\d{3,5}|[A-Za-z_][\w.]*)"

_SIZE_WORDS = re.compile(
    r"(?:\bkey_?size|\bkeySize|\bmodulusLength|\bmodulus_length|\bnbits|\bbits|\bkeysize|\bkeyBits|\bkey_bits|\bb)"
    r"\s*[=:]\s*(\d{3,5}|[A-Za-z_]\w*)")
_SIZE_E = re.compile(r"(?:65537|0x10001|RSA_F4)\s*,\s*(\d{3,5})|(\d{3,5})\s*,\s*(?:65537|0x10001|RSA_F4)"
                     r"|\(size_t\)\s*(\d{3,5})")
_LITERAL = re.compile(r"""["'`]([^"'`\n]{1,40})["'`]""")


class Ctx:
    def __init__(self, path, text, code, ext):
        self.path, self.text, self.code, self.ext = path, text, code, ext
        self._const_cache = {}

    def const(self, ident: str):
        """Resolve a simple constant in the same file: NAME = "value" / #define NAME "value"."""
        name = ident.split(".")[-1].split("::")[-1]
        if name in self._const_cache:
            return self._const_cache[name]
        rx = re.compile(r"(?:#define\s+" + re.escape(name) + r"\s+|\b" + re.escape(name) +
                        r"\b\s*(?::[^=\n]{1,40})?(?<![=!<>])=(?!=)\s*)(?:\(\w+\)\s*)?"
                        r"""(?:["'`]([^"'`\n]{1,80})["'`]|(\d{2,5})\b)""")
        m = rx.search(self.code)
        res = (m.group(1) or m.group(2), m.start()) if m else (None, None)
        self._const_cache[name] = res
        return res

    def value(self, m, group="arg"):
        """(value, position) of a captured argument; identifiers go through const()."""
        raw = m.group(group)
        if raw is None:
            return None, None
        if raw[0] in "\"'`":
            return raw[1:-1], m.start(group)
        if raw.isdigit():
            return raw, m.start(group)
        val, pos = self.const(raw)
        if val is not None:
            return val, pos
        return None, None

    def assigned_curve(self, ident):
        mm = re.search(r"\b" + re.escape(ident) + r"\b\s*:?=\s*([^\n]{1,120})", self.code)
        return self.curve_in(mm.group(1)) if mm else None

    def window(self, m, n=300):
        return self.code[m.start(): m.end() + n]

    def size_in(self, text):
        w = _SIZE_WORDS.search(text)
        if w:
            v = w.group(1)
            if not v.isdigit():
                v = self.const(v)[0]
            if v and v.isdigit():
                return v
        e = _SIZE_E.search(text)
        if e:
            return next(g for g in e.groups() if g)
        return None

    def curve_in(self, text):
        for lit in _LITERAL.finditer(text):
            c = curve_name(lit.group(1))
            if c:
                return c
        m = re.search(r"(?:NamedCurves\.|elliptic\.|ec\.|NID_|ecdsa\.)(\w+)", text)
        if m:
            return curve_name(m.group(1)) or _ECDSA_LIB_CURVES.get(m.group(1).lower())
        return None


_ECDSA_LIB_CURVES = {"nist192p": "P-192", "nist224p": "P-224", "nist256p": "P-256", "nist384p": "P-384",
                     "nist521p": "P-521", "secp256k1": "secp256k1", "p224": "P-224", "p256": "P-256",
                     "p384": "P-384", "p521": "P-521"}

# --- handler factories ----------------------------------------------------


def fixed(family, role=None, param=None, size=False, curve=False, note=None, role_fn=None, ctx_fn=None):
    def h(m, ctx):
        p = param
        if p is None and "size" in m.groupdict() and m.group("size"):
            v, _ = ctx.value(m, "size")
            p = v if v and v.isdigit() else None
        if p is None and "curve" in m.groupdict() and m.group("curve"):
            p = curve_name(m.group("curve")) or _ECDSA_LIB_CURVES.get(m.group("curve").lower())
        if p is None and size:
            p = ctx.size_in(ctx.window(m))
        if p is None and curve and "arg" in m.groupdict() and m.group("arg"):
            p = ctx.assigned_curve(m.group("arg"))
        if p is None and curve:
            p = ctx.curve_in(ctx.window(m, 200))
        r = role_fn(m, ctx) if role_fn else role
        hit = Hit(family, p, r, note)
        if ctx_fn:
            hit = (hit, ctx_fn(m, ctx))
        return [(hit, m.start())]
    return h


def named(group="arg", as_family=None, role=None, role_by=None, size=False, curve=False,
          transform=None, split=None, suite=False, strict=False):
    """Classify a captured algorithm name (resolving constants)."""
    def h(m, ctx):
        val, pos = ctx.value(m, group)
        if val is None:
            raw = m.group(group)
            if raw and raw[0] not in "\"'`":
                val, pos = raw.split(".")[-1].split("::")[-1], m.start(group)
                strict_here = True
            else:
                return []
        else:
            strict_here = strict
        if transform:
            val = transform(val)
        parts = re.split(split, val) if split else [val]
        out = []
        for part in parts:
            hits = classify_suite(part) if suite else []
            if not hits:
                hits = classify(part, strict=strict_here)
            rb = None
            if role_by and "cls" in m.groupdict():
                rb = role_by.get(m.group("cls"))
            for hit in hits:
                fam, p, r = hit.family, hit.param, hit.role
                if as_family and fam == "ECC":
                    fam, r = as_family, C.default_role(as_family)
                if rb:
                    if fam == "ECC" and rb in (C.KEX, C.SIG):
                        fam = "ECDH" if rb == C.KEX else "ECDSA"
                        r = rb
                    elif C.status_of(fam) == C.VULNERABLE:
                        r = rb
                if role and C.status_of(fam) == C.VULNERABLE:
                    r = role
                if p is None and size and fam in ("RSA", "DH", "DSA"):
                    p = ctx.size_in(ctx.window(m))
                if p is None and curve and fam in ("ECC", "ECDSA", "ECDH"):
                    p = ctx.curve_in(ctx.window(m, 200))
                out.append((Hit(fam, p, r, hit.note), pos))
        return out
    return h


def attach(kind):
    """A parameter seen apart from its algorithm (kpg.initialize(2048), new ECGenParameterSpec(...))."""
    def h(m, ctx):
        if kind == "size":
            v, _ = ctx.value(m, "size")
            if v and v.isdigit():
                return [(Hit("_SIZE", v), m.start())]
            return []
        v, _ = ctx.value(m, "arg") if "arg" in m.groupdict() and m.group("arg") else (m.group("curve"), 0)
        c = v and (curve_name(v) or _ECDSA_LIB_CURVES.get(v.lower()))
        return [(Hit("_CURVE", c), m.start())] if c else []
    return h


def sign_or_encrypt(m, ctx):
    line_start = ctx.code.rfind("\n", 0, m.start()) + 1
    line_end = ctx.code.find("\n", m.end())
    line = ctx.code[line_start: line_end if line_end > 0 else None]
    if re.search(r"\.(sign|verify|signer|verifier)\(", line):
        return C.SIG
    if re.search(r"\.(encrypt|decrypt)\(", line):
        return C.KEX
    return C.UNKNOWN


def pycryptodome_pkcs1(m, ctx):
    if re.search(r"Cipher\s+import[^\n]*\bPKCS1_v1_5", ctx.code):
        return C.KEX
    if re.search(r"Signature\s+import[^\n]*\bPKCS1_v1_5", ctx.code):
        return C.SIG
    return C.UNKNOWN


def _call_args(code: str, pos: int, limit: int = 600) -> str | None:
    """The text between the "(" at or after pos and its matching ")", or None."""
    i = code.find("(", pos, pos + 40)
    if i < 0:
        return None
    depth = 0
    for j in range(i, min(len(code), i + limit)):
        if code[j] == "(":
            depth += 1
        elif code[j] == ")":
            depth -= 1
            if depth == 0:
                return code[i + 1:j]
    return None


def _non_security(m, ctx):
    is_call = m.group(0).rstrip().endswith("(") or ctx.code[m.end():m.end() + 20].lstrip().startswith("(")
    args = _call_args(ctx.code, m.end() - 1) if is_call else None
    text = args if args is not None else ctx.window(m, 120)
    return "non-security" if re.search(r"usedforsecurity\s*=\s*False", text) else None


def mapped(table, group=1, **kw):
    def h(m, ctx):
        key = m.group(group)
        fam, param, role = table[key] if key in table else table[key.lower()]
        return fixed(fam, role=role, param=param, **kw)(m, ctx)
    return h


def requires(pattern, handler):
    rx = re.compile(pattern)

    def h(m, ctx):
        mm = rx.search(ctx.code)
        if not mm:
            return []
        out = handler(m, ctx)
        if mm.groupdict().get("crate"):
            crate = {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}.get(mm.group("crate"))
            out = [(Hit(hit.family, hit.param or crate, hit.role, hit.note), pos) for hit, pos in out]
        return out
    return h


K, S, U = C.KEX, C.SIG, C.UNKNOWN

_NAME_ARG = re.compile(r"name\s*:\s*" + ARG)


def _subtle(m, ctx):
    """WebCrypto: the algorithm is the `name:` of the options object passed to the call."""
    mm = _NAME_ARG.search(ctx.code, m.end(), m.end() + 250)
    return named(size=True, curve=True)(mm, ctx) if mm else []

# --- rules ----------------------------------------------------------------

RULES = [
    # ---------- generic, every language ----------
    (CODE, r"(?i)(?<![\w-])ml[_-]?kem[_-]?(?P<p>512|768|1024)\b",
     lambda m, ctx: [(Hit("ML-KEM", f"ML-KEM-{m.group('p')}"), m.start())]),
    (CODE, r"(?i)(?<![\w-])ml[_-]?dsa[_-]?(?P<p>44|65|87)\b",
     lambda m, ctx: [(Hit("ML-DSA", f"ML-DSA-{m.group('p')}"), m.start())]),
    (CODE, r"(?i)(?<![\w-])slh[_-]?dsa[_-]?(?P<p>(?:sha2|shake)[_-]?(?:128|192|256)[sf])\b",
     lambda m, ctx: [(Hit("SLH-DSA", "SLH-DSA-" + m.group("p").upper().replace("_", "-")), m.start())]),
    (CODE, r"(?i)(?<![\w-])kyber[_-]?(?P<p>512|768|1024)\b",
     lambda m, ctx: [(Hit("ML-KEM", f"Kyber{m.group('p')}", note="pre-standard Kyber: not wire-compatible "
                          "with FIPS 203 ML-KEM"), m.start())]),
    (CODE, r"\b(?P<arg>X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768Draft00"
           r"|X25519Kyber768|x25519_mlkem768|mlkem768x25519)(?![\w-])", named()),
    (CODE, r"\b(?:algorithms|signing_algorithms|allowed_algs|algs)\s*[=:]\s*\[(?P<arg>[^\]\n]{1,200})\]",
     lambda m, ctx: [(hit, m.start("arg") + lit.start()) for lit in _LITERAL.finditer(m.group("arg"))
                     for hit in classify(lit.group(1))]),
    (CODE, r"""\b(?:algorithm|alg|signingAlgorithm|signing_algorithm|jwtAlgorithm|jwt_algorithm)\s*[=:]\s*"""
           + ARG, named(strict=True)),

    (CODE, r"""(?i)\b\w*(?:digest|hash|algo|algorithm|cipher)\w*\s*(?::\s*\w+\s*)?:?=\s*["'](?P<arg>md5|sha-?1|des|3des|des-ede3(?:-cbc)?|desede|rc4|arcfour)["']""",
     named()),

    # ---------- Python ----------
    (PY, r"\brsa\.generate_private_key\(", fixed("RSA", U, size=True)),
    (PY, r"\b(?:ec\.)?(?:generate|derive)_private_key\(\s*(?:[^,()]+,\s*)?(?:curve\s*=\s*)?(?:ec\.)(?P<curve>\w+)\(",
     fixed("ECC", U)),
    (PY, r"\bec\.ECDH\(\)", fixed("ECDH", K)),
    (PY, r"\bec\.ECDSA\(", fixed("ECDSA", S)),
    (PY, r"\b(?:x25519\.)?X25519PrivateKey\.(?:generate|from_private_bytes)\(", fixed("X25519", K, "X25519")),
    (PY, r"\b(?:x448\.)?X448PrivateKey\.(?:generate|from_private_bytes)\(", fixed("X448", K, "X448")),
    (PY, r"\b(?:ed25519\.)?Ed25519PrivateKey\.(?:generate|from_private_bytes)\(", fixed("EdDSA", S, "Ed25519")),
    (PY, r"\b(?:ed448\.)?Ed448PrivateKey\.(?:generate|from_private_bytes)\(", fixed("EdDSA", S, "Ed448")),
    (PY, r"\bdh\.generate_parameters\(", fixed("DH", K, size=True)),
    (PY, r"\bdsa\.generate_private_key\(", fixed("DSA", S, size=True)),
    (PY, r"\bpadding\.OAEP\(", fixed("RSA", K)),
    (PY, r"\bpadding\.PSS\(", fixed("RSA", S)),
    (PY, r"\bpadding\.PKCS1v15\(\)", fixed("RSA", role_fn=sign_or_encrypt)),
    (PY, r"\bhashes\.(?P<arg>MD5|SHA1)\(\)", named()),
    (PY, r"\balgorithms\.(?P<arg>TripleDES|ARC4|Blowfish)\(",
     named(transform=lambda v: {"TripleDES": "3des", "ARC4": "rc4", "Blowfish": "blowfish"}[v])),
    (PY, r"\bRSA\.generate\(\s*(?:bits\s*=\s*)?" + SIZE, fixed("RSA", U)),
    (PY, r"\bRSA\.(?:import_key|importKey|construct)\(", fixed("RSA", U)),
    (PY, r"\bPKCS1_OAEP\.new\(", fixed("RSA", K)),
    (PY, r"\b(?:pkcs1_15|pss)\.new\(", fixed("RSA", S)),
    (PY, r"\bPKCS1_v1_5\.new\(", fixed("RSA", role_fn=pycryptodome_pkcs1)),
    (PY, r"\bECC\.generate\(\s*curve\s*=\s*" + ARG, named(as_family="ECC")),
    (PY, r"\bECC\.(?:import_key|construct)\(", fixed("ECC", U, curve=True)),
    (PY, r"\bDSS\.new\(", lambda m, ctx: fixed(
        "DSA" if re.search(r"\bDSA\.(?:generate|import_key|construct)", ctx.code) else "ECDSA", S)(m, ctx)),
    (PY, r"\bDSA\.generate\(\s*" + SIZE, fixed("DSA", S)),
    (PY, r"\b(?P<arg>MD5|SHA1)\.new\(", named()),
    (PY, r"\bSHA\.new\(", fixed("SHA1")),
    (PY, r"\b(?P<arg>DES3|DES|ARC4|Blowfish)\.new\(",
     named(transform=lambda v: {"DES3": "3des", "DES": "des-cbc", "ARC4": "rc4", "Blowfish": "blowfish"}[v])),
    (PY, r"\bhashlib\.(?P<arg>md5|sha1)\b(?!\s*=)", lambda m, ctx: [
        (Hit(classify(m.group("arg"))[0].family, note=("usedforsecurity=False" if _non_security(m, ctx) else None)),
         m.start())]),
    (PY, r"(?<![\w.])(?<!def )(?P<arg>md5|sha1)\s*\(", lambda m, ctx: [
        (Hit(classify(m.group("arg"))[0].family, note=("usedforsecurity=False" if _non_security(m, ctx) else None)),
         m.start())] if re.search(r"(?m)^\s*from\s+hashlib\s+import\s+[^\n]*\b" + m.group("arg") + r"\b(?!\s+as\b)",
                                  ctx.code) else []),
    (PY, r"\bhashlib\.new\(\s*" + ARG, named()),
    (PY, r"\b(?:ecdsa\.)?SigningKey\.generate\(\s*curve\s*=\s*(?:ecdsa\.)?(?:curves\.)?(?P<curve>\w+)",
     fixed("ECDSA", S)),
    (PY, r"\bSigningKey\.generate\(\s*\)", requires(r"\b(?:from|import)\s+nacl\b", fixed("EdDSA", S, "Ed25519"))),
    (PY, r"\bnacl\.signing\.SigningKey\b", fixed("EdDSA", S, "Ed25519")),
    (PY, r"\b(?:nacl\.public\.)?PrivateKey\.generate\(\s*\)", requires(r"\b(?:from|import)\s+nacl\b",
                                                                        fixed("X25519", K, "X25519"))),
    (PY, r"\b(?:Sealed)?Box\(", requires(r"\b(?:from|import)\s+nacl\b", fixed("X25519", K, "X25519"))),
    (PY, r"\bRSAKey\.generate\(\s*(?:bits\s*=\s*)?" + SIZE, fixed("RSA", S, note="SSH key")),
    (PY, r"\bRSAKey(?:\.from_private_key(?:_file)?)?\(", requires(r"\bparamiko\b", fixed("RSA", S, note="SSH key"))),
    (PY, r"\bECDSAKey(?:\.generate|\.from_private_key(?:_file)?)?\(", requires(r"\bparamiko\b", fixed("ECDSA", S))),
    (PY, r"\bEd25519Key(?:\.from_private_key(?:_file)?)?\(", requires(r"\bparamiko\b", fixed("EdDSA", S, "Ed25519"))),
    (PY, r"\brsa\.newkeys\(\s*(?:nbits\s*=\s*)?" + SIZE, fixed("RSA", U)),
    (PY, r"\brsa\.(?:encrypt|decrypt)\(", requires(r"(?m)^\s*import\s+rsa\b", fixed("RSA", K))),
    (PY, r"\brsa\.(?:sign|verify)\(", requires(r"(?m)^\s*import\s+rsa\b", fixed("RSA", S))),
    (PY, r"\boqs\.(?:KeyEncapsulation|Signature)\(\s*" + ARG, named()),
    (PY, r"(?m)^[ \t]*from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(?P<arg>[\w, ()]+)",
     lambda m, ctx: [(Hit(f), m.start()) for name in re.findall(r"\w+", m.group("arg"))
                     for f in [{"rsa": "RSA", "ec": "ECC", "ed25519": "EdDSA", "ed448": "EdDSA",
                                "x25519": "X25519", "x448": "X448", "dh": "DH", "dsa": "DSA"}.get(name)] if f]),

    # ---------- JavaScript / TypeScript ----------
    (JS, r"\bgenerateKeyPair(?:Sync)?\(\s*" + ARG, named(size=True, curve=True)),
    (JS, r"\bsubtle\.(?P<cls>generateKey|importKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|wrapKey"
         r"|unwrapKey|encapsulateKey|decapsulateKey|encapsulateBits|decapsulateBits)\(",
     lambda m, ctx: _subtle(m, ctx)),
    (JS, r"\bcreate(?:Sign|Verify)\(\s*" + ARG, named(role=S)),
    (JS, r"\bcreateECDH\(\s*" + ARG, named(as_family="ECDH")),
    (JS, r"\b(?:createDiffieHellman|getDiffieHellman|createDiffieHellmanGroup)\(", fixed("DH", K)),
    (JS, r"\b(?:publicEncrypt|privateDecrypt)\(", fixed("RSA", K)),
    (JS, r"\bcreateHash\(\s*" + ARG, named()),
    (JS, r"\bcreateHmac\(\s*" + ARG, lambda m, ctx: [(Hit("HMAC", (ctx.value(m)[0] or "").upper() or None),
                                                        m.start())]),
    (JS, r"\bcreate(?:De)?[Cc]ipheriv\(\s*" + ARG, named()),
    (JS, r"\bforge\.md\.(?P<arg>md5|sha1)\b", named()),
    (JS, r"\bforge\.pki\.ed25519\b", fixed("EdDSA", S, "Ed25519")),
    (JS, r"\bpki\.rsa\.generateKeyPair\(", fixed("RSA", U, size=True)),
    (JS, r"\b(?P<c>secp256k1|p256|p384|p521)\.(?P<op>sign|verify|getSharedSecret)\(",
     lambda m, ctx: [(Hit("ECDH" if m.group("op") == "getSharedSecret" else "ECDSA",
                          curve_name(m.group("c")), K if m.group("op") == "getSharedSecret" else S), m.start())]),
    (JS, r"\bschnorr\.(?:sign|verify)\(", fixed("ECDSA", S, "secp256k1", note="BIP-340 Schnorr")),
    (JS, r"\bed25519\.(?:sign|verify|getPublicKey|utils\.randomPrivateKey|utils\.randomSecretKey|keygen)\(",
     fixed("EdDSA", S, "Ed25519")),
    (JS, r"\bed448\.(?:sign|verify|getPublicKey)\(", fixed("EdDSA", S, "Ed448")),
    (JS, r"\bx25519\.(?:getSharedSecret|getPublicKey|utils\.randomPrivateKey|utils\.randomSecretKey|keygen)\(",
     fixed("X25519", K, "X25519")),
    (JS, r"\bnacl\.sign\b", fixed("EdDSA", S, "Ed25519")),
    (JS, r"\bnacl\.(?:box|scalarMult)\b", fixed("X25519", K, "X25519")),
    (JS, r"\bnew\s+(?:elliptic\.)?(?:ec|EC)\(\s*" + ARG, named(as_family="ECC")),
    (JS, r"\bnew\s+(?:elliptic\.)?(?:eddsa|EdDSA)\(\s*" + ARG, fixed("EdDSA", S, "Ed25519")),
    (JS, r"\bnew\s+NodeRSA\(", fixed("RSA", U, size=True)),
    (JS, r"\bKEYUTIL\.generateKeypair\(\s*" + ARG, named(size=True, curve=True)),

    # ---------- Java / Kotlin / Scala ----------
    (JAVA, r"\b(?P<cls>KeyPairGenerator|Cipher|Signature|KeyAgreement|KeyFactory|KEM|MessageDigest|Mac|KeyGenerator"
           r"|SecretKeyFactory)\.getInstance\(\s*" + ARG,
     named(role_by={"Cipher": K, "Signature": S, "KeyAgreement": K, "KEM": K})),
    (JAVA, r"\bnew\s+ECGenParameterSpec\(\s*" + ARG, attach("curve")),
    (JAVA, r"\.initialize\(\s*" + SIZE + r"\s*[,)]", attach("size")),
    (JAVA, r"\bnew\s+RSAKeyGenParameterSpec\(\s*" + SIZE, attach("size")),
    (JAVA, r"\bNamedParameterSpec\.(?P<arg>X25519|X448|ED25519|ED448)\b", named()),
    (JAVA, r"\bnew\s+(?P<k>RSAKeyPairGenerator|RSAEngine|OAEPEncoding|PSSSigner|RSADigestSigner|ECKeyPairGenerator"
           r"|ECDSASigner|ECDHBasicAgreement|ECDHCBasicAgreement|Ed25519Signer|Ed25519KeyPairGenerator|X25519Agreement"
           r"|X25519KeyPairGenerator|Ed448Signer|X448Agreement|DSASigner|DHBasicAgreement|MLKEMKeyPairGenerator"
           r"|MLKEMGenerator|MLKEMExtractor|MLDSASigner|MLDSAKeyPairGenerator|SLHDSASigner|SLHDSAKeyPairGenerator"
           r"|KyberKeyPairGenerator|DilithiumSigner|MD5Digest|SHA1Digest|DESEngine|DESedeEngine|RC4Engine)\(",
     mapped({"RSAKeyPairGenerator": ("RSA", None, U), "RSAEngine": ("RSA", None, U),
             "OAEPEncoding": ("RSA", None, K), "PSSSigner": ("RSA", None, S), "RSADigestSigner": ("RSA", None, S),
             "ECKeyPairGenerator": ("ECC", None, U), "ECDSASigner": ("ECDSA", None, S),
             "ECDHBasicAgreement": ("ECDH", None, K), "ECDHCBasicAgreement": ("ECDH", None, K),
             "Ed25519Signer": ("EdDSA", "Ed25519", S), "Ed25519KeyPairGenerator": ("EdDSA", "Ed25519", S),
             "Ed448Signer": ("EdDSA", "Ed448", S), "X25519Agreement": ("X25519", "X25519", K),
             "X25519KeyPairGenerator": ("X25519", "X25519", K), "X448Agreement": ("X448", "X448", K),
             "DSASigner": ("DSA", None, S), "DHBasicAgreement": ("DH", None, K),
             "MLKEMKeyPairGenerator": ("ML-KEM", None, K), "MLKEMGenerator": ("ML-KEM", None, K),
             "MLKEMExtractor": ("ML-KEM", None, K), "MLDSASigner": ("ML-DSA", None, S),
             "MLDSAKeyPairGenerator": ("ML-DSA", None, S), "SLHDSASigner": ("SLH-DSA", None, S),
             "SLHDSAKeyPairGenerator": ("SLH-DSA", None, S), "KyberKeyPairGenerator": ("ML-KEM", "Kyber", K),
             "DilithiumSigner": ("ML-DSA", "Dilithium", S), "MD5Digest": ("MD5", None, None),
             "SHA1Digest": ("SHA1", None, None), "DESEngine": ("DES", None, None),
             "DESedeEngine": ("3DES", None, None), "RC4Engine": ("RC4", None, None)}, group="k")),
    (JAVA | CS | JS | PY | GO, r"\b(?:SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|AlgorithmIdentifiers|SIG"
                              r"|SecurityAlgorithms)\.(?P<arg>[A-Z][A-Za-z0-9_]+)\b",
     named(strict=True, transform=lambda v: {"RsaSha256": "RS256", "RsaSha384": "RS384", "RsaSha512": "RS512",
                                             "EcdsaSha256": "ES256", "EcdsaSha384": "ES384",
                                             "EcdsaSha512": "ES512", "RsaSsaPssSha256": "PS256"}.get(v, v))),
    (JAVA, r"\bAlgorithm\.(?P<a>RSA|ECDSA)(?P<n>256|384|512)\(",
     lambda m, ctx: [(Hit("RSA" if m.group("a") == "RSA" else "ECDSA", None, S), m.start())]),

    # ---------- Go ----------
    (GO, r"\brsa\.GenerateKey\(\s*[^,()]+(?:\([^)]*\))?\s*,\s*" + SIZE, fixed("RSA", U)),
    (GO, r"\brsa\.GenerateMultiPrimeKey\(", fixed("RSA", U)),
    (GO, r"\brsa\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\(",
     fixed("RSA", K)),
    (GO, r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(", fixed("RSA", S)),
    (GO, r"\becdsa\.GenerateKey\(\s*(?:elliptic\.(?P<curve>P\d+)\(|(?P<arg>[A-Za-z_]\w*)\s*,)",
     fixed("ECDSA", S, curve=True)),
    (GO, r"\becdsa\.(?:Sign|SignASN1|Verify|VerifyASN1)\(", fixed("ECDSA", S)),
    (GO, r"\becdh\.(?P<c>P256|P384|P521|X25519)\(\)",
     lambda m, ctx: [(Hit("X25519", "X25519", K) if m.group("c") == "X25519"
                      else Hit("ECDH", curve_name(m.group("c")), K), m.start())]),
    (GO, r"\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\(", fixed("EdDSA", S, "Ed25519")),
    (GO, r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(", fixed("X25519", K, "X25519")),
    (GO, r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(?P<p>768|1024)\(",
     lambda m, ctx: [(Hit("ML-KEM", f"ML-KEM-{m.group('p')}"), m.start())]),
    (GO, r"\btls\.(?P<c>X25519|CurveP256|CurveP384|CurveP521)\b",
     lambda m, ctx: [(Hit("X25519", "X25519", K) if m.group("c") == "X25519"
                      else Hit("ECDH", "P-" + m.group("c")[-3:], K), m.start())]),
    (GO, r"\btls\.(?P<arg>TLS_\w+)", named(suite=True)),
    (GO, r"\b(?P<arg>md5|sha1)\.(?:New|Sum)\(", named()),
    (GO, r"\bdes\.NewCipher\(", fixed("DES")),
    (GO, r"\bdes\.NewTripleDESCipher\(", fixed("3DES")),
    (GO, r"\brc4\.NewCipher\(", fixed("RC4")),
    (GO, r"\bdsa\.(?:GenerateKey|GenerateParameters|Sign)\(", fixed("DSA", S)),
    (GO, r"\belliptic\.(?P<curve>P224|P256|P384|P521)\(\)", fixed("ECC", U)),
    (GO, r'"(?P<arg>crypto/(?:rsa|ecdsa|ecdh|ed25519|dsa|md5|sha1|des|rc4|mlkem)|golang\.org/x/crypto/curve25519)"',
     lambda m, ctx: [(Hit({"rsa": "RSA", "ecdsa": "ECDSA", "ecdh": "ECDH", "ed25519": "EdDSA", "dsa": "DSA",
                           "md5": "MD5", "sha1": "SHA1", "des": "DES", "rc4": "RC4", "mlkem": "ML-KEM",
                           "curve25519": "X25519"}[m.group("arg").rsplit("/", 1)[-1]]), m.start())]),

    # ---------- C / C++ (OpenSSL, liboqs, PQClean) ----------
    (C_, r"\bRSA_generate_key_ex\(\s*[^,]+,\s*" + SIZE, fixed("RSA", U)),
    (C_, r"\bRSA_generate_key\(\s*" + SIZE, fixed("RSA", U)),
    (C_, r"\bRSA_(?:public_encrypt|private_decrypt|padding_add_PKCS1_OAEP\w*)\(", fixed("RSA", K)),
    (C_, r"\bRSA_(?:sign|verify|private_encrypt)\(", fixed("RSA", S)),
    (C_, r"\bRSA_PKCS1_OAEP_PADDING\b", fixed("RSA", K)),
    (C_, r"\bRSA_PKCS1_PSS_PADDING\b", fixed("RSA", S)),
    (C_, r"\b(?P<arg>EVP_PKEY_(?:RSA_PSS|RSA|EC|X25519|X448|ED25519|ED448|DHX|DH|DSA))\b",
     named(size=True, curve=True)),
    (C_, r"\bEVP_PKEY_CTX_new_from_name\(\s*[^,]+,\s*" + ARG, named(size=True, curve=True)),
    (C_, r"\bEVP_PKEY_Q_keygen\(\s*[^,]+,\s*[^,]+,\s*" + ARG, named(size=True, curve=True)),
    (C_, r"\bEVP_(?:SIGNATURE|KEM|KEYMGMT|ASYM_CIPHER|KEYEXCH)_fetch\(\s*[^,]+,\s*" + ARG, named()),
    (C_, r"\bEVP_PKEY_CTX_set_rsa_keygen_bits\(\s*[^,]+,\s*" + SIZE, attach("size")),
    (C_, r"\b(?:EVP_PKEY_CTX_set_ec_paramgen_curve_nid|EC_KEY_new_by_curve_name|EC_GROUP_new_by_curve_name)"
         r"\(\s*(?:[^,()]+,\s*)?NID_(?P<curve>\w+)", fixed("ECC", U)),
    (C_, r"\bEVP_RSA_gen\(\s*" + SIZE, fixed("RSA", U)),
    (C_, r"\bEVP_EC_gen\(\s*" + ARG, named(as_family="ECC")),
    (C_, r"\bEVP_(?:MD|CIPHER|MAC)_fetch\(\s*[^,]+,\s*" + ARG, named()),
    (C_, r"\bECDH_compute_key\(", fixed("ECDH", K)),
    (C_, r"\bECDSA_(?:do_)?(?:sign|verify)\w*\(", fixed("ECDSA", S)),
    (C_, r"\bDH_(?:generate_key|compute_key|generate_parameters_ex)\(", fixed("DH", K)),
    (C_, r"\bDSA_(?:generate_key|sign|verify|generate_parameters_ex)\(", fixed("DSA", S)),
    (C_, r"\bEVP_(?P<arg>md5|sha1)\(\)", named()),
    (C_, r"\b(?P<arg>MD5|SHA1)(?:_Init|_Update|_Final)?\(", named()),
    (C_, r"\bEVP_(?P<arg>des_\w+|rc4\w*|bf_\w+)\(\)", named(transform=lambda v: v.replace("_", "-"))),
    (C_, r"\bSSL_(?:CTX_)?set1_(?:groups|curves)_list\(\s*[^,]+,\s*" + ARG, named(split=r"[:,]")),
    (C_, r"\bSSL_(?:CTX_)?set_cipher_list\(\s*[^,]+,\s*" + ARG, named(split=r"[:,]", suite=True)),
    (C_, r"\bOQS_(?:KEM|SIG)_alg_(?P<arg>\w+)", named(transform=lambda v: v.replace("_", "-"))),
    (C_, r"\bPQCLEAN_(?P<arg>MLKEM\d+|KYBER\d+|MLDSA\d+|DILITHIUM\d|FALCON\d+|SPHINCS\w*?)_", named()),

    # ---------- Rust ----------
    (RS, r"\bRsaPrivateKey::new\(\s*&mut\s+[\w:()]+\s*,\s*" + SIZE, fixed("RSA", U)),
    (RS, r"\bRsaPrivateKey::(?:from_pkcs1_pem|from_pkcs8_pem|from_pkcs1_der|from_pkcs8_der|read_pkcs8_pem_file)\b",
     fixed("RSA", U)),
    (RS, r"\b(?:Oaep::new|Pkcs1v15Encrypt)\b", fixed("RSA", K)),
    (RS, r"\b(?:Pkcs1v15Sign|rsa::pss::SigningKey|rsa::pkcs1v15::SigningKey|RsaKeyPair)\b", fixed("RSA", S)),
    (RS, r"\b(?P<c>p256|p384|p521|k256)::ecdsa\b",
     lambda m, ctx: [(Hit("ECDSA", {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}
                          [m.group("c")], S), m.start())]),
    (RS, r"\b(?P<c>p256|p384|p521|k256)::ecdh\b",
     lambda m, ctx: [(Hit("ECDH", {"p256": "P-256", "p384": "P-384", "p521": "P-521", "k256": "secp256k1"}
                          [m.group("c")], K), m.start())]),
    (RS, r"\bSigningKey::(?:random|generate|from_bytes|from_slice)\(",
     requires(r"\b(?P<crate>p256|p384|p521|k256)::ecdsa", fixed("ECDSA", S))),
    (RS, r"\bSigningKey::(?:random|generate|from_bytes|from_keypair_bytes)\(",
     requires(r"\bed25519_dalek\b", fixed("EdDSA", S, "Ed25519"))),
    (RS, r"\b(?:EphemeralSecret|StaticSecret|ReusableSecret)::(?:random|random_from_rng|new)\(",
     requires(r"\bx25519_dalek\b", fixed("X25519", K, "X25519"))),
    (RS, r"\bEphemeralSecret::random\(", requires(r"\b(?P<crate>p256|p384|p521|k256)::ecdh", fixed("ECDH", K))),
    (RS, r"\bsignature::(?:RSA_PKCS1_\w+|RSA_PSS_\w+)", fixed("RSA", S)),
    (RS, r"\bsignature::ECDSA_P(?P<n>256|384)\w*",
     lambda m, ctx: [(Hit("ECDSA", "P-" + m.group("n"), S), m.start())]),
    (RS, r"\b(?:signature::)?(?:Ed25519KeyPair|ED25519)\b", fixed("EdDSA", S, "Ed25519")),
    (RS, r"\bagreement::X25519\b", fixed("X25519", K, "X25519")),
    (RS, r"\bagreement::ECDH_P(?P<n>256|384)\b",
     lambda m, ctx: [(Hit("ECDH", "P-" + m.group("n"), K), m.start())]),
    (RS, r"\b(?:Md5::new\(\)|md5::compute\()", fixed("MD5")),
    (RS, r"\bdigest::SHA1_FOR_LEGACY_USE_ONLY\b", fixed("SHA1")),
    (RS, r"\bSha1::new\(\)", fixed("SHA1")),
    (RS, r"(?m)^[ \t]*use\s+(?P<arg>rsa|ed25519_dalek|x25519_dalek|ml_kem|ml_dsa|pqcrypto_mlkem|des|md5|sha1)\b",
     lambda m, ctx: [(Hit({"rsa": "RSA", "ed25519_dalek": "EdDSA", "x25519_dalek": "X25519", "ml_kem": "ML-KEM",
                           "ml_dsa": "ML-DSA", "pqcrypto_mlkem": "ML-KEM", "des": "DES", "md5": "MD5",
                           "sha1": "SHA1"}[m.group("arg")]), m.start())]),

    # ---------- C# / .NET ----------
    (CS, r"\bRSA\.Create\(\s*(?:" + SIZE + r")?", fixed("RSA", U)),
    (CS, r"\bnew\s+RSACryptoServiceProvider\(\s*(?:" + SIZE + r")?", fixed("RSA", U)),
    (CS, r"\bRSAEncryptionPadding\.\w+", fixed("RSA", K)),
    (CS, r"\bRSASignaturePadding\.\w+", fixed("RSA", S)),
    (CS, r"\bECDsa\.Create\(", fixed("ECDSA", S, curve=True)),
    (CS, r"\bECDiffieHellman\.Create\(", fixed("ECDH", K, curve=True)),
    (CS, r"\bDSA\.Create\(", fixed("DSA", S)),
    (CS, r"\b(?P<arg>MD5|SHA1)\.(?:Create|HashData)\(", named()),
    (CS, r"\bnew\s+(?P<arg>MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider)\(",
     named(transform=lambda v: "md5" if v.startswith("MD5") else "sha1")),
    (CS, r"\b(?P<arg>TripleDES|DES|RC2)\.Create\(",
     named(transform=lambda v: {"TripleDES": "3des", "DES": "des-cbc", "RC2": "rc4"}[v])),
    (CS, r"\bSlhDsaAlgorithm\.\w+", fixed("SLH-DSA", S)),
    (CS, r"\bMLKem\.(?:GenerateKey|ImportEncapsulationKey|ImportDecapsulationKey)\(", fixed("ML-KEM", K)),
    (CS, r"\bMLDsa\.(?:GenerateKey|ImportMLDsaPublicKey|ImportMLDsaPrivateSeed)\(", fixed("ML-DSA", S)),
]

def _needle(pattern: str):
    """Longest run of literal characters every match must contain (lower-cased), or None."""
    try:
        import re._parser as sre_parse
        from re._constants import LITERAL
    except ImportError:  # pragma: no cover
        return None
    try:
        tree = sre_parse.parse(pattern)
    except re.error:
        return None
    best, run = "", ""
    for op, av in tree:
        if op is LITERAL:
            run += chr(av)
            best = max(best, run, key=len)
        else:
            run = ""
    best = best.lower()
    return best if len(best) >= 3 else None


_COMPILED = [(langs, re.compile(rx), h, _needle(rx)) for langs, rx, h in RULES]

_IMPORT_LINE = re.compile(r"^\s*(?:import\b|from\s+\S+\s+import\b|use\b|using\b|#\s*include\b"
                          r"|(?:const|let|var)\s+[\w{}\s,]+=\s*require\()")
TEST_PARTS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "testing", "fixtures", "__fixtures__"}
_HASH_FAMILIES = {"MD5", "SHA1", "SHA2", "SHA3", "HMAC"}


def context_of(path: str) -> str:
    parts = re.split(r"[/\\!]", path.lower())
    if any(p in TEST_PARTS or p.endswith(("_test.go", "_test.py", "test.java", "tests.cs", "_test.rs"))
           or re.search(r"\.(?:test|spec)\.[cm]?[jt]sx?$", p) or p.startswith("test_") for p in parts):
        return "test"
    return "code"


# ---- hand-written crypto: curve constants and NTT root tables in the source itself ----
_P256 = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_K1 = 2 ** 256 - 2 ** 32 - 977
_P25519 = 2 ** 255 - 19
_CURVE_CONSTS = {
    _P256: ("P-256", "field prime"), 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551: ("P-256", "order"),
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296: ("P-256", "generator"),
    2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1: ("P-384", "field prime"),
    _K1: ("secp256k1", "field prime"),
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141: ("secp256k1", "order"),
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798: ("secp256k1", "generator"),
    _P25519: ("Curve25519", "field prime"),
    2 ** 252 + 27742317777372353535851937790883648493: ("Curve25519", "group order"),
    (-121665 * pow(121666, -1, _P25519)) % _P25519: ("Curve25519", "Edwards d"),
}
_INT = re.compile(r"(?<![\w.])(-?)(0[xX][0-9a-fA-F_]+|\d[\d_]*)(?![\w.])")
_POW = re.compile(r"2\s*\*\*\s*(255|256|252)\s*-\s*(19|2\s*\*\*\s*32\s*-\s*977)\b")


def _handwritten(code: str, starts) -> list:
    out, seen = [], set()
    nums = []
    for m in _INT.finditer(code):
        raw = m.group(2).replace("_", "")
        try:
            v = int(raw, 16) if raw[:2].lower() == "0x" else int(raw)
        except ValueError:
            continue
        v = -v if m.group(1) else v
        nums.append((v, m.start()))
        c = _CURVE_CONSTS.get(v)
        if c and c[0] not in seen:
            seen.add(c[0])
            out.append((Hit("ECC", c[0], C.UNKNOWN, f"hand-written elliptic-curve code: {c[0]} {c[1]} in source"),
                        m.start()))
    for m in _POW.finditer(code):
        name = "Curve25519" if m.group(1) == "255" else "secp256k1"
        if name not in seen:
            seen.add(name)
            out.append((Hit("ECC", name, C.UNKNOWN, f"hand-written elliptic-curve code: {name} field prime"),
                        m.start()))
    if len(nums) >= 6:
        values = [v for v, _ in nums]
        found = set()
        for i, v in enumerate(values):
            for fam, window in _ZETA_START.get(v, ()):
                if fam not in found and values[i:i + 6] == window:
                    found.add(fam)
                    out.append((Hit(fam, None, None, f"hand-written {fam}: NTT root table in source"), nums[i][1]))
    return out


def _zeta_index():
    from .binary import zeta_tables
    idx = {}
    for fam, forms in zeta_tables().items():
        for form in forms:
            w = form[2:8]
            idx.setdefault(w[0], []).append((fam, w))
    return idx


_ZETA_START = _zeta_index()


_PY_ALIAS = re.compile(r"(?m)^\s*(?:from\s+[\w.]+\s+)?import\s+([^\n]+)")
_DISABLED = re.compile(r"(?i)(?:disabl|deny|denied|block|blacklist|exclud|forbid|reject|unsupported|insecure_)"
                       r"[-\w\s\"':=\[{(,]{0,60}$")


# an algorithm name inside the text of an error, log or test-failure message is not a use
_MESSAGE_CALL = re.compile(
    r"(?:\b\w*(?:Error|Exception|Errorf|errorf|Fatalf?|Panicf?|Skipf?|Warn\w*|Warning)\s*\("
    r"|\berrors\.New\s*\(|\b(?:raise|throw)\b[^;\n]{0,80}\("
    r"|\b(?:log|logger|logging|LOG|console|warnings)\.\w+\s*\("
    r"|\b(?:t|b|tb)\.(?:Errorf?|Fatalf?|Logf?|Skipf?)\s*\("
    r"|\b(?:panic|bail|anyhow|unreachable|todo|eprintln|println|print)!?\s*\("
    r"|\.(?:expect|context|with_context|wrap_err)\s*\(|\bprint\s*\(|\bErr\s*\()"
    r"(?:[^()\n]{0,80},\s*)?(?:[fFrRbB]{1,2})?$")
# a list or mapping passed under a name that switches algorithms off (disabled_algorithms={...})
_DENY_NAME = re.compile(r"(?i)\b\w*(?:disabl|deny|denied|blacklist|blocklist|exclud|forbid|reject|unsupported|insecure)"
                        r"\w*[\"']?\s*[:=]\s*$")


def _literal_spans(literals):
    return sorted((a, b) for a, b, _ in literals)


def _inside(spans, pos):
    import bisect
    i = bisect.bisect_right(spans, (pos, float("inf"))) - 1
    return spans[i] if i >= 0 and spans[i][0] <= pos < spans[i][1] else None


def _skeleton(code: str, spans) -> str:
    """The code with every string's content blanked, so brackets inside strings do not count."""
    out, last = [], 0
    for a, b in spans:
        out.append(code[last:a])
        out.append(re.sub(r"[^\n]", " ", code[a:b]))
        last = b
    out.append(code[last:])
    return "".join(out)


def _silenced(code: str, skel: str, span) -> str | None:
    """Why a name inside the string at `span` is not a use, or None."""
    a, _ = span
    quote = a - 1
    before = code[max(0, quote - 160):quote].split("\n")[-1]
    if _MESSAGE_CALL.search(before) and not re.search(r"\b(?:Sprintf|format|sprintf)\s*!?\s*\($", before):
        return "message"
    depth, i, seen = 0, quote - 1, 0
    while i >= 0 and quote - i < 2000 and seen < 3:
        ch = skel[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                seen += 1
                if _DENY_NAME.search(code[max(0, i - 80):i]):
                    return "disabled"
            else:
                depth -= 1
        i -= 1
    return None


def _unalias(code: str, ext: str) -> str:
    """Rewrite `import x as y` / `use a::x as y` aliases back to the module name, so rules see `x.`."""
    pairs = []
    if ext == "py":
        for m in _PY_ALIAS.finditer(code):
            pairs += re.findall(r"([\w.]+)\s+as\s+(\w+)", m.group(1))
    elif ext == "rs":
        pairs += re.findall(r"\buse\s+[\w:]*?(\w+)\s+as\s+(\w+)\s*;", code)
    elif ext == "go":
        pairs += [(path.rsplit("/", 1)[-1], al) for al, path in
                  re.findall(r'(?m)^\s*(?:import\s+)?([A-Za-z_]\w*)\s+"([\w./-]+)"', code)]
    for orig, alias in pairs:
        orig = orig.rsplit(".", 1)[-1]
        if alias != orig and alias not in ("_",):
            code = re.sub(r"(?<![\w.])" + re.escape(alias) + r"(?=\.|::)", orig, code)
    return code


def _go_import_lines(code: str) -> set:
    lines = set()
    for m in re.finditer(r"(?m)^import\s*\((.*?)^\)", code, re.S):
        first = code.count("\n", 0, m.start()) + 1
        lines.update(range(first, first + m.group(0).count("\n") + 1))
    return lines


def scan_source(path: str, text: str, ext: str) -> list[Finding]:
    code, literals = strip(text, ext)
    code = _unalias(code, ext)
    starts = line_starts(code)
    ctx = Ctx(path, text, code, ext)
    raw = []   # (Hit, pos, rule_index)
    low = code.lower()
    for idx, (langs, rx, handler, needle) in enumerate(_COMPILED):
        if ext not in langs or (needle and needle not in low):
            continue
        for m in rx.finditer(code):
            try:
                hits = handler(m, ctx)
            except (KeyError, IndexError, StopIteration):
                continue
            for item, pos in hits:
                ctx_override = None
                if isinstance(item, tuple):
                    item, ctx_override = item
                raw.append((item, pos, m.start(), ctx_override))

    if ext in CODE:
        signs = re.search(r"\b(?:def|func|fn|function|static\s+\w+)\s+\w*(?:sign|verify)\w*\s*\(", code, re.I)
        exch = re.search(r"\b(?:def|func|fn|function)\s+\w*(?:shared|exchange|ecdh|agree|encaps)\w*\s*\(", code, re.I)
        for hit, pos in _handwritten(code, starts):
            if hit.family == "ECC" and bool(signs) != bool(exch):
                hit = Hit("ECC", hit.param, C.SIG if signs else C.KEX, hit.note)
            raw.append((hit, pos, pos, None))

    # bare string literals with an unambiguous algorithm name (not hashes: "sha1" is often a field name)
    for a, b, content in literals:
        s = content.strip()
        if not s or " " in s or len(s) > 160:
            continue
        before = text[max(0, a - 60):a].split("\n")[-1]
        if _DISABLED.search(before):
            continue   # names listed only to switch them off
        is_list = bool(re.fullmatch(r"[\w@.+/-]+(?:[:,][\w@.+/-]+)+", s))
        pieces = re.split(r"[:,]", s) if is_list else [s]
        sure = [p for p in pieces if classify(p.split("+")[0], strict=True) or classify_suite(p)]
        if is_list and len(sure) * 2 < len(pieces):
            continue
        hits = []
        groups_list = is_list and any(c.family in ("HYBRID-KEM", "X25519", "X448")
                                      for p in pieces for c in classify(p))
        for p in pieces:
            hs = classify_suite(p) or classify(p.split("+")[0], strict=not (is_list and sure))
            if groups_list:
                hs = [Hit("ECDH", h.param, C.KEX) if h.family == "ECC" else h for h in hs]
            hits.extend(hs)
        for h in hits:
            if h.family in _HASH_FAMILIES or h.family in ("AES", "ChaCha20"):
                continue
            raw.append((h, a, a, None))

    spans = _literal_spans(literals)
    if spans:
        skel = _skeleton(code, spans)
        keep_raw, why = [], {}
        for r in raw:
            sp = _inside(spans, r[1])
            if sp is not None:
                if sp not in why:
                    why[sp] = _silenced(code, skel, sp)
                if why[sp]:
                    continue
            keep_raw.append(r)
        raw = keep_raw

    base_ctx = context_of(path)
    findings = []
    attaches = []
    lines = text.splitlines()
    for hit, pos, call_pos, ctx_override in raw:
        line = line_of(starts, pos)
        call_line = line_of(starts, call_pos)
        ev = lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""
        if hit.family in ("_SIZE", "_CURVE"):
            attaches.append((hit, line))
            continue
        f = Finding(family=hit.family, layer="source", path=path, line=line, param=hit.param,
                    role=hit.role, evidence=ev, note=hit.note, context=ctx_override or base_ctx)
        if line != call_line:
            f.note = (f.note + "; " if f.note else "") + f"used at line {call_line}"
        if hit.note == "usedforsecurity=False":
            f.context = "non-security"
        findings.append(f)

    # attach parameters seen apart from their algorithm (within 15 lines before)
    for hit, line in attaches:
        want = {"_SIZE": ("RSA", "DH", "DSA"), "_CURVE": ("ECC", "ECDSA", "ECDH")}[hit.family]
        cands = [f for f in findings if f.family in want and f.line <= line and line - f.line <= 15]
        if cands:
            target = max(cands, key=lambda f: f.line)
            if not target.param:
                target.param = hit.param
        elif hit.family == "_CURVE":
            ev = lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""
            findings.append(Finding("ECC", "source", path, line, hit.param, C.UNKNOWN, ev, context=base_ctx))

    # an EC key in a file that only signs (or only agrees keys) is that use
    ec_uses = {f.family for f in findings} & {"ECDSA", "ECDH"}
    if len(ec_uses) == 1:
        use = ec_uses.pop()
        for f in findings:
            if f.family == "ECC" and f.role == C.UNKNOWN:
                f.family, f.role = use, C.default_role(use)
                f.note = (f.note + "; " if f.note else "") + f"use inferred from {use} in the same file"

    go_imports = _go_import_lines(code) if ext == "go" else set()
    by_line = {}
    for f in findings:
        by_line.setdefault((f.line), set()).add(f.family)
    kept = []
    fams_in_file = {}
    for f in findings:
        is_import = (f.line in go_imports) or (f.line - 1 < len(lines) and _IMPORT_LINE.match(lines[f.line - 1] or ""))
        if not is_import:
            fams_in_file.setdefault(f.family, 0)
            fams_in_file[f.family] += 1
    for f in findings:
        same_line = by_line.get(f.line, set())
        # an EC key on a line that already says ECDSA/ECDH is the same thing
        if f.family == "ECC" and same_line & {"ECDSA", "ECDH"}:
            continue
        is_import = (f.line in go_imports) or (f.line - 1 < len(lines) and _IMPORT_LINE.match(lines[f.line - 1] or ""))
        if is_import:
            related = {"ECC": ("ECDSA", "ECDH"), "DES": ("3DES",), "ECDH": ("X25519",)}.get(f.family, ())
            if fams_in_file.get(f.family) or any(fams_in_file.get(r) for r in related):
                continue
            f.confidence = "low"
            f.note = (f.note + "; " if f.note else "") + "imported; no call recognised"
        kept.append(f)
    return kept
