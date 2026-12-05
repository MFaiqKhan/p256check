"""Dependency layer: crypto libraries named in lockfiles and manifests.

A library tells you what the project *can* do; source rules tell you what it
does. Packages that only exist to do one algorithm (node-rsa, ed25519-dalek)
are reported as that algorithm; general libraries (openssl, cryptography,
bouncycastle) as LIB with a note.
"""
from __future__ import annotations

import json
import re

from .model import Finding

# ecosystem -> package -> (families or ["LIB"], note)
PACKAGES = {
    "npm": {
        "node-rsa": (["RSA"], None), "node-forge": (["LIB"], "RSA, ECC, Ed25519, MD5, SHA-1, DES"),
        "jsonwebtoken": (["LIB"], "JWT: RS*/ES*/PS* are quantum-vulnerable signatures"),
        "jose": (["LIB"], "JOSE/JWT: RSA, ECDSA, EdDSA, ECDH-ES"),
        "jsrsasign": (["LIB"], "RSA, ECDSA, DSA"), "elliptic": (["ECC"], None),
        "tweetnacl": (["EdDSA", "X25519"], None), "libsodium-wrappers": (["EdDSA", "X25519"], None),
        "@noble/curves": (["ECC", "EdDSA", "X25519"], None), "@noble/ed25519": (["EdDSA"], None),
        "@noble/secp256k1": (["ECDSA"], "secp256k1"), "secp256k1": (["ECDSA"], "secp256k1"),
        "@noble/post-quantum": (["ML-KEM", "ML-DSA", "SLH-DSA"], "post-quantum"),
        "crypto-js": (["LIB"], "symmetric + MD5/SHA-1"), "md5": (["MD5"], None), "sha1": (["SHA1"], None),
        "ssh2": (["LIB"], "SSH: RSA, ECDSA, Ed25519, ECDH, curve25519"),
        "ethers": (["ECDSA"], "secp256k1"), "web3": (["ECDSA"], "secp256k1"),
        "bitcoinjs-lib": (["ECDSA"], "secp256k1"), "openpgp": (["LIB"], "RSA, ECC, Ed25519"),
        "@peculiar/webcrypto": (["LIB"], "WebCrypto"), "pkijs": (["LIB"], "X.509/CMS: RSA, ECDSA"),
        "node-jose": (["LIB"], "JOSE: RSA, ECDSA"), "passport-jwt": (["LIB"], "JWT"),
        "bcrypt": (["LIB"], "password hashing (quantum-ok)"),
    },
    "pypi": {
        "cryptography": (["LIB"], "pyca: RSA, EC, Ed25519, X25519, DH, DSA"),
        "pycryptodome": (["LIB"], "RSA, ECC, DSA, DES, ARC4, MD5"), "pycryptodomex": (["LIB"], "RSA, ECC, DSA"),
        "pycrypto": (["LIB"], "unmaintained since 2013"), "rsa": (["RSA"], None), "ecdsa": (["ECDSA"], None),
        "pynacl": (["EdDSA", "X25519"], None), "ed25519": (["EdDSA"], None),
        "paramiko": (["LIB"], "SSH: RSA, ECDSA, Ed25519"), "pyjwt": (["LIB"], "JWT"),
        "python-jose": (["LIB"], "JOSE/JWT"), "jwcrypto": (["LIB"], "JOSE/JWT"), "authlib": (["LIB"], "JOSE/OAuth"),
        "pyopenssl": (["LIB"], "OpenSSL bindings"), "coincurve": (["ECDSA"], "secp256k1"),
        "eth-keys": (["ECDSA"], "secp256k1"), "python-gnupg": (["LIB"], "OpenPGP"),
        "liboqs-python": (["ML-KEM", "ML-DSA"], "post-quantum (liboqs)"), "oqs": (["ML-KEM", "ML-DSA"], "liboqs"),
        "pqcrypto": (["ML-KEM", "ML-DSA"], "post-quantum"), "kyber-py": (["ML-KEM"], "pure-Python, not constant time"),
        "dilithium-py": (["ML-DSA"], "pure-Python, not constant time"), "asyncssh": (["LIB"], "SSH"),
        "signxml": (["LIB"], "XML signatures: RSA, ECDSA"), "m2crypto": (["LIB"], "OpenSSL bindings"),
    },
    "go": {
        "golang.org/x/crypto": (["LIB"], "ssh, curve25519, ed25519, nacl"),
        "github.com/cloudflare/circl": (["LIB"], "includes ML-KEM, ML-DSA, hybrid KEMs"),
        "filippo.io/mlkem768": (["ML-KEM"], "ML-KEM-768"), "filippo.io/edwards25519": (["EdDSA"], None),
        "github.com/golang-jwt/jwt": (["LIB"], "JWT"), "github.com/golang-jwt/jwt/v4": (["LIB"], "JWT"),
        "github.com/golang-jwt/jwt/v5": (["LIB"], "JWT"), "github.com/go-jose/go-jose/v3": (["LIB"], "JOSE"),
        "github.com/go-jose/go-jose/v4": (["LIB"], "JOSE"), "github.com/lestrrat-go/jwx/v2": (["LIB"], "JOSE"),
        "github.com/decred/dcrd/dcrec/secp256k1/v4": (["ECDSA"], "secp256k1"),
        "github.com/btcsuite/btcd/btcec/v2": (["ECDSA"], "secp256k1"),
        "github.com/ethereum/go-ethereum": (["ECDSA"], "secp256k1"),
        "github.com/open-quantum-safe/liboqs-go": (["ML-KEM", "ML-DSA"], "liboqs"),
    },
    "cargo": {
        "rsa": (["RSA"], None), "p256": (["ECC"], "P-256"), "p384": (["ECC"], "P-384"),
        "k256": (["ECDSA"], "secp256k1"), "ed25519-dalek": (["EdDSA"], None), "x25519-dalek": (["X25519"], None),
        "ring": (["LIB"], "RSA, ECDSA, Ed25519, X25519, ECDH"), "openssl": (["LIB"], "OpenSSL bindings"),
        "rustls": (["LIB"], "TLS"), "aws-lc-rs": (["LIB"], "includes ML-KEM"),
        "ml-kem": (["ML-KEM"], None), "ml-dsa": (["ML-DSA"], None), "slh-dsa": (["SLH-DSA"], None),
        "pqcrypto": (["ML-KEM", "ML-DSA"], None), "pqcrypto-mlkem": (["ML-KEM"], None),
        "pqcrypto-mldsa": (["ML-DSA"], None), "oqs": (["ML-KEM", "ML-DSA"], "liboqs"),
        "libcrux-ml-kem": (["ML-KEM"], None), "secp256k1": (["ECDSA"], "secp256k1"),
        "jsonwebtoken": (["LIB"], "JWT"), "md-5": (["MD5"], None), "md5": (["MD5"], None), "sha1": (["SHA1"], None),
        "des": (["DES"], None), "rc4": (["RC4"], None), "dsa": (["DSA"], None),
    },
    "maven": {
        "org.bouncycastle:bcprov-jdk18on": (["LIB"], "BouncyCastle (1.79+ has ML-KEM/ML-DSA)"),
        "org.bouncycastle:bcprov-jdk15on": (["LIB"], "BouncyCastle, old line (no FIPS 203/204 names)"),
        "org.bouncycastle:bcpkix-jdk18on": (["LIB"], "X.509/CMS"),
        "org.bouncycastle:bcpqc-jdk18on": (["ML-KEM", "ML-DSA"], "BouncyCastle PQC"),
        "io.jsonwebtoken:jjwt-api": (["LIB"], "JWT"), "io.jsonwebtoken:jjwt": (["LIB"], "JWT"),
        "com.auth0:java-jwt": (["LIB"], "JWT"), "com.nimbusds:nimbus-jose-jwt": (["LIB"], "JOSE/JWT"),
        "org.bitbucket.b_c:jose4j": (["LIB"], "JOSE"), "com.jcraft:jsch": (["LIB"], "SSH"),
        "com.github.mwiede:jsch": (["LIB"], "SSH"), "org.apache.sshd:sshd-core": (["LIB"], "SSH"),
        "org.web3j:crypto": (["ECDSA"], "secp256k1"),
    },
    "gem": {"jwt": (["LIB"], "JWT"), "net-ssh": (["LIB"], "SSH"), "ed25519": (["EdDSA"], None),
            "rbnacl": (["EdDSA", "X25519"], None), "openssl": (["LIB"], "OpenSSL bindings")},
    "composer": {"firebase/php-jwt": (["LIB"], "JWT"), "phpseclib/phpseclib": (["LIB"], "RSA, ECC, SSH"),
                 "lcobucci/jwt": (["LIB"], "JWT"), "web-token/jwt-framework": (["LIB"], "JOSE")},
    "nuget": {"BouncyCastle.Cryptography": (["LIB"], "BouncyCastle"),
              "System.IdentityModel.Tokens.Jwt": (["LIB"], "JWT"), "SSH.NET": (["LIB"], "SSH"),
              "Portable.BouncyCastle": (["LIB"], "BouncyCastle, old line")},
}

_NORM_PYPI = lambda n: re.sub(r"[-_.]+", "-", n).lower()
_PYPI = {_NORM_PYPI(k): v for k, v in PACKAGES["pypi"].items()}
_NUGET = {k.lower(): (k, v) for k, v in PACKAGES["nuget"].items()}

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "package.json",
    "requirements.txt", "poetry.lock", "pipfile.lock", "uv.lock", "pyproject.toml", "setup.py", "setup.cfg",
    "go.mod", "cargo.lock", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile.lock",
    "composer.lock", "packages.config",
}


def is_lockfile(name: str) -> bool:
    n = name.lower()
    return n in LOCKFILES or (n.startswith("requirements") and n.endswith(".txt")) or n.endswith(".csproj")


def _lookup(eco, name):
    if eco == "pypi":
        return _PYPI.get(_NORM_PYPI(name)), _NORM_PYPI(name)
    if eco == "nuget":
        k = _NUGET.get(name.lower())
        return (k[1], k[0]) if k else (None, name)
    if eco == "go":
        base = re.sub(r"/v\d+$", "", name)
        return PACKAGES["go"].get(name) or PACKAGES["go"].get(base), name
    return PACKAGES[eco].get(name), name


def _line_of(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


def scan_lockfile(path: str, text: str) -> list[Finding]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    found = []   # (eco, pkg, version, direct, line)

    def add(eco, pkg, version=None, direct=None, line=None):
        found.append((eco, pkg, version, direct, line))

    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            data = json.loads(text)
            root = data.get("packages", {}).get("", {})
            direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
            pkgs = data.get("packages") or {}
            if pkgs:
                for key, meta in pkgs.items():
                    if not key:
                        continue
                    pkg = key.split("node_modules/")[-1]
                    add("npm", pkg, meta.get("version"), pkg in direct, _line_of(text, f'"{key}"'))
            else:
                def walk(deps, top):
                    for pkg, meta in (deps or {}).items():
                        add("npm", pkg, meta.get("version"), top, _line_of(text, f'"{pkg}"'))
                        walk(meta.get("dependencies"), False)
                walk(data.get("dependencies"), True)
        elif name == "package.json":
            data = json.loads(text)
            for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                for pkg, ver in (data.get(sec) or {}).items():
                    add("npm", pkg, ver, True, _line_of(text, f'"{pkg}"'))
        elif name == "yarn.lock":
            for m in re.finditer(r'(?m)^"?((?:@[^@/\s"]+/)?[^@\s"]+)@[^\n]*:\s*\n\s+version:?\s+"?([^"\n]+)', text):
                add("npm", m.group(1), m.group(2), None, text.count("\n", 0, m.start()) + 1)
        elif name == "pnpm-lock.yaml":
            for m in re.finditer(r"(?m)^\s{2,4}'?/?((?:@[^@/\s']+/)?[^@\s'/:]+)@([0-9][^:'(\s]*)", text):
                add("npm", m.group(1), m.group(2), None, text.count("\n", 0, m.start()) + 1)
        elif name.startswith("requirements") and name.endswith(".txt"):
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[=<>!~]=?\s*([\w.*]+))?", line)
                if m and not line.lstrip().startswith(("#", "-")):
                    add("pypi", m.group(1), m.group(2), True, i)
        elif name in ("poetry.lock", "uv.lock"):
            for m in re.finditer(r'(?m)^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
                add("pypi", m.group(1), m.group(2), None, text.count("\n", 0, m.start()) + 2)
        elif name == "pipfile.lock":
            data = json.loads(text)
            for sec in ("default", "develop"):
                for pkg, meta in (data.get(sec) or {}).items():
                    add("pypi", pkg, (meta.get("version") or "").lstrip("="), None, _line_of(text, f'"{pkg}"'))
        elif name in ("pyproject.toml", "setup.py", "setup.cfg"):
            for m in re.finditer(r"""["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[=<>!~]=?\s*([\w.*]+))?[^"']*["']""",
                                 text):
                if _lookup("pypi", m.group(1))[0]:
                    add("pypi", m.group(1), m.group(2), True, text.count("\n", 0, m.start()) + 1)
        elif name == "go.mod":
            for m in re.finditer(r"(?m)^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]+/[^\s]+)\s+(v[^\s]+)(\s*//\s*indirect)?",
                                 text):
                add("go", m.group(1), m.group(2), not m.group(3), text.count("\n", 0, m.start()) + 1)
        elif name == "cargo.lock":
            for m in re.finditer(r'(?m)^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
                add("cargo", m.group(1), m.group(2), None, text.count("\n", 0, m.start()) + 2)
        elif name == "cargo.toml":
            sec = None
            for i, line in enumerate(text.splitlines(), 1):
                s = re.match(r"\s*\[([^\]]+)\]", line)
                if s:
                    sec = s.group(1)
                    continue
                if sec and "dependencies" in sec:
                    m = re.match(r'\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")?', line)
                    if m:
                        add("cargo", m.group(1), m.group(2) or m.group(3), True, i)
        elif name == "pom.xml":
            for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>"
                                 r"(?:\s*<version>([^<]+)</version>)?", text):
                add("maven", f"{m.group(1).strip()}:{m.group(2).strip()}", m.group(3), True,
                    text.count("\n", 0, m.start()) + 1)
        elif name in ("build.gradle", "build.gradle.kts"):
            for m in re.finditer(r"""["']([\w.\-]+):([\w.\-]+):([\w.\-]+)["']""", text):
                add("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), True, text.count("\n", 0, m.start()) + 1)
        elif name == "gemfile.lock":
            for m in re.finditer(r"(?m)^    ([a-z0-9_\-]+) \(([^)]+)\)", text):
                add("gem", m.group(1), m.group(2), None, text.count("\n", 0, m.start()) + 1)
        elif name == "composer.lock":
            data = json.loads(text)
            for pkg in data.get("packages", []) + data.get("packages-dev", []):
                add("composer", pkg.get("name"), pkg.get("version"), None, _line_of(text, f'"{pkg.get("name")}"'))
        elif name.endswith(".csproj") or name == "packages.config":
            for m in re.finditer(r'(?:PackageReference\s+Include|package\s+id)="([^"]+)"(?:\s+Version|\s+version)?="?([^"\s/>]*)',
                                 text):
                add("nuget", m.group(1), m.group(2), True, text.count("\n", 0, m.start()) + 1)
    except (json.JSONDecodeError, AttributeError, TypeError):
        return []

    findings = []
    seen = set()
    for eco, pkg, version, direct, line in found:
        info, canon = _lookup(eco, pkg)
        if not info:
            continue
        if (eco, canon, version) in seen:
            continue
        seen.add((eco, canon, version))
        families, note = info
        how = "direct" if direct else ("transitive" if direct is False else "in lockfile")
        for fam in families:
            f = Finding(family=fam, layer="dependency", path=path, line=line,
                        evidence=f"{canon} {version or ''}".strip(), confidence="medium",
                        note="; ".join(x for x in (note, how) if x),
                        context="library-capability" if fam == "LIB" else "code",
                        extra={"package": canon, "version": version, "ecosystem": eco, "direct": direct})
            if fam in ("ECC",) and note and note.startswith(("P-", "secp")):
                f.param = note
            findings.append(f)
    return findings
