# Held-out crypto inventory corpus

Written without looking at the scanner. `src/` has 66 files: 60 source files (Python 13, JS/TS 11, Java 9, Go 8, Rust 7, C 7, C# 5) and 6 configs (sshd_config, ssh_config, nginx.conf, openssl.cnf, app.yaml, application.properties). 12 files are pure hard negatives; 27 files hold at least one trap.
`labels.json`: 209 positives (RSA 43, ECDSA 31, ECDH 20, X25519 18, EdDSA 18, ML-KEM 14, SHA1 13, MD5 11, 3DES 9, DH 7, HYBRID-KEM 7, ML-DSA 6, SLH-DSA 4, RC4 3, DSA 2, DES 2, X448 1) and 81 negatives (comments, docstrings, i18n strings, test names, log text, URLs, commented-out code, identifiers like `ec`, `EC_KEY_*` registers, `RSA` FIFA code, `-RC4` versions).
Labeling rules:
- A positive is a line where an algorithm is named in live code/config, a key is generated, or an algorithm-specific call is made. Constants are labeled where they are defined, not where they are used.
- One entry per (line, algorithm, param), so a line such as `KexAlgorithms a,b,c` can have several entries. TLS/SSH suite names are labeled by their public-key parts plus any 3DES/RC4/SHA1 named in them. Strong symmetric and HMAC are never labeled.
- An EC key with no visible use is labeled ECDSA/unknown. `param` is null when the line does not fix the size, curve or set (for example a key passed in as an argument).
- Lines with no label (imports, type names, `HostKey`/`IdentityFile` paths, ssl_certificate paths) count as neither positive nor negative.
