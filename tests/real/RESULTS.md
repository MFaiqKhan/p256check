# Real-world results (append only)

## Run 1 (2026-12-04): precision on 11 real projects, server checks vs standard tools

### 1. Precision on real projects (`tests/eval_real.py`)
Projects pinned in `projects.json` (commits in `fetched.json`), chosen before scanning: paramiko, pyjwt,
requests, django (Python), golang-jwt, age (Go), jjwt (Java), node-jsonwebtoken, forge (JS),
rust-jsonwebtoken (Rust), dropbear (C). Default scan (vendored folders skipped): 1,782 findings.
Sample: 10 per project, seeded (20261204) -> 110 findings. Labelled blind (`labels.json`) by a separate
agent that saw only the claim and the code, not the scanner's code or evidence.

| measure | result |
|---|---|
| precision, sampled findings | 104/110 = 0.95 (95% CI 0.89-0.97) |
| precision, weighted by findings per project | 0.94 (95% CI 0.89-0.99) |
| precision, non-test code only | 39/41 = 0.95 (95% CI 0.84-0.99) |
| key size / curve right (where stated) | 57/57 |
| signature vs key exchange right (where stated) | 93/93 |

The 6 wrong findings:
- age `pq.go:152`: an algorithm name inside an error message.
- age `internal/inspect/inspect_test.go` (3 rows): stanza type names written as test data, no key material.
- paramiko `tests/test_transport.py:1132`: a name inside `disabled_algorithms` (an existing deny-list rule
  missed this form).
- pyjwt `jwt/utils.py:139`: SSH key prefixes listed only to refuse SSH keys as HMAC secrets.
Not fixed in this run, so the numbers above stay untuned.

Seen while checking django's low count (14 findings), not part of the precision score (recall misses):
- `from hashlib import md5` then a bare `md5(...)` call is not found (django/utils/cache.py, staticfiles).
- a hash passed as a function object, `digest = hashlib.sha1`, is not found (auth/hashers.py:382).
Real-project recall was not measured.

### 2. Server checks vs standard tools (`tests/eval_probes.py`)
42 endpoints from `endpoints.json` (14 TLS, 6 SSH, 8 OIDC/JWKS, 14 DNSSEC), run 2026-12-03 19:47 UTC.
References: openssl 3.6.4 s_client (`-groups G` per group, `-showcerts` + `x509 -text`), OpenSSH 10.5
`ssh -vv` KEXINIT lines (no authentication), `ssh-keyscan | ssh-keygen -l`, curl + jq, dig.

| probe | endpoints fully agreeing | facts agreeing |
|---|---|---|
| TLS (9 groups each + every served certificate) | 14/14 | 167/167 |
| SSH (key exchange, host key algorithms, host keys) | 6/6 | 96/96 |
| OIDC / JWKS (JWKS URL, every key) | 7/8 | 33/34 |
| DNSSEC (signed, every KSK/ZSK) | 14/14 | 42/42 |
| total | 41/42 | 338/339 = 0.997 |

The one disagreement: Microsoft's JWKS had 8 keys for the reference and 7 for p256check. Repeated
3 times: p256check 8/8/8, reference 8/7/7, so Microsoft serves 7 or 8 keys depending on which
server answers; not a p256check error.

Limits: draft Kyber (0x6399) has no openssl reference and is not compared; the TLS "preferred group"
is not compared. SSH host keys come from ssh-keyscan on both sides (only the size reading is
independent). DNSSEC uses the same system resolver on both sides. RSA sizes for JWKS and DNSSEC on the
reference side are computed by the eval script, not by a separate tool.

## Run 2 (2026-12-05): fixes, a fresh precision sample, and real-project recall

### Fixes made after run 1 (driven by run 1's wrong findings and django's low count)
- Algorithm names inside error, log and test-failure message text are not uses (`errors.New`, `fmt.Errorf`,
  `t.Errorf`, `raise XError(...)`, `throw new Error(...)`, `log.*`, `panic!` ...). Expected values in
  assertions (`assertEqual("ssh-rsa", ...)`) still count.
- Names inside a list or mapping passed under a switch-off name over several lines
  (`disabled_algorithms={ "kex": [...] }`) are skipped.
- `from hashlib import md5` + bare `md5(...)`, and `hashlib.sha1` passed as a function, are found.
- `usedforsecurity=False` marks only its own call (it used to leak to a call just before it).
- Effect on the 11 projects: django 14 -> 35 findings; 5 error-message rows gone in age; 4 rows of
  paramiko's two `disabled_algorithms` blocks gone. Held-out corpus unchanged (0.841 / 0.886, 0 traps).
  Not fixed: test data that only names algorithms (age inspect test) and pyjwt's SSH-prefix list.

### Precision, fresh sample (`--run 2`)
110 findings not sampled in run 1 (seed `20261204:run2:<project>`), from the fixed code's scan (1,690
findings), labelled blind by a new agent.

| measure | run 1 | run 2 |
|---|---|---|
| precision, sampled findings | 104/110 = 0.95 (0.89-0.97) | 103/110 = 0.94 (0.87-0.97) |
| precision, weighted by findings per project | 0.94 (0.89-0.99) | 0.90 (0.83-0.96) |
| precision, non-test code | 39/41 | 43/45 |
| key size / curve right | 57/57 | 53/53 |
| signature vs key exchange right | 93/93 | 84/88 |

Run 2 wrong (7): pyjwt SSH-prefix list (2: nistp521 and an `ssh-dss` test input), pyjwt Ed25519 JWK with a
bad `crv` (rejection test), pyjwt assert on error text, age test row for an unsupported ECDSA key, age
inspect-test stanza name, rust-jsonwebtoken `//!` module comment on line 1. The last one was a scanner bug
(a `^\s*use` rule ran across blanked comment lines); fixed after this run with a test, so not in these numbers.
Role misses (4, all age): age uses SSH RSA/Ed25519 keys to encrypt files, the scanner calls them signature keys.
None of the 7 is a pattern fixed before run 2.

### Recall on real code (`recall-files`, `recall-score`)
42 files picked at random (seed `20261204:recall:<project>`), 4 per project, from files under 800 lines that
mention a scored algorithm name (7,838 lines). A separate agent, blind to the scanner, listed every line that
uses, configures, implements or declares a scored algorithm: 600 entries (RSA 346, ECDSA 158, EdDSA 50,
HYBRID-KEM 15, X25519 10, ECC 9, MD5 6, SHA1 5, ECDH 1). The 4 django files have none, so the django fixes do
not show here. Same result for the run 1, run 2 and current code:

| measure | result |
|---|---|
| algorithm listed for the file (61 file x algorithm pairs) | 40/61 = 0.66 (95% CI 0.53-0.76) |
| uses found within 2 lines | 216/600 = 0.36 (0.32-0.40) |
| uses found on the same line | 171/600 = 0.28 (0.25-0.32) |

By project (within 2 lines): paramiko 108/127, node-jsonwebtoken 18/24, pyjwt 46/79, requests 4/9, forge 3/9,
golang-jwt 17/76, age 6/33, rust-jsonwebtoken 7/82, jjwt 6/140, dropbear 1/21.

The answer key is denser than the scanner by design: it lists every type reference, JWK field, test key and
helper definition, while the scanner reports calls and named options. The file-level number is the one an
inventory depends on. File-level misses (21) group as:
- JCA/JWK type code in Java and Groovy (jjwt: `RSAPrivateKey` factories, `"kty": "RSA"` JWK maps, test keys).
- libraries the rules do not know: libtomcrypt (`rsa_key`, `rsa_encrypt_key`), aws-lc-rs ECDSA signers
  (rust-jsonwebtoken), age's own hybrid API (`age.ParseHybridRecipient`, `tag.NewHybridRecipient`).
- debatable: age recipient prefixes (`age1`, `age1tagpq1`), build switches (`#ifdef LTC_MECC`,
  `SC_RSA_1`), test helpers (`LoadECPrivateKeyFromDisk`), `generate_key_bytes(md5, ...)`.
Headline: on real code the scanner finds the algorithm in about two thirds of file x algorithm cases, far
below the synthetic corpus (0.84-0.89), because real projects use many libraries and type-level APIs it has
no rules for. These misses have now been read, so this file set is no longer unseen for later fixes.

## Chrome 15 March 2027 P-256 CA check (2026-12-05)

`p256check check` (p256check/p256.py) against an independent reference built from the openssl command line
(`tests/eval_chrome_p256.py`): `openssl s_client -showcerts` for the served chain, `openssl verify -show_chain`
against the same Chrome Root Store roots (version 45) for path building and signature checks, missing issuers
fetched from the AIA URL with curl, `openssl x509 -text` for every key. OpenSSL 3.6.4.

| Field | Agree |
|---|---|
| Verdict (P-256 CA on the path / none / no Chrome root) | 106 / 106 |
| CA names on the path, in order | 106 / 106 |
| CA keys on the path | 106 / 106 |
| Site key | 106 / 106 |

- Hosts: the 106 in `scoreboard/domains.txt`. Both sides received the same site certificate on every host.
- Verdicts: 37 with a P-256 CA on the path, 69 without, 0 without a Chrome root.
- The first trial run disagreed on crates.io because the reference matched roots by common name only (several
  Chrome roots are "CN=GlobalSign"). The reference was fixed (full subject + key identifier); p256check was right.
- Not covered by this comparison: the `alt-path` verdict (no real host had one; covered by a unit test), servers
  that send different chains to different regions or clients, and Chrome's own path builder (OpenSSL's stands in).
- Bundled root store check: 95 anchors, exactly 3 with P-256 keys (Amazon Root CA 3, GlobalSign ECC Root CA R4,
  e-Szigno Root CA 2017), matching Google's "3 roots" in the announcement.

## Top 10,000 survey and Microsoft rules (2026-12-05)

- **List:** Tranco Q2Z24 (created 2026-12-04), top 10,000, pinned in `scoreboard/top.txt`. Each domain was tried as given, then with www.
- **Scan:** one connection from Pakistan, 17:05 UTC, 32 threads, 661 s.
- **Answered:** 7,736 domains. The 2,264 that did not are almost all infrastructure names with no website (CDN, DNS and ad domains); 39 of 40 rechecked failed DNS for www as well.

| | Chrome (15 Mar) | Edge (15 Mar) | Windows (23 Feb, roots only) |
|---|---|---|---|
| blocked | 24 | 24 | 13 |
| renewal at risk | 1,801 | 1,801 | 3 |
| not affected | 5,872 | 5,881 | 7,690 |
| no root | 39 | 30 | 30 |

- **P-256 CA on the path:** 1,825 of 7,736 (23.6%).
  - Rank 1–1,000: 144 of 743 (19.4%). lleg.dev's independent survey of the Tranco top 1,000 found 19.5%.
  - Rank 1,001–10,000: 1,681 of 6,993 (24.0%).
- **Issuing CAs:** WE1 1,592; WE2 163; Sectigo E36 (OV/DV/EV) 27; SSL.com "Cloudflare TLS Issuing ECC CA 3" 11; ZeroSSL ECC DV SSL CA 2 7; Amazon ECDSA 256 (M01/M04/S17/S18) 16; Apple 5; InCommon 3; Sectigo OV E40 1.
- **Cloudflare:** of 200 random WE1 sites, 187 (94%) resolve to Cloudflare's published address ranges. That compares with 0 of the 163 WE2 sites and 21 of 200 (10%) unaffected sites.
- **Windows:** all 16 hits chain to Amazon Root CA 3.
- **Expiry of the GTS-issued at-risk certificates:** 799 of 1,755 expire by 2027-01-31.
- **ML-KEM accepted:** 4,904 of 7,736 (63.4%).

**Reference check** (`tests/eval_chrome_p256.py`, `chrome_p256_top_sample_eval.json`): a seeded random 120 answering domains, plus every blocked or Windows-affected domain, came to 149 hosts. They agreed with OpenSSL on 149/149 for verdict, CA names, CA keys and site key (57 P-256, 92 clean). This checks the Chrome verdict. The Edge and Windows verdicts reuse the same path building against Microsoft's store, and have no separate reference.
