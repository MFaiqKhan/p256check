# Corpus results (append only)

Corpus: written by a separate agent that never saw the scanner (66 files, 209 positives, 81 traps).
Split fixed before the first run: sorted files, even index = tuning, odd index = held out.

## Run 1: first run, no tuning (2026-12-03)
| split | files | positives | recall (same line) | recall (+-2 lines) | param right | role right | traps hit |
|---|---|---|---|---|---|---|---|
| all  | 66 | 209 | 0.842 | 0.880 | 92/109 | 154/172 | 1/81 |
| tune | 33 | 121 | 0.843 | 0.876 | 55/62 | 90/98 | 1/29 |
| held | 33 | 88  | 0.841 | 0.886 | 37/47 | 64/74 | 0/52 |

## Run 2: after tuning on the tuning half only (2026-12-03)
Changes (general patterns, none corpus-specific): import aliases (Python/Go/Rust), curve held in a variable,
OpenSSL 3 helpers (EVP_RSA_gen, EVP_EC_gen, EVP_MD_fetch), ring SHA1_FOR_LEGACY_USE_ONLY, hash/cipher
names assigned to digest/hash/cipher variables, dotted .properties keys, TLS group lists (curves there are
ECDH), OpenSSL sigalg "X+SHA256" syntax, Go import blocks, names inside disabled/deny lists skipped,
EC key use inferred when a file only signs or only agrees keys.

| split | recall (same line) | recall (+-2 lines) | param right | role right | traps hit |
|---|---|---|---|---|---|
| tune | 0.975 | 1.000 | 59/66 | 109/113 | 0/29 |
| held | 0.841 | 0.886 | 37/47 | 69/74 | 0/52 |

Held-out recall did not move: the fixes covered the tuning half's patterns, not the held-out half's.
The held-out misses were not read. Headline for unseen code: about 84-89% of uses found, no trap hit.
