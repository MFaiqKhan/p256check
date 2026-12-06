---
name: p256check
description: Check whether Chrome will block a site on 15 March 2027 (Chrome's rule against certificate chains with an ECDSA P-256 CA key), inventory the cryptography in a repository, and plan the post-quantum move (ML-KEM, ML-DSA). Use when the user asks about the March 15 / P-256 / Chrome certificate cutoff, "will my site break", certificate chains, TLS or SSH keys, a CBOM or crypto inventory, quantum-safe or post-quantum readiness, or wants fixes drafted for any of these.
---

# p256check: the March 15 P-256 rule and the post-quantum move

p256check is a measurement tool. Base every claim and every fix on what it reports, and re-run it after a change to confirm the fix.

## The rule

From **15 March 2027, 00:00 UTC**, Chrome blocks TLS server certificates that chain to a Chrome Root Store root when **any CA certificate in the chain has an ECDSA P-256 key** (Chrome Root Program, CCADB public list, 3 Dec 2026: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o).

- The site's own key (the leaf) is **not** covered.
- Over 99% of affected certificates expire before the date. The real question is which CA issues the **next** certificate.
- **Microsoft follows** (Trusted Root Program, 4 Dec 2026): **Edge** applies the same rule from 15 March 2027 with Microsoft's root store, and **Windows** stops trusting P-256 *roots* from **23 February 2027**. `check` reports all three.
- The rule covers cross-certificates too, and applies to certificates whatever their issue date. Google says it may move the date earlier or add algorithms or key sizes, "including for subscriber certificates". Mozilla and Apple had announced no P-256 CA distrust as of 6 Dec 2026.
- Certificates issued now may be valid for up to 200 days (CA/Browser Forum, from 15 March 2026; 100 days from 15 March 2027), so a certificate issued today from a P-256 CA outlives the cutoff.

## Commands

Run with `uvx p256check ...`, or `python -m p256check ...` from a checkout. The MCP server (`p256check mcp`) offers the same three actions as the tools `chrome_p256_check`, `scan_code` and `probe_endpoints`.

| Goal | Command |
|---|---|
| Will Chrome block these sites? | `p256check example.com api.example.com` (add `--json` for structured output; `--quick` for verdicts only) |
| Every host name of a domain | `p256check example.com --subdomains` (names from Certificate Transparency: crt.sh and Cert Spotter) |
| Everything a domain exposes | `p256check scan --domain example.com --ssh example.com --no-write` (TLS chain + P-256 verdict, ML-KEM key exchange, OpenID JWKS signing keys, DNSSEC keys, SSH) |
| Crypto inventory of a repo | `p256check scan . --json --no-write` (or without `--no-write` for `p256check-out/cbom.json` (CycloneDX 1.6) and `report.html`) |
| CI gate | `p256check example.com` exits 1 if a site is blocked (Chrome, Edge or Windows); with `--fail-on at-risk` also 3 for renewal at risk or depends on path; 2 = could not check. `p256check scan . --fail-on fix-now` |

## Reading `check` results

| Status | Meaning | What to do |
|---|---|---|
| `blocked` | P-256 CA key on the path and the certificate is valid past the cutoff | Replace the certificate before 15 March 2027 from a chain with no P-256 CA key |
| `renewal-at-risk` | P-256 CA key on the path; the certificate expires first | Change how the next certificate is issued (below) before it renews |
| `alt-path` | The served chain has a P-256 CA, but another path avoids it | Serve the other chain explicitly; do not rely on the browser's path building |
| `ok` | No CA key on the path is P-256 | Nothing for March 15. A P-256 *site key* is shown separately |
| `no-chrome-root` | Not a chain to a Chrome root | The rule does not apply (private PKI, or already untrusted) |

The `edge` and `windows` entries use the same statuses (`no-root` when there is no path to a Microsoft root). Windows counts only the root's key, with the 23 February 2027 date: a certificate under Amazon Root CA 3 that expires in early March is `renewal-at-risk` for Chrome but `blocked` for Windows.

Also reported:
- **Site key.** P-256 here is not part of the rule, but the 2 Dec 2026 NSA advisory flags 256-bit curves. Moving to P-384 at the same renewal is a cheap improvement.
- **ML-KEM key exchange.** Whether recorded traffic is protected against a future quantum computer.
- **Notes.** For example, when a root has its own Chrome "no new certificates after" date, or when a certificate with the right issuer name did not sign the child (it is then not used).
- **Second certificate** (`other_cert`). Many servers hold ECDSA and RSA certificates. `worst: ok` means the other kind is safe; outside Cloudflare's Universal SSL the quickest fix is to stop serving the ECDSA certificate (Chrome, which accepts ECDSA, is given it).
- **HSTS, CAA** (sites at risk). HSTS on = no click-through, so blocked means unreachable. CAA lists the CAs allowed to issue; add the new CA to CAA before switching.
- **`advice`**: steps built from these measurements, plus CA statements with their source links. Quote them; do not add CA claims the tool did not report.

## Fixing a P-256 CA chain

Read the chain in the output, then find who issues the certificate.

Chains measured on 2026-12-05/06 across about 100 major sites, and what the CAs have published (checked 6 Dec 2026):

| Issuer seen | CA key | Affected? | What is known |
|---|---|---|---|
| Google Trust Services WE1, WE2 (under GTS Root R4) | P-256 | yes | GTS paused ECDSA issuance on 3 Dec 2026 until it has P-384 intermediates; RSA issuance is unchanged (WR1/WR2/WR3, under GTS Root R1). No date given. Source: developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults. Do not claim renewals will move by themselves |
| Cloudflare TLS Issuing ECC CA 3 (SSL.com) | P-256 | yes | Cloudflare Universal SSL; see "CDN-managed" below |
| Amazon ECDSA 256 S14–S21, M05/M06 (under Amazon Root CA 3, also P-256) | P-256 | yes, and Windows from 23 Feb | Amazon ECDSA 256 S06–S13 sit under Root CA 4 (P-384): Chrome/Edge blocked, Windows root rule not. Amazon ECDSA 384 (under Root CA 4) and Amazon RSA 2048 (under Root CA 1) are unaffected. Source: amazontrust.com repository |
| Sectigo Public Server Authentication CA DV/OV E36, DV/OV/EV E40 | P-256 | yes | No Sectigo plan published. Its RSA chains (R36, under Root R46) are unaffected |
| ZeroSSL ECC DV SSL CA 2 | P-256 | yes | ZeroSSL moves ECDSA issuance to new P-384 issuing CAs, planned for the week of 14 Dec 2026 (zerossl.com/p/ssl-in-late-2026); renew after the switch |
| Apple Public EV Server ECC CA 1 - G1, Apple Public Server ECC CA 1 - G1 | P-256 | yes | — |
| Let's Encrypt YE1–YE3, E5–E9 (ECDSA) and YR/R (RSA) | P-384 / RSA | no | — |
| DigiCert Global G3 TLS ECC SHA384 2020 CA1, DigiCert G5 TLS ECC | P-384 | no | — |

At Amazon, the P-256 intermediates were seen signing **P-256 site keys**, and P-384 site keys came from Amazon ECDSA 384 intermediates; ACM itself says it assigns intermediates by certificate type and lets no one choose. An RSA certificate is the sure way out. Always confirm with `p256check` after the renewal; never assume.

Where the change goes:
- **Self-managed ACME** (Let's Encrypt chains are unaffected; changing the key type also fixes the site key):
  - certbot: `--key-type ecdsa --elliptic-curve secp384r1`, or `key_type = ecdsa` and `elliptic_curve = secp384r1` in the renewal config.
  - Caddy: global option `key_type p384`.
  - Traefik: `certificatesResolvers.<name>.acme.keyType = "EC384"`.
  - cert-manager: `spec.privateKey: {algorithm: ECDSA, size: 384}` on the Certificate.
- **A CA other than Let's Encrypt through ACME** (for example GTS): request a P-384 or RSA key as above, or switch the ACME directory to an unaffected CA.
- **AWS Certificate Manager**: request the replacement with key algorithm `RSA_2048` (sure) or `EC_secp384r1` (seen on P-384 intermediates, not promised by AWS) instead of `EC_prime256v1`, then attach it to the load balancer or CloudFront distribution. ACM certificates cannot change key type in place.
- **Cloudflare Universal SSL**: Cloudflare chooses the CA. Free zones get only an ECDSA certificate; paid zones get ECDSA and RSA, but Cloudflare serves ECDSA first, so Chrome still gets the ECDSA chain. Universal SSL customers cannot change the CA; choosing one needs Advanced Certificate Manager (a paid add-on, also sold to Free zones), where a Let's Encrypt certificate pack avoids the rule. Cloudflare had said nothing about this rule as of 6 Dec 2026. Source: developers.cloudflare.com/ssl/edge-certificates/troubleshooting/ca-faq/
- **Other CDN-managed certificates** (Fastly, Vercel, Netlify and others): the provider chooses the CA and key. Look up the provider's current documentation, or ask the provider. Re-check after each change.
- **A server with a safe second certificate** (`other_cert.worst` is `ok`): remove the ECDSA certificate from the server config (nginx `ssl_certificate` lines, HAProxy `crt` lists, load balancer listener certificates), or replace it.
- **Commercial CA**: ask for issuance from a non-P-256 intermediate. Chrome recommends a CNSA 1.0 compliant CA (P-384 or RSA-3072+).
- **Organisations that cannot finish by the date**: Google asks them to contact chrome-root-program@google.com now.

When drafting changes in a repository, search it for the config that decides the key type: certbot `renewal/*.conf`, Caddyfile, Traefik static config, cert-manager `Certificate` manifests, Terraform `aws_acm_certificate` (`key_algorithm`), CloudFormation `AWS::CertificateManager::Certificate` (`KeyAlgorithm`). Show the diff, and state that the result is confirmed only after the next issuance and a fresh `p256check` run.

## Post-quantum key exchange (separate from March 15)

Firefox will prefer P-384 key exchange to X25519 and P-256 when ML-KEM is not available (Mozilla, 3 Dec 2026); `check` reports whether the server accepts it.

If `check` reports no ML-KEM group:
- nginx or Apache built on OpenSSL 3.5 or later can offer `X25519MLKEM768`. For nginx, `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` makes the preference explicit.
- Behind a CDN, this is the provider's setting.

Re-run `p256check` to confirm.

## Repository inventory

`p256check scan . --json` lists each use with a priority:
- `fix-now`: MD5, SHA-1, DES, RC4, DSA, RSA under 2048.
- `suspect-now`: 256-bit curves under the dec2026 profile.
- `high`: quantum-vulnerable key exchange, RSA-2048.
- `medium`: quantum-vulnerable signatures at stopgap strength.
- `ready`: ML-KEM, ML-DSA, hybrids.

Fix `fix-now` first. For each finding, read the code at the reported line before editing.

Measured accuracy on real projects: about 94–95% of findings are correct. It finds the right algorithm in a file in about two thirds of cases. Absence of findings is not proof of absence.

## Rules for the agent

- Report what the tool measured, with the host and date. Do not guess a site's chain, CA or key.
- Do not label anything "quantum-safe" unless the tool reported an ML-KEM group or an ML-DSA/SLH-DSA key.
- A site key on P-256 does **not** break on 15 March. Say so when users mix the two up.
