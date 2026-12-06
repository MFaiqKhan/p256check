"""What to do about a result: steps built from what was measured, plus what is known about the CA.

Every step is either derived from this check's own measurements (another certificate on the
server, HSTS, CAA, dates) or quoted from a CA's or browser's public statement, with the link.
"""
from __future__ import annotations

import ipaddress
import re

from .p256 import AT_RISK, worst

CHECKED = "6 December 2026"
GTS = "https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults"
CF_FAQ = "https://developers.cloudflare.com/ssl/edge-certificates/troubleshooting/ca-faq/"

# CA-specific facts, matched on the names of the P-256 CA certificates (and the issuer). Each has a public
# source; "has said nothing" lines were true on the CHECKED date.
CA_NOTES = [
    {"match": r"\bWE[12] \(Google Trust Services", "source": GTS,
     "text": "Google Trust Services has paused ECDSA issuance until it has intermediates with P-384 keys; its RSA "
             "issuance is unchanged (notice of 3 December 2026). It gives no date for the new intermediates."},
    {"match": r"ZeroSSL ECC", "source": "https://zerossl.com/p/ssl-in-late-2026",
     "text": "ZeroSSL is moving ECDSA issuance to new issuing CAs with P-384 keys, planned for the week of 14 "
             "December 2026 (its notice of 4 December). A certificate issued before the switch keeps the P-256 "
             "chain: renew after it."},
    {"match": r"Sectigo Public Server Authentication CA (?:DV|OV|EV) E(?:36|40)", "source": None,
     "text": f"Sectigo had published no plan for its P-256 intermediates (E36, E40) as of {CHECKED}. Its RSA "
             "chains are not affected: ask for an RSA certificate, or ask Sectigo for an ECDSA chain without a "
             "P-256 key."},
    {"match": r"Amazon ECDSA 256", "source": "https://docs.aws.amazon.com/acm/latest/userguide/"
                                              "acm-certificate-characteristics.html",
     "text": "AWS Certificate Manager picks the intermediate itself and lets no one choose it. An RSA certificate "
             f"(key algorithm RSA_2048) comes from Amazon's RSA intermediates, which no rule affects. AWS had said "
             f"nothing about this rule as of {CHECKED}."},
]

# Cloudflare's published edge ranges (https://www.cloudflare.com/ips-v4 and ips-v6, read 6 December 2026)
CLOUDFLARE = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
    "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 "
    "2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32").split()]


def on_cloudflare(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return False
    return any(a in n for n in CLOUDFLARE)


CLOUDFLARE_NOTE = (
    "This site is served by Cloudflare, which chooses the CA for its Universal certificates. Free zones get only "
    "an ECDSA certificate, and Cloudflare serves ECDSA first, so Chrome gets it even on paid zones that also have "
    "RSA. Choosing the CA needs Advanced Certificate Manager, a paid add-on: there a certificate from Let's "
    "Encrypt (whose ECDSA chain is P-384 throughout) avoids the rule. Without it, the fix depends on Cloudflare "
    f"changing CA before the certificate renews; Cloudflare had said nothing about this rule as of {CHECKED}.")


def _date(r: dict) -> str:
    w = (r.get("microsoft") or {}).get("windows", {}).get("status")
    return "23 February 2027 (Windows)" if w == "blocked" else "15 March 2027"


def for_result(r: dict) -> list[dict]:
    w = worst(r)
    if w not in AT_RISK:
        return []
    out = []
    oc = r.get("other_cert") or {}
    have = "ECDSA" if r["leaf"]["key"].startswith("ECDSA") else "RSA"
    other = "RSA" if have == "ECDSA" else "ECDSA"
    cas = " ".join(r.get("p256_ca") or []) or " ".join((r.get("microsoft") or {}).get("edge", {}).get("p256_ca") or [])
    # a Universal certificate: Cloudflare's own SSL.com intermediates, or GTS WE1/WE2 on a Cloudflare address
    cf = "Cloudflare TLS Issuing" in cas or (on_cloudflare(r.get("ip")) and re.search(r"\bWE[12] \(Google", cas))
    if cf:
        out.append({"kind": "cloudflare", "text": CLOUDFLARE_NOTE, "source": CF_FAQ})
    elif oc.get("present") and oc.get("worst") == "ok":
        out.append({"kind": "fix", "text": f"This server already has an {other} certificate ({oc['issuer']}) that "
                    f"no rule affects. Clients that accept {have} (as Chrome does, and as this check did) are given the {have} one. "
                    f"Stop serving the {have} certificate, or replace it with one from a CA key that is not P-256, "
                    "and every client gets a working chain."})
    if w == "blocked":
        out.append({"kind": "deadline", "text": f"Replace the certificate before {_date(r)}: it stays valid past the "
                    "cutoff, so its normal renewal comes too late."})
    elif w == "renewal-at-risk":
        out.append({"kind": "renewal", "text": f"This certificate expires {r['leaf']['not_after']}, before the cutoff. "
                    "The replacement must come from a CA key that is not P-256: an RSA certificate, or ECDSA from a "
                    "P-384 intermediate and root. Check again after it renews."})
    elif w == "alt-path":
        alt = r.get("alt_path") or (r.get("microsoft") or {}).get("edge", {}).get("alt_path") or []
        via = " <- ".join(x["name"] for x in alt[1:]) if alt else "the other path"
        out.append({"kind": "chain", "text": f"Send the chain that avoids P-256 ({via}) from the server, so no "
                    "client has to find it by itself."})
    win = (r.get("microsoft") or {}).get("windows") or {}
    if win.get("status") in ("blocked", "renewal-at-risk"):
        out.append({"kind": "windows", "text": f"Windows removes trust in {win.get('root')} (a P-256 root) on "
                    "23 February 2027, 20 days before Chrome: programs that use Windows' own certificate checks "
                    "fail first."})
    hs = (r.get("hsts") or {}).get("header")
    if hs and w == "blocked":
        out.append({"kind": "hsts", "text": "HSTS is on, so browsers show no 'proceed anyway' link: if the "
                    "certificate is not replaced in time the site is unreachable, not just warned about."})
    c = r.get("caa") or {}
    if c.get("at") and c.get("issuers") is not None:
        allowed = [i for i in c["issuers"] if i]
        out.append({"kind": "caa", "text": f"CAA at {c['at']} allows only {', '.join(allowed) or 'no CA'}. If the fix "
                    "is a certificate from another CA, add that CA's CAA identifier first, or issuance fails."})
    names = " ".join(r.get("p256_ca") or []) + " " + r["leaf"].get("issuer", "")
    for n in CA_NOTES:
        if re.search(n["match"], names):
            out.append({"kind": "ca", "text": n["text"], "source": n.get("source")})
    return out
