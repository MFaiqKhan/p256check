"""Two facts that decide how bad a blocked chain is and how easy the fix is.

HSTS: a site that sends Strict-Transport-Security (or is on Chrome's preload list) gets no
"proceed anyway" link on a certificate error (RFC 6797 section 12.1; Chrome shows none). A
blocked chain is then a hard outage, not a warning.

CAA: DNS records that name the CAs allowed to issue for a domain (RFC 8659). Moving to another
CA fails at issuance if CAA does not list it, so the record has to change first.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import struct

from .anchors import _resolver, _skip_name, dns_query

CAA_TYPE = 257
# CAA identifiers CAs publish in the CCADB (a short list of the common ones)
CAA_CA = {
    "letsencrypt.org": "Let's Encrypt", "pki.goog": "Google Trust Services", "sectigo.com": "Sectigo (and ZeroSSL)",
    "comodoca.com": "Sectigo", "comodo.com": "Sectigo", "usertrust.com": "Sectigo", "trust-provider.com": "Sectigo",
    "digicert.com": "DigiCert", "symantec.com": "DigiCert", "geotrust.com": "DigiCert", "rapidssl.com": "DigiCert",
    "thawte.com": "DigiCert", "digitalcertvalidation.com": "DigiCert", "amazon.com": "Amazon",
    "amazontrust.com": "Amazon", "awstrust.com": "Amazon", "amazonaws.com": "Amazon", "globalsign.com": "GlobalSign",
    "ssl.com": "SSL.com", "godaddy.com": "GoDaddy", "starfieldtech.com": "GoDaddy", "buypass.com": "Buypass",
    "buypass.no": "Buypass", "apple.com": "Apple", "entrust.net": "Entrust", "affirmtrust.com": "Entrust",
    "harica.gr": "HARICA", "certum.pl": "Certum", "certum.eu": "Certum", "actalis.it": "Actalis",
}


# ---------------------------------------------------------------- HSTS

def parse_hsts(value: str | None) -> dict | None:
    if not value:
        return None
    out = {"max_age": None, "include_subdomains": False, "preload": False, "raw": value[:200]}
    for part in value.split(";"):
        k, _, v = part.strip().partition("=")
        k = k.strip().lower()
        if k == "max-age":
            try:
                out["max_age"] = int(v.strip().strip('"'))
            except ValueError:
                pass
        elif k == "includesubdomains":
            out["include_subdomains"] = True
        elif k == "preload":
            out["preload"] = True
    return out


def hsts(host: str, port: int, ip: str, timeout=6.0) -> dict:
    """{'header': {...} or None, 'status': HTTP status} from one HTTPS request to `/` (no redirects
    followed: HSTS counts on whatever the HTTPS answer is). Certificate errors are ignored on purpose:
    the header is what matters here."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    try:
        conn.sock = ctx.wrap_socket(socket.create_connection((ip, port), timeout=timeout), server_hostname=host)
        conn.request("HEAD", "/", headers={"Host": host if port == 443 else f"{host}:{port}",
                                           "User-Agent": "Mozilla/5.0 (compatible; p256check)"})
        r = conn.getresponse()
        h = parse_hsts(r.getheader("Strict-Transport-Security"))
        if h and not h["max_age"]:          # max-age=0 or none: no HSTS (RFC 6797 6.1.1)
            h = None
        return {"header": h, "status": r.status}
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        return {"error": str(e) or type(e).__name__}
    finally:
        conn.close()


# ---------------------------------------------------------------- CAA

def parse_caa(buf: bytes) -> tuple[int, list[dict]]:
    rcode = buf[3] & 0x0F
    qd, an = struct.unpack(">HH", buf[4:8])
    i = 12
    for _ in range(qd):
        i = _skip_name(buf, i) + 4
    out = []
    for _ in range(an):
        i = _skip_name(buf, i)
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        rd = buf[i:i + rdlen]
        i += rdlen
        if rtype != CAA_TYPE or len(rd) < 2:
            continue
        flags, tlen = rd[0], rd[1]
        tag = rd[2:2 + tlen].decode("ascii", "replace").lower()
        value = rd[2 + tlen:].decode("utf-8", "replace")
        out.append({"flags": flags, "tag": tag, "value": value})
    return rcode, out


def caa(domain: str, resolver: str | None = None, timeout=4.0, port=53) -> dict:
    """The CAA record set that applies to `domain` (RFC 8659 section 3: the closest one found by
    climbing toward the root; the resolver follows CNAMEs). {'at': name, 'records': [...],
    'issuers': [...], 'wild': [...]} or {'at': None} when no CAA exists (every CA may issue)."""
    server = resolver or _resolver() or "8.8.8.8"
    labels = domain.rstrip(".").lower().split(".")
    for k in range(len(labels) - 1):          # stop before the top-level domain
        name = ".".join(labels[k:])
        try:
            rcode, recs = parse_caa(dns_query(name, CAA_TYPE, server, timeout, port))
        except (OSError, struct.error, IndexError) as e:
            return {"error": f"DNS query for {name} failed: {e}"}
        if rcode not in (0, 3):
            return {"error": f"DNS error {rcode} for {name} CAA (a CA would refuse to issue)"}
        if recs:
            # RFC 8659 4.2/4.3: no "issue" property = no limit; an empty value (issue ";") = nobody
            issue = [r["value"].split(";")[0].strip().lower() for r in recs if r["tag"] == "issue"]
            wild = [r["value"].split(";")[0].strip().lower() for r in recs if r["tag"] == "issuewild"]
            return {"at": name, "records": recs, "issuers": issue if issue else None,
                    "wild": wild if wild else None}
    return {"at": None}


def caa_summary(c: dict) -> str:
    if c.get("error"):
        return f"CAA: not read ({c['error']})"
    if not c.get("at"):
        return "CAA: none, so any CA may issue"
    if c["issuers"] is None:
        return f"CAA at {c['at']}: no 'issue' record, so any CA may issue"
    names = [i for i in c["issuers"] if i]
    if not names:
        return f"CAA at {c['at']}: no CA may issue (issue \";\")"
    shown = ", ".join(f"{i} ({CAA_CA[i]})" if i in CAA_CA else i for i in names)
    return f"CAA at {c['at']}: only {shown} may issue"


def caa_allows(c: dict, ident: str) -> bool | None:
    """Whether CAA lets the CA with CAA identifier `ident` issue (None: unknown)."""
    if c.get("error"):
        return None
    if not c.get("at") or c["issuers"] is None:
        return True
    return ident in c["issuers"]
