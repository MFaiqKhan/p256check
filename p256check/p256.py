"""Chrome's P-256 CA cutoff: will a site's certificate chain be blocked on 15 March 2027?

The rule (Chrome Root Program, CCADB public list, 3 Dec 2026): from 2027-03-15
00:00 UTC Chrome blocks TLS server certificates that chain to a root in the
Chrome Root Store when any CA certificate in the chain has an ECDSA P-256 key.
Subscriber (site) keys are not covered. Microsoft follows (Trusted Root Program
announcement, 4 Dec 2026): Edge applies the same rule from 15 March 2027 with
Microsoft's root store, and Windows removes trust in P-256 *roots* from
23 February 2027.

The check builds the chain the way a browser does: the certificates the server
sends, intermediates fetched from the Authority Information Access URL when the
server leaves them out, and the trust anchors of the Chrome Root Store (bundled
from Chromium's source, see tools/update_root_store.py). Every CA key on every
path to a Chrome root is read. Signatures are not verified: certificates are
linked by name and key identifier, as path builders choose candidates.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache

from .artifacts import DERError, _children, _oid, _time, _tlv, spki_info

CUTOFF = datetime(2027, 3, 15, tzinfo=timezone.utc)
ANNOUNCEMENT = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"
WINDOWS_CUTOFF = datetime(2027, 2, 23, tzinfo=timezone.utc)
MS_ANNOUNCEMENT = "https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md"
STORE_FILE = os.path.join(os.path.dirname(__file__), "data", "chrome_root_store.json")
MS_STORE_FILE = os.path.join(os.path.dirname(__file__), "data", "microsoft_root_store.json")
ANCHOR_SOURCES = ("chrome-root-store", "microsoft-root-store")
PQ_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202]   # ML-KEM hybrids and pure ML-KEM
MAX_FETCH = 256 * 1024

_ATTR = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU"}


class CheckError(Exception):
    pass


# ---------------------------------------------------------------- certificates

@dataclass
class Cert:
    der: bytes
    sha256: str
    subject: bytes                 # DER value of the Name, compared byte for byte
    issuer: bytes
    name: str                      # display name
    issuer_name: str
    not_before: datetime | None
    not_after: datetime | None
    key_family: str | None
    key_param: str | None
    spki_sha256: str
    ski: bytes | None = None
    aki: bytes | None = None
    aia: list = field(default_factory=list)
    is_ca: bool = False
    source: str = "served"         # served | aia | chrome-root-store | microsoft-root-store

    @property
    def key(self) -> str:
        if self.key_family == "ECC":
            return f"ECDSA {self.key_param}"
        if self.key_family == "RSA":
            return f"RSA-{self.key_param}"
        return " ".join(x for x in (self.key_family, self.key_param) if x) or "unknown key"

    @property
    def p256(self) -> bool:
        return self.key_family == "ECC" and self.key_param == "P-256"

    @property
    def self_issued(self) -> bool:
        return self.subject == self.issuer


def _raw_children(buf: bytes):
    i, out = 0, []
    while i < len(buf):
        tag, val, j = _tlv(buf, i)
        out.append((tag, val, buf[i:j]))
        i = j
    return out


def _name(val: bytes) -> str:
    parts = {}
    try:
        for _, rdn in _children(val):
            for _, atv in _children(rdn):
                kv = _children(atv)
                k = _ATTR.get(_oid(kv[0][1]))
                if k and k not in parts:
                    parts[k] = kv[1][1].decode("utf-8", "replace")
    except (DERError, IndexError):
        pass
    cn, o = parts.get("CN") or parts.get("OU"), parts.get("O")
    if cn and o and o not in cn:
        return f"{cn} ({o})"
    return cn or o or "?"


def parse(der: bytes, source="served") -> Cert:
    cert = _children(_children(der)[0][1])
    tbs = _raw_children(cert[0][1])
    k = 1 if tbs[0][0] == 0xA0 else 0
    validity = _children(tbs[k + 3][1])
    spki_val = tbs[k + 5][1]
    fam, param = spki_info(spki_val)
    c = Cert(der=der, sha256=hashlib.sha256(der).hexdigest(), subject=tbs[k + 4][1], issuer=tbs[k + 2][1],
             name=_name(tbs[k + 4][1]), issuer_name=_name(tbs[k + 2][1]),
             not_before=_time(*validity[0]), not_after=_time(*validity[1]),
             key_family=fam, key_param=param, spki_sha256=hashlib.sha256(spki_val).hexdigest(), source=source)
    for tag, val, _ in tbs[k + 6:]:
        if tag != 0xA3:
            continue
        for _, ext in _children(_children(val)[0][1]):
            parts = _children(ext)
            oid, value = _oid(parts[0][1]), parts[-1][1]
            try:
                if oid == "2.5.29.14":                       # subjectKeyIdentifier
                    c.ski = _children(value)[0][1]
                elif oid == "2.5.29.35":                     # authorityKeyIdentifier [0] keyIdentifier
                    for t, v in _children(_children(value)[0][1]):
                        if t == 0x80:
                            c.aki = v
                elif oid == "2.5.29.19":                     # basicConstraints cA
                    seq = _children(_children(value)[0][1])
                    c.is_ca = bool(seq and seq[0][0] == 0x01 and seq[0][1] != b"\x00")
                elif oid == "1.3.6.1.5.5.7.1.1":             # authorityInfoAccess caIssuers URI
                    for _, ad in _children(_children(value)[0][1]):
                        m, loc = _children(ad)[:2]
                        if _oid(m[1]) == "1.3.6.1.5.5.7.48.2" and loc[0] == 0x86:
                            c.aia.append(loc[1].decode("ascii", "replace"))
            except (DERError, IndexError):
                continue
    return c


def certs_from_bytes(data: bytes, source="aia") -> list[Cert]:
    """A DER certificate, a PKCS#7 certs-only bundle (.p7c) or PEM text."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        out = []
        for block in data.split(b"-----BEGIN CERTIFICATE-----")[1:]:
            body = block.split(b"-----END CERTIFICATE-----")[0]
            try:
                out.append(parse(base64.b64decode(b"".join(body.split())), source))
            except (DERError, IndexError, ValueError):
                pass
        return out
    try:
        return [parse(data, source)]
    except (DERError, IndexError, ValueError):
        pass
    try:                                                     # ContentInfo { signedData, [0] SignedData }
        ci = _children(_children(data)[0][1])
        if _oid(ci[0][1]) != "1.2.840.113549.1.7.2":
            return []
        sd = _children(_children(ci[1][1])[0][1])
        for tag, val in sd:
            if tag == 0xA0:
                return [parse(raw, source) for t, _, raw in _raw_children(val) if t == 0x30]
    except (DERError, IndexError, ValueError):
        pass
    return []


# ---------------------------------------------------------------- the Chrome Root Store

@dataclass
class Store:
    anchors: list
    by_subject: dict
    by_spki: dict
    constraints: dict
    version: int | None
    kind: str = "chrome"
    fetched: str | None = None


def load_store(path: str | None = None, extra_pem: bytes | None = None) -> Store:
    """The Chrome Root Store (bundled; P256CHECK_ROOT_STORE overrides)."""
    path = path or os.environ.get("P256CHECK_ROOT_STORE") or STORE_FILE
    return _load_store(path, extra_pem, "chrome")


def load_ms_store(path: str | None = None, extra_pem: bytes | None = None) -> Store:
    """Microsoft's TLS server roots (bundled; P256CHECK_MS_ROOT_STORE overrides)."""
    path = path or os.environ.get("P256CHECK_MS_ROOT_STORE") or MS_STORE_FILE
    return _load_store(path, extra_pem, "microsoft")


@lru_cache(maxsize=8)
def _load_store(path, extra_pem, kind):
    with open(path) as fh:
        data = json.load(fh)
    src = f"{kind}-root-store"
    anchors, cons = [], {}
    for a in data["anchors"]:
        c = parse(base64.b64decode(a["der"]), src)
        anchors.append(c)
        cons[c.sha256] = a.get("constraints") or ([{"ms_status": a["ms_status"]}]
                                                  if a.get("ms_status") == "NotBefore" else [])
    if extra_pem:
        for c in certs_from_bytes(extra_pem, src):
            anchors.append(c)
            cons[c.sha256] = []
    by_subject, by_spki = {}, {}
    for c in anchors:
        by_subject.setdefault(c.subject, []).append(c)
        by_spki.setdefault(c.spki_sha256, c)
    return Store(anchors, by_subject, by_spki, cons, data.get("version_major"), kind, data.get("fetched"))


def sct_cutoff(store: Store, anchor: Cert):
    """Chrome's 'no new certificates after' date for a root, if it has one."""
    dates = [c["sct_not_after_sec"] for c in store.constraints.get(anchor.sha256, []) if "sct_not_after_sec" in c]
    return datetime.fromtimestamp(min(dates), timezone.utc) if dates else None


# ---------------------------------------------------------------- network (with a public-address guard)

def resolve(host: str, port: int, public_only: bool) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise CheckError(f"cannot resolve {host}: {e.strerror or e}")
    addrs = [i[4][0] for i in infos]
    if public_only:
        bad = [a for a in addrs if not ipaddress.ip_address(a.split("%")[0]).is_global]
        if bad:
            raise CheckError(f"{host} resolves to a non-public address ({bad[0]}); refused")
    v4 = [a for a in addrs if ":" not in a]
    return (v4 or addrs)[0]


def http_get(url: str, public_only: bool, timeout=5.0) -> bytes:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise CheckError(f"unsupported AIA URL {url}")
    port = u.port or (443 if u.scheme == "https" else 80)
    if public_only and port not in (80, 443):
        raise CheckError(f"AIA URL on port {port} refused")
    ip = resolve(u.hostname, port, public_only)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        conn.sock = ctx.wrap_socket(socket.create_connection((ip, port), timeout=timeout),
                                    server_hostname=u.hostname)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": u.hostname, "User-Agent": "p256check-chain-check"})
        r = conn.getresponse()
        if r.status != 200:
            raise CheckError(f"AIA {url}: HTTP {r.status}")
        return r.read(MAX_FETCH)
    except (OSError, http.client.HTTPException) as e:
        raise CheckError(f"AIA {url}: {e}")
    finally:
        conn.close()


def fetch_chain(host: str, port: int, ip: str, timeout=6.0) -> tuple[list[bytes], str | None, bool]:
    """(certificates as sent, TLS version, whether the whole sent chain could be read).
    Python before 3.13 exposes only the leaf; the rest then comes from AIA."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                chain, whole = [], hasattr(tls, "get_unverified_chain")
                if whole:
                    chain = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER)
                             for c in (tls.get_unverified_chain() or [])]
                if not chain:
                    chain, whole = [tls.getpeercert(binary_form=True)], False
                return chain, tls.version(), whole
    except (OSError, ssl.SSLError) as e:
        raise CheckError(f"TLS connection to {host}:{port} failed: {e}")


def probe_pq(host: str, port: int, ip: str, timeout=6.0) -> dict:
    from .catalog import TLS_GROUPS
    from .tls import probe_groups
    r = probe_groups(host, port, PQ_GROUPS, timeout, connect=ip)
    if r.get("result") in ("hrr", "serverhello") and r.get("group") in PQ_GROUPS:
        return {"pq": True, "group": TLS_GROUPS.get(r["group"], hex(r["group"]))}
    return {"pq": False, "group": None, "probe": r.get("result")}


# ---------------------------------------------------------------- path building

def _links(child: Cert, cand: Cert) -> bool:
    return cand.subject == child.issuer and not (child.aki and cand.ski and child.aki != cand.ski)


def build_paths(leaf: Cert, served: list[Cert], store: Store, aia_fetch=None, max_depth=7, max_paths=8):
    """Every path from the leaf to a trust anchor of `store` (a list of Certs ending in the anchor)."""
    fetched: dict[str, list[Cert]] = {}
    notes = []

    def candidates(cur: Cert):
        out = [a for a in store.by_subject.get(cur.issuer, []) if _links(cur, a)]
        out += [c for c in served if c is not cur and _links(cur, c)]
        if not any(c.source not in ANCHOR_SOURCES for c in out) and aia_fetch and cur.aia:
            for url in cur.aia[:2]:
                if url not in fetched:
                    try:
                        fetched[url] = certs_from_bytes(aia_fetch(url), "aia")
                    except CheckError as e:
                        fetched[url] = []
                        notes.append(str(e))
                out += [c for c in fetched[url] if _links(cur, c)]
        return out

    paths = []

    def walk(path):
        if len(paths) >= max_paths:
            return
        cur = path[-1]
        if len(path) > 1 and cur.source not in ANCHOR_SOURCES and cur.spki_sha256 in store.by_spki:
            paths.append(path[:-1] + [store.by_spki[cur.spki_sha256]])   # same key as an anchor: path ends
            return
        if len(path) > max_depth:
            return
        seen = {c.sha256 for c in path}
        for c in candidates(cur):
            if c.sha256 in seen:
                continue
            if c.source in ANCHOR_SOURCES:
                paths.append(path + [c])
            elif not c.self_issued:
                walk(path + [c])

    walk([leaf])
    paths.sort(key=len)
    return paths, notes


# ---------------------------------------------------------------- the verdict

def _day(d):
    return d.strftime("%Y-%m-%d") if d else None


def _cert_row(c: Cert, role: str, store: Store):
    row = {"role": role, "name": c.name, "key": c.key, "p256": c.p256, "source": c.source,
           "not_after": _day(c.not_after), "sha256": c.sha256}
    if role == "root":
        cut = sct_cutoff(store, c)
        if cut:
            row["chrome_new_cert_cutoff"] = _day(cut)
    return row


def _roles(p):
    return ["leaf"] + ["intermediate"] * (len(p) - 2) + ["root"]


def _verdict(paths, leaf: Cert, store: Store, root_only: bool, cutoff: datetime) -> dict:
    """One browser's or platform's verdict over the paths to its roots. `root_only`: only the root's key
    counts (Windows); otherwise every CA key on the path (Chrome, Edge)."""
    def bad(p):
        return [c for c in ([p[-1]] if root_only else p[1:]) if c.p256]
    if not paths:
        return {"status": "no-root", "p256_ca": []}
    clean = [p for p in paths if not bad(p)]
    hit = [p for p in paths if bad(p)]
    chosen = hit[0] if hit else paths[0]
    v = {"path": [_cert_row(c, r, store) for c, r in zip(chosen, _roles(chosen))],
         "p256_ca": [c.name for c in bad(chosen)], "root": chosen[-1].name, "paths_found": len(paths)}
    if not v["p256_ca"]:
        v["status"] = "ok"
    elif clean:
        v["status"] = "alt-path"
        v["alt_path"] = [_cert_row(c, r, store) for c, r in zip(clean[0], _roles(clean[0]))]
    elif leaf.not_after and leaf.not_after < cutoff:
        v["status"] = "renewal-at-risk"
    else:
        v["status"] = "blocked"
    return v


def _ms_headline(which: str, v: dict, leaf: Cert) -> str:
    date = "23 February 2027" if which == "windows" else "15 March 2027"
    what = "P-256 root" if which == "windows" else "P-256 CA key in the chain"
    name = "Windows" if which == "windows" else "Edge"
    return {"ok": f"{name}: not affected",
            "no-root": f"{name}: no path to a Microsoft root (rule does not apply)",
            "alt-path": f"{name}: {what} on the served chain, but another path to a Microsoft root avoids it",
            "renewal-at-risk": f"{name}: {what} ({', '.join(v['p256_ca'])}); this certificate expires "
                               f"{_day(leaf.not_after)}, before {date}: its replacement must avoid it",
            "blocked": f"{name}: blocked from {date}: {what} ({', '.join(v['p256_ca'])}) and the certificate is "
                       f"valid until {_day(leaf.not_after)}"}[v["status"]]


def judge(host: str, port: int, chain: list[bytes], store: Store, aia_fetch=None, now=None,
          chain_read=True, ms_store: Store | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    served = []
    for der in chain:
        try:
            served.append(parse(der, "served"))
        except (DERError, IndexError, ValueError):
            pass
    if not served:
        raise CheckError("the server sent no readable certificate")
    leaf = served[0]
    if aia_fetch:                               # one fetch per URL, shared by the Chrome and Microsoft paths
        cache, raw_fetch = {}, aia_fetch

        def aia_fetch(url):
            if url not in cache:
                try:
                    cache[url] = raw_fetch(url)
                except CheckError as e:
                    cache[url] = e
            if isinstance(cache[url], CheckError):
                raise cache[url]
            return cache[url]
    paths, notes = build_paths(leaf, served[1:], store, aia_fetch)
    out = {"host": host, "port": port, "store_version": store.version, "rule": ANNOUNCEMENT,
           "cutoff": _day(CUTOFF), "leaf": _cert_row(leaf, "leaf", store) | {"issuer": leaf.issuer_name},
           "site_key_p256": leaf.p256, "served": len(served), "notes": notes}
    if ms_store is not None:
        ms_paths, ms_notes = build_paths(leaf, served[1:], ms_store, aia_fetch)
        out["notes"] += [n for n in ms_notes if n not in out["notes"]]
        ms = {"rule": MS_ANNOUNCEMENT, "store_fetched": ms_store.fetched}
        for which, root_only, cut in (("edge", False, CUTOFF), ("windows", True, WINDOWS_CUTOFF)):
            v = _verdict(ms_paths, leaf, ms_store, root_only, cut)
            v["cutoff"] = _day(cut)
            v["headline"] = _ms_headline(which, v, leaf)
            ms[which] = v
        root = ms_paths[0][-1] if ms_paths else None
        if root is not None and ms_store.constraints.get(root.sha256):
            ms["notes"] = [f"Microsoft marks {root.name} 'NotBefore': it does not trust certificates from this "
                           "root issued after a set date"]
        out["microsoft"] = ms
    if leaf.not_after and leaf.not_after < now:
        out["notes"].append(f"the certificate expired on {_day(leaf.not_after)}")
    if any(c.source == "aia" for p in paths for c in p):
        out["notes"].append("the server does not send its full chain; the missing CA came from the AIA URL"
                            if chain_read else "this Python (before 3.13) reads only the site certificate; "
                            "the CA certificates came from the AIA URL")
    if not paths:
        out.update(status="no-chrome-root", path=[_cert_row(c, "served", store) for c in served],
                   p256_ca=[], headline="No path to a Chrome root: the March 15 rule does not apply "
                   "(private or untrusted certificate, or a CA Chrome does not trust)")
        return out
    v = _verdict(paths, leaf, store, False, CUTOFF)
    chosen_root = v["path"][-1]
    out["path"], out["p256_ca"], out["paths_found"] = v["path"], v["p256_ca"], v["paths_found"]
    root_cert = next(p[-1] for p in paths if p[-1].sha256 == chosen_root["sha256"])
    cut = sct_cutoff(store, root_cert)
    if cut:
        if leaf.not_before and leaf.not_before > cut:
            out["notes"].append(f"issued after {_day(cut)}, the last date Chrome (153+) accepts new certificates "
                                f"from {root_cert.name}: Chrome may already reject it unless another path exists")
        elif cut < now:
            out["notes"].append(f"Chrome (153+) accepts no certificates from {root_cert.name} logged after "
                                f"{_day(cut)}: the next certificate must chain to another root")
        else:
            out["notes"].append(f"Chrome (153+) accepts no certificates from {root_cert.name} logged after "
                                f"{_day(cut)}")
    out["status"] = v["status"]
    if v["status"] == "ok":
        out["headline"] = "Not affected: no CA key in the chain is P-256"
    elif v["status"] == "alt-path":
        out["alt_path"] = v["alt_path"]
        out["headline"] = ("The served chain has a P-256 CA key, but another path to a Chrome root avoids it; "
                           "whether Chrome takes it depends on its path builder")
    elif v["status"] == "renewal-at-risk":
        out["headline"] = (f"P-256 CA key in the chain. This certificate expires {_day(leaf.not_after)}, before "
                           "15 March 2027: its replacement must come from a CA without a P-256 key")
    else:
        out["headline"] = (f"Blocked in Chrome from 15 March 2027: P-256 CA key in the chain, and this "
                           f"certificate is valid until {_day(leaf.not_after)}")
    return out


def check(target: str, timeout=6.0, public_only=False, pq=True, store: Store | None = None,
          ms_store: Store | None | bool = True) -> dict:
    """Check one host[:port] for Chrome, Edge and Windows. Raises CheckError on bad input or connection
    failure. ms_store=False skips the Microsoft verdicts."""
    host, port = split_target(target)
    store = store or load_store()
    if ms_store is True:
        ms_store = load_ms_store() if os.path.exists(os.environ.get("P256CHECK_MS_ROOT_STORE") or MS_STORE_FILE) \
            else None
    ip = resolve(host, port, public_only)
    chain, version, whole = fetch_chain(host, port, ip, timeout)
    out = judge(host, port, chain, store, lambda u: http_get(u, public_only), None, whole, ms_store or None)
    out["tls_version"] = version
    out["checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if pq:
        out["key_exchange"] = probe_pq(host, port, ip, timeout)
    return out


def split_target(target: str) -> tuple[str, int]:
    t = target.strip()
    if "://" in t:
        u = urllib.parse.urlsplit(t)
        t = u.netloc
    t = t.split("/")[0].rstrip(".")
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest.lstrip(":") or "443"
    else:
        host, _, port = t.partition(":")
        port = port or "443"
    host = host.strip().lower()
    if not host or not port.isdigit() or not 0 < int(port) < 65536 or len(host) > 253:
        raise CheckError(f"not a host name: {target!r}")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise CheckError(f"not a host name: {target!r}")
    return host, int(port)


# ---------------------------------------------------------------- compact form (scoreboard, web API, MCP)

def row(r: dict) -> dict:
    """The fields the scoreboard page and the web API use."""
    kx = r.get("key_exchange") or {}
    return {"host": r["host"], "status": r["status"], "headline": r["headline"],
            "p256_ca": r.get("p256_ca", []),
            "path": [{"name": x["name"], "key": x["key"], "role": x["role"], "p256": x["p256"],
                      "source": x["source"], **({"chrome_new_cert_cutoff": x["chrome_new_cert_cutoff"]}
                                                if x.get("chrome_new_cert_cutoff") else {})}
                     for x in r.get("path", [])],
            "issuer": r["leaf"]["issuer"], "leaf_expires": r["leaf"]["not_after"],
            "site_key": r["leaf"]["key"], "site_key_p256": r["site_key_p256"],
            "pq": kx.get("pq"), "pq_group": kx.get("group"), "notes": r.get("notes", []),
            **{k: {"status": v["status"], "headline": v["headline"], "p256_ca": v.get("p256_ca", []),
                   "root": v.get("root")}
               for k, v in (r.get("microsoft") or {}).items() if k in ("edge", "windows")},
            "checked_at": r["checked_at"]}


# ---------------------------------------------------------------- text output

LABEL = {"blocked": "BLOCKED FROM 15 MARCH 2027", "renewal-at-risk": "RENEWAL AT RISK",
         "alt-path": "DEPENDS ON PATH", "ok": "NOT AFFECTED", "no-chrome-root": "NOT A CHROME CHAIN"}


def render(r: dict, color=False) -> str:
    def c(code, s):
        return f"\033[{code}m{s}\033[0m" if color else s
    if r.get("error"):
        return f"{r.get('target', '?')}  {c('31', 'error')}: {r['error']}"
    tone = {"blocked": "1;31", "renewal-at-risk": "1;33", "alt-path": "1;33", "ok": "1;32"}.get(r["status"], "1")
    lines = [f"{r['host']}:{r['port']}  {c(tone, LABEL[r['status']])}", f"  {r['headline']}"]
    for i, row in enumerate(r.get("path", [])):
        arrow = "  chain " if i == 0 else "        <- "
        flag = "  " + c("31", "<- P-256 CA key") if row["p256"] and row["role"] != "leaf" else ""
        extra = f", expires {row['not_after']}" if row["role"] == "leaf" else ""
        src = {"aia": ", fetched from AIA", "chrome-root-store": ", Chrome root",
               "microsoft-root-store": ", Microsoft root"}.get(row["source"], "")
        cut = (f"; Chrome stops trusting its new certificates after {row['chrome_new_cert_cutoff']}"
               if row.get("chrome_new_cert_cutoff") else "")
        lines.append(f"{arrow}{row['name']} [{row['key']}{extra}{src}]{flag}{cut}")
    if r.get("alt_path"):
        lines.append("  other path: " + " <- ".join(f"{x['name']} [{x['key']}]" for x in r["alt_path"]))
    ms = r.get("microsoft") or {}
    for which in ("edge", "windows"):
        v = ms.get(which)
        if v:
            t = {"blocked": "31", "renewal-at-risk": "33", "alt-path": "33", "ok": "32"}.get(v["status"], "0")
            lines.append("  " + c(t, v["headline"]))
    for n in ms.get("notes", []):
        lines.append(f"  note: {n}")
    if r.get("site_key_p256"):
        lines.append("  site key: ECDSA P-256 (not covered by the 15 March rule; a 256-bit curve the "
                     "2 Dec 2026 NSA advisory flags)")
    kx = r.get("key_exchange")
    if kx is not None:
        lines.append("  key exchange: " + (c("32", f"{kx['group']} (post-quantum hybrid)") if kx["pq"]
                                           else c("33", "no ML-KEM group accepted (recorded traffic can be "
                                                        "decrypted later)")))
    for n in r.get("notes", []):
        lines.append(f"  note: {n}")
    return "\n".join(lines)
