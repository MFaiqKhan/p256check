"""Agreement of p256check's live server checks with standard tools.

For every endpoint in tests/real/endpoints.json, p256check's probe and a reference tool look at
the same server, and their answers are reduced to comparable facts:

  tls     each key exchange group accepted or not   vs  openssl s_client -tls1_3 -groups G
          key type + size of each served certificate  vs  openssl s_client -showcerts | openssl x509 -text
  ssh     offered key exchange methods                vs  ssh -vv ("peer server KEXINIT proposal")
          offered host key algorithms                 vs  ssh -vv
          host keys (type + size)                     vs  ssh-keyscan | ssh-keygen -l
  jwks    JWKS URL found                              vs  curl + jq on the discovery document
          each key (kid, type, size/curve)            vs  curl + jq on the JWKS, RSA size from n
  dnssec  zone signed or not                          vs  dig DNSKEY
          each key (KSK/ZSK, algorithm, size/curve)   vs  dig DNSKEY, RSA size from the key bytes

A list-type answer gives one fact per item seen by either side (agree = both sides have it).

  python tests/eval_probes.py run      # network: writes tests/real/probes_raw.json
  python tests/eval_probes.py score    # offline: writes tests/real/probe_score.json
The ssh reference never authenticates: no keys, no agent, no password, user "probe".
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from p256check import anchors, tls  # noqa: E402

REAL = os.path.join(HERE, "real")
GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024",
          "x25519", "secp256r1", "secp384r1", "x448"]          # p256check also tries draft Kyber: no reference
CURVES = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521", "P-256": "P-256", "P-384": "P-384",
          "P-521": "P-521"}
DNS_CURVE = {13: "P-256", 14: "P-384", 15: "Ed25519", 16: "Ed448"}
DNS_RSA = {1, 5, 7, 8, 10}
UA = ["-A", "p256check-eval"]


def sh(cmd, timeout=20, inp=None):
    try:
        r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def norm_key(kind, param):
    """One spelling for a key on both sides: RSA-2048, EC-P-256, Ed25519, Ed448, ..."""
    p = str(param or "").strip()
    if kind == "RSA":
        return f"RSA-{re.sub(r'[^0-9]', '', p)}"
    if kind == "EC":
        return f"EC-{CURVES.get(p, p)}"
    return p or kind


# ---------- TLS ----------

def ours_tls(host):
    fs, rep = tls.probe(host)
    certs = sorted(norm_key("RSA" if f.family == "RSA" else "EC" if f.family in ("ECDSA", "ECC") else "X",
                            f.param if f.family != "EdDSA" else (f.param or "Ed25519"))
                   for f in fs if f.extra.get("kind") == "certificate")
    return {"groups": {g: g in rep.get("supported", []) for g in GROUPS}, "certs": certs,
            "error": rep.get("error") or rep.get("cert_error")}


def ref_tls(host):
    groups = {}
    for g in GROUPS:
        rc, out = sh(["timeout", "15", "openssl", "s_client", "-connect", f"{host}:443", "-servername", host,
                      "-tls1_3", "-groups", g, "-brief"], 20, "")
        groups[g] = "CONNECTION ESTABLISHED" in out
    rc, out = sh(["timeout", "15", "openssl", "s_client", "-connect", f"{host}:443", "-servername", host,
                  "-showcerts"], 20, "")
    certs = []
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S):
        _, text = sh(["openssl", "x509", "-noout", "-text"], 10, pem)
        alg = re.search(r"Public Key Algorithm: (\S+)", text)
        alg = alg.group(1) if alg else "?"
        if alg == "rsaEncryption":
            certs.append(norm_key("RSA", re.search(r"Public-Key: \((\d+) bit", text).group(1)))
        elif alg == "id-ecPublicKey":
            c = re.search(r"NIST CURVE: (\S+)", text) or re.search(r"ASN1 OID: (\S+)", text)
            certs.append(norm_key("EC", c.group(1) if c else "?"))
        elif alg.upper() in ("ED25519", "ED448"):
            certs.append("Ed25519" if alg.upper() == "ED25519" else "Ed448")
        else:
            certs.append(alg)
    return {"groups": groups, "certs": sorted(certs), "error": None if certs else out[-300:]}


# ---------- SSH ----------

def ours_ssh(host):
    fs, rep = anchors.probe_ssh(host)
    keys = []
    for k in rep.get("host_keys", []):
        fam, _, p = k.partition(" ")
        keys.append(norm_key("RSA", p) if fam == "RSA" else norm_key("EC", p) if fam == "ECDSA" else p)
    return {"kex": rep.get("kex", []), "hostkey_algs": rep.get("hostkey", []), "host_keys": sorted(set(keys)),
            "error": rep.get("error")}


def ref_ssh(host):
    rc, out = sh(["timeout", "20", "ssh", "-F", "/dev/null", "-vv", "-o", "BatchMode=yes",
                  "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no",
                  "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no",
                  "-o", "HostbasedAuthentication=no", "-o", "IdentityAgent=none", "-o", "IdentityFile=/dev/null",
                  "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                  f"probe@{host}", "true"], 25)
    part = out.split("peer server KEXINIT proposal", 1)
    kex = algs = []
    if len(part) == 2:
        m = re.search(r"KEX algorithms: (\S+)", part[1])
        h = re.search(r"host key algorithms: (\S+)", part[1])
        kex = m.group(1).split(",") if m else []
        algs = h.group(1).split(",") if h else []
    _, scan = sh(["timeout", "15", "ssh-keyscan", "-T", "10", host], 20)
    keys = []
    if scan.strip():
        _, fp = sh(["ssh-keygen", "-lf", "-"], 10, "\n".join(x for x in scan.splitlines() if not x.startswith("#")))
        for line in fp.splitlines():
            m = re.match(r"(\d+) \S+ .*\((\S+)\)$", line.strip())
            if not m:
                continue
            bits, t = m.groups()
            if t == "RSA":
                keys.append(norm_key("RSA", bits))
            elif t == "ECDSA":
                keys.append(norm_key("EC", {"256": "P-256", "384": "P-384", "521": "P-521"}.get(bits, bits)))
            elif t == "ED25519":
                keys.append("Ed25519")
            else:
                keys.append(t)
    return {"kex": kex, "hostkey_algs": algs, "host_keys": sorted(set(keys)),
            "error": None if kex else out[-300:]}


# ---------- JWKS ----------

def _jwk_items_ours(fs):
    out = []
    for f in fs:
        m = re.search(r"JWK kid=(\S*)", f.evidence or "")
        if not m:
            continue
        fam = f.family
        t = "RSA" if fam == "RSA" else "EC" if fam in ("ECDSA", "ECDH", "ECC") else "OKP" if fam in (
            "EdDSA", "X25519", "X448") else "AKP" if fam.startswith("ML-") else fam
        p = norm_key("RSA", f.param) if t == "RSA" else norm_key("EC", f.param) if t == "EC" else f.param
        out.append(f"{m.group(1)}|{p}")
    return sorted(set(out))


def ours_jwks(target):
    fs, rep = anchors.probe_jwks(target)
    return {"jwks_uri": rep.get("jwks_uri"), "keys": _jwk_items_ours(fs), "error": rep.get("error")}


def _curl_json(url):
    rc, out = sh(["curl", "-sS", "-L", "--max-time", "15", *UA, url], 20)
    return out if rc == 0 else None


def _jq(doc, prog):
    rc, out = sh(["jq", "-r", prog], 10, doc)
    return out if rc == 0 else ""


def ref_jwks(target):
    t = target if re.match(r"https?://", target) else f"https://{target}"
    jwks_uri = None
    doc = _curl_json(t.rstrip("/") + "/.well-known/openid-configuration")
    if doc:
        jwks_uri = _jq(doc, ".jwks_uri // empty").strip() or None
    if not jwks_uri:
        fb = re.match(r"https?://[^/]+", t).group(0) + "/.well-known/jwks.json"
        d2 = _curl_json(fb)
        if d2 and _jq(d2, ".keys | length").strip() not in ("", "0", "null"):
            jwks_uri = fb
    if not jwks_uri:
        return {"jwks_uri": None, "keys": [], "error": "no jwks"}
    jw = _curl_json(jwks_uri) or ""
    items = []
    for line in _jq(jw, '.keys[] | [(.kid // ""), .kty, (.crv // ""), (.n // "")] | @tsv').splitlines():
        kid, kty, crv, n = (line.split("\t") + ["", "", "", ""])[:4]
        if kty == "RSA":
            raw = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
            items.append(f"{kid}|RSA-{int.from_bytes(raw, 'big').bit_length()}")
        elif kty == "EC":
            items.append(f"{kid}|{norm_key('EC', crv)}")
        else:
            items.append(f"{kid}|{crv or kty}")
    return {"jwks_uri": jwks_uri, "keys": sorted(set(items)), "error": None}


# ---------- DNSSEC ----------

def ours_dnssec(zone):
    fs, rep = anchors.probe_dnssec(zone)
    items = []
    for f in fs:
        m = re.search(r"DNSSEC (KSK|ZSK) algorithm (\d+)", f.evidence or "")
        if not m or f.family == "SHA1":
            continue
        alg = int(m.group(2))
        p = norm_key("RSA", f.param) if alg in DNS_RSA else DNS_CURVE.get(alg, f.param)
        items.append(f"{m.group(1)}|{alg}|{p}")
    return {"signed": rep.get("signed"), "keys": sorted(set(items)), "error": rep.get("error")}


def _rsa_bits(key_b64):
    b = base64.b64decode(key_b64)
    if b[0]:
        elen, off = b[0], 1
    else:
        elen, off = int.from_bytes(b[1:3], "big"), 3
    return int.from_bytes(b[off + elen:], "big").bit_length()


def ref_dnssec(zone):
    rc, out = sh(["dig", "+short", "+time=4", "+tries=2", "DNSKEY", zone], 25)
    items = []
    for line in out.splitlines():
        p = line.split()
        if len(p) < 4 or not p[0].isdigit():
            continue
        flags, alg, key = int(p[0]), int(p[2]), "".join(p[3:])
        role = "KSK" if flags & 1 else "ZSK"
        param = f"RSA-{_rsa_bits(key)}" if alg in DNS_RSA else DNS_CURVE.get(alg, str(alg))
        items.append(f"{role}|{alg}|{param}")
    return {"signed": bool(items), "keys": sorted(set(items)), "error": None if rc == 0 else out[-300:]}


KINDS = {"tls": (ours_tls, ref_tls), "ssh": (ours_ssh, ref_ssh), "jwks": (ours_jwks, ref_jwks),
         "dnssec": (ours_dnssec, ref_dnssec)}


def run(_a):
    cfg = json.load(open(os.path.join(REAL, "endpoints.json")))
    rows = []
    for kind, (ours, ref) in KINDS.items():
        for t in cfg[kind]:
            print(f"{kind:6} {t}", flush=True)
            row = {"kind": kind, "target": t}
            for side, fn in (("ours", ours), ("ref", ref)):
                try:
                    row[side] = fn(t)
                except Exception as e:  # keep going; a crash is a result too
                    row[side] = {"error": f"{type(e).__name__}: {e}"}
            rows.append(row)
    out = {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"), "rows": rows}
    with open(os.path.join(REAL, "probes_raw.json"), "w") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")


def facts(kind, side):
    """(fact name, value) pairs; list-type answers become one fact per item."""
    if kind == "tls":
        yield from ((f"group {g}", v) for g, v in side.get("groups", {}).items())
        yield from (("cert " + c, True) for c in side.get("certs", []))
        yield ("cert count", len(side.get("certs", [])))
    elif kind == "ssh":
        yield from (("kex " + k, True) for k in side.get("kex", []))
        yield from (("hostkey-alg " + k, True) for k in side.get("hostkey_algs", []))
        yield from (("host key " + k, True) for k in side.get("host_keys", []))
    elif kind == "jwks":
        yield ("jwks_uri", side.get("jwks_uri"))
        yield from (("key " + k, True) for k in side.get("keys", []))
    elif kind == "dnssec":
        yield ("signed", side.get("signed"))
        yield from (("key " + k, True) for k in side.get("keys", []))


def score(_a):
    raw = json.load(open(os.path.join(REAL, "probes_raw.json")))
    res = {"when": raw["when"], "by_kind": {}, "disagreements": [], "not_compared": []}
    for row in raw["rows"]:
        kind, o, r = row["kind"], row.get("ours", {}), row.get("ref", {})
        k = res["by_kind"].setdefault(kind, {"endpoints": 0, "endpoints_agree": 0, "facts": 0, "facts_agree": 0})
        cert_cmp = kind == "tls" and not r.get("certs")
        if (kind in ("ssh",) and not r.get("kex")) or (kind == "tls" and not any(r.get("groups", {}).values())):
            res["not_compared"].append({"kind": kind, "target": row["target"], "ours_error": o.get("error"),
                                        "ref_error": (r.get("error") or "")[-160:]})
            continue
        fo, fr = dict(facts(kind, o)), dict(facts(kind, r))
        if cert_cmp:
            fo = {x: v for x, v in fo.items() if not x.startswith("cert")}
            fr = {x: v for x, v in fr.items() if not x.startswith("cert")}
        bad = []
        for name in sorted(set(fo) | set(fr)):
            a, b = fo.get(name, False if name.startswith(("cert ", "kex ", "hostkey", "host key", "key ")) else None), \
                fr.get(name, False if name.startswith(("cert ", "kex ", "hostkey", "host key", "key ")) else None)
            k["facts"] += 1
            if a == b:
                k["facts_agree"] += 1
            else:
                bad.append({"fact": name, "p256check": a, "reference": b})
        k["endpoints"] += 1
        k["endpoints_agree"] += not bad
        if bad:
            res["disagreements"].append({"kind": kind, "target": row["target"], "facts": bad})
    tf = sum(k["facts"] for k in res["by_kind"].values())
    ta = sum(k["facts_agree"] for k in res["by_kind"].values())
    te = sum(k["endpoints"] for k in res["by_kind"].values())
    tea = sum(k["endpoints_agree"] for k in res["by_kind"].values())
    res["total"] = {"facts": tf, "facts_agree": ta, "endpoints": te, "endpoints_agree": tea}
    print(f"run at {raw['when']}")
    for kind, k in res["by_kind"].items():
        print(f"  {kind:6} endpoints fully agreeing {k['endpoints_agree']}/{k['endpoints']}, "
              f"facts {k['facts_agree']}/{k['facts']}")
    print(f"  total  endpoints {tea}/{te}, facts {ta}/{tf} = {ta / tf:.3f}" if tf else "  nothing compared")
    for d in res["disagreements"]:
        print(f"\n  {d['kind']} {d['target']}:")
        for f in d["facts"]:
            print(f"    {f['fact']}: p256check={f['p256check']} reference={f['reference']}")
    for n in res["not_compared"]:
        print(f"\n  not compared: {n['kind']} {n['target']}: ours={n['ours_error']} ref={n['ref_error']!r}")
    with open(os.path.join(REAL, "probe_score.json"), "w") as fh:
        json.dump(res, fh, indent=1)
        fh.write("\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["run", "score"])
    a = ap.parse_args()
    {"run": run, "score": score}[a.step](a)


if __name__ == "__main__":
    main()
