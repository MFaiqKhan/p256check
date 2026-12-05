"""Agreement of `p256check check` with an independent reference on real sites.

  python tests/eval_chrome_p256.py [--domains scoreboard/domains.txt] [--workers 4] [--out tests/real]

Reference, built only from the openssl command line:
  openssl s_client -showcerts     the certificates the server sends
  openssl verify -show_chain      OpenSSL's own path building and signature checks against the Chrome Root
                                  Store (the same bundled roots, written out as a PEM file); a missing issuer
                                  is fetched from the AIA URL with curl, as browsers do
  openssl x509 -text              the key type of every certificate on the verified path

Per host the two sides are compared on:
  * verdict: P-256 CA on the path / no P-256 CA / no path to a Chrome root
  * the CA certificates on the path (subject names) and their keys
  * the site certificate (same leaf served to both? its key and expiry)
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from p256check import p256  # noqa: E402

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def sh(args, data=None, timeout=30):
    try:
        r = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout} s"
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def key_of(pem: str) -> str:
    _, t, _ = sh(["openssl", "x509", "-noout", "-text"], pem.encode())
    m = re.search(r"Public Key Algorithm: (\S+)", t)
    alg = m.group(1) if m else "?"
    if alg == "id-ecPublicKey":
        c = re.search(r"NIST CURVE: (\S+)", t) or re.search(r"ASN1 OID: (\S+)", t)
        return "ECDSA " + {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(c.group(1), c.group(1))
    if alg == "rsaEncryption":
        b = re.search(r"Public-Key: \((\d+) bit", t)
        return f"RSA-{b.group(1)}"
    return alg


def field(pem: str, opt: str) -> str:
    return sh(["openssl", "x509", "-noout", opt, "-nameopt", "RFC2253"], pem.encode())[1].strip()


_subj_cache: dict = {}


def subject(pem: str) -> str:
    if pem not in _subj_cache:
        _subj_cache[pem] = field(pem, "-subject").split("=", 1)[1].strip()
    return _subj_cache[pem]


def keyid(pem: str, ext: str) -> str | None:
    t = sh(["openssl", "x509", "-noout", "-ext", ext], pem.encode())[1]
    m = re.search(r"([0-9A-F]{2}(?::[0-9A-F]{2}){7,})", t)
    return m.group(1) if m else None


def cn(subject_line: str) -> str:
    m = re.search(r"CN=((?:\\,|[^,])+)", subject_line)
    return m.group(1).replace("\\,", ",") if m else subject_line


def reference(host: str, roots_file: str, work: str) -> dict:
    rc, out, err = sh(["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"],
                      b"", timeout=25)
    certs = PEM_RE.findall(out)
    if not certs:
        return {"error": "no certificates from s_client: " + (err.strip().splitlines() or ["?"])[-1]}
    leaf, rest = certs[0], certs[1:]
    fetched = []
    for attempt in range(4):
        open(os.path.join(work, "leaf.pem"), "w").write(leaf)
        open(os.path.join(work, "untrusted.pem"), "w").write("".join(c + "\n" for c in rest + fetched) or "")
        args = ["openssl", "verify", "-show_chain", "-nameopt", "RFC2253", "-purpose", "sslserver",
                "-CAfile", roots_file]
        if rest or fetched:
            args += ["-untrusted", os.path.join(work, "untrusted.pem")]
        rc, vout, verr = sh(args + [os.path.join(work, "leaf.pem")])
        if rc == 0:
            break
        # issuer missing: follow the AIA caIssuers URL of the last certificate we have, as a browser would
        if "unable to get local issuer" not in (vout + verr) and "unable to get issuer" not in (vout + verr):
            return {"verdict": "no-path", "detail": (vout + verr).strip().splitlines()[-1:], "served": len(certs),
                    "leaf_sha256": sha(leaf)}
        tail = (rest + fetched)[-1] if (rest + fetched) else leaf
        aia = sh(["openssl", "x509", "-noout", "-ext", "authorityInfoAccess"], tail.encode())[1]
        m = re.search(r"CA Issuers - URI:(\S+)", aia)
        if not m:
            return {"verdict": "no-path", "detail": ["no AIA"], "served": len(certs), "leaf_sha256": sha(leaf)}
        try:
            raw = subprocess.run(["curl", "-sS", "--max-time", "10", "-A", "chain-reference", m.group(1)],
                                 capture_output=True, timeout=15).stdout
        except subprocess.TimeoutExpired:
            raw = b""
        pem = None
        for form in (["-inform", "DER"], ["-inform", "PEM"]):
            r = subprocess.run(["openssl", "x509", *form], input=raw, capture_output=True)
            if r.returncode == 0:
                pem = r.stdout.decode()
                break
        if pem is None:
            r = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print_certs"], input=raw, capture_output=True)
            got = PEM_RE.findall(r.stdout.decode())
            pem = got[0] if got else None
        if pem is None:
            return {"verdict": "no-path", "detail": ["AIA unreadable"], "served": len(certs), "leaf_sha256": sha(leaf)}
        fetched.append(PEM_RE.findall(pem)[0])
    else:
        return {"verdict": "no-path", "detail": ["gave up"], "served": len(certs), "leaf_sha256": sha(leaf)}
    # -show_chain lists the verified path by subject; map each line back to a certificate by its full
    # subject and, where several share it (CN=GlobalSign ...), by key identifier against the child's AKI
    pool = [leaf] + rest + fetched + PEM_RE.findall(open(roots_file).read())
    subs = [x.strip() for x in re.findall(r"depth=\d+: (.*?)(?: \(untrusted\))?$", vout, re.M)]
    chain_pems = []
    for s in subs:
        cands = [c for c in pool if subject(c) == s]
        if len(cands) > 1 and chain_pems:
            aki = keyid(chain_pems[-1], "authorityKeyIdentifier")
            cands = [c for c in cands if keyid(c, "subjectKeyIdentifier") == aki] or cands
        if not cands:
            return {"error": f"could not map verified chain line {s!r}"}
        chain_pems.append(cands[0])
    path = [{"name": cn(field(c, "-subject")), "key": key_of(c)} for c in chain_pems]
    p256_ca = [x["name"] for x in path[1:] if x["key"] == "ECDSA P-256"]
    return {"verdict": "p256" if p256_ca else "clean", "path": path, "p256_ca": p256_ca,
            "leaf_key": key_of(leaf), "leaf_expires": field(leaf, "-enddate").split("=", 1)[1],
            "served": len(certs), "aia_fetched": len(fetched), "leaf_sha256": sha(leaf)}


def sha(pem):
    der = base64.b64decode("".join(pem.splitlines()[1:-1]))
    import hashlib
    return hashlib.sha256(der).hexdigest()


def ours(host):
    try:
        r = p256.check(host, 10, pq=False)
    except p256.CheckError as e:
        return {"error": str(e)}
    v = {"blocked": "p256", "renewal-at-risk": "p256", "alt-path": "p256", "ok": "clean",
         "no-chrome-root": "no-path"}[r["status"]]
    return {"verdict": v, "status": r["status"], "path": [{"name": x["name"], "key": x["key"]} for x in r.get("path", [])],
            "p256_ca": r.get("p256_ca", []), "leaf_key": r["leaf"]["key"], "leaf_expires": r["leaf"]["not_after"],
            "leaf_sha256": r["leaf"]["sha256"]}


def plain(name):
    return re.sub(r" \(.*\)$", "", name)


def compare(o, ref):
    if "error" in o or "error" in ref:
        return {"comparable": False}
    same_leaf = o["leaf_sha256"] == ref["leaf_sha256"]
    res = {"comparable": same_leaf, "same_leaf": same_leaf, "verdict": o["verdict"] == ref["verdict"]}
    if ref["verdict"] != "no-path" and o["verdict"] != "no-path":
        res["ca_names"] = [plain(x["name"]) for x in o["path"][1:]] == [x["name"] for x in ref["path"][1:]]
        res["ca_keys"] = [x["key"] for x in o["path"][1:]] == [x["key"] for x in ref["path"][1:]]
        res["leaf_key"] = o["leaf_key"] == ref["leaf_key"]
    return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--domains", default=os.path.join(os.path.dirname(HERE), "scoreboard", "domains.txt"))
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=os.path.join(HERE, "real"))
    a = ap.parse_args(argv)
    hosts = [l.strip() for l in open(a.domains) if l.strip() and not l.startswith("#")]
    store = p256.load_store()
    work_root = tempfile.mkdtemp(prefix="p256ref-")
    roots = os.path.join(work_root, "chrome_roots.pem")
    with open(roots, "w") as fh:
        for c in store.anchors:
            b = base64.b64encode(c.der).decode()
            fh.write("-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64))
                     + "\n-----END CERTIFICATE-----\n")

    def one(h):
        w = tempfile.mkdtemp(dir=work_root)
        for attempt in range(2):
            o = ours(h)
            ref = reference(h, roots, w)
            c = compare(o, ref)
            if c.get("comparable") or attempt:
                return {"host": h, "ours": o, "reference": ref, "compare": c}
            time.sleep(2)

    with ThreadPoolExecutor(a.workers) as ex:
        rows = list(ex.map(one, hosts))
    comp = [r for r in rows if r["compare"].get("comparable")]
    keys = ("verdict", "ca_names", "ca_keys", "leaf_key")
    score = {k: [sum(1 for r in comp if r["compare"].get(k)), sum(1 for r in comp if k in r["compare"])] for k in keys}
    summary = {"hosts": len(rows), "comparable": len(comp),
               "not_comparable": [{"host": r["host"], "why": r["ours"].get("error") or r["reference"].get("error")
                                   or "different site certificate served to the two sides"}
                                  for r in rows if not r["compare"].get("comparable")],
               "agree": score,
               "disagree": [{"host": r["host"], "ours": r["ours"], "reference": r["reference"]}
                            for r in comp if not all(r["compare"].get(k, True) for k in keys)],
               "verdicts": {v: sum(1 for r in comp if r["reference"]["verdict"] == v) for v in ("p256", "clean", "no-path")},
               "store_version": store.version, "openssl": sh(["openssl", "version"])[1].strip(),
               "date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "chrome_p256_eval.json"), "w") as fh:
        json.dump({"summary": summary, "rows": rows}, fh, indent=1)
    print(json.dumps({k: v for k, v in summary.items() if k != "disagree"}, indent=1))
    for d in summary["disagree"]:
        print("DISAGREE", d["host"], json.dumps(d["ours"])[:400], "||", json.dumps(d["reference"])[:400])


if __name__ == "__main__":
    main()
