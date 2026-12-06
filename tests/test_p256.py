"""Chrome's 15 March 2027 P-256 CA rule: path building and verdicts on local CA hierarchies.

Certificates are made with the openssl command; nothing goes to the network
except one local openssl s_server for the end-to-end case.
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from p256check import p256  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None
KEYS = {"P-256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "P-384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        "P-521": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
        "Ed25519": ["-algorithm", "ED25519"],
        "RSA": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]}


class PKI:
    """A throwaway CA hierarchy in a temporary folder."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="p256-")
        self.n = 0

    def run(self, *args, data=None):
        subprocess.run(["openssl", *args], cwd=self.dir, check=True, capture_output=True, input=data)

    def key(self, kind, name=None):
        name = name or f"k{self.n}"
        self.n += 1
        self.run("genpkey", *KEYS[kind], "-out", f"{name}.key")
        return name

    def cert(self, cn, key, issuer=None, ca=True, not_after="20300101000000Z", not_before="20260101000000Z",
             aia=None, ski="hash", digest=None, sigopt=(), basic=True):
        """issuer: (cert_name, key_name) or None for self-signed. Returns DER bytes and the PEM file name.
        ski: 'hash' or a hex value (to forge a key identifier); digest/sigopt: signature options;
        basic=False leaves out basicConstraints."""
        name = f"c{self.n}"
        self.n += 1
        ext = ([f"basicConstraints=critical,CA:{'TRUE' if ca else 'FALSE'}"] if basic else []) + \
            [f"subjectKeyIdentifier={ski if ski == 'hash' else ':'.join(ski[i:i + 2] for i in range(0, len(ski), 2))}"]
        if issuer:
            ext.append("authorityKeyIdentifier=keyid:always")
        if aia:
            ext.append(f"authorityInfoAccess=caIssuers;URI:{aia}")
        if not ca:
            ext.append("subjectAltName=DNS:localhost")
        with open(os.path.join(self.dir, f"{name}.ext"), "w") as fh:
            fh.write("\n".join(ext) + "\n")
        self.run("req", "-new", "-key", f"{key}.key", "-subj", f"/CN={cn}", "-out", f"{name}.csr")
        sign = (["-signkey", f"{key}.key"] if not issuer
                else ["-CA", f"{issuer[0]}.pem", "-CAkey", f"{issuer[1]}.key", "-set_serial", str(1000 + self.n)])
        extra = ([f"-{digest}"] if digest else []) + [x for o in sigopt for x in ("-sigopt", o)]
        self.run("x509", "-req", "-in", f"{name}.csr", *sign, *extra, "-extfile", f"{name}.ext", "-not_before",
                 not_before, "-not_after", not_after, "-out", f"{name}.pem")
        self.run("x509", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.der")
        with open(os.path.join(self.dir, f"{name}.der"), "rb") as fh:
            return fh.read(), name

    def pem(self, name):
        with open(os.path.join(self.dir, f"{name}.pem"), "rb") as fh:
            return fh.read()

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def store_with(*roots_pem):
    """The real Chrome store plus test roots (a copy, so cached stores stay clean)."""
    return p256.load_store(extra_pem=b"".join(roots_pem))


def ms_store_with(*roots_pem):
    """The bundled Microsoft root store plus test roots."""
    return p256.load_ms_store(extra_pem=b"".join(roots_pem))


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestVerdicts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = PKI()

    @classmethod
    def tearDownClass(cls):
        cls.pki.close()

    def hierarchy(self, root_kind, int_kind, leaf_kind="P-256", leaf_not_after="20270601000000Z"):
        p = self.pki
        rk, ik, lk = p.key(root_kind), p.key(int_kind), p.key(leaf_kind)
        root, rn = p.cert(f"Test Root {root_kind} {p.n}", rk)
        inter, iname = p.cert(f"Test Issuing CA {int_kind} {p.n}", ik, (rn, rk))
        leaf, _ = p.cert("localhost", lk, (iname, ik), ca=False, not_after=leaf_not_after)
        return root, rn, inter, leaf

    def test_p256_intermediate_valid_past_cutoff_is_blocked(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-256")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(len(v["p256_ca"]), 1)
        self.assertEqual([r["role"] for r in v["path"]], ["leaf", "intermediate", "root"])
        self.assertEqual(v["path"][-1]["source"], "chrome-root-store")

    def test_p256_intermediate_expiring_first_is_renewal_at_risk(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-256", leaf_not_after="20270201000000Z")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "renewal-at-risk")
        self.assertIn("2027-02-01", v["headline"])

    def test_p256_root_counts_even_when_the_intermediate_is_p384(self):
        # a check that reads only the issuing CA misses this one
        _, rn, inter, leaf = self.hierarchy("P-256", "P-384")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(v["p256_ca"], [v["path"][-1]["name"]])

    def test_p256_site_key_alone_is_not_affected(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-384", "P-256")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "ok")
        self.assertTrue(v["site_key_p256"])

    def test_rsa_chain_is_not_affected(self):
        _, rn, inter, leaf = self.hierarchy("RSA", "RSA", "RSA")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "ok")
        self.assertFalse(v["site_key_p256"])
        self.assertEqual(v["path"][0]["key"], "RSA-2048")

    def test_windows_counts_only_the_root_edge_counts_every_ca(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-256")
        pem = self.pki.pem(rn)
        v = p256.judge("t", 443, [leaf, inter], store_with(pem), ms_store=ms_store_with(pem))
        self.assertEqual(v["microsoft"]["edge"]["status"], "blocked")
        self.assertEqual(v["microsoft"]["windows"]["status"], "ok")
        self.assertEqual(v["microsoft"]["edge"]["path"][-1]["source"], "microsoft-root-store")

    def test_windows_p256_root_uses_the_23_february_date(self):
        # valid past 23 Feb but not past 15 Mar: Windows blocks it, Chrome and Edge only need the renewal
        _, rn, inter, leaf = self.hierarchy("P-256", "P-384", leaf_not_after="20270301000000Z")
        pem = self.pki.pem(rn)
        v = p256.judge("t", 443, [leaf, inter], store_with(pem), ms_store=ms_store_with(pem))
        self.assertEqual(v["status"], "renewal-at-risk")
        self.assertEqual(v["microsoft"]["edge"]["status"], "renewal-at-risk")
        self.assertEqual(v["microsoft"]["windows"]["status"], "blocked")
        self.assertIn("23 February 2027", v["microsoft"]["windows"]["headline"])
        row = p256.row(v | {"checked_at": "x"})
        self.assertEqual(row["windows"]["status"], "blocked")

    def test_root_only_microsoft_trusts(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-256")
        v = p256.judge("t", 443, [leaf, inter], p256.load_store(), ms_store=ms_store_with(self.pki.pem(rn)))
        self.assertEqual(v["status"], "no-chrome-root")
        self.assertEqual(v["microsoft"]["edge"]["status"], "blocked")
        self.assertEqual(v["microsoft"]["windows"]["status"], "ok")

    def test_no_microsoft_root(self):
        _, rn, inter, leaf = self.hierarchy("P-384", "P-256")
        v = p256.judge("t", 443, [leaf, inter], store_with(self.pki.pem(rn)), ms_store=p256.load_ms_store())
        self.assertEqual(v["microsoft"]["edge"]["status"], "no-root")
        self.assertIn("no path to a Microsoft root", v["microsoft"]["edge"]["headline"])

    def test_unknown_root_is_not_a_chrome_chain(self):
        _, _, inter, leaf = self.hierarchy("P-384", "P-256")
        v = p256.judge("t", 443, [leaf, inter], p256.load_store())
        self.assertEqual(v["status"], "no-chrome-root")

    def test_missing_intermediate_comes_from_aia_der_and_pkcs7(self):
        p = self.pki
        rk, ik, lk = p.key("P-384"), p.key("P-256"), p.key("P-256")
        _, rn = p.cert("AIA Root", rk)
        inter, iname = p.cert("AIA Issuing CA", ik, (rn, rk))
        leaf, _ = p.cert("localhost", lk, (iname, ik), ca=False, aia="http://ca.example/issuer.der")
        p.run("crl2pkcs7", "-nocrl", "-certfile", f"{iname}.pem", "-outform", "DER", "-out", "bundle.p7c")
        with open(os.path.join(p.dir, "bundle.p7c"), "rb") as fh:
            p7 = fh.read()
        for body in (inter, p7, p.pem(iname)):
            asked = []
            v = p256.judge("t", 443, [leaf], store_with(p.pem(rn)), lambda u: asked.append(u) or body)
            self.assertEqual(asked, ["http://ca.example/issuer.der"])
            self.assertEqual(v["status"], "blocked")
            self.assertEqual(v["path"][1]["source"], "aia")
            self.assertTrue(any("AIA" in n for n in v["notes"]))

    def test_aia_failure_is_a_note_not_a_crash(self):
        p = self.pki
        rk, ik, lk = p.key("P-384"), p.key("P-256"), p.key("P-256")
        _, rn = p.cert("AIA Root 2", rk)
        _, iname = p.cert("AIA Issuing CA 2", ik, (rn, rk))
        leaf, _ = p.cert("localhost", lk, (iname, ik), ca=False, aia="http://ca.example/x.der")

        def boom(url):
            raise p256.CheckError(f"AIA {url}: HTTP 404")
        v = p256.judge("t", 443, [leaf], store_with(p.pem(rn)), boom)
        self.assertEqual(v["status"], "no-chrome-root")
        self.assertTrue(any("404" in n for n in v["notes"]))

    def test_alternate_path_without_p256(self):
        # one issuing CA key (P-384) certified by a P-256 root and by an RSA root; the server sends both
        p = self.pki
        r1k, r2k, ik, lk = p.key("P-256"), p.key("RSA"), p.key("P-384"), p.key("P-256")
        _, r1 = p.cert("Alt Root P256", r1k)
        _, r2 = p.cert("Alt Root RSA", r2k)
        a1, a1n = p.cert("Alt Issuing CA", ik, (r1, r1k))
        a2, _ = p.cert("Alt Issuing CA", ik, (r2, r2k))
        leaf, _ = p.cert("localhost", lk, (a1n, ik), ca=False)
        v = p256.judge("t", 443, [leaf, a1, a2], store_with(p.pem(r1), p.pem(r2)))
        self.assertEqual(v["status"], "alt-path")
        self.assertTrue(v["p256_ca"])
        self.assertFalse(any(r["p256"] for r in v["alt_path"][1:]))

    def test_served_copy_of_a_root_ends_the_path_at_the_root(self):
        # the server sends a cross-signed copy of a Chrome root: the path ends at the root (same key)
        p = self.pki
        oldk, rk, lk = p.key("RSA"), p.key("P-384"), p.key("P-256")
        _, old = p.cert("Old Root", oldk)
        _, rn = p.cert("New Root", rk)
        cross, _ = p.cert("New Root", rk, (old, oldk))
        leaf, _ = p.cert("localhost", lk, (rn, rk), ca=False)
        v = p256.judge("t", 443, [leaf, cross], store_with(p.pem(rn)))
        self.assertEqual(v["status"], "ok")
        self.assertEqual(len(v["path"]), 2)
        self.assertEqual(v["path"][-1]["source"], "chrome-root-store")


class TestStoreAndInput(unittest.TestCase):
    def test_bundled_chrome_store_matches_the_announcement(self):
        # Google, 3 Dec 2026: "3 roots in the Chrome Root Store" have a P-256 key
        s = p256.load_store()
        self.assertGreaterEqual(len(s.anchors), 80)
        p = sorted(c.name for c in s.anchors if c.p256)
        self.assertEqual(len(p), 3, p)
        self.assertTrue(any("Amazon Root CA 3" in n for n in p))

    def test_bundled_microsoft_store(self):
        # CCADB Microsoft report, server-auth roots: five P-256 roots, Amazon Root CA 3 among them
        s = p256.load_ms_store()
        self.assertGreaterEqual(len(s.anchors), 150)
        p = sorted(c.name for c in s.anchors if c.p256)
        self.assertEqual(len(p), 5, p)
        self.assertTrue(any("Amazon Root CA 3" in n for n in p))
        self.assertTrue(all(c.source == "microsoft-root-store" for c in s.anchors))

    def test_root_constraint_dates_are_read(self):
        s = p256.load_store()
        dated = [c for c in s.anchors if p256.sct_cutoff(s, c)]
        self.assertTrue(dated)

    def test_split_target(self):
        self.assertEqual(p256.split_target("https://Example.COM/path"), ("example.com", 443))
        self.assertEqual(p256.split_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(p256.split_target("[::1]:444"), ("::1", 444))
        self.assertEqual(p256.split_target("bücher.de"), ("xn--bcher-kva.de", 443))
        for bad in ("", "a:b", "x:70000", "a" * 300):
            with self.assertRaises(p256.CheckError):
                p256.split_target(bad)

    def test_public_only_refuses_private_addresses(self):
        for host in ("localhost", "127.0.0.1", "10.1.2.3", "169.254.169.254"):
            with self.assertRaises(p256.CheckError):
                p256.resolve(host, 443, True)
        self.assertEqual(p256.resolve("127.0.0.1", 443, False), "127.0.0.1")

    def test_public_only_refuses_aia_to_private_addresses_and_odd_ports(self):
        for url in ("http://127.0.0.1/x.der", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd",
                    "http://example.com:8080/x"):
            with self.assertRaises(p256.CheckError):
                p256.http_get(url, True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestEndToEnd(unittest.TestCase):
    def test_check_against_a_local_server(self):
        p = PKI()
        try:
            rk, ik, lk = p.key("P-384"), p.key("P-256"), p.key("P-256")
            _, rn = p.cert("E2E Root", rk)
            _, iname = p.cert("E2E Issuing CA", ik, (rn, rk))
            _, ln = p.cert("localhost", lk, (iname, ik), ca=False)
            port = free_port()
            srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", f"{ln}.pem", "-key",
                                    f"{lk}.key", "-cert_chain", f"{iname}.pem", "-quiet", "-www"],
                                   cwd=p.dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(60):
                    try:
                        socket.create_connection(("127.0.0.1", port), 0.2).close()
                        break
                    except OSError:
                        time.sleep(0.1)
                v = p256.check(f"localhost:{port}", 5, store=store_with(p.pem(rn)))
                self.assertEqual(v["status"], "blocked")
                self.assertEqual(v["served"], 2)
                self.assertIn("pq", v["key_exchange"])
                text = p256.render(v)
                self.assertIn("BLOCKED", text)
                self.assertIn("P-256 CA key", text)
                with self.assertRaises(p256.CheckError):
                    p256.check(f"localhost:{port}", 5, public_only=True)
            finally:
                srv.terminate()
                srv.wait(5)
        finally:
            p.close()


if __name__ == "__main__":
    unittest.main()


class TestWebAndMcp(unittest.TestCase):
    def test_web_refuses_bad_input_without_network(self):
        from p256check import web
        self.assertEqual(web.handle("host=", "c")[0], 400)
        self.assertEqual(web.handle("host=example.com:22", "c")[0], 400)
        code, body = web.handle("host=127.0.0.1", "c")
        self.assertEqual((code, body["status"]), (200, "error"))
        self.assertIn("non-public", body["error"])

    def test_web_rate_limit(self):
        from p256check import web
        old = web.PER_CLIENT
        web.PER_CLIENT = (2, 60)
        try:
            codes = [web.handle("host=10.0.0.1", "rl-client")[0] for _ in range(4)]
        finally:
            web.PER_CLIENT = old
        self.assertEqual(codes[-1], 429)

    def test_mcp_protocol(self):
        import io
        from p256check import mcp
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nope"}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "scan_code", "arguments": {"path": "/no/such/folder"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "bogus"}]
        out = io.StringIO()
        mcp.serve(io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\nnot json\n"), out)
        got = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual([g["id"] for g in got], [1, 2, 3, 4, 5, None])
        self.assertEqual(got[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual({t["name"] for t in got[1]["result"]["tools"]},
                         {"chrome_p256_check", "scan_code", "probe_endpoints"})
        self.assertEqual(got[2]["error"]["code"], -32602)
        self.assertTrue(got[3]["result"]["isError"])
        self.assertEqual(got[4]["error"]["code"], -32601)
        self.assertEqual(got[5]["error"]["code"], -32700)
