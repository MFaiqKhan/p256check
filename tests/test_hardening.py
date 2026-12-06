"""Signature checks in path building, the TLS 1.2 certificate reader, the second-certificate probe,
HSTS / CAA, Certificate Transparency name lists, advice and exit codes.

Network use: local openssl s_server processes only. CT, DNS and HTTP are faked.
"""
import os
import socket
import struct
import subprocess
import sys
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from test_p256 import HAVE_OPENSSL, PKI, free_port, store_with  # noqa: E402

from p256check import advice, ct, handshake, p256, sigcheck, site  # noqa: E402
from p256check.__main__ import exit_code  # noqa: E402
from p256check.artifacts import _children  # noqa: E402


def spki_of(der):
    t = _children(_children(_children(der)[0][1])[0][1])
    return t[(1 if t[0][0] == 0xA0 else 0) + 5][1]


class TestSignatures(unittest.TestCase):
    def test_every_bundled_root_signature_verifies(self):
        n = 0
        for st in (p256.load_store(), p256.load_ms_store()):
            for a in st.anchors:
                self.assertTrue(sigcheck.verify(a.der, spki_of(a.der)), a.name)
                n += 1
        self.assertGreater(n, 300)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
    def test_algorithms_and_tampering(self):
        p = PKI()
        try:
            for kind, kw in (("RSA", {}), ("RSA", {"digest": "sha512"}),
                             ("RSA", {"sigopt": ("rsa_padding_mode:pss", "rsa_pss_saltlen:32")}),
                             ("P-256", {}), ("P-384", {"digest": "sha384"}), ("P-521", {"digest": "sha512"})):
                ck = p.key(kind)
                ca, cn = p.cert(f"CA {kind} {p.n}", ck, **kw)
                lk = p.key("P-256")
                leaf, _ = p.cert("localhost", lk, (cn, ck), ca=False, **kw)
                with self.subTest(kind=kind, **{k: str(v) for k, v in kw.items()}):
                    self.assertTrue(sigcheck.verify(leaf, spki_of(ca)))
                    self.assertTrue(sigcheck.verify(ca, spki_of(ca)))
                    self.assertFalse(sigcheck.verify(leaf, spki_of(leaf)))       # wrong key
                    i = leaf.index(b"localhost")
                    forged = leaf[:i] + b"l0calhost" + leaf[i + 9:]               # one byte of the signed part
                    self.assertFalse(sigcheck.verify(forged, spki_of(ca)))
            ek = p.key("Ed25519")
            ed, _ = p.cert("Ed CA", ek)
            self.assertIsNone(sigcheck.verify(ed, spki_of(ed)))                  # not covered: None, not True
        finally:
            p.close()


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestPathChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = PKI()

    @classmethod
    def tearDownClass(cls):
        cls.p.close()

    def test_issuer_with_the_right_name_and_key_id_but_wrong_key_is_not_used(self):
        p = self.p
        rk, k1, k2, lk = p.key("P-384"), p.key("P-384"), p.key("P-256"), p.key("P-256")
        _, rn = p.cert("Forge Root", rk)
        _, good = p.cert("Same Name CA", k1, (rn, rk), ski="0a0b0c0d")
        fake, _ = p.cert("Same Name CA", k2, (rn, rk), ski="0a0b0c0d")     # a P-256 impostor
        leaf, _ = p.cert("localhost", lk, (good, k1), ca=False)
        store = store_with(p.pem(rn))
        v = p256.judge("t", 443, [leaf, fake], store)
        self.assertEqual(v["status"], "no-chrome-root")                    # name-only linking would say blocked
        self.assertTrue(any("did not sign" in n for n in v["notes"]))
        good_der = open(os.path.join(p.dir, f"{good}.der"), "rb").read()
        v = p256.judge("t", 443, [leaf, good_der], store)
        self.assertEqual(v["status"], "ok")

    def test_expired_and_non_ca_intermediates_are_not_used(self):
        p = self.p
        rk, ik, lk = p.key("P-384"), p.key("P-256"), p.key("RSA")
        _, rn = p.cert("Date Root", rk)
        old, iname = p.cert("Old CA", ik, (rn, rk), not_after="20260601000000Z")
        leaf, _ = p.cert("localhost", lk, (iname, ik), ca=False)
        v = p256.judge("t", 443, [leaf, old], store_with(p.pem(rn)), now=datetime(2026, 12, 6, tzinfo=timezone.utc))
        self.assertEqual(v["status"], "no-chrome-root")
        self.assertTrue(any("outside its validity" in n for n in v["notes"]))
        ik2 = p.key("P-256")
        notca, n2 = p.cert("Not A CA", ik2, (rn, rk), ca=False)
        leaf2, _ = p.cert("localhost", lk, (n2, ik2), ca=False)
        v = p256.judge("t", 443, [leaf2, notca], store_with(p.pem(rn)))
        self.assertEqual(v["status"], "no-chrome-root")
        self.assertTrue(any("not marked as a CA" in n for n in v["notes"]))


class LocalServer:
    """openssl s_server with an ECDSA certificate (P-256 issuing CA) and optionally an RSA one (RSA CA)."""

    def __init__(self, p, root, rsa=True, tls13_only=False):
        (rn, rk) = root
        ek, eik = p.key("P-256"), p.key("P-256")
        _, ein = p.cert(f"ECDSA Issuing {p.n}", eik, (rn, rk))
        _, eln = p.cert("localhost", ek, (ein, eik), ca=False, not_after="20270601000000Z")
        args = ["-cert", f"{eln}.pem", "-key", f"{ek}.key", "-cert_chain", f"{ein}.pem"]
        if rsa:
            rlk, rik = p.key("RSA"), p.key("RSA")
            _, rin = p.cert(f"RSA Issuing {p.n}", rik, (rn, rk))
            _, rln = p.cert("localhost", rlk, (rin, rik), ca=False, not_after="20270601000000Z")
            args += ["-dcert", f"{rln}.pem", "-dkey", f"{rlk}.key", "-dcert_chain", f"{rin}.pem"]
        self.port = free_port()
        self.proc = subprocess.Popen(["openssl", "s_server", "-accept", str(self.port), *args, "-quiet", "-www",
                                      *(["-tls1_3"] if tls13_only else [])],
                                     cwd=p.dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    def close(self):
        self.proc.terminate()
        self.proc.wait(5)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class TestHandshake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = PKI()
        rk = cls.p.key("P-384")
        _, rn = cls.p.cert("Local Root", rk)
        cls.root = (rn, rk)
        cls.store = store_with(cls.p.pem(rn))

    @classmethod
    def tearDownClass(cls):
        cls.p.close()

    def kinds(self, srv):
        out = {}
        for kind in ("ecdsa", "rsa"):
            r = handshake.chain_of_kind("localhost", srv.port, "127.0.0.1", kind, 5)
            out[kind] = (r.get("via"), [p256.parse(d).key for d in r.get("chain", [])], r.get("none"))
        return out

    def test_tls12_reader_gets_each_certificate_kind(self):
        srv = LocalServer(self.p, self.root)
        try:
            k = self.kinds(srv)
            self.assertEqual(k["ecdsa"][:2], ("tls1.2", ["ECDSA P-256", "ECDSA P-256"]))
            self.assertEqual(k["rsa"][:2], ("tls1.2", ["RSA-2048", "RSA-2048"]))
            v = p256.check(f"localhost:{srv.port}", 5, store=self.store, ms_store=False, extras=True)
            self.assertEqual(v["status"], "blocked")
            self.assertEqual(v["other_cert"]["kind"], "rsa")
            self.assertEqual(v["other_cert"]["worst"], "ok")
            self.assertIn("already has an RSA certificate", " ".join(a["text"] for a in v["advice"]))
            self.assertIn("RSA certificate too", p256.render(v))
            self.assertIn("p384", v["key_exchange"])
            row = p256.row(v)
            self.assertEqual(row["other_cert"]["worst"], "ok")
            self.assertEqual(row["worst"], "blocked")
        finally:
            srv.close()

    def test_tls13_only_server_through_openssl_and_a_missing_kind(self):
        srv = LocalServer(self.p, self.root, rsa=False, tls13_only=True)
        try:
            with self.assertRaises(handshake.HandshakeError) as e:
                handshake.tls12_chain("localhost", srv.port, "127.0.0.1", "ecdsa", 5)
            self.assertEqual(e.exception.alert, 70)                                  # protocol_version
            k = self.kinds(srv)
            self.assertEqual(k["ecdsa"][:2], ("openssl", ["ECDSA P-256", "ECDSA P-256"]))
            self.assertEqual(k["rsa"][1], [])
        finally:
            srv.close()

    def test_chain_read_without_get_unverified_chain(self):
        """What Python 3.10 to 3.12 do: the ssl module gives only the leaf; the TLS 1.2 reader the rest."""
        srv = LocalServer(self.p, self.root)
        real = p256.ssl.SSLSocket.get_unverified_chain if hasattr(p256.ssl.SSLSocket, "get_unverified_chain") \
            else None
        try:
            if real:
                del p256.ssl.SSLSocket.get_unverified_chain
            chain, _, whole = p256.fetch_chain("localhost", srv.port, "127.0.0.1", 5)
            self.assertTrue(whole)
            self.assertEqual(len(chain), 2)
        finally:
            if real:
                p256.ssl.SSLSocket.get_unverified_chain = real
            srv.close()


def _dns_answer(records, rcode=0, qname=b"\x07example\x03com\x00"):
    head = struct.pack(">HHHHHH", 1, 0x8180 | rcode, 1, len(records), 0, 0)
    q = qname + struct.pack(">HH", 257, 1)
    an = b""
    for flags, tag, value in records:
        rd = bytes([flags, len(tag)]) + tag.encode() + value.encode()
        an += b"\xc0\x0c" + struct.pack(">HHIH", 257, 1, 300, len(rd)) + rd
    return head + q + an


class TestHstsCaa(unittest.TestCase):
    def test_hsts_header(self):
        h = site.parse_hsts('max-age="31536000"; includeSubDomains; preload')
        self.assertEqual((h["max_age"], h["include_subdomains"], h["preload"]), (31536000, True, True))
        self.assertIsNone(site.parse_hsts(None))

    def test_caa_climbs_to_the_closest_record_set(self):
        answers = {"api.shop.example.com": _dns_answer([]), "shop.example.com": _dns_answer([]),
                   "example.com": _dns_answer([(0, "issue", "letsencrypt.org"), (0, "issuewild", ";"),
                                               (0, "iodef", "mailto:x@example.com")])}
        with mock.patch.object(site, "dns_query", lambda n, *a, **k: answers[n]):
            c = site.caa("api.shop.example.com", resolver="192.0.2.1")
        self.assertEqual((c["at"], c["issuers"], c["wild"]), ("example.com", ["letsencrypt.org"], [""]))
        self.assertTrue(site.caa_allows(c, "letsencrypt.org"))
        self.assertFalse(site.caa_allows(c, "pki.goog"))
        self.assertIn("only letsencrypt.org (Let's Encrypt)", site.caa_summary(c))

    def test_caa_without_issue_tag_or_with_nobody(self):
        only_iodef = {"example.com": _dns_answer([(0, "iodef", "mailto:x@example.com")])}
        with mock.patch.object(site, "dns_query", lambda n, *a, **k: only_iodef[n]):
            c = site.caa("example.com", resolver="192.0.2.1")
        self.assertIsNone(c["issuers"])
        self.assertTrue(site.caa_allows(c, "pki.goog"))
        nobody = {"example.com": _dns_answer([(0, "issue", ";")])}
        with mock.patch.object(site, "dns_query", lambda n, *a, **k: nobody[n]):
            c = site.caa("example.com", resolver="192.0.2.1")
        self.assertIn("no CA may issue", site.caa_summary(c))
        servfail = {"example.com": _dns_answer([], rcode=2)}
        with mock.patch.object(site, "dns_query", lambda n, *a, **k: servfail[n]):
            self.assertIn("error", site.caa("example.com", resolver="192.0.2.1"))


class TestCT(unittest.TestCase):
    def test_clean(self):
        got = ct.clean(["*.example.com", "WWW.example.com.", "api.example.com\n", "evil-example.com",
                        "a.b.example.com", "bad_label-.example.com", "example.com", "x.example.org"], "example.com")
        self.assertEqual(got, ["example.com", "www.example.com", "api.example.com", "a.b.example.com"])

    def test_both_sources_joined_and_a_failure_reported(self):
        with mock.patch.object(ct, "from_crtsh", lambda d, t: ["a.example.com"]), \
                mock.patch.object(ct, "from_certspotter", lambda d, t: ["b.example.com", "a.example.com"]):
            names, src = ct.subdomains("example.com")
        self.assertEqual(names, ["a.example.com", "b.example.com"])
        self.assertEqual(src, "certspotter + crt.sh")

        def down(d, t):
            raise ct.CTError("crt.sh: Bad Gateway")
        with mock.patch.object(ct, "from_crtsh", down), \
                mock.patch.object(ct, "from_certspotter", lambda d, t: ["b.example.com"]):
            names, src = ct.subdomains("example.com")
        self.assertIn("crt.sh did not answer (Bad Gateway)", src)
        with mock.patch.object(ct, "from_crtsh", down), mock.patch.object(ct, "from_certspotter", down):
            with self.assertRaises(ct.CTError):
                ct.subdomains("example.com")


def _result(status, edge="ok", windows="ok", ip="192.0.2.1", p256_ca=("Some CA",), issuer="Some CA",
            other=None, hsts=None, caa=None):
    r = {"host": "h", "status": status, "ip": ip, "p256_ca": list(p256_ca),
         "leaf": {"key": "ECDSA P-256", "issuer": issuer, "not_after": "2027-02-01"},
         "microsoft": {"edge": {"status": edge}, "windows": {"status": windows, "root": "Amazon Root CA 3"}}}
    for k, v in (("other_cert", other), ("hsts", hsts), ("caa", caa)):
        if v is not None:
            r[k] = v
    return r


class TestAdviceAndExit(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(exit_code([_result("ok")], "blocked", 0), 0)
        self.assertEqual(exit_code([_result("renewal-at-risk")], "blocked", 0), 0)
        self.assertEqual(exit_code([_result("renewal-at-risk")], "at-risk", 0), 3)
        self.assertEqual(exit_code([_result("ok", windows="blocked")], "blocked", 0), 1)   # Windows counts
        self.assertEqual(exit_code([_result("blocked")], "never", 0), 0)
        self.assertEqual(exit_code([{"results": [_result("ok"), _result("blocked")]}], "blocked", 0), 1)
        self.assertEqual(exit_code([_result("ok")], "blocked", 1), 2)

    def test_cloudflare_universal_certificate(self):
        a = advice.for_result(_result("renewal-at-risk", ip="104.16.1.1", p256_ca=["WE1 (Google Trust Services)"],
                                      other={"present": True, "worst": "ok", "issuer": "WR1"}))
        kinds = [x["kind"] for x in a]
        self.assertIn("cloudflare", kinds)
        self.assertNotIn("fix", kinds)              # a Cloudflare zone cannot stop serving ECDSA
        self.assertIn("ca", kinds)                  # the GTS notice
        # a customer's own Sectigo certificate behind Cloudflare is not a Universal certificate
        a = advice.for_result(_result("blocked", ip="104.16.1.1",
                                      p256_ca=["Sectigo Public Server Authentication CA OV E36 (Sectigo Limited)"],
                                      other={"present": True, "worst": "ok", "issuer": "R36"}))
        kinds = [x["kind"] for x in a]
        self.assertNotIn("cloudflare", kinds)
        self.assertIn("fix", kinds)

    def test_windows_hsts_caa_and_quiet_when_fine(self):
        a = advice.for_result(_result("blocked", windows="blocked", p256_ca=["Amazon ECDSA 256 S17"],
                                      hsts={"header": {"max_age": 1}},
                                      caa={"at": "h", "issuers": ["amazon.com"], "records": []}))
        kinds = [x["kind"] for x in a]
        self.assertEqual(kinds[:1], ["deadline"])
        self.assertIn("23 February 2027", a[0]["text"])
        for k in ("windows", "hsts", "caa", "ca"):
            self.assertIn(k, kinds)
        self.assertEqual(advice.for_result(_result("ok")), [])


if __name__ == "__main__":
    unittest.main()
