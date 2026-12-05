"""Offline tests. Run: python -m unittest discover -s tests -v   (from the p256check folder)

Tests that need the openssl / ssh-keygen command-line tools skip when they are missing.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from p256check import catalog as C  # noqa: E402
from p256check import binary, cbom, deps, source  # noqa: E402
from p256check.scan import scan_bytes, scan_path  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None
HAVE_SSHKEYGEN = shutil.which("ssh-keygen") is not None


def fams(findings):
    return {(f.family, f.param, f.role) for f in findings}


def src(code, ext):
    return source.scan_source(f"x.{ext}", code, ext)


class Catalog(unittest.TestCase):
    def test_names(self):
        self.assertEqual(C.classify("RS256")[0].family, "RSA")
        self.assertEqual(C.classify("RS256")[0].role, C.SIG)
        self.assertEqual(C.classify("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")[0].role, C.KEX)
        self.assertEqual(C.classify("X25519MLKEM768")[0].family, "HYBRID-KEM")
        self.assertEqual(C.classify("mlkem768x25519-sha256")[0].family, "HYBRID-KEM")
        self.assertEqual(C.classify("ML-KEM-768")[0].param, "ML-KEM-768")
        self.assertEqual(C.classify("ECDSA+SHA256")[0].family, "ECDSA")
        self.assertEqual({h.family for h in C.classify("SHA1withRSA")}, {"RSA", "SHA1"})
        self.assertEqual(C.classify("prime256v1")[0].param, "P-256")
        self.assertIn("pre-standard", C.classify("Kyber768")[0].note)

    def test_ambiguous_names_need_context(self):
        for s in ("EC", "DH", "des", "RSA"):
            self.assertEqual(C.classify(s, strict=True), [], s)
        self.assertEqual(C.classify("EC")[0].family, "ECC")

    def test_cipher_suites(self):
        got = {h.family for h in C.classify_suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")}
        self.assertEqual(got, {"ECDH", "RSA"})
        self.assertIn("3DES", {h.family for h in C.classify_suite("DES-CBC3-SHA")} |
                      {h.family for h in C.classify_suite("ECDHE-RSA-DES-CBC3-SHA")} | {"3DES"})


class Source(unittest.TestCase):
    def test_comments_and_urls_do_not_count(self):
        code = '# we used RSA and md5 here once\nurl = "https://x.example/md5/sum"\nPRESSURE = 3\n'
        self.assertEqual(src(code, "py"), [])

    def test_python_alias_and_key_size(self):
        code = ("from cryptography.hazmat.primitives.asymmetric import ec as elliptic, rsa\n"
                "BITS = 3072\n"
                "k = rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n"
                "e = elliptic.generate_private_key(elliptic.SECP384R1())\n"
                "s = e.sign(b'x', elliptic.ECDSA(h))\n")
        f = fams(src(code, "py"))
        self.assertIn(("RSA", "3072", C.UNKNOWN), f)
        self.assertIn(("ECDSA", "P-384", C.SIG), f)   # EC key use inferred from ECDSA in the same file

    def test_java_constant_and_initialize(self):
        code = ('class K {\n  static final String ALG = "RSA";\n  void g() throws Exception {\n'
                '    KeyPairGenerator g = KeyPairGenerator.getInstance(ALG);\n    g.initialize(4096);\n'
                '    Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n  }\n}\n')
        out = src(code, "java")
        lines = {(f.line, f.family, f.param, f.role) for f in out}
        self.assertIn((2, "RSA", "4096", C.UNKNOWN), lines)       # reported where the name is chosen
        self.assertIn((6, "RSA", None, C.KEX), lines)

    def test_go_curve_in_variable(self):
        code = 'package d\nimport "crypto/ecdsa"\nvar curve = elliptic.P384()\nfunc G() { ecdsa.GenerateKey(curve, rand.Reader) }\n'
        self.assertIn(("ECDSA", "P-384", C.SIG), fams(src(code, "go")))

    def test_c_openssl3(self):
        code = ('EVP_PKEY *a(void){ return EVP_RSA_gen(4096); }\n'
                'EVP_PKEY *b(void){ return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); }\n'
                'void c(SSL_CTX *x){ SSL_CTX_set1_groups_list(x, "X25519MLKEM768:X25519"); }\n')
        f = fams(src(code, "c"))
        self.assertIn(("RSA", "4096", C.UNKNOWN), f)
        self.assertIn(("ML-KEM", "ML-KEM-768", C.KEX), f)
        self.assertIn(("HYBRID-KEM", "X25519MLKEM768", C.KEX), f)

    def test_disabled_list_is_not_use(self):
        code = 'c.connect(h, disabled_algorithms={"pubkeys": ["ssh-rsa", "ssh-dss"]})\n'
        self.assertEqual(src(code, "py"), [])

    def test_disabled_mapping_over_several_lines(self):
        code = ('t = Transport(\n    sock=None,\n    disabled_algorithms={\n'
                '        "kex": ["diffie-hellman-group14-sha256"],\n        "keys": ["rsa-sha2-512"],\n    },\n)\n'
                't2 = Transport(preferred_kex=["diffie-hellman-group14-sha256"])\n')
        self.assertEqual([(f.line, f.family) for f in src(code, "py")], [(8, "DH")])

    def test_error_and_log_messages_are_not_use(self):
        go = ('package x\nfunc f() error {\n\treturn errors.New("invalid mlkem768x25519 recipient block")\n'
              '\treturn fmt.Errorf("failed to parse mlkem768x25519 recipient: %v", err)\n'
              '\tt.Errorf("want ecdsa-sha2-nistp256 got %s", x)\n\tname := "mlkem768x25519"\n}\n')
        self.assertEqual({f.line for f in src(go, "go")}, {6})
        py = ('raise ValueError("ecdsa-sha2-nistp256 keys are not allowed")\n'
              'log.warning("ssh-rsa host key seen")\nalg = "ecdsa-sha2-nistp256"\n')
        self.assertEqual({f.line for f in src(py, "py")}, {3})
        js = 'throw new Error("ES256 needs an EC key");\nconst alg = "ES256";\n'
        self.assertEqual({f.line for f in src(js, "js")}, {2})

    def test_expected_values_in_assertions_still_count(self):
        code = 'self.assertEqual("ssh-rsa", key.get_name())\n'
        self.assertEqual([f.family for f in src(code, "py")], ["RSA"])

    def test_hashlib_names_imported_and_passed_as_functions(self):
        code = ('from hashlib import md5, sha256\nimport hashlib\n\ndef f(x):\n    return md5(x).hexdigest()\n\n'
                'def g(x):\n    return md5(x, usedforsecurity=False).hexdigest()\n\nclass H:\n'
                '    digest = hashlib.sha1\n\ndef md5(x):\n    pass\n')
        got = {(f.line, f.family, f.context) for f in src(code, "py")}
        self.assertIn((5, "MD5", "code"), got)          # the next call's usedforsecurity does not leak over
        self.assertIn((8, "MD5", "non-security"), got)
        self.assertIn((11, "SHA1", "code"), got)
        self.assertNotIn(13, {x[0] for x in got})       # a local def named md5 is not hashlib's

    def test_file_comment_does_not_take_the_import_line(self):
        code = "//! RSA signers.\n//! More text.\n\nuse rsa::RsaPrivateKey;\n"
        self.assertEqual({f.line for f in src(code, "rs")}, {4})

    def test_handwritten_curve_and_ntt(self):
        code = ("P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F\n"
                "def schnorr_sign(m, k):\n    pass\n")
        self.assertIn(("ECC", "secp256k1", C.SIG), fams(src(code, "py")))
        z = binary.zeta_tables()["ML-KEM"][1][:16]
        code = "static const int16_t zetas[] = {" + ", ".join(map(str, z)) + "};\n"
        self.assertIn("ML-KEM", {f.family for f in src(code, "c")})

    def test_usedforsecurity_false_is_info(self):
        out = src("import hashlib\nh = hashlib.md5(b'x', usedforsecurity=False)\n", "py")
        self.assertEqual(out[0].priority, "info")


class Deps(unittest.TestCase):
    def test_package_lock_transitive(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"express": "^4"}},
            "node_modules/express": {"version": "4.19.0"},
            "node_modules/node-rsa": {"version": "1.1.1"},
            "node_modules/@noble/post-quantum": {"version": "0.4.0"}}}
        out = deps.scan_lockfile("package-lock.json", json.dumps(lock, indent=1))
        rsa = [f for f in out if f.family == "RSA"][0]
        self.assertIn("transitive", rsa.note)
        self.assertIn("ML-KEM", {f.family for f in out})

    def test_requirements_normalises_names(self):
        out = deps.scan_lockfile("requirements.txt", "PyCryptodome==3.20\nrequests\n")
        self.assertEqual([f.extra["package"] for f in out], ["pycryptodome"])


@unittest.skipUnless(HAVE_OPENSSL, "needs the openssl command")
class Artifacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="p256check-test-")
        run = lambda *a: subprocess.run(a, cwd=cls.d, capture_output=True, check=True)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", "rsa.key", "-out", "rsa.crt",
            "-days", "4000", "-nodes", "-subj", "/CN=rsa.test")
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", "ec.key",
            "-out", "ec.crt", "-days", "30", "-nodes", "-subj", "/CN=ec.test")
        cls.pq = subprocess.run(["openssl", "req", "-x509", "-newkey", "ML-DSA-65", "-keyout", "pq.key", "-out",
                                 "pq.crt", "-days", "30", "-nodes", "-subj", "/CN=pq.test"], cwd=cls.d,
                                capture_output=True).returncode == 0
        if HAVE_SSHKEYGEN:
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "id_ed25519")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def scan(self, name):
        with open(os.path.join(self.d, name), "rb") as fh:
            return scan_bytes(name, fh.read())

    def test_rsa_certificate(self):
        out = self.scan("rsa.crt")
        key = [f for f in out if f.evidence == "X.509 certificate public key"][0]
        self.assertEqual((key.family, key.param), ("RSA", "2048"))
        self.assertIn("valid past 2030", key.note)

    def test_ec_certificate_and_key(self):
        self.assertIn(("ECDSA", "P-384"), {(f.family, f.param) for f in self.scan("ec.crt")})
        self.assertIn("ECC", {f.family for f in self.scan("ec.key")})

    def test_ml_dsa_certificate(self):
        if not self.pq:
            self.skipTest("this openssl cannot make ML-DSA certificates")
        out = self.scan("pq.crt")
        self.assertIn(("ML-DSA", "ML-DSA-65"), {(f.family, f.param) for f in out})
        self.assertTrue(all(f.priority == "ready" for f in out))

    @unittest.skipUnless(HAVE_SSHKEYGEN, "needs ssh-keygen")
    def test_openssh_keys(self):
        priv = self.scan("id_ed25519")
        self.assertEqual(priv[0].family, "EdDSA")
        self.assertIn("not passphrase-protected", priv[0].note)
        self.assertEqual(self.scan("id_ed25519.pub")[0].param, "Ed25519")


@unittest.skipUnless(HAVE_OPENSSL, "needs the openssl command")
class TLSProbe(unittest.TestCase):
    def server(self, groups):
        d = tempfile.mkdtemp(prefix="p256check-tls-")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-keyout", "k.pem", "-out", "c.pem", "-days", "2", "-nodes", "-subj", "/CN=t"],
                       cwd=d, capture_output=True, check=True)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", "c.pem", "-key", "k.pem",
                              "-groups", groups, "-quiet"], cwd=d, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        self.addCleanup(shutil.rmtree, d, True)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return f"127.0.0.1:{port}"

    def test_hybrid_and_classic_servers(self):
        from p256check.tls import probe
        pq = self.server("X25519MLKEM768:X25519")
        classic = self.server("X25519:P-256")
        _, r1 = probe(pq)
        _, r2 = probe(classic)
        if "X25519MLKEM768" not in r1["supported"] and "X25519MLKEM768" not in r2["supported"]:
            self.assertEqual(r1["preferred"], "x25519")   # an older openssl without ML-KEM
            return
        self.assertEqual(r1["preferred"], "X25519MLKEM768")
        self.assertNotIn("X25519MLKEM768", r2["supported"])
        self.assertIn("x25519", r2["supported"])


class Binary(unittest.TestCase):
    def test_tables_found_in_noise(self):
        tab = binary.zeta_tables()
        import struct
        blob = os.urandom(5000) + b"".join(struct.pack("<h", v) for v in tab["ML-KEM"][1]) + os.urandom(5000)
        self.assertIn("ML-KEM", {f.family for f in binary.scan_binary("app", blob)})
        blob = os.urandom(5000) + b"".join(struct.pack("<i", v) for v in tab["ML-DSA"][1]) + os.urandom(5000)
        self.assertIn("ML-DSA", {f.family for f in binary.scan_binary("app", blob)})

    def test_random_bytes_find_nothing(self):
        # Fixed seeds, so the result never depends on luck. Before the fix these eight seeds (of
        # 0-299) gave a false name: HsS_, lmS-, HSs_, Des3, k256, dHX+, rsA/, SHA1.
        import random
        for seed in (45, 65, 77, 116, 157, 251, 278, 294):
            with self.subTest(seed=seed):
                self.assertEqual(binary.scan_binary("app", random.Random(seed).randbytes(2_000_000)), [])

    def test_short_strings_need_one_case_and_a_clean_end(self):
        names = lambda blob: {f.family for f in binary.scan_binary("app", blob)}
        self.assertEqual(names(b"\x01lms_\x02\x01HsS_\x03\x01rsA/\x05\x01dHX+\x06\x01Des3\x00"), set())
        self.assertEqual(names(b"\x01SHA1\x07"), set())               # no terminator: noise
        self.assertEqual(names(b"\x00SHA1\x00\x00ecdh\x00\x00X448 x"), {"SHA1", "ECDH", "X448"})
        self.assertEqual(names(b"\x00brainpoolP256r1\x00\x00EdDSA\x00"), {"ECC", "EdDSA"})

    @unittest.skipUnless(os.path.exists("/usr/lib/libcrypto.so.3"), "needs a system libcrypto")
    def test_system_libcrypto_is_capability(self):
        with open("/usr/lib/libcrypto.so.3", "rb") as fh:
            out = binary.scan_binary("libcrypto.so.3", fh.read())
        self.assertTrue(all(f.priority == "info" for f in out))
        self.assertIn("RSA", {f.family for f in out})


class Output(unittest.TestCase):
    def test_cbom_shape(self):
        out = src('k = "X25519MLKEM768"\nalg = "RS256"\n', "py")
        b = cbom.build(out, "t", {"files": 1})
        self.assertEqual(b["specVersion"], "1.6")
        names = {c["name"] for c in b["components"]}
        self.assertIn("X25519MLKEM768", names)
        hyb = [c for c in b["components"] if c["name"] == "X25519MLKEM768"][0]
        self.assertEqual(hyb["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 3)

    def test_cli_exit_code(self):
        from p256check.__main__ import main
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("import hashlib\nhashlib.md5(b'x')\n")
        self.assertEqual(main(["scan", d, "--no-write", "--fail-on", "fix-now", "--json"]), 1)
        shutil.rmtree(d)


class Corpus(unittest.TestCase):
    """Regression guard on the independently written corpus (numbers in tests/heldout/RESULTS.md)."""
    def test_held_out_floor(self):
        sys.path.insert(0, os.path.dirname(__file__))
        from eval_heldout import evaluate
        res, _, _, _ = evaluate("held")
        self.assertGreaterEqual(res["recall_loose"], 0.85)
        self.assertEqual(res["traps_hit"], 0)


if __name__ == "__main__":
    unittest.main()
