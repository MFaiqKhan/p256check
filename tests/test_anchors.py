"""Offline tests for the ranking profiles and the live-endpoint probes (SSH, JWKS, DNSSEC, TLS chain).

Every server here is local: fake SSH and DNS servers in threads, a local HTTP server for OpenID discovery,
and openssl s_server / sshd when those tools are installed.
"""
import base64
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from p256check import anchors, profiles, tls  # noqa: E402
from p256check import catalog as C  # noqa: E402
from p256check.model import Finding  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(p, tries=60):
    for _ in range(tries):
        try:
            socket.create_connection(("127.0.0.1", p), 0.2).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def F(family, param, role=C.SIG):
    return Finding(family, "network", "x", None, param, role, "test")


class Profiles(unittest.TestCase):
    def tearDown(self):
        profiles.set_profile("dec2026")

    def test_dec2026(self):
        profiles.set_profile("dec2026")
        P = profiles
        self.assertEqual(F("ECDSA", "P-256").priority, P.SUSPECT)
        self.assertEqual(F("EdDSA", "Ed25519").priority, P.SUSPECT)
        self.assertEqual(F("X25519", "X25519", C.KEX).priority, P.SUSPECT)
        self.assertEqual(F("ECDSA", "secp256k1").priority, P.SUSPECT)
        self.assertEqual(F("ECDSA", "P-384").priority, P.MEDIUM)
        self.assertEqual(F("ECDH", "P-384", C.KEX).priority, P.HIGH)
        self.assertEqual(F("ECDSA", None).priority, P.HIGH)
        self.assertEqual(F("RSA", "1024").priority, P.NOW)
        self.assertEqual(F("RSA", "2048").priority, P.HIGH)
        self.assertEqual(F("RSA", "3072").priority, P.MEDIUM)
        self.assertEqual(F("DSA", None).priority, P.NOW)
        self.assertEqual(F("MD5", None, C.HASH).priority, P.NOW)
        self.assertEqual(F("HYBRID-SIG", "ML-DSA-44 + ed25519").priority, P.READY)
        self.assertIn("advisory", F("ECDSA", "P-256").why)

    def test_pqc_has_no_suspect_level(self):
        profiles.set_profile("pqc")
        self.assertEqual(F("ECDSA", "P-256").priority, profiles.MEDIUM)
        self.assertEqual(F("X25519", "X25519", C.KEX).priority, profiles.HIGH)
        self.assertEqual(F("RSA", "1024").priority, profiles.MEDIUM)
        self.assertEqual(F("MD5", None, C.HASH).priority, profiles.NOW)

    def test_unknown_profile(self):
        with self.assertRaises(ValueError):
            profiles.set_profile("nope")

    def test_catalog_ssh_names(self):
        h = C.classify("ssh-mldsa44-ed25519@openssh.com")[0]
        self.assertEqual((h.family, h.role), ("HYBRID-SIG", C.SIG))
        self.assertEqual(C.classify("diffie-hellman-group14-sha256")[0].param, "2048")
        self.assertEqual(C.classify("diffie-hellman-group1-sha1")[0].param, "1024")


# ---------------------------------------------------------------- SSH

def _name_list(names):
    b = ",".join(names).encode()
    return struct.pack(">I", len(b)) + b


def kexinit_packet(kex, hostkey, ciphers=("aes256-gcm@openssh.com",)):
    payload = bytes([20]) + os.urandom(16) + _name_list(kex) + _name_list(hostkey) + _name_list(ciphers) * 2 \
        + _name_list(["hmac-sha2-256"]) * 2 + _name_list(["none"]) * 2 + _name_list([]) * 2 + b"\x00" + b"\x00" * 4
    pad = 8 - (len(payload) + 5) % 8
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


class FakeSSH(threading.Thread):
    def __init__(self, kex, hostkey, ciphers=("aes256-gcm@openssh.com",)):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.pkt = kexinit_packet(kex, hostkey, ciphers)

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with c:
                c.sendall(b"SSH-2.0-FakeSSH_1.0\r\n")
                try:
                    c.recv(256)
                    c.sendall(self.pkt)
                    c.recv(256)
                except OSError:
                    pass


class SSHProbe(unittest.TestCase):
    def test_kexinit_with_pq_names(self):
        srv = FakeSSH(["mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group1-sha1", "ext-info-s",
                       "kex-strict-s-v00@openssh.com"], ["ssh-mldsa44-ed25519", "ssh-ed25519"],
                      ["aes256-gcm@openssh.com", "3des-cbc"])
        srv.start()
        try:
            f, r = anchors.probe_ssh(f"127.0.0.1:{srv.port}", timeout=3)
        finally:
            srv.sock.close()
        self.assertEqual(r["banner"], "SSH-2.0-FakeSSH_1.0")
        got = {(x.family, x.param, x.priority) for x in f if "offered" in x.evidence}
        self.assertIn(("HYBRID-KEM", "mlkem768x25519-sha256", "ready"), got)
        self.assertIn(("X25519", "X25519", "suspect-now"), got)
        self.assertIn(("DH", "1024", "fix-now"), got)
        self.assertIn(("3DES", "3des-cbc", "fix-now"), got)
        self.assertFalse(any("ext-info" in (x.param or "") or "strict" in (x.param or "") for x in f))
        fallback = [x for x in f if x.family == "X25519"]
        self.assertTrue(fallback and "fallback" in fallback[0].note)
        # ssh-keyscan cannot read a fake server, so the offered host key names stay
        self.assertIn(("HYBRID-SIG", "ML-DSA-44 + ed25519", "ready"), got)

    def test_closed_port_is_an_error_not_a_crash(self):
        f, r = anchors.probe_ssh(f"127.0.0.1:{free_port()}", timeout=1)
        self.assertEqual(f, [])
        self.assertIn("error", r)

    @unittest.skipUnless(SSHD and shutil.which("ssh-keygen"), "needs sshd and ssh-keygen")
    def test_real_sshd_host_keys(self):
        d = tempfile.mkdtemp(prefix="p256check-sshd-")
        for t, b in (("ed25519", None), ("rsa", "3072"), ("ecdsa", "384")):
            subprocess.run(["ssh-keygen", "-q", "-t", t, "-N", "", "-f", f"{d}/hk_{t}"] + (["-b", b] if b else []),
                           check=True)
        port = free_port()
        with open(f"{d}/sshd_config", "w") as fh:
            fh.write(f"Port {port}\nListenAddress 127.0.0.1\nPidFile {d}/pid\nUsePAM no\nStrictModes no\n"
                     + "".join(f"HostKey {d}/hk_{t}\n" for t in ("ed25519", "rsa", "ecdsa")))
        p = subprocess.Popen([SSHD, "-D", "-e", "-f", f"{d}/sshd_config"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        try:
            if not wait_port(port):
                self.skipTest("sshd did not start (may need privileges here)")
            f, r = anchors.probe_ssh(f"127.0.0.1:{port}", timeout=4)
        finally:
            p.kill()
            p.wait()
        keys = {(x.family, x.param, x.priority) for x in f if x.evidence.startswith("SSH host key (")}
        self.assertIn(("RSA", "3072", "medium"), keys)
        self.assertIn(("ECDSA", "P-384", "medium"), keys)
        self.assertIn(("EdDSA", "Ed25519", "suspect-now"), keys)
        # the real RSA key replaces the size-less "rsa-sha2-512 offered" rows
        self.assertFalse(any(x.family == "RSA" and x.param is None for x in f))


# ---------------------------------------------------------------- JWKS

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


JWKS = {"keys": [
    {"kty": "RSA", "kid": "r1", "alg": "RS256", "use": "sig", "n": b64u(b"\xc1" + os.urandom(255)), "e": "AQAB"},
    {"kty": "RSA", "kid": "r2", "alg": "RS256", "n": b64u(b"\x00\xc1" + os.urandom(383)), "e": "AQAB"},
    {"kty": "EC", "kid": "e1", "crv": "P-256", "alg": "ES256", "x": "AA", "y": "AA"},
    {"kty": "EC", "kid": "e2", "crv": "P-384", "alg": "ES384", "x": "AA", "y": "AA"},
    {"kty": "OKP", "kid": "o1", "crv": "Ed25519", "x": "AA"},
    {"kty": "AKP", "kid": "m1", "alg": "ML-DSA-65", "pub": "AA"},
    {"kty": "EC", "kid": "x1", "crv": "P-256", "use": "enc", "x": "AA", "y": "AA"},
]}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = f"http://127.0.0.1:{self.server.server_address[1]}"
        if self.path == "/.well-known/openid-configuration":
            body = {"issuer": host, "jwks_uri": host + "/keys",
                    "id_token_signing_alg_values_supported": ["RS256", "ES256", "EdDSA", "HS256", "PS512"]}
        elif self.path == "/keys":
            body = JWKS
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class JWKSProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_discovery_and_keys(self):
        f, r = anchors.probe_jwks(self.base, timeout=3)
        self.assertEqual(r["jwks_uri"], self.base + "/keys")
        got = {(x.family, x.param, x.role, x.priority) for x in f}
        self.assertIn(("RSA", "2048", C.SIG, "high"), got)
        self.assertIn(("RSA", "3072", C.SIG, "medium"), got)        # leading zero byte not counted
        self.assertIn(("ECDSA", "P-256", C.SIG, "suspect-now"), got)
        self.assertIn(("ECDSA", "P-384", C.SIG, "medium"), got)
        self.assertIn(("EdDSA", "Ed25519", C.SIG, "suspect-now"), got)
        self.assertIn(("ML-DSA", "ML-DSA-65", C.SIG, "ready"), got)
        self.assertIn(("ECDH", "P-256", C.KEX, "suspect-now"), got)
        # advertised algorithms (RS256, PS512) are not repeated when a key of that family is published
        self.assertFalse(any(x.evidence.startswith("discovery") and x.family == "RSA" for x in f))
        self.assertEqual(len(r["keys"]), 7)

    def test_direct_jwks_url(self):
        f, r = anchors.probe_jwks(self.base + "/keys", timeout=3)
        self.assertEqual(len(r["keys"]), 7)

    def test_nothing_there(self):
        f, r = anchors.probe_jwks(f"http://127.0.0.1:{free_port()}", timeout=1)
        self.assertEqual(f, [])
        self.assertTrue(r["not_found"])


# ---------------------------------------------------------------- DNSSEC

def _rr_dnskey(flags, alg, pub):
    rd = struct.pack(">HBB", flags, 3, alg) + pub
    return b"\xc0\x0c" + struct.pack(">HHIH", 48, 1, 3600, len(rd)) + rd


def _rsa_pub(bits):
    return b"\x03\x01\x00\x01" + b"\xc3" + os.urandom(bits // 8 - 1)


def dns_answer(query, rrs, tc=False):
    qid = query[:2]
    qend = 12
    while query[qend]:
        qend += 1 + query[qend]
    question = query[12:qend + 5]
    flags = 0x8180 | (0x0200 if tc else 0)
    return qid + struct.pack(">HHHHH", flags, 1, 0 if tc else len(rrs), 0, 0) + question + (b"" if tc else b"".join(rrs))


RRS = [_rr_dnskey(257, 8, _rsa_pub(2048)), _rr_dnskey(256, 8, _rsa_pub(1024)), _rr_dnskey(256, 8, _rsa_pub(1024)),
       _rr_dnskey(257, 13, os.urandom(64)), _rr_dnskey(256, 15, os.urandom(32)), _rr_dnskey(256, 5, _rsa_pub(2048))]


class FakeDNS:
    """UDP answers (optionally truncated) plus a TCP listener on the same port."""

    def __init__(self, truncate):
        self.truncate = truncate
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(2)
        self.tcp_used = False
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def _udp(self):
        try:
            q, addr = self.udp.recvfrom(4096)
            self.udp.sendto(dns_answer(q, RRS, tc=self.truncate), addr)
        except OSError:
            pass

    def _tcp(self):
        try:
            c, _ = self.tcp.accept()
            with c:
                ln = struct.unpack(">H", c.recv(2))[0]
                q = c.recv(ln)
                a = dns_answer(q, RRS)
                self.tcp_used = True
                c.sendall(struct.pack(">H", len(a)) + a)
        except OSError:
            pass

    def close(self):
        self.udp.close()
        self.tcp.close()


class DNSSECProbe(unittest.TestCase):
    def check(self, f, r):
        self.assertTrue(r["signed"])
        got = {(x.family, x.param, x.priority) for x in f}
        self.assertIn(("RSA", "2048", "high"), got)
        self.assertIn(("RSA", "1024", "fix-now"), got)
        self.assertIn(("ECDSA", "P-256", "suspect-now"), got)
        self.assertIn(("EdDSA", "Ed25519", "suspect-now"), got)
        self.assertIn(("SHA1", "RSASHA1", "fix-now"), got)           # algorithm 5 signs with SHA-1
        self.assertEqual(sum(1 for x in f if x.param == "1024"), 1)   # two identical ZSKs reported once
        ksk = [x for x in f if "KSK" in x.evidence and x.family == "RSA"]
        self.assertTrue(ksk and "rollover" in ksk[0].note)

    def test_udp(self):
        srv = FakeDNS(truncate=False)
        try:
            self.check(*anchors.probe_dnssec("example.test", "127.0.0.1", timeout=3, port=srv.port))
        finally:
            srv.close()

    def test_truncated_falls_back_to_tcp(self):
        srv = FakeDNS(truncate=True)
        try:
            self.check(*anchors.probe_dnssec("example.test.", "127.0.0.1", timeout=3, port=srv.port))
            self.assertTrue(srv.tcp_used)
        finally:
            srv.close()

    def test_query_encoding(self):
        q = []
        orig = socket.socket.sendto

        def spy(self, data, addr):
            q.append(data)
            raise OSError("stop")
        socket.socket.sendto = spy
        try:
            anchors.probe_dnssec(".", "127.0.0.1", timeout=1)
            anchors.probe_dnssec("a.bc", "127.0.0.1", timeout=1)
        finally:
            socket.socket.sendto = orig
        self.assertEqual(q[0][12:17], b"\x00\x00\x30\x00\x01")         # root name, type DNSKEY, class IN
        self.assertEqual(q[1][12:18], b"\x01a\x02bc\x00")
        self.assertEqual(q[0][-11:-8], b"\x00\x00\x29")                 # EDNS OPT record
        self.assertEqual(q[0][-4] & 0x80, 0x80)                          # DO bit (OPT TTL flags)


# ---------------------------------------------------------------- TLS chain

@unittest.skipUnless(HAVE_OPENSSL, "needs the openssl tool")
class TLSChain(unittest.TestCase):
    def test_chain_positions_and_no_duplicate_signature_rows(self):
        d = tempfile.mkdtemp(prefix="p256check-chain-")

        def run(*a):
            subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "root.key",
            "-out", "root.pem", "-subj", "/CN=Root P384", "-days", "3650")
        run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "int.key", "-out", "int.csr", "-subj", "/CN=Int RSA")
        with open(f"{d}/ca.ext", "w") as fh:
            fh.write("basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n")
        run("x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial",
            "-out", "int.pem", "-days", "1800", "-extfile", "ca.ext")
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "leaf.key",
            "-out", "leaf.csr", "-subj", "/CN=localhost")
        run("x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial",
            "-out", "leaf.pem", "-days", "90")
        port = free_port()

        def serve(chainfile):
            return subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", "leaf.pem", "-key",
                                     "leaf.key", "-cert_chain", chainfile, "-quiet"], cwd=d,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(f"{d}/full.pem", "w") as fh, open(f"{d}/int.pem") as a, open(f"{d}/root.pem") as b:
            fh.write(a.read() + b.read())
        p = serve("full.pem")
        try:
            self.assertTrue(wait_port(port))
            f, r = tls.probe(f"127.0.0.1:{port}")
        finally:
            p.kill()
            p.wait()
        if not hasattr(__import__("ssl").SSLSocket, "get_unverified_chain"):
            self.skipTest("Python < 3.13: leaf only")
        self.assertEqual(r["chain"], ["leaf", "intermediate", "root"])
        certs = {(x.extra.get("position"), x.family, x.param, x.priority) for x in f if x.extra.get("position")}
        self.assertEqual(certs, {("leaf", "ECDSA", "P-256", "suspect-now"), ("intermediate", "RSA", "2048", "high"),
                                 ("root", "ECDSA", "P-384", "medium")})

        # without the root the leaf's chain ends at the intermediate, whose signer is not sent
        p = serve("int.pem")
        try:
            self.assertTrue(wait_port(port))
            f, r = tls.probe(f"127.0.0.1:{port}")
        finally:
            p.kill()
            p.wait()
        self.assertEqual(r["chain"], ["leaf", "intermediate"])
        sig = [x for x in f if x.extra.get("kind") == "certificate-signature"]
        self.assertEqual(len(sig), 1)
        self.assertIn("does not send", sig[0].note)


class CLI(unittest.TestCase):
    def test_profile_and_fail_on_suspect(self):
        from p256check.__main__ import main
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n")
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["scan", d, "--no-write", "--fail-on", "suspect-now"]), 1)
            self.assertEqual(main(["scan", d, "--no-write", "--fail-on", "suspect-now", "--profile", "pqc"]), 0)
            self.assertEqual(main(["scan", d, "--no-write", "--fail-on", "medium", "--profile", "pqc"]), 1)
        profiles.set_profile("dec2026")


if __name__ == "__main__":
    unittest.main()
