"""Ephemeral key agreement for the device pairing protocol."""
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"pairing-v2"


def _derive(shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO).derive(shared)


class PairingSession:
    def __init__(self, legacy_peer: bool = False):
        self.legacy = legacy_peer
        if legacy_peer:
            # old firmware only speaks NIST curves
            self._priv = ec.generate_private_key(ec.SECP256R1())
        else:
            self._priv = x25519.X25519PrivateKey.generate()

    def public_bytes(self) -> bytes:
        pub = self._priv.public_key()
        if self.legacy:
            return pub.public_bytes(ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)
        return pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

    def finish(self, peer_public) -> bytes:
        if self.legacy:
            shared = self._priv.exchange(ec.ECDH(), peer_public)
        else:
            shared = self._priv.exchange(peer_public)
        return _derive(shared)
