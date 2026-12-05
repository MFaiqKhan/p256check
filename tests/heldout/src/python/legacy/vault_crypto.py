"""Vault record encryption (pre-2019 formats still readable)."""
from Crypto.Cipher import ARC4, DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

KEY_SIZE = 2048


def make_vault_keypair():
    key = RSA.generate(KEY_SIZE)
    return key.export_key(), key.publickey().export_key()


def wrap_session_key(pub_pem: bytes, session_key: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(RSA.import_key(pub_pem))
    return cipher.encrypt(session_key)


def encrypt_record_v2(key24: bytes, data: bytes) -> bytes:
    iv = get_random_bytes(8)
    c = DES3.new(key24, DES3.MODE_CBC, iv)
    return iv + c.encrypt(pad(data, 8))


def decrypt_record_v2(key24: bytes, blob: bytes) -> bytes:
    c = DES3.new(key24, DES3.MODE_CBC, blob[:8])
    return unpad(c.decrypt(blob[8:]), 8)


def decrypt_stream_v1(key: bytes, blob: bytes) -> bytes:
    """Format v1 blobs (2014-2016) used RC4."""
    return ARC4.new(key).decrypt(blob)
