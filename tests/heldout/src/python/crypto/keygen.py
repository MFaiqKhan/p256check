"""Key helpers for release signing and device reports."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec as elliptic
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DEFAULT_RSA_BITS = 3072
PUBLIC_EXPONENT = 65537


def new_rsa_signing_key(bits: int = DEFAULT_RSA_BITS):
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)


def sign_release(key, payload: bytes) -> bytes:
    return key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def new_device_key():
    return elliptic.generate_private_key(elliptic.SECP384R1())


def sign_device_report(key, report: bytes) -> bytes:
    return key.sign(report, elliptic.ECDSA(hashes.SHA384()))


def export_public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
