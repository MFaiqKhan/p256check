"""Rotate the service signing key.

History: until v3 this generated a 1024-bit RSA key. Ed25519 since v4.
"""
import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x448


def new_signing_key():
    # key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return ed25519.Ed25519PrivateKey.generate()


def load_signing_key(raw: bytes):
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw)


def new_transport_key():
    return x448.X448PrivateKey.generate()


def main() -> None:
    parser = argparse.ArgumentParser(description="rotate keys (no RSA, no ECDSA)")
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    key = new_signing_key()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    args.out.write_bytes(pem)
    print(f"wrote new signing key to {args.out}")


if __name__ == "__main__":
    main()
