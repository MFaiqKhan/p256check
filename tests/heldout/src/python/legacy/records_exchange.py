"""Interop with the 2009-era records exchange (FIPS 186-2 era peers)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa

DH_GROUP_BITS = 2048
DSA_BITS = 2048


def exchange_params():
    return dh.generate_parameters(generator=2, key_size=DH_GROUP_BITS)


def agree(params, peer_public) -> bytes:
    private = params.generate_private_key()
    return private.exchange(peer_public)


def signing_key():
    return dsa.generate_private_key(key_size=DSA_BITS)


def sign_manifest(key, manifest: bytes) -> bytes:
    # the peers verify with SHA-1, we cannot change this side alone
    return key.sign(manifest, hashes.SHA1())
