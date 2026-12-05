"""Post-quantum handshake prototype (liboqs-python)."""
import oqs

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


def server_keypair():
    kem = oqs.KeyEncapsulation(KEM_ALG)
    public_key = kem.generate_keypair()
    return kem, public_key


def client_encapsulate(server_public: bytes):
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        ciphertext, shared_secret = kem.encap_secret(server_public)
    return ciphertext, shared_secret


def server_decapsulate(kem, ciphertext: bytes) -> bytes:
    return kem.decap_secret(ciphertext)


def sign_transcript(transcript: bytes):
    with oqs.Signature(SIG_ALG) as signer:
        public_key = signer.generate_keypair()
        return public_key, signer.sign(transcript)
