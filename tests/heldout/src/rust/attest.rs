use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::{ecdh::EphemeralSecret, PublicKey};
use rand_core::OsRng;

pub struct Attestor {
    key: SigningKey,
}

impl Attestor {
    pub fn new() -> Self {
        Self { key: SigningKey::random(&mut OsRng) }
    }

    pub fn attest(&self, evidence: &[u8]) -> Signature {
        self.key.sign(evidence)
    }

    pub fn verifier(&self) -> VerifyingKey {
        *self.key.verifying_key()
    }
}

pub fn check(vk: &VerifyingKey, evidence: &[u8], sig: &Signature) -> bool {
    vk.verify(evidence, sig).is_ok()
}

pub fn session_secret(peer: &PublicKey) -> [u8; 32] {
    let eph = EphemeralSecret::random(&mut OsRng);
    let shared = eph.diffie_hellman(peer);
    (*shared.raw_secret_bytes()).into()
}
