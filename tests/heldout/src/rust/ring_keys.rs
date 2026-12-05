use ring::error::Unspecified;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair};
use ring::{agreement, digest};

pub fn new_ecdsa_pkcs8(rng: &SystemRandom) -> Result<Vec<u8>, Unspecified> {
    let doc = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, rng)?;
    Ok(doc.as_ref().to_vec())
}

pub fn new_ed25519_pkcs8(rng: &SystemRandom) -> Result<Vec<u8>, Unspecified> {
    let doc = Ed25519KeyPair::generate_pkcs8(rng)?;
    Ok(doc.as_ref().to_vec())
}

pub fn verify_partner(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key)
        .verify(msg, sig)
        .is_ok()
}

pub fn ephemeral(rng: &SystemRandom) -> Result<agreement::EphemeralPrivateKey, Unspecified> {
    agreement::EphemeralPrivateKey::generate(&agreement::X25519, rng)
}

pub fn legacy_fingerprint(der: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der)
}
