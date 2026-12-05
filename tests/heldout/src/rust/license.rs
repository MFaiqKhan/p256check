use rand::rngs::OsRng;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

const LICENSE_KEY_BITS: usize = 2048;

pub fn new_license_key() -> rsa::Result<RsaPrivateKey> {
    RsaPrivateKey::new(&mut OsRng, LICENSE_KEY_BITS)
}

pub fn sign_license(key: RsaPrivateKey, body: &[u8]) -> Vec<u8> {
    let signer = SigningKey::<Sha256>::new(key);
    signer.sign_with_rng(&mut OsRng, body).to_vec()
}

pub fn seal_for(pub_key: &RsaPublicKey, secret: &[u8]) -> rsa::Result<Vec<u8>> {
    pub_key.encrypt(&mut OsRng, Oaep::new::<Sha256>(), secret)
}
