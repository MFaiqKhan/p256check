use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;

/// Startup self-test: a fresh key pair must agree with itself.
pub fn kem_selftest() -> bool {
    let mut rng = OsRng;
    let (dk, ek) = MlKem768::generate(&mut rng);
    let (ct, k_send) = match ek.encapsulate(&mut rng) {
        Ok(v) => v,
        Err(_) => return false,
    };
    match dk.decapsulate(&ct) {
        Ok(k_recv) => k_send == k_recv,
        Err(_) => false,
    }
}

/// Bytes we publish so clients can encapsulate to us.
pub fn published_key() -> Vec<u8> {
    let (_dk, ek) = MlKem768::generate(&mut OsRng);
    ek.as_bytes().to_vec()
}
