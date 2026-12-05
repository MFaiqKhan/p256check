import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { x25519 } from '@noble/curves/ed25519';

// Hybrid: X25519 + ML-KEM-768, both secrets go into the KDF.
export function clientHello() {
  const kem = ml_kem768.keygen();
  const ecdhPriv = x25519.utils.randomPrivateKey();
  return { kem, ecdhPriv };
}

export function serverRespond(kemPublic: Uint8Array, clientX: Uint8Array) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPublic);
  const priv = x25519.utils.randomPrivateKey();
  const xSecret = x25519.getSharedSecret(priv, clientX);
  return { cipherText, secrets: [sharedSecret, xSecret] };
}

export function serverIdentity(seed: Uint8Array) {
  return ml_dsa65.keygen(seed);
}
