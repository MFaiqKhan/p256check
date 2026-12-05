const RSA_OAEP = {
  name: 'RSA-OAEP',
  modulusLength: 3072,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};

export async function createWrappingKey() {
  return window.crypto.subtle.generateKey(RSA_OAEP, true, ['wrapKey', 'unwrapKey']);
}

export async function wrapAesKey(aesKey, wrappingPublicKey) {
  return window.crypto.subtle.wrapKey('raw', aesKey, wrappingPublicKey, { name: 'RSA-OAEP' });
}

export async function deviceKey() {
  return window.crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
}

export async function legacyFingerprint(spki) {
  const digest = await window.crypto.subtle.digest('SHA-1', spki);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join(':');
}

export async function partnerVerify(publicKey, signature, data) {
  return window.crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, signature, data);
}
