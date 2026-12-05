const crypto = require('node:crypto');

const RSA_BITS = 4096;

function rsaKeyPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: RSA_BITS,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

const { privateKey: receiptKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function signReceipt(receipt) {
  const signer = crypto.createSign('SHA256');
  signer.update(JSON.stringify(receipt));
  return signer.sign(receiptKey, 'base64');
}

function encryptForBackup(publicPem, data) {
  return crypto.publicEncrypt(
    { key: publicPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    data,
  );
}

function legacyVerify(publicPem, data, signature) {
  const verifier = crypto.createVerify('RSA-SHA1');
  verifier.update(data);
  return verifier.verify(publicPem, signature, 'base64');
}

module.exports = { rsaKeyPair, signReceipt, encryptForBackup, legacyVerify };
