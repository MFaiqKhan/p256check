const crypto = require('crypto');

// Gravatar wants an MD5 of the trimmed, lowercased email address.
function gravatarUrl(email) {
  const h = crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
  return `https://www.gravatar.com/avatar/${h}?d=identicon`;
}

function etagFor(body) {
  return '"' + crypto.createHash('sha1').update(body).digest('base64') + '"';
}

const LEGACY_CIPHER = 'des-ede3-cbc';

function decryptLegacyCookie(key, iv, data) {
  const d = crypto.createDecipheriv(LEGACY_CIPHER, key, iv);
  return Buffer.concat([d.update(data), d.final()]).toString('utf8');
}

function ephemeralDh() {
  const dh = crypto.createDiffieHellman(2048);
  return { dh, publicKey: dh.generateKeys() };
}

function legacyEcdh(peerPublic) {
  const ecdh = crypto.createECDH('secp384r1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublic);
}

module.exports = { gravatarUrl, etagFor, decryptLegacyCookie, ephemeralDh, legacyEcdh };
