const forge = require('node-forge');

const { pki, md } = forge;

function selfSigned(commonName, bits = 2048) {
  const keys = pki.rsa.generateKeyPair({ bits, e: 0x10001 });
  const cert = pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date();
  cert.validity.notAfter = new Date(Date.now() + 365 * 864e5);
  const attrs = [{ name: 'commonName', value: commonName }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.sign(keys.privateKey, md.sha256.create());
  return { cert: pki.certificateToPem(cert), key: pki.privateKeyToPem(keys.privateKey) };
}

function legacyChecksum(text) {
  const h = md.md5.create();
  h.update(text, 'utf8');
  return h.digest().toHex();
}

function thumbprint(certPem) {
  const der = forge.asn1.toDer(pki.certificateToAsn1(pki.certificateFromPem(certPem))).getBytes();
  return md.sha1.create().update(der).digest().toHex();
}

module.exports = { selfSigned, legacyChecksum, thumbprint };
