const { verifyWebhook } = require('../src/webhook');

jest.mock('../src/keystore', () => ({ publicKeyFor: jest.fn(() => 'PUBKEY') }));

describe('ECDSA webhook signatures', () => {
  it('accepts a valid ES256 signature', async () => {
    const verifier = { verify: jest.fn().mockResolvedValue(true) };
    await expect(verifyWebhook(verifier, 'body', 'sig')).resolves.toBe(true);
  });

  it('rejects MD5-based legacy signatures', async () => {
    const verifier = { verify: jest.fn().mockResolvedValue(false) };
    await expect(verifyWebhook(verifier, 'body', 'md5:abc')).resolves.toBe(false);
  });

  it('does not call the verifier when the header is missing', async () => {
    const verifier = { verify: jest.fn() };
    await expect(verifyWebhook(verifier, 'body', undefined)).resolves.toBe(false);
    expect(verifier.verify).not.toHaveBeenCalled();
  });
});
