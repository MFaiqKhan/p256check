package com.example.mesh;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

final class BcPrimitives {
    private static final SecureRandom RNG = new SecureRandom();

    static AsymmetricCipherKeyPair nodeKeys() {
        Ed25519KeyPairGenerator g = new Ed25519KeyPairGenerator();
        g.init(new Ed25519KeyGenerationParameters(RNG));
        return g.generateKeyPair();
    }

    static byte[] sign(AsymmetricCipherKeyPair kp, byte[] msg) {
        Ed25519Signer s = new Ed25519Signer();
        s.init(true, kp.getPrivate());
        s.update(msg, 0, msg.length);
        return s.generateSignature();
    }

    static AsymmetricCipherKeyPair bridgeKeys(int bits) {
        RSAKeyPairGenerator g = new RSAKeyPairGenerator();
        g.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), RNG, bits, 100));
        return g.generateKeyPair();
    }

    static byte[] md5(byte[] in) {
        MD5Digest d = new MD5Digest();
        byte[] out = new byte[d.getDigestSize()];
        d.update(in, 0, in.length);
        d.doFinal(out, 0);
        return out;
    }
}
