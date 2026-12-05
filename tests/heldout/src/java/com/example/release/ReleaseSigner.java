package com.example.release;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.NamedParameterSpec;

public final class ReleaseSigner {
    private static final String PQ_ALG = "ML-DSA";
    private static final String CLASSIC_ALG = "Ed25519";

    private ReleaseSigner() {}

    public static KeyPair pqKeys() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(PQ_ALG);
        kpg.initialize(NamedParameterSpec.ML_DSA_65);
        return kpg.generateKeyPair();
    }

    public static KeyPair classicKeys() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(CLASSIC_ALG).generateKeyPair();
    }

    /** Both signatures ship with every release so old installers keep working. */
    public static byte[][] signBoth(PrivateKey pq, PrivateKey classic, byte[] artifact)
            throws GeneralSecurityException {
        Signature a = Signature.getInstance(PQ_ALG);
        a.initSign(pq);
        a.update(artifact);
        Signature b = Signature.getInstance(CLASSIC_ALG);
        b.initSign(classic);
        b.update(artifact);
        return new byte[][] {a.sign(), b.sign()};
    }
}
