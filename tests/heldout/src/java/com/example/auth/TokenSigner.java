package com.example.auth;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public final class TokenSigner {
    private static final String CURVE = "secp256r1";
    private static final String SIG_ALG = "SHA256withECDSA";

    private final KeyPair keyPair;

    public TokenSigner() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(CURVE));
        this.keyPair = kpg.generateKeyPair();
    }

    public byte[] sign(byte[] payload) throws GeneralSecurityException {
        Signature s = Signature.getInstance(SIG_ALG);
        s.initSign(keyPair.getPrivate());
        s.update(payload);
        return s.sign();
    }
}
