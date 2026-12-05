package com.example.firmware;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class RootOfTrust {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private RootOfTrust() {}

    public static KeyPair firmwareRootKey() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("SLH-DSA", "BC");
        kpg.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s, new SecureRandom());
        return kpg.generateKeyPair();
    }

    public static byte[] signImage(PrivateKey key, byte[] image) throws GeneralSecurityException {
        Signature sig = Signature.getInstance("SLH-DSA", "BC");
        sig.initSign(key);
        sig.update(image);
        return sig.sign();
    }
}
