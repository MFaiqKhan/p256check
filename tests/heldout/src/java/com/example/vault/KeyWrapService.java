package com.example.vault;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class KeyWrapService {
    private static final int MODULUS_BITS = 3072;
    private static final String WRAP_TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    public KeyPair newKeyPair() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(MODULUS_BITS);
        return gen.generateKeyPair();
    }

    public byte[] wrap(PublicKey recipient, SecretKey dataKey) throws GeneralSecurityException {
        Cipher rsa = Cipher.getInstance(WRAP_TRANSFORM);
        rsa.init(Cipher.WRAP_MODE, recipient);
        return rsa.wrap(dataKey);
    }

    public SecretKey unwrap(PrivateKey own, byte[] wrapped) throws GeneralSecurityException {
        Cipher rsa = Cipher.getInstance(WRAP_TRANSFORM);
        rsa.init(Cipher.UNWRAP_MODE, own);
        return (SecretKey) rsa.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
    }
}
