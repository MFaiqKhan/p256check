package com.example.pq;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

/** Server side of the ML-KEM handshake (JDK 24+, JEP 496). */
public final class PqKem {
    private PqKem() {}

    public static KeyPair serverKeys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");
        g.initialize(NamedParameterSpec.ML_KEM_768);
        return g.generateKeyPair();
    }

    public record Encapsulated(byte[] ciphertext, SecretKey key) {}

    public static Encapsulated clientEncapsulate(PublicKey serverPub) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated e = kem.newEncapsulator(serverPub).encapsulate();
        return new Encapsulated(e.encapsulation(), e.key());
    }

    public static SecretKey serverDecapsulate(KeyPair kp, byte[] ct) throws Exception {
        return KEM.getInstance("ML-KEM").newDecapsulator(kp.getPrivate()).decapsulate(ct);
    }
}
