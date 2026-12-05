package com.example.partner;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/** Old partner API (v1). Kept until the bank migrates. */
final class LegacyCrypto {
    private static final String SIG_ALG = "SHA1withRSA";
    private static final String CIPHER = "DESede/CBC/PKCS5Padding";

    private LegacyCrypto() {}

    static String md5Hex(byte[] in) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexFormat.of().formatHex(md.digest(in));
    }

    static boolean verifyPartner(PublicKey pk, byte[] data, byte[] sig) throws GeneralSecurityException {
        Signature v = Signature.getInstance(SIG_ALG);
        v.initVerify(pk);
        v.update(data);
        return v.verify(sig);
    }

    static byte[] decrypt(SecretKey key, byte[] iv, byte[] ct) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance(CIPHER);
        c.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
        return c.doFinal(ct);
    }
}
