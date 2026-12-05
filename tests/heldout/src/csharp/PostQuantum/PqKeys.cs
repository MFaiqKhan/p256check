using System;
using System.Security.Cryptography;

namespace Contoso.PostQuantum;

public static class PqKeys
{
    public static (byte[] Ciphertext, byte[] Secret) EncapsulateTo(byte[] encapsulationKey)
    {
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey);
        peer.Encapsulate(out byte[] ciphertext, out byte[] secret);
        return (ciphertext, secret);
    }

    public static MLKem NewServerKey() => MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);

    public static byte[] SignManifest(byte[] manifest)
    {
        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException("ML-DSA needs OpenSSL 3.5+ or a recent Windows build");
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        return key.SignData(manifest);
    }
}
