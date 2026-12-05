using System.Security.Cryptography;

namespace Contoso.Ecc;

public static class EcKeys
{
    public static ECDsa NewSigningKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public static byte[] SignHash(ECDsa key, byte[] hash) =>
        key.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);

    public static ECDiffieHellman NewAgreementKey()
    {
        var curve = ECCurve.NamedCurves.nistP256;
        return ECDiffieHellman.Create(curve);
    }

    public static byte[] Agree(ECDiffieHellman mine, ECDiffieHellmanPublicKey theirs) =>
        mine.DeriveKeyFromHash(theirs, HashAlgorithmName.SHA256);
}
