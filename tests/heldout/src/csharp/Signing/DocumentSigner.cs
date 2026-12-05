using System;
using System.Security.Cryptography;

namespace Contoso.Signing;

public sealed class DocumentSigner : IDisposable
{
    private const int KeySize = 3072;
    private readonly RSA _rsa = RSA.Create(KeySize);

    public byte[] Sign(byte[] document) =>
        _rsa.SignData(document, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public bool Verify(byte[] document, byte[] signature) =>
        _rsa.VerifyData(document, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public byte[] WrapKey(byte[] aesKey) =>
        _rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256);

    public void Dispose() => _rsa.Dispose();
}
