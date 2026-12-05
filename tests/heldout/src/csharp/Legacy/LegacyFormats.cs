using System;
using System.Security.Cryptography;

namespace Contoso.Legacy;

/// <summary>Readers for files written by the 2012 desktop client.</summary>
public static class LegacyFormats
{
    public static string Md5Hex(byte[] data) => Convert.ToHexString(MD5.HashData(data));

    public static byte[] Sha1(byte[] data)
    {
        using var sha = SHA1.Create();
        return sha.ComputeHash(data);
    }

    public static byte[] DecryptV2(byte[] key, byte[] iv, byte[] ciphertext)
    {
        using var tdes = TripleDES.Create();
        tdes.Key = key;
        return tdes.DecryptCbc(ciphertext, iv);
    }

    public static byte[] DecryptV1(byte[] key, byte[] iv, byte[] ciphertext)
    {
        using var des = DES.Create();
        des.Key = key;
        return des.DecryptCbc(ciphertext, iv);
    }
}
