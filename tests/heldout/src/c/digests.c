#include <openssl/evp.h>
#include <openssl/sha.h>

int file_md5(const unsigned char *data, size_t len, unsigned char out[16])
{
    EVP_MD *md = EVP_MD_fetch(NULL, "MD5", NULL);
    unsigned int outlen = 0;
    int ok = md != NULL && EVP_Digest(data, len, out, &outlen, md, NULL) == 1;
    EVP_MD_free(md);
    return ok;
}

unsigned char *sha1_of(const unsigned char *d, size_t n, unsigned char *out)
{
    return SHA1(d, n, out);
}

/* Archive format versions: 1 = 2009 tooling, 2 = 2012, 3 = 2015, 4 = current. */
const EVP_CIPHER *archive_cipher(int version)
{
    switch (version) {
    case 1:
        return EVP_rc4();
    case 2:
        return EVP_des_cbc();
    case 3:
        return EVP_des_ede3_cbc();
    default:
        return EVP_aes_256_gcm();
    }
}
