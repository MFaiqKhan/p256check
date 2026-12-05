#include <openssl/evp.h>

static const char *IMAGE_ALG = "ML-DSA-65";
static const char *ROOT_ALG = "SLH-DSA-SHA2-128s";

static EVP_PKEY *gen(const char *alg)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, alg);
}

int sign_blob(EVP_PKEY *key, const char *alg, const unsigned char *msg, size_t msglen,
              unsigned char **sig, size_t *siglen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *sa = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    int ok = 0;

    if (ctx == NULL || sa == NULL || EVP_PKEY_sign_message_init(ctx, sa, NULL) <= 0)
        goto end;
    if (EVP_PKEY_sign(ctx, NULL, siglen, msg, msglen) <= 0)
        goto end;
    if ((*sig = OPENSSL_malloc(*siglen)) == NULL)
        goto end;
    ok = EVP_PKEY_sign(ctx, *sig, siglen, msg, msglen) > 0;
end:
    EVP_SIGNATURE_free(sa);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int sign_release(const unsigned char *img, size_t n, unsigned char **sig, size_t *siglen)
{
    EVP_PKEY *k = gen(IMAGE_ALG);
    int ok = k != NULL && sign_blob(k, IMAGE_ALG, img, n, sig, siglen);
    EVP_PKEY_free(k);
    return ok;
}

EVP_PKEY *new_root_key(void)
{
    return gen(ROOT_ALG);
}
