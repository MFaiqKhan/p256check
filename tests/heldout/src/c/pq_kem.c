#include <openssl/crypto.h>
#include <openssl/evp.h>

/* Round trip with OpenSSL 3.5 ML-KEM: encapsulate to our own key, decapsulate, compare. */
int mlkem_selftest(void)
{
    EVP_PKEY *kp = NULL;
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL;
    size_t ctlen = 0, sslen = 0, ss2len = 0;
    int ok = 0;

    gctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (gctx == NULL || EVP_PKEY_keygen_init(gctx) <= 0 || EVP_PKEY_generate(gctx, &kp) <= 0)
        goto end;

    ectx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
    if (ectx == NULL || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
        || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &sslen) <= 0)
        goto end;
    ct = OPENSSL_malloc(ctlen);
    ss = OPENSSL_malloc(sslen);
    if (ct == NULL || ss == NULL || EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss, &sslen) <= 0)
        goto end;

    dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
    if (dctx == NULL || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
        || EVP_PKEY_decapsulate(dctx, NULL, &ss2len, ct, ctlen) <= 0)
        goto end;
    ss2 = OPENSSL_malloc(ss2len);
    if (ss2 == NULL || EVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen) <= 0)
        goto end;
    ok = (sslen == ss2len && CRYPTO_memcmp(ss, ss2, sslen) == 0);
end:
    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, sslen);
    OPENSSL_clear_free(ss2, ss2len);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(kp);
    return ok;
}
