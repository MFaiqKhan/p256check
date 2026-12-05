#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#define CA_KEY_BITS 3072

EVP_PKEY *gen_ca_key(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, CA_KEY_BITS) <= 0
        || EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY *gen_client_key(void)
{
    return EVP_RSA_gen(4096);
}

EVP_PKEY *gen_ec_key(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
}

EVP_PKEY *gen_x25519(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
}

EVP_PKEY *gen_ffdhe(void)
{
    EVP_PKEY *pkey = NULL;
    char group[] = "ffdhe2048";
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_params(ctx, params) <= 0
        || EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}
