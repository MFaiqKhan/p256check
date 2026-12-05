#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>

/* Kept for the 1.1.1-era HSM shim; do not use in new code. */
RSA *legacy_rsa_key(int bits)
{
    BIGNUM *e = BN_new();
    RSA *r = RSA_new();
    if (e == NULL || r == NULL || !BN_set_word(e, RSA_F4)
        || !RSA_generate_key_ex(r, bits, e, NULL)) {
        RSA_free(r);
        r = NULL;
    }
    BN_free(e);
    return r;
}

int legacy_rsa_sign(RSA *r, const unsigned char *dgst, unsigned char *sig, unsigned int *siglen)
{
    return RSA_sign(NID_sha256, dgst, 32, sig, siglen, r);
}

EC_KEY *legacy_ec_key(void)
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (k != NULL && EC_KEY_generate_key(k) != 1) {
        EC_KEY_free(k);
        k = NULL;
    }
    return k;
}

ECDSA_SIG *legacy_ec_sign(EC_KEY *k, const unsigned char *dgst, int len)
{
    return ECDSA_do_sign(dgst, len, k);
}
