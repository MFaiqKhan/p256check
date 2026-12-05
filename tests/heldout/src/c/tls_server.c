#include <stdio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* Key exchange: hybrid post-quantum first, classic groups as fallback. */
static const char *GROUPS = "X25519MLKEM768:X25519:P-256";
static const char *SIGALGS = "ed25519:ECDSA+SHA256:rsa_pss_rsae_sha256";

SSL_CTX *make_server_ctx(const char *cert_file, const char *key_file)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_set1_groups_list(ctx, GROUPS) != 1
        || SSL_CTX_set1_sigalgs_list(ctx, SIGALGS) != 1)
        goto err;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1
        || SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1)
        goto err;
    return ctx;
err:
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
}
