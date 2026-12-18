#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <psa/crypto.h>

#include "ecdsa_sig_codec.h"
#include "psa_ec_key.h"

extern const OSSL_DISPATCH psa_ecdsa_signature_functions[];

typedef struct {
    psa_ec_key *key;
    int operation; /* EVP_PKEY_OP_SIGNVERIFY bits from OpenSSL */
    char mdname[32];
    EVP_MD_CTX *mdctx;
    unsigned char *sig;
    size_t siglen;
} psa_ecdsa_ctx;

static void *ecdsa_newctx(void *provctx, const char *propq)
{
    psa_ecdsa_ctx *ctx = OPENSSL_zalloc(sizeof(*ctx));

    (void)provctx;
    (void)propq;
    return ctx;
}

static void ecdsa_freectx(void *vctx)
{
    psa_ecdsa_ctx *ctx = vctx;

    if (ctx == NULL) {
        return;
    }
    EVP_MD_CTX_free(ctx->mdctx);
    OPENSSL_free(ctx->sig);
    OPENSSL_free(ctx);
}

static int set_md_name(psa_ecdsa_ctx *ctx, const char *mdname)
{
    if (mdname == NULL || mdname[0] == '\0') {
        OPENSSL_strlcpy(ctx->mdname, "SHA256", sizeof(ctx->mdname));
        return 1;
    }
    if (OPENSSL_strcasecmp(mdname, "SHA256") != 0
        && OPENSSL_strcasecmp(mdname, "SHA2-256") != 0
        && OPENSSL_strcasecmp(mdname, "SHA-256") != 0) {
        return 0;
    }
    OPENSSL_strlcpy(ctx->mdname, "SHA256", sizeof(ctx->mdname));
    return 1;
}

static int ecdsa_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    psa_ecdsa_ctx *ctx = vctx;
    const OSSL_PARAM *p;
    const char *md = NULL;

    if (ctx == NULL) {
        return 0;
    }
    if (params == NULL) {
        return 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &md) || !set_md_name(ctx, md)) {
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM *ecdsa_settable_ctx_params(void *vctx,
                                                   void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_END
    };

    (void)vctx;
    (void)provctx;
    return table;
}

static int ecdsa_signverify_init(void *vctx, void *ec,
                                 const OSSL_PARAM params[], int operation)
{
    psa_ecdsa_ctx *ctx = vctx;
    psa_ec_key *key = ec;

    if (ctx == NULL || key == NULL) {
        return 0;
    }
    if (!psa_ec_key_materialize(key)) {
        return 0;
    }
    ctx->key = key;
    ctx->operation = operation;
    if (ctx->mdname[0] == '\0') {
        OPENSSL_strlcpy(ctx->mdname, "SHA256", sizeof(ctx->mdname));
    }
    return ecdsa_set_ctx_params(ctx, params);
}

static int ecdsa_sign_init(void *vctx, void *ec, const OSSL_PARAM params[])
{
    return ecdsa_signverify_init(vctx, ec, params, EVP_PKEY_OP_SIGN);
}

static int ecdsa_verify_init(void *vctx, void *ec, const OSSL_PARAM params[])
{
    return ecdsa_signverify_init(vctx, ec, params, EVP_PKEY_OP_VERIFY);
}

static int ecdsa_sign(void *vctx, unsigned char *sig, size_t *siglen,
                      size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    psa_ecdsa_ctx *ctx = vctx;
    unsigned char rs[64];
    size_t rs_len = sizeof(rs);
    unsigned char *der = NULL;
    size_t der_len = 0;
    psa_status_t status;

    if (ctx == NULL || ctx->key == NULL || siglen == NULL || tbs == NULL) {
        return 0;
    }
    if (!ctx->key->has_priv || tbslen != 32) {
        return 0;
    }
    if (!psa_ec_key_materialize(ctx->key)) {
        return 0;
    }

    status = psa_sign_hash(ctx->key->id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                           tbs, tbslen, rs, sizeof(rs), &rs_len);
    if (status != PSA_SUCCESS || rs_len != 64) {
        return 0;
    }
    if (!psa_ecdsa_p256_rs_to_der(rs, &der, &der_len)) {
        return 0;
    }
    if (sig == NULL) {
        *siglen = der_len;
        OPENSSL_free(der);
        return 1;
    }
    if (sigsize < der_len) {
        OPENSSL_free(der);
        return 0;
    }
    memcpy(sig, der, der_len);
    *siglen = der_len;
    OPENSSL_free(der);
    return 1;
}

static int ecdsa_verify(void *vctx, const unsigned char *sig, size_t siglen,
                        const unsigned char *tbs, size_t tbslen)
{
    psa_ecdsa_ctx *ctx = vctx;
    unsigned char rs[64];
    psa_status_t status;

    if (ctx == NULL || ctx->key == NULL || sig == NULL || tbs == NULL) {
        return 0;
    }
    if (tbslen != 32) {
        return 0;
    }
    if (!psa_ec_key_materialize(ctx->key)) {
        return 0;
    }
    if (!psa_ecdsa_der_to_p256_rs(sig, siglen, rs)) {
        return 0;
    }

    status = psa_verify_hash(ctx->key->id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                             tbs, tbslen, rs, sizeof(rs));
    return status == PSA_SUCCESS;
}

static int ecdsa_digest_signverify_init(void *vctx, const char *mdname,
                                        void *ec, const OSSL_PARAM params[],
                                        int operation)
{
    psa_ecdsa_ctx *ctx = vctx;
    EVP_MD *md;

    if (!ecdsa_signverify_init(vctx, ec, params, operation)) {
        return 0;
    }
    if (!set_md_name(ctx, mdname)) {
        return 0;
    }

    EVP_MD_CTX_free(ctx->mdctx);
    ctx->mdctx = EVP_MD_CTX_new();
    if (ctx->mdctx == NULL) {
        return 0;
    }

    /* Prefer PSA digest; fall back to any available SHA-256. */
    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    if (md == NULL) {
        md = EVP_MD_fetch(NULL, "SHA2-256", NULL);
    }
    if (md == NULL || EVP_DigestInit_ex2(ctx->mdctx, md, NULL) != 1) {
        EVP_MD_free(md);
        return 0;
    }
    EVP_MD_free(md);
    return 1;
}

static int ecdsa_digest_sign_init(void *vctx, const char *mdname, void *ec,
                                  const OSSL_PARAM params[])
{
    return ecdsa_digest_signverify_init(vctx, mdname, ec, params,
                                        EVP_PKEY_OP_SIGN);
}

static int ecdsa_digest_verify_init(void *vctx, const char *mdname, void *ec,
                                    const OSSL_PARAM params[])
{
    return ecdsa_digest_signverify_init(vctx, mdname, ec, params,
                                        EVP_PKEY_OP_VERIFY);
}

static int ecdsa_digest_update(void *vctx, const unsigned char *data,
                               size_t datalen)
{
    psa_ecdsa_ctx *ctx = vctx;

    if (ctx == NULL || ctx->mdctx == NULL) {
        return 0;
    }
    return EVP_DigestUpdate(ctx->mdctx, data, datalen) == 1;
}

static int ecdsa_digest_sign_final(void *vctx, unsigned char *sig,
                                   size_t *siglen, size_t sigsize)
{
    psa_ecdsa_ctx *ctx = vctx;
    unsigned char digest[32];
    unsigned int diglen = 0;

    if (ctx == NULL || ctx->mdctx == NULL) {
        return 0;
    }
    if (EVP_DigestFinal_ex(ctx->mdctx, digest, &diglen) != 1 || diglen != 32) {
        return 0;
    }
    return ecdsa_sign(ctx, sig, siglen, sigsize, digest, diglen);
}

static int ecdsa_digest_verify_final(void *vctx, const unsigned char *sig,
                                     size_t siglen)
{
    psa_ecdsa_ctx *ctx = vctx;
    unsigned char digest[32];
    unsigned int diglen = 0;

    if (ctx == NULL || ctx->mdctx == NULL) {
        return 0;
    }
    if (EVP_DigestFinal_ex(ctx->mdctx, digest, &diglen) != 1 || diglen != 32) {
        return 0;
    }
    return ecdsa_verify(ctx, sig, siglen, digest, diglen);
}

const OSSL_DISPATCH psa_ecdsa_signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))ecdsa_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))ecdsa_freectx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))ecdsa_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))ecdsa_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))ecdsa_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))ecdsa_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,
      (void (*)(void))ecdsa_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,
      (void (*)(void))ecdsa_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,
      (void (*)(void))ecdsa_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,
      (void (*)(void))ecdsa_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE,
      (void (*)(void))ecdsa_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,
      (void (*)(void))ecdsa_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,
      (void (*)(void))ecdsa_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,
      (void (*)(void))ecdsa_settable_ctx_params },
    OSSL_DISPATCH_END
};
