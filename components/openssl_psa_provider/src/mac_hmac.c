#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <psa/crypto.h>

extern const OSSL_DISPATCH psa_hmac_sha256_functions[];

typedef struct {
    psa_key_id_t key_id;
    int owns_key;
    psa_mac_operation_t op;
    int op_active;
    size_t key_len;
} psa_hmac_ctx;

static void *hmac_newctx(void *provctx)
{
    psa_hmac_ctx *ctx = OPENSSL_zalloc(sizeof(*ctx));

    (void)provctx;
    if (ctx != NULL) {
        ctx->key_id = PSA_KEY_ID_NULL;
        ctx->op = psa_mac_operation_init();
    }
    return ctx;
}

static void hmac_freectx(void *vctx)
{
    psa_hmac_ctx *ctx = vctx;

    if (ctx == NULL) {
        return;
    }
    if (ctx->op_active) {
        (void)psa_mac_abort(&ctx->op);
    }
    if (ctx->key_id != PSA_KEY_ID_NULL && ctx->owns_key) {
        (void)psa_destroy_key(ctx->key_id);
    }
    OPENSSL_free(ctx);
}

static int hmac_set_ctx_params(void *vctx, const OSSL_PARAM params[]);

static int hmac_import_key(psa_hmac_ctx *ctx, const unsigned char *key,
                           size_t keylen)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    if (key == NULL || keylen == 0) {
        return 0;
    }
    if (ctx->key_id != PSA_KEY_ID_NULL && ctx->owns_key) {
        (void)psa_destroy_key(ctx->key_id);
        ctx->key_id = PSA_KEY_ID_NULL;
    }

    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, keylen * 8);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    status = psa_import_key(&attr, key, keylen, &ctx->key_id);
    if (status != PSA_SUCCESS) {
        return 0;
    }
    ctx->owns_key = 1;
    ctx->key_len = keylen;
    return 1;
}

static int hmac_init(void *vctx, const unsigned char *key, size_t keylen,
                     const OSSL_PARAM params[])
{
    psa_hmac_ctx *ctx = vctx;
    psa_status_t status;

    if (ctx == NULL) {
        return 0;
    }
    if (ctx->op_active) {
        (void)psa_mac_abort(&ctx->op);
        ctx->op = psa_mac_operation_init();
        ctx->op_active = 0;
    }
    if (key != NULL && !hmac_import_key(ctx, key, keylen)) {
        return 0;
    }
    if (!hmac_set_ctx_params(ctx, params)) {
        return 0;
    }
    if (ctx->key_id == PSA_KEY_ID_NULL) {
        return 0;
    }
    status = psa_mac_sign_setup(&ctx->op, ctx->key_id,
                                PSA_ALG_HMAC(PSA_ALG_SHA_256));
    if (status != PSA_SUCCESS) {
        return 0;
    }
    ctx->op_active = 1;
    return 1;
}

static int hmac_update(void *vctx, const unsigned char *data, size_t datalen)
{
    psa_hmac_ctx *ctx = vctx;

    if (ctx == NULL || !ctx->op_active) {
        return 0;
    }
    if (datalen == 0) {
        return 1;
    }
    if (data == NULL) {
        return 0;
    }
    return psa_mac_update(&ctx->op, data, datalen) == PSA_SUCCESS;
}

static int hmac_final(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize)
{
    psa_hmac_ctx *ctx = vctx;
    size_t len = 0;
    psa_status_t status;

    if (ctx == NULL || outl == NULL || !ctx->op_active) {
        return 0;
    }
    if (out == NULL) {
        *outl = 32;
        return 1;
    }
    if (outsize < 32) {
        return 0;
    }
    status = psa_mac_sign_finish(&ctx->op, out, outsize, &len);
    ctx->op_active = 0;
    ctx->op = psa_mac_operation_init();
    if (status != PSA_SUCCESS || len != 32) {
        return 0;
    }
    *outl = len;
    return 1;
}

static int hmac_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    psa_hmac_ctx *ctx = vctx;
    OSSL_PARAM *p;

    if (ctx == NULL) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 32)) {
        return 0;
    }
    (void)ctx;
    return 1;
}

static const OSSL_PARAM *hmac_gettable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)ctx;
    (void)provctx;
    return table;
}

static int hmac_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    psa_hmac_ctx *ctx = vctx;
    const OSSL_PARAM *p;
    const void *key = NULL;
    size_t keylen = 0;
    const char *digest = NULL;

    if (ctx == NULL) {
        return 0;
    }
    if (params == NULL) {
        return 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_DIGEST);
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &digest) || digest == NULL) {
            return 0;
        }
        if (OPENSSL_strcasecmp(digest, "SHA256") != 0
            && OPENSSL_strcasecmp(digest, "SHA2-256") != 0
            && OPENSSL_strcasecmp(digest, "SHA-256") != 0) {
            return 0;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &key, &keylen)
            || !hmac_import_key(ctx, key, keylen)) {
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM *hmac_settable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    (void)ctx;
    (void)provctx;
    return table;
}

const OSSL_DISPATCH psa_hmac_sha256_functions[] = {
    { OSSL_FUNC_MAC_NEWCTX, (void (*)(void))hmac_newctx },
    { OSSL_FUNC_MAC_FREECTX, (void (*)(void))hmac_freectx },
    { OSSL_FUNC_MAC_INIT, (void (*)(void))hmac_init },
    { OSSL_FUNC_MAC_UPDATE, (void (*)(void))hmac_update },
    { OSSL_FUNC_MAC_FINAL, (void (*)(void))hmac_final },
    { OSSL_FUNC_MAC_GET_CTX_PARAMS, (void (*)(void))hmac_get_ctx_params },
    { OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS,
      (void (*)(void))hmac_gettable_ctx_params },
    { OSSL_FUNC_MAC_SET_CTX_PARAMS, (void (*)(void))hmac_set_ctx_params },
    { OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS,
      (void (*)(void))hmac_settable_ctx_params },
    OSSL_DISPATCH_END
};
