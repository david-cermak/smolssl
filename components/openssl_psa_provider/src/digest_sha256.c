#include <stddef.h>
#include <stdint.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <psa/crypto.h>

#if defined(PSA_WANT_ALG_SHA_256)

#define PSA_SHA256_DIGEST_SIZE 32u
#define PSA_SHA256_BLOCK_SIZE  64u

typedef struct {
    psa_hash_operation_t op;
    int active;
} psa_sha256_ctx;

static void psa_sha256_ctx_reset(psa_sha256_ctx *ctx)
{
    ctx->op = psa_hash_operation_init();
    ctx->active = 0;
}

static int psa_sha256_error(psa_status_t status, const char *operation)
{
    ERR_raise_data(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR,
                   "PSA SHA-256 %s failed (status=%d)",
                   operation, (int)status);
    return 0;
}

static int psa_sha256_abort_with_error(psa_sha256_ctx *ctx,
                                       psa_status_t status,
                                       const char *operation)
{
    (void)psa_hash_abort(&ctx->op);
    psa_sha256_ctx_reset(ctx);
    return psa_sha256_error(status, operation);
}

static void *psa_sha256_newctx(void *provctx)
{
    psa_sha256_ctx *ctx;

    (void)provctx;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    psa_sha256_ctx_reset(ctx);
    return ctx;
}

static void psa_sha256_freectx(void *vctx)
{
    psa_sha256_ctx *ctx = vctx;

    if (ctx == NULL)
        return;

    if (ctx->active)
        (void)psa_hash_abort(&ctx->op);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *psa_sha256_dupctx(void *vctx)
{
    psa_sha256_ctx *src = vctx;
    psa_sha256_ctx *dst;
    psa_status_t status;

    if (src == NULL)
        return NULL;

    dst = OPENSSL_malloc(sizeof(*dst));
    if (dst == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    psa_sha256_ctx_reset(dst);
    if (!src->active)
        return dst;

    status = psa_hash_clone(&src->op, &dst->op);
    if (status != PSA_SUCCESS) {
        OPENSSL_clear_free(dst, sizeof(*dst));
        (void)psa_sha256_error(status, "clone");
        return NULL;
    }

    dst->active = 1;
    return dst;
}

static int psa_sha256_init(void *vctx, const OSSL_PARAM params[])
{
    psa_sha256_ctx *ctx = vctx;
    const OSSL_PARAM *p;
    size_t requested_size;
    psa_status_t status;

    if (ctx == NULL)
        return 0;

    p = OSSL_PARAM_locate_const(params, OSSL_DIGEST_PARAM_SIZE);
    if (p != NULL) {
        if (!OSSL_PARAM_get_size_t(p, &requested_size)
            || requested_size != PSA_SHA256_DIGEST_SIZE) {
            ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
            return 0;
        }
    }

    if (ctx->active) {
        status = psa_hash_abort(&ctx->op);
        psa_sha256_ctx_reset(ctx);
        if (status != PSA_SUCCESS)
            return psa_sha256_error(status, "abort");
    }

    status = psa_hash_setup(&ctx->op, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        psa_sha256_ctx_reset(ctx);
        return psa_sha256_error(status, "setup");
    }

    ctx->active = 1;
    return 1;
}

static int psa_sha256_update(void *vctx, const unsigned char *in, size_t inl)
{
    psa_sha256_ctx *ctx = vctx;
    psa_status_t status;

    if (ctx == NULL || !ctx->active)
        return 0;

    if (inl == 0)
        return 1;

    if (in == NULL) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    status = psa_hash_update(&ctx->op, in, inl);
    if (status != PSA_SUCCESS)
        return psa_sha256_abort_with_error(ctx, status, "update");

    return 1;
}

static int psa_sha256_final(void *vctx, unsigned char *out,
                            size_t *outl, size_t outsz)
{
    psa_sha256_ctx *ctx = vctx;
    psa_status_t status;
    size_t digest_len = 0;

    if (ctx == NULL || !ctx->active || out == NULL || outl == NULL)
        return 0;

    if (outsz < PSA_SHA256_DIGEST_SIZE) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    status = psa_hash_finish(&ctx->op, out, outsz, &digest_len);
    if (status != PSA_SUCCESS)
        return psa_sha256_abort_with_error(ctx, status, "finish");

    psa_sha256_ctx_reset(ctx);

    if (digest_len != PSA_SHA256_DIGEST_SIZE) {
        ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
        return 0;
    }

    *outl = digest_len;
    return 1;
}

static int psa_sha256_digest(void *provctx,
                             const unsigned char *in, size_t inl,
                             unsigned char *out, size_t *outl, size_t outsz)
{
    static const uint8_t empty_input = 0;
    const uint8_t *input = in;
    psa_status_t status;
    size_t digest_len = 0;

    (void)provctx;

    if (out == NULL || outl == NULL)
        return 0;

    if (outsz < PSA_SHA256_DIGEST_SIZE) {
        ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (in == NULL) {
        if (inl != 0) {
            ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_NULL_PARAMETER);
            return 0;
        }
        input = &empty_input;
    }

    status = psa_hash_compute(PSA_ALG_SHA_256, input, inl,
                              out, outsz, &digest_len);
    if (status != PSA_SUCCESS)
        return psa_sha256_error(status, "compute");

    if (digest_len != PSA_SHA256_DIGEST_SIZE) {
        ERR_raise(ERR_LIB_PROV, ERR_R_INTERNAL_ERROR);
        return 0;
    }

    *outl = digest_len;
    return 1;
}

static int psa_sha256_get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    if (p != NULL
        && !OSSL_PARAM_set_size_t(p, PSA_SHA256_DIGEST_SIZE))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    if (p != NULL
        && !OSSL_PARAM_set_size_t(p, PSA_SHA256_BLOCK_SIZE))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_XOF);
    if (p != NULL && !OSSL_PARAM_set_int(p, 0))
        return 0;

    return 1;
}

static const OSSL_PARAM psa_sha256_param_types[] = {
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
    OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *psa_sha256_gettable_params(void *provctx)
{
    (void)provctx;
    return psa_sha256_param_types;
}

const OSSL_DISPATCH psa_sha256_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))psa_sha256_newctx },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))psa_sha256_freectx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))psa_sha256_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))psa_sha256_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))psa_sha256_final },
    { OSSL_FUNC_DIGEST_DIGEST, (void (*)(void))psa_sha256_digest },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))psa_sha256_dupctx },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))psa_sha256_get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS,
      (void (*)(void))psa_sha256_gettable_params },
    OSSL_DISPATCH_END
};

#else

typedef int psa_sha256_disabled_translation_unit;

#endif /* PSA_WANT_ALG_SHA_256 */
