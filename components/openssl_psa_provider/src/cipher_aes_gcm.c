#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <psa/crypto.h>

extern const OSSL_DISPATCH psa_aes128_gcm_functions[];
extern const OSSL_DISPATCH psa_aes256_gcm_functions[];

#define PSA_GCM_IV_MAX 16
#define PSA_GCM_TAG_MAX 16

typedef struct {
    size_t keybits;
    psa_key_id_t key_id;
    int owns_key;
    int enc;
    int key_set;
    int iv_set;
    int tag_set;
    int op_active;
    int tls_mode;
    size_t iv_len;
    size_t tag_len;
    size_t tls_aad_pad;
    unsigned char iv[PSA_GCM_IV_MAX];
    unsigned char tag[PSA_GCM_TAG_MAX];
    unsigned char tls_aad[EVP_AEAD_TLS1_AAD_LEN];
    size_t tls_aad_len;
    psa_aead_operation_t op;
} psa_gcm_ctx;

static int gcm_set_ctx_params(void *vctx, const OSSL_PARAM params[]);

static void *gcm_newctx(void *provctx, size_t keybits)
{
    psa_gcm_ctx *ctx = OPENSSL_zalloc(sizeof(*ctx));

    (void)provctx;
    if (ctx == NULL) {
        return NULL;
    }
    ctx->keybits = keybits;
    ctx->key_id = PSA_KEY_ID_NULL;
    ctx->iv_len = 12;
    ctx->tag_len = 16;
    ctx->tls_aad_len = (size_t)-1;
    ctx->op = psa_aead_operation_init();
    return ctx;
}

static void *aes128_gcm_newctx(void *provctx)
{
    return gcm_newctx(provctx, 128);
}

static void *aes256_gcm_newctx(void *provctx)
{
    return gcm_newctx(provctx, 256);
}

static void gcm_abort_op(psa_gcm_ctx *ctx)
{
    if (ctx->op_active) {
        (void)psa_aead_abort(&ctx->op);
        ctx->op = psa_aead_operation_init();
        ctx->op_active = 0;
    }
}

static void gcm_freectx(void *vctx)
{
    psa_gcm_ctx *ctx = vctx;

    if (ctx == NULL) {
        return;
    }
    gcm_abort_op(ctx);
    if (ctx->key_id != PSA_KEY_ID_NULL && ctx->owns_key) {
        (void)psa_destroy_key(ctx->key_id);
    }
    OPENSSL_cleanse(ctx->iv, sizeof(ctx->iv));
    OPENSSL_cleanse(ctx->tag, sizeof(ctx->tag));
    OPENSSL_free(ctx);
}

static int gcm_import_key(psa_gcm_ctx *ctx, const unsigned char *key,
                          size_t keylen)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    if (key == NULL || keylen != ctx->keybits / 8) {
        return 0;
    }
    if (ctx->key_id != PSA_KEY_ID_NULL && ctx->owns_key) {
        (void)psa_destroy_key(ctx->key_id);
        ctx->key_id = PSA_KEY_ID_NULL;
    }

    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, ctx->keybits);
    psa_set_key_usage_flags(&attr,
                            PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);
    status = psa_import_key(&attr, key, keylen, &ctx->key_id);
    if (status != PSA_SUCCESS) {
        return 0;
    }
    ctx->owns_key = 1;
    ctx->key_set = 1;
    return 1;
}

static int gcm_start_op(psa_gcm_ctx *ctx)
{
    psa_status_t status;

    if (!ctx->key_set || !ctx->iv_set || ctx->op_active) {
        return ctx->op_active;
    }
    if (ctx->enc) {
        status = psa_aead_encrypt_setup(&ctx->op, ctx->key_id, PSA_ALG_GCM);
    } else {
        status = psa_aead_decrypt_setup(&ctx->op, ctx->key_id, PSA_ALG_GCM);
    }
    if (status != PSA_SUCCESS) {
        return 0;
    }
    status = psa_aead_set_nonce(&ctx->op, ctx->iv, ctx->iv_len);
    if (status != PSA_SUCCESS) {
        (void)psa_aead_abort(&ctx->op);
        ctx->op = psa_aead_operation_init();
        return 0;
    }
    ctx->op_active = 1;
    return 1;
}

static int gcm_einit(void *vctx, const unsigned char *key, size_t keylen,
                     const unsigned char *iv, size_t ivlen,
                     const OSSL_PARAM params[])
{
    psa_gcm_ctx *ctx = vctx;

    if (ctx == NULL) {
        return 0;
    }
    gcm_abort_op(ctx);
    ctx->enc = 1;
    ctx->tag_set = 0;
    ctx->tls_mode = 0;
    ctx->tls_aad_len = (size_t)-1;
    if (key != NULL && !gcm_import_key(ctx, key, keylen)) {
        return 0;
    }
    if (iv != NULL) {
        if (ivlen == 0 || ivlen > PSA_GCM_IV_MAX) {
            return 0;
        }
        memcpy(ctx->iv, iv, ivlen);
        ctx->iv_len = ivlen;
        ctx->iv_set = 1;
    }
    return gcm_set_ctx_params(ctx, params);
}

static int gcm_dinit(void *vctx, const unsigned char *key, size_t keylen,
                     const unsigned char *iv, size_t ivlen,
                     const OSSL_PARAM params[])
{
    psa_gcm_ctx *ctx = vctx;

    if (ctx == NULL) {
        return 0;
    }
    gcm_abort_op(ctx);
    ctx->enc = 0;
    ctx->tag_set = 0;
    ctx->tls_mode = 0;
    ctx->tls_aad_len = (size_t)-1;
    if (key != NULL && !gcm_import_key(ctx, key, keylen)) {
        return 0;
    }
    if (iv != NULL) {
        if (ivlen == 0 || ivlen > PSA_GCM_IV_MAX) {
            return 0;
        }
        memcpy(ctx->iv, iv, ivlen);
        ctx->iv_len = ivlen;
        ctx->iv_set = 1;
    }
    return gcm_set_ctx_params(ctx, params);
}

static int gcm_tls_aad(psa_gcm_ctx *ctx, const unsigned char *aad, size_t len)
{
    size_t rec_len;

    if (len != EVP_AEAD_TLS1_AAD_LEN) {
        return 0;
    }
    memcpy(ctx->tls_aad, aad, len);
    ctx->tls_aad_len = len;
    ctx->tls_mode = 1;

    rec_len = ((size_t)aad[len - 2] << 8) | aad[len - 1];
    if (rec_len < EVP_GCM_TLS_EXPLICIT_IV_LEN) {
        return 0;
    }
    rec_len -= EVP_GCM_TLS_EXPLICIT_IV_LEN;
    if (!ctx->enc) {
        if (rec_len < EVP_GCM_TLS_TAG_LEN) {
            return 0;
        }
        rec_len -= EVP_GCM_TLS_TAG_LEN;
    }
    ctx->tls_aad[len - 2] = (unsigned char)(rec_len >> 8);
    ctx->tls_aad[len - 1] = (unsigned char)(rec_len & 0xff);
    ctx->tls_aad_pad = EVP_GCM_TLS_TAG_LEN;
    return 1;
}

static int gcm_tls_cipher(psa_gcm_ctx *ctx, unsigned char *out, size_t *outl,
                          const unsigned char *in, size_t inl)
{
    unsigned char full_iv[12];
    unsigned char *tag;
    size_t payload;
    psa_status_t status;
    size_t out_len = 0;

    if (!ctx->key_set || out != in
        || inl < (EVP_GCM_TLS_EXPLICIT_IV_LEN + EVP_GCM_TLS_TAG_LEN)
        || ctx->iv_len < EVP_GCM_TLS_FIXED_IV_LEN) {
        return 0;
    }

    memcpy(full_iv, ctx->iv, EVP_GCM_TLS_FIXED_IV_LEN);
    if (ctx->enc) {
        if (psa_generate_random(out, EVP_GCM_TLS_EXPLICIT_IV_LEN)
            != PSA_SUCCESS) {
            return 0;
        }
    }
    memcpy(full_iv + EVP_GCM_TLS_FIXED_IV_LEN, out, EVP_GCM_TLS_EXPLICIT_IV_LEN);

    payload = inl - EVP_GCM_TLS_EXPLICIT_IV_LEN - EVP_GCM_TLS_TAG_LEN;
    tag = ctx->enc ? out + EVP_GCM_TLS_EXPLICIT_IV_LEN + payload
                   : (unsigned char *)in + EVP_GCM_TLS_EXPLICIT_IV_LEN + payload;

    if (ctx->enc) {
        unsigned char *tmp = OPENSSL_malloc(payload + EVP_GCM_TLS_TAG_LEN);

        if (tmp == NULL) {
            return 0;
        }
        status = psa_aead_encrypt(ctx->key_id, PSA_ALG_GCM, full_iv, 12,
                                  ctx->tls_aad, EVP_AEAD_TLS1_AAD_LEN,
                                  in + EVP_GCM_TLS_EXPLICIT_IV_LEN, payload,
                                  tmp, payload + EVP_GCM_TLS_TAG_LEN, &out_len);
        if (status != PSA_SUCCESS
            || out_len != payload + EVP_GCM_TLS_TAG_LEN) {
            OPENSSL_clear_free(tmp, payload + EVP_GCM_TLS_TAG_LEN);
            return 0;
        }
        memcpy(out + EVP_GCM_TLS_EXPLICIT_IV_LEN, tmp, payload);
        memcpy(tag, tmp + payload, EVP_GCM_TLS_TAG_LEN);
        OPENSSL_clear_free(tmp, payload + EVP_GCM_TLS_TAG_LEN);
        *outl = inl;
    } else {
        unsigned char *ct = OPENSSL_malloc(payload + EVP_GCM_TLS_TAG_LEN);
        unsigned char *pt = OPENSSL_malloc(payload == 0 ? 1 : payload);

        if (ct == NULL || pt == NULL) {
            OPENSSL_free(ct);
            OPENSSL_free(pt);
            return 0;
        }
        memcpy(ct, in + EVP_GCM_TLS_EXPLICIT_IV_LEN, payload);
        memcpy(ct + payload, tag, EVP_GCM_TLS_TAG_LEN);
        status = psa_aead_decrypt(ctx->key_id, PSA_ALG_GCM, full_iv, 12,
                                  ctx->tls_aad, EVP_AEAD_TLS1_AAD_LEN,
                                  ct, payload + EVP_GCM_TLS_TAG_LEN,
                                  pt, payload == 0 ? 1 : payload, &out_len);
        OPENSSL_clear_free(ct, payload + EVP_GCM_TLS_TAG_LEN);
        if (status != PSA_SUCCESS || out_len != payload) {
            OPENSSL_clear_free(pt, payload);
            OPENSSL_cleanse(out + EVP_GCM_TLS_EXPLICIT_IV_LEN, payload);
            return 0;
        }
        memcpy(out + EVP_GCM_TLS_EXPLICIT_IV_LEN, pt, payload);
        OPENSSL_clear_free(pt, payload);
        *outl = payload;
    }

    ctx->tls_aad_len = (size_t)-1;
    ctx->tls_mode = 0;
    return 1;
}

static int gcm_update(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    psa_gcm_ctx *ctx = vctx;
    psa_status_t status;
    size_t produced = 0;

    if (ctx == NULL || outl == NULL) {
        return 0;
    }
    *outl = 0;

    if (ctx->tls_mode && ctx->tls_aad_len != (size_t)-1) {
        return gcm_tls_cipher(ctx, out, outl, in, inl);
    }

    if (!gcm_start_op(ctx)) {
        return 0;
    }

    /* AAD: out == NULL */
    if (out == NULL) {
        if (inl == 0) {
            return 1;
        }
        return psa_aead_update_ad(&ctx->op, in, inl) == PSA_SUCCESS;
    }

    if (inl == 0) {
        return 1;
    }
    if (in == NULL || outsize < inl) {
        return 0;
    }

    status = psa_aead_update(&ctx->op, in, inl, out, outsize, &produced);
    if (status != PSA_SUCCESS) {
        return 0;
    }
    *outl = produced;
    return 1;
}

static int gcm_final(void *vctx, unsigned char *out, size_t *outl,
                     size_t outsize)
{
    psa_gcm_ctx *ctx = vctx;
    psa_status_t status;
    size_t produced = 0;

    if (ctx == NULL || outl == NULL) {
        return 0;
    }
    *outl = 0;

    if (ctx->tls_mode) {
        return 1;
    }
    if (!ctx->op_active) {
        if (!gcm_start_op(ctx)) {
            return 0;
        }
    }

    if (ctx->enc) {
        unsigned char tagbuf[PSA_GCM_TAG_MAX];
        size_t taglen = 0;

        status = psa_aead_finish(&ctx->op, out, out != NULL ? outsize : 0,
                                 &produced, tagbuf, sizeof(tagbuf), &taglen);
        ctx->op_active = 0;
        ctx->op = psa_aead_operation_init();
        if (status != PSA_SUCCESS || taglen == 0 || taglen > PSA_GCM_TAG_MAX) {
            return 0;
        }
        memcpy(ctx->tag, tagbuf, taglen);
        ctx->tag_len = taglen;
        ctx->tag_set = 1;
        *outl = produced;
        return 1;
    }

    if (!ctx->tag_set) {
        return 0;
    }
    status = psa_aead_verify(&ctx->op, out, out != NULL ? outsize : 0,
                             &produced, ctx->tag, ctx->tag_len);
    ctx->op_active = 0;
    ctx->op = psa_aead_operation_init();
    if (status != PSA_SUCCESS) {
        return 0;
    }
    *outl = produced;
    return 1;
}

static int gcm_cipher(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    size_t upd = 0;
    size_t fin = 0;

    if (in != NULL) {
        return gcm_update(vctx, out, outl, outsize, in, inl);
    }
    if (!gcm_update(vctx, out, &upd, outsize, NULL, 0)) {
        return 0;
    }
    if (!gcm_final(vctx, out != NULL ? out + upd : NULL, &fin,
                   outsize > upd ? outsize - upd : 0)) {
        return 0;
    }
    *outl = upd + fin;
    return 1;
}

static int gcm_get_params(OSSL_PARAM params[], size_t keybits)
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_GCM_MODE)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, keybits / 8)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 12)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 16)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 1)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_CUSTOM_IV);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1)) {
        return 0;
    }
    return 1;
}

static int aes128_gcm_get_params(OSSL_PARAM params[])
{
    return gcm_get_params(params, 128);
}

static int aes256_gcm_get_params(OSSL_PARAM params[])
{
    return gcm_get_params(params, 256);
}

static const OSSL_PARAM *gcm_gettable_params(void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_CUSTOM_IV, NULL),
        OSSL_PARAM_END
    };

    (void)provctx;
    return table;
}

static int gcm_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    psa_gcm_ctx *ctx = vctx;
    OSSL_PARAM *p;

    if (ctx == NULL) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->iv_len)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->keybits / 8)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->tag_len)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        if (!ctx->enc || !ctx->tag_set
            || !OSSL_PARAM_set_octet_string(p, ctx->tag, ctx->tag_len)) {
            return 0;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->tls_aad_pad)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IV);
    if (p != NULL && ctx->iv_set
        && !OSSL_PARAM_set_octet_string(p, ctx->iv, ctx->iv_len)) {
        return 0;
    }
    return 1;
}

static const OSSL_PARAM *gcm_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return table;
}

static int gcm_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    psa_gcm_ctx *ctx = vctx;
    const OSSL_PARAM *p;
    const void *val = NULL;
    size_t len = 0;

    if (ctx == NULL) {
        return 0;
    }
    if (params == NULL) {
        return 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        if (ctx->enc) {
            return 0;
        }
        if (!OSSL_PARAM_get_octet_string_ptr(p, &val, &len)
            || val == NULL || len == 0 || len > PSA_GCM_TAG_MAX) {
            return 0;
        }
        memcpy(ctx->tag, val, len);
        ctx->tag_len = len;
        ctx->tag_set = 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_IVLEN);
    if (p != NULL) {
        size_t ivlen = 0;

        if (!OSSL_PARAM_get_size_t(p, &ivlen) || ivlen == 0
            || ivlen > PSA_GCM_IV_MAX) {
            return 0;
        }
        ctx->iv_len = ivlen;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
    if (p != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &val, &len) || val == NULL
            || !gcm_tls_aad(ctx, val, len)) {
            return 0;
        }
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED);
    if (p != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &val, &len) || val == NULL) {
            return 0;
        }
        if (len < EVP_GCM_TLS_FIXED_IV_LEN || len > ctx->iv_len) {
            return 0;
        }
        memcpy(ctx->iv, val, len);
        ctx->iv_set = 1;
        ctx->tls_mode = 1;
    }

    return 1;
}

static const OSSL_PARAM *gcm_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_IVLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return table;
}

#define AES_GCM_FUNCTIONS(bits)                                                \
    const OSSL_DISPATCH psa_aes##bits##_gcm_functions[] = {                    \
        { OSSL_FUNC_CIPHER_NEWCTX, (void (*)(void))aes##bits##_gcm_newctx },   \
        { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))gcm_freectx },             \
        { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (void (*)(void))gcm_einit },          \
        { OSSL_FUNC_CIPHER_DECRYPT_INIT, (void (*)(void))gcm_dinit },          \
        { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))gcm_update },             \
        { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))gcm_final },                 \
        { OSSL_FUNC_CIPHER_CIPHER, (void (*)(void))gcm_cipher },               \
        { OSSL_FUNC_CIPHER_GET_PARAMS,                                         \
          (void (*)(void))aes##bits##_gcm_get_params },                        \
        { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,                                    \
          (void (*)(void))gcm_gettable_params },                               \
        { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,                                     \
          (void (*)(void))gcm_get_ctx_params },                                \
        { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,                                \
          (void (*)(void))gcm_gettable_ctx_params },                           \
        { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,                                     \
          (void (*)(void))gcm_set_ctx_params },                                \
        { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,                                \
          (void (*)(void))gcm_settable_ctx_params },                           \
        OSSL_DISPATCH_END                                                      \
    }

AES_GCM_FUNCTIONS(128);
AES_GCM_FUNCTIONS(256);
