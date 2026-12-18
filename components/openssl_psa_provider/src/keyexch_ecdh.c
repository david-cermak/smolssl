#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <psa/crypto.h>

#include "psa_ec_key.h"

extern const OSSL_DISPATCH psa_ecdh_functions[];

typedef struct {
    psa_ec_key *priv;
    psa_ec_key *peer;
} psa_ecdh_ctx;

static void *ecdh_newctx(void *provctx)
{
    (void)provctx;
    return OPENSSL_zalloc(sizeof(psa_ecdh_ctx));
}

static void ecdh_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static int ecdh_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    psa_ecdh_ctx *ctx = vctx;
    psa_ec_key *key = vkey;

    (void)params;
    if (ctx == NULL || key == NULL || !key->has_priv) {
        return 0;
    }
    if (!psa_ec_key_materialize(key)) {
        return 0;
    }
    ctx->priv = key;
    return 1;
}

static int ecdh_set_peer(void *vctx, void *vpeer)
{
    psa_ecdh_ctx *ctx = vctx;
    psa_ec_key *peer = vpeer;

    if (ctx == NULL || peer == NULL || !peer->has_pub) {
        return 0;
    }
    ctx->peer = peer;
    return 1;
}

static int ecdh_derive(void *vctx, unsigned char *secret, size_t *secretlen,
                       size_t outlen)
{
    psa_ecdh_ctx *ctx = vctx;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t ecdh_id = PSA_KEY_ID_NULL;
    psa_status_t status;
    size_t len = 0;
    int ok = 0;
    int destroy_ecdh = 0;

    if (ctx == NULL || ctx->priv == NULL || ctx->peer == NULL || secretlen == NULL) {
        return 0;
    }
    if (!ctx->peer->has_pub || ctx->peer->pub_len == 0) {
        return 0;
    }
    if (secret == NULL) {
        *secretlen = 32;
        return 1;
    }
    if (outlen < 32) {
        return 0;
    }

    ecdh_id = ctx->priv->id;
    if (ecdh_id != PSA_KEY_ID_NULL) {
        psa_algorithm_t alg;

        status = psa_get_key_attributes(ecdh_id, &attr);
        if (status != PSA_SUCCESS) {
            return 0;
        }
        alg = psa_get_key_algorithm(&attr);
        psa_reset_key_attributes(&attr);
        if (alg != PSA_ALG_ECDH) {
            ecdh_id = PSA_KEY_ID_NULL;
        }
    }

    if (ecdh_id == PSA_KEY_ID_NULL) {
        if (ctx->priv->opaque || ctx->priv->priv_len == 0) {
            return 0;
        }
        psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attr, 256);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
        status = psa_import_key(&attr, ctx->priv->priv, ctx->priv->priv_len,
                                &ecdh_id);
        psa_reset_key_attributes(&attr);
        if (status != PSA_SUCCESS) {
            return 0;
        }
        destroy_ecdh = 1;
    }

    status = psa_raw_key_agreement(PSA_ALG_ECDH, ecdh_id, ctx->peer->pub,
                                   ctx->peer->pub_len, secret, outlen, &len);
    if (status == PSA_SUCCESS && len > 0) {
        *secretlen = len;
        ok = 1;
    }

    if (destroy_ecdh && ecdh_id != PSA_KEY_ID_NULL) {
        (void)psa_destroy_key(ecdh_id);
    }
    return ok;
}

const OSSL_DISPATCH psa_ecdh_functions[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))ecdh_newctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))ecdh_init },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))ecdh_derive },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))ecdh_set_peer },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))ecdh_freectx },
    OSSL_DISPATCH_END
};
