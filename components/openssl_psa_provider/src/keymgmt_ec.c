#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "psa_ec_key.h"

extern const OSSL_DISPATCH psa_ec_keymgmt_functions[];

typedef struct {
    int selection;
    /* Default ECDH so TLS ephemeral P-256 keygen works via provider=psa.
     * Pass psa-purpose=ecdsa for signing keypairs. */
    int purpose_ecdh;
} ec_gen_ctx;

static int group_is_p256(const char *name)
{
    return name != NULL
           && (strcmp(name, "prime256v1") == 0
               || strcmp(name, "P-256") == 0
               || strcmp(name, "secp256r1") == 0);
}

static void *ec_newdata(void *provctx)
{
    psa_ec_key *key;

    (void)provctx;
    key = OPENSSL_zalloc(sizeof(*key));
    if (key != NULL) {
        key->id = PSA_KEY_ID_NULL;
    }
    return key;
}

static void ec_freedata(void *keydata)
{
    psa_ec_key *key = keydata;

    if (key == NULL) {
        return;
    }
    if (key->id != PSA_KEY_ID_NULL && key->owns_id) {
        (void)psa_destroy_key(key->id);
    }
    OPENSSL_cleanse(key->priv, sizeof(key->priv));
    OPENSSL_free(key);
}

static int ec_has(const void *keydata, int selection)
{
    const psa_ec_key *key = keydata;
    int ok = 1;

    if (key == NULL) {
        return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        ok = ok && key->has_pub;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        ok = ok && key->has_priv;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0) {
        ok = ok && (key->has_pub || key->has_priv);
    }
    return ok;
}

static int ec_match(const void *keydata1, const void *keydata2, int selection)
{
    const psa_ec_key *a = keydata1;
    const psa_ec_key *b = keydata2;

    (void)selection;
    if (a == NULL || b == NULL || !a->has_pub || !b->has_pub) {
        return 0;
    }
    return a->pub_len == b->pub_len
           && memcmp(a->pub, b->pub, a->pub_len) == 0;
}

static int ec_import(void *keydata, int selection, const OSSL_PARAM params[])
{
    psa_ec_key *key = keydata;
    const OSSL_PARAM *p;
    const char *group = NULL;
    const unsigned char *pub = NULL;
    const unsigned char *priv = NULL;
    size_t pub_len = 0;
    size_t priv_len = 0;
    unsigned int psa_id = 0;
    int take_ownership = 0;
    int have_psa_id = 0;

    if (key == NULL) {
        return 0;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PSA_KEY_ID);
    if (p != NULL) {
        if (!OSSL_PARAM_get_uint(p, &psa_id) || psa_id == 0) {
            return 0;
        }
        have_psa_id = 1;
    }

    p = OSSL_PARAM_locate_const(params, "psa-key-owns");
    if (p != NULL && !OSSL_PARAM_get_int(p, &take_ownership)) {
        return 0;
    }

    if (have_psa_id) {
        (void)selection;
        return psa_ec_key_bind_id(key, (psa_key_id_t)psa_id, take_ownership);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL && !OSSL_PARAM_get_utf8_string_ptr(p, &group)) {
        return 0;
    }
    if (group != NULL && !group_is_p256(group)) {
        return 0;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
        if (p == NULL
            || !OSSL_PARAM_get_octet_string_ptr(p, (const void **)&pub, &pub_len)
            || pub == NULL || pub_len < 33 || pub_len > PSA_EC_P256_PUB_MAX
            || pub[0] != 0x04) {
            return 0;
        }
        memcpy(key->pub, pub, pub_len);
        key->pub_len = pub_len;
        key->has_pub = 1;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (p == NULL
            || !OSSL_PARAM_get_octet_string_ptr(p, (const void **)&priv,
                                                &priv_len)
            || priv == NULL || priv_len == 0 || priv_len > PSA_EC_P256_PRIV_MAX) {
            return 0;
        }
        memcpy(key->priv, priv, priv_len);
        key->priv_len = priv_len;
        key->has_priv = 1;
        key->opaque = 0;
    }

    if (!key->has_pub && !key->has_priv) {
        return 0;
    }

    /* Rebuild PSA key from the newly imported material. */
    if (key->id != PSA_KEY_ID_NULL && key->owns_id) {
        (void)psa_destroy_key(key->id);
        key->id = PSA_KEY_ID_NULL;
        key->owns_id = 0;
    }
    if (!psa_ec_key_materialize(key)) {
        return 0;
    }

    /* Drop any local private copy once the PSA key exists (Phase 3B). */
    if (key->has_priv) {
        psa_ec_key_make_opaque(key);
    }
    return 1;
}

static const OSSL_PARAM *ec_import_types(int selection)
{
    static const OSSL_PARAM pub_types[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_uint(OSSL_PKEY_PARAM_PSA_KEY_ID, NULL),
        OSSL_PARAM_int("psa-key-owns", NULL),
        OSSL_PARAM_END
    };
    static const OSSL_PARAM pair_types[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_uint(OSSL_PKEY_PARAM_PSA_KEY_ID, NULL),
        OSSL_PARAM_int("psa-key-owns", NULL),
        OSSL_PARAM_END
    };

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        return pair_types;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        return pub_types;
    }
    /* Allow id-only import. */
    return pub_types;
}

static int ec_export(void *keydata, int selection,
                     OSSL_CALLBACK *param_cb, void *cbarg)
{
    psa_ec_key *key = keydata;
    OSSL_PARAM params[4];
    size_t n = 0;
    char group[] = "prime256v1";

    if (key == NULL || param_cb == NULL) {
        return 0;
    }

    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                   group, 0);
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        if (!key->has_pub) {
            return 0;
        }
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                        key->pub, key->pub_len);
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        /*
         * Opaque / non-exportable PSA private keys never leave the keystore.
         * Fail closed rather than returning empty or fabricating material.
         */
        if (!key->has_priv || key->opaque || key->priv_len == 0) {
            return 0;
        }
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                        key->priv,
                                                        key->priv_len);
    }
    params[n] = OSSL_PARAM_construct_end();
    return param_cb(params, cbarg);
}

static const OSSL_PARAM *ec_export_types(int selection)
{
    return ec_import_types(selection);
}

static int ec_get_params(void *keydata, OSSL_PARAM params[])
{
    psa_ec_key *key = keydata;
    OSSL_PARAM *p;

    if (key == NULL) {
        return 0;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 256)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 128)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_string(p, "prime256v1")) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p != NULL) {
        if (!key->has_pub
            || !OSSL_PARAM_set_octet_string(p, key->pub, key->pub_len)) {
            return 0;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PSA_KEY_ID);
    if (p != NULL) {
        if (key->id == PSA_KEY_ID_NULL
            || !OSSL_PARAM_set_uint(p, (unsigned int)key->id)) {
            return 0;
        }
    }
    p = OSSL_PARAM_locate(params, "psa-key-opaque");
    if (p != NULL && !OSSL_PARAM_set_int(p, key->opaque)) {
        return 0;
    }
    return 1;
}

static const OSSL_PARAM *ec_gettable_params(void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_uint(OSSL_PKEY_PARAM_PSA_KEY_ID, NULL),
        OSSL_PARAM_int("psa-key-opaque", NULL),
        OSSL_PARAM_END
    };

    (void)provctx;
    return table;
}

static void *ec_dup(const void *keydata_from, int selection)
{
    const psa_ec_key *src = keydata_from;
    psa_ec_key *dst;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    if (src == NULL) {
        return NULL;
    }
    dst = ec_newdata(NULL);
    if (dst == NULL) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && src->has_pub) {
        memcpy(dst->pub, src->pub, src->pub_len);
        dst->pub_len = src->pub_len;
        dst->has_pub = 1;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && src->has_priv) {
        if (src->id == PSA_KEY_ID_NULL) {
            ec_freedata(dst);
            return NULL;
        }
        status = psa_get_key_attributes(src->id, &attr);
        if (status != PSA_SUCCESS) {
            ec_freedata(dst);
            return NULL;
        }
        status = psa_copy_key(src->id, &attr, &dst->id);
        psa_reset_key_attributes(&attr);
        if (status != PSA_SUCCESS) {
            ec_freedata(dst);
            return NULL;
        }
        dst->owns_id = 1;
        dst->opaque = 1;
        dst->has_priv = 1;
        if (!dst->has_pub) {
            status = psa_export_public_key(dst->id, dst->pub, sizeof(dst->pub),
                                           &dst->pub_len);
            if (status == PSA_SUCCESS) {
                dst->has_pub = 1;
            }
        }
    } else if (dst->has_pub && !dst->has_priv) {
        if (!psa_ec_key_materialize(dst)) {
            ec_freedata(dst);
            return NULL;
        }
    }

    return dst;
}

static void *ec_gen_init(void *provctx, int selection, const OSSL_PARAM params[])
{
    ec_gen_ctx *gctx = OPENSSL_zalloc(sizeof(*gctx));
    const OSSL_PARAM *p;
    const char *group = NULL;
    const char *purpose = NULL;

    (void)provctx;
    if (gctx == NULL) {
        return NULL;
    }
    gctx->selection = selection;
    gctx->purpose_ecdh = 1; /* TLS-friendly default */

    if (params != NULL) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
        if (p != NULL) {
            if (!OSSL_PARAM_get_utf8_string_ptr(p, &group)
                || !group_is_p256(group)) {
                OPENSSL_free(gctx);
                return NULL;
            }
        }
        p = OSSL_PARAM_locate_const(params, "psa-purpose");
        if (p != NULL) {
            if (!OSSL_PARAM_get_utf8_string_ptr(p, &purpose)) {
                OPENSSL_free(gctx);
                return NULL;
            }
            if (purpose != NULL && strcmp(purpose, "ecdsa") == 0) {
                gctx->purpose_ecdh = 0;
            } else if (purpose != NULL && strcmp(purpose, "ecdh") == 0) {
                gctx->purpose_ecdh = 1;
            } else if (purpose != NULL) {
                OPENSSL_free(gctx);
                return NULL;
            }
        }
    }
    return gctx;
}

static int ec_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    ec_gen_ctx *gctx = genctx;
    const OSSL_PARAM *p;
    const char *group = NULL;
    const char *purpose = NULL;

    if (gctx == NULL) {
        return 0;
    }
    if (params == NULL) {
        return 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &group) || !group_is_p256(group)) {
            return 0;
        }
    }
    p = OSSL_PARAM_locate_const(params, "psa-purpose");
    if (p != NULL) {
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &purpose)) {
            return 0;
        }
        if (purpose != NULL && strcmp(purpose, "ecdh") == 0) {
            gctx->purpose_ecdh = 1;
        } else if (purpose == NULL || strcmp(purpose, "ecdsa") == 0) {
            gctx->purpose_ecdh = 0;
        } else {
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM *ec_gen_settable_params(void *genctx, void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_utf8_string("psa-purpose", NULL, 0),
        OSSL_PARAM_END
    };

    (void)genctx;
    (void)provctx;
    return table;
}

static void *ec_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    ec_gen_ctx *gctx = genctx;
    psa_ec_key *key;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    (void)cb;
    (void)cbarg;
    if (gctx == NULL) {
        return NULL;
    }
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        return NULL;
    }

    key = ec_newdata(NULL);
    if (key == NULL) {
        return NULL;
    }

    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    /* Non-exportable: private material never leaves PSA. */
    if (gctx->purpose_ecdh) {
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    } else {
        psa_set_key_usage_flags(&attr,
                                PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    }

    status = psa_generate_key(&attr, &key->id);
    if (status != PSA_SUCCESS) {
        ec_freedata(key);
        return NULL;
    }
    key->owns_id = 1;
    key->has_priv = 1;
    key->opaque = 1;

    status = psa_export_public_key(key->id, key->pub, sizeof(key->pub),
                                   &key->pub_len);
    if (status != PSA_SUCCESS || key->pub_len < 33) {
        ec_freedata(key);
        return NULL;
    }
    key->has_pub = 1;
    return key;
}

static void ec_gen_cleanup(void *genctx)
{
    OPENSSL_free(genctx);
}

static const char *ec_query_operation_name(int operation_id)
{
    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        return "ECDSA";
    case OSSL_OP_KEYEXCH:
        return "ECDH";
    default:
        return NULL;
    }
}

const OSSL_DISPATCH psa_ec_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))ec_newdata },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))ec_freedata },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))ec_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))ec_match },
    { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))ec_dup },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))ec_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))ec_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))ec_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))ec_export_types },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))ec_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))ec_gettable_params },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))ec_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))ec_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
      (void (*)(void))ec_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))ec_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))ec_gen_cleanup },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
      (void (*)(void))ec_query_operation_name },
    OSSL_DISPATCH_END
};
