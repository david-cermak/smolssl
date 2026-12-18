#include <string.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "psa_ec_key.h"

extern const OSSL_DISPATCH psa_ec_keymgmt_functions[];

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
    if (key->id != PSA_KEY_ID_NULL) {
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

    if (key == NULL) {
        return 0;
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
    }

    if (!key->has_pub && !key->has_priv) {
        return 0;
    }

    /* Rebuild PSA key from the newly imported material. */
    if (key->id != PSA_KEY_ID_NULL) {
        (void)psa_destroy_key(key->id);
        key->id = PSA_KEY_ID_NULL;
    }
    return psa_ec_key_materialize(key);
}

static const OSSL_PARAM *ec_import_types(int selection)
{
    static const OSSL_PARAM pub_types[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    static const OSSL_PARAM pair_types[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        return pair_types;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        return pub_types;
    }
    return NULL;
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
        if (!key->has_priv) {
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
    return 1;
}

static const OSSL_PARAM *ec_gettable_params(void *provctx)
{
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    (void)provctx;
    return table;
}

static const char *ec_query_operation_name(int operation_id)
{
    /* Matches OpenSSL's EC KEYMGMT: signature algorithm name is ECDSA. */
    if (operation_id == OSSL_OP_SIGNATURE) {
        return "ECDSA";
    }
    return NULL;
}

const OSSL_DISPATCH psa_ec_keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))ec_newdata },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))ec_freedata },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))ec_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))ec_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))ec_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))ec_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))ec_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))ec_export_types },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))ec_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))ec_gettable_params },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
      (void (*)(void))ec_query_operation_name },
    OSSL_DISPATCH_END
};
