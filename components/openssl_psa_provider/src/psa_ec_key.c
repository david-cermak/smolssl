#include "psa_ec_key.h"

#include <string.h>

#include <openssl/crypto.h>

int psa_ec_key_materialize(psa_ec_key *key)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    if (key == NULL) {
        return 0;
    }
    if (key->id != PSA_KEY_ID_NULL) {
        return 1;
    }

    if (key->has_priv && !key->opaque) {
        psa_set_key_type(&attr,
                         PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attr, 256);
        /* No EXPORT: once imported, private material stays in PSA only. */
        psa_set_key_usage_flags(&attr,
                                PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        status = psa_import_key(&attr, key->priv, key->priv_len, &key->id);
        if (status == PSA_SUCCESS) {
            key->owns_id = 1;
            if (!key->has_pub) {
                if (psa_export_public_key(key->id, key->pub, sizeof(key->pub),
                                          &key->pub_len)
                    == PSA_SUCCESS) {
                    key->has_pub = 1;
                }
            }
        }
    } else if (key->has_pub) {
        psa_set_key_type(&attr,
                         PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attr, 256);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        status = psa_import_key(&attr, key->pub, key->pub_len, &key->id);
        if (status == PSA_SUCCESS) {
            key->owns_id = 1;
        }
    } else {
        return 0;
    }

    return status == PSA_SUCCESS;
}

void psa_ec_key_make_opaque(psa_ec_key *key)
{
    if (key == NULL) {
        return;
    }
    OPENSSL_cleanse(key->priv, sizeof(key->priv));
    key->priv_len = 0;
    key->opaque = 1;
    if (key->id != PSA_KEY_ID_NULL) {
        key->has_priv = 1;
    }
}

int psa_ec_key_bind_id(psa_ec_key *key, psa_key_id_t id, int take_ownership)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;
    psa_key_type_t type;
    psa_algorithm_t alg;
    psa_key_usage_t usage;
    size_t bits;

    if (key == NULL || id == PSA_KEY_ID_NULL) {
        return 0;
    }

    status = psa_get_key_attributes(id, &attr);
    if (status != PSA_SUCCESS) {
        return 0;
    }
    type = psa_get_key_type(&attr);
    bits = psa_get_key_bits(&attr);
    usage = psa_get_key_usage_flags(&attr);
    alg = psa_get_key_algorithm(&attr);
    psa_reset_key_attributes(&attr);

    if (bits != 256) {
        return 0;
    }
    if (!PSA_KEY_TYPE_IS_ECC(type)
        || PSA_KEY_TYPE_ECC_GET_FAMILY(type) != PSA_ECC_FAMILY_SECP_R1) {
        return 0;
    }

    if (key->id != PSA_KEY_ID_NULL && key->owns_id) {
        (void)psa_destroy_key(key->id);
    }

    key->id = id;
    key->owns_id = take_ownership ? 1 : 0;
    key->opaque = 1;
    OPENSSL_cleanse(key->priv, sizeof(key->priv));
    key->priv_len = 0;

    if (PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type)) {
        key->has_priv = (usage & (PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_DERIVE))
                        != 0;
    } else {
        key->has_priv = 0;
    }

    status = psa_export_public_key(id, key->pub, sizeof(key->pub), &key->pub_len);
    if (status == PSA_SUCCESS && key->pub_len >= 33) {
        key->has_pub = 1;
    } else {
        key->has_pub = 0;
        key->pub_len = 0;
    }

    (void)alg;
    return key->has_pub || key->has_priv;
}
