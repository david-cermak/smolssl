#include "psa_ec_key.h"

#include <string.h>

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

    if (key->has_priv) {
        psa_set_key_type(&attr,
                         PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attr, 256);
        psa_set_key_usage_flags(&attr,
                                PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH
                                    | PSA_KEY_USAGE_EXPORT);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        status = psa_import_key(&attr, key->priv, key->priv_len, &key->id);
    } else if (key->has_pub) {
        psa_set_key_type(&attr,
                         PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&attr, 256);
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
        psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
        status = psa_import_key(&attr, key->pub, key->pub_len, &key->id);
    } else {
        return 0;
    }

    return status == PSA_SUCCESS;
}
