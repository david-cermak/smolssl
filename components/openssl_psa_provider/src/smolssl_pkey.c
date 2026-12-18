#include "smolssl_pkey.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "psa_ec_key.h"

EVP_PKEY *smolssl_ec_pkey_from_psa_id(psa_key_id_t id, int take_ownership)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];
    unsigned int uid;
    int owns;

    if (id == PSA_KEY_ID_NULL) {
        return NULL;
    }

    uid = (unsigned int)id;
    owns = take_ownership ? 1 : 0;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=psa");
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    params[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_PSA_KEY_ID, &uid);
    params[1] = OSSL_PARAM_construct_int("psa-key-owns", &owns);
    params[2] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1) {
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}
