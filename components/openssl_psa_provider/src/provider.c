#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <psa/crypto.h>

#include "psa_provider.h"

extern const OSSL_DISPATCH psa_sha256_functions[];
extern const OSSL_DISPATCH psa_ec_keymgmt_functions[];
extern const OSSL_DISPATCH psa_ecdsa_signature_functions[];
extern const OSSL_DISPATCH psa_ecdh_functions[];
extern const OSSL_DISPATCH psa_aes128_gcm_functions[];
extern const OSSL_DISPATCH psa_aes256_gcm_functions[];
extern const OSSL_DISPATCH psa_hmac_sha256_functions[];

static const OSSL_ALGORITHM psa_digests[] = {
#if defined(PSA_WANT_ALG_SHA_256) && !defined(SMOLSSL_FORCE_NO_SHA256)
    {
        "SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1",
        "provider=psa",
        psa_sha256_functions,
        "PSA-backed SHA-256"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM psa_keymgmt[] = {
#if defined(PSA_WANT_ECC_SECP_R1_256) \
    && (defined(PSA_WANT_ALG_ECDSA) || defined(PSA_WANT_ALG_ECDH))
    {
        "EC:id-ecPublicKey:1.2.840.10045.2.1",
        "provider=psa",
        psa_ec_keymgmt_functions,
        "PSA-backed EC P-256 key management"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM psa_signatures[] = {
#if defined(PSA_WANT_ALG_ECDSA) && defined(PSA_WANT_ECC_SECP_R1_256)
    {
        "ECDSA",
        "provider=psa",
        psa_ecdsa_signature_functions,
        "PSA-backed ECDSA (P-256, SHA-256)"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM psa_keyexch[] = {
#if defined(PSA_WANT_ALG_ECDH) && defined(PSA_WANT_ECC_SECP_R1_256)
    {
        "ECDH",
        "provider=psa",
        psa_ecdh_functions,
        "PSA-backed ECDH (P-256)"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM psa_ciphers[] = {
#if defined(PSA_WANT_ALG_GCM) && defined(PSA_WANT_KEY_TYPE_AES)
    {
        "AES-128-GCM:id-aes128-GCM:2.16.840.1.101.3.4.1.6",
        "provider=psa",
        psa_aes128_gcm_functions,
        "PSA-backed AES-128-GCM"
    },
    {
        "AES-256-GCM:id-aes256-GCM:2.16.840.1.101.3.4.1.46",
        "provider=psa",
        psa_aes256_gcm_functions,
        "PSA-backed AES-256-GCM"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM psa_macs[] = {
#if defined(PSA_WANT_ALG_HMAC) && defined(PSA_WANT_ALG_SHA_256)
    {
        "HMAC",
        "provider=psa",
        psa_hmac_sha256_functions,
        "PSA-backed HMAC-SHA-256"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

static const OSSL_PARAM psa_provider_param_types[] = {
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *psa_provider_gettable_params(void *provctx)
{
    (void)provctx;
    return psa_provider_param_types;
}

static int psa_provider_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "smolssl PSA provider"))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "0.4.0"))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "smolssl PSA provider 0.4.0"))
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;

    return 1;
}

static const OSSL_ALGORITHM *psa_provider_query(void *provctx,
                                                int operation_id,
                                                int *no_store)
{
    (void)provctx;
    *no_store = 0;

    switch (operation_id) {
    case OSSL_OP_DIGEST:
        if (psa_digests[0].algorithm_names == NULL)
            return NULL;
        return psa_digests;
    case OSSL_OP_KEYMGMT:
        if (psa_keymgmt[0].algorithm_names == NULL)
            return NULL;
        return psa_keymgmt;
    case OSSL_OP_SIGNATURE:
        if (psa_signatures[0].algorithm_names == NULL)
            return NULL;
        return psa_signatures;
    case OSSL_OP_KEYEXCH:
        if (psa_keyexch[0].algorithm_names == NULL)
            return NULL;
        return psa_keyexch;
    case OSSL_OP_CIPHER:
        if (psa_ciphers[0].algorithm_names == NULL)
            return NULL;
        return psa_ciphers;
    case OSSL_OP_MAC:
        if (psa_macs[0].algorithm_names == NULL)
            return NULL;
        return psa_macs;
    default:
        return NULL;
    }
}

static const OSSL_DISPATCH psa_provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
      (void (*)(void))psa_provider_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,
      (void (*)(void))psa_provider_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION,
      (void (*)(void))psa_provider_query },
    OSSL_DISPATCH_END
};

int psa_provider_init(const OSSL_CORE_HANDLE *handle,
                      const OSSL_DISPATCH *in,
                      const OSSL_DISPATCH **out,
                      void **provctx)
{
    (void)handle;
    (void)in;

    *out = psa_provider_dispatch;
    *provctx = NULL;
    return 1;
}
