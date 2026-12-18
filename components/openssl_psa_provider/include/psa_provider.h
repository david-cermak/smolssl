#ifndef SMOLSSL_PSA_PROVIDER_H
#define SMOLSSL_PSA_PROVIDER_H

#include <openssl/core.h>

#ifdef __cplusplus
extern "C" {
#endif

OSSL_provider_init_fn psa_provider_init;

#ifdef __cplusplus
}
#endif

#endif /* SMOLSSL_PSA_PROVIDER_H */
