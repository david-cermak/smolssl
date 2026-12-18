#ifndef SMOLSSL_PSA_EC_KEY_H
#define SMOLSSL_PSA_EC_KEY_H

#include <stddef.h>
#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PSA_EC_P256_PUB_MAX 65
#define PSA_EC_P256_PRIV_MAX 32

typedef struct psa_ec_key_st {
    psa_key_id_t id;
    int has_pub;
    int has_priv;
    unsigned char pub[PSA_EC_P256_PUB_MAX];
    size_t pub_len;
    unsigned char priv[PSA_EC_P256_PRIV_MAX];
    size_t priv_len;
} psa_ec_key;

/* Ensure a PSA key id exists for the imported material (public or pair). */
int psa_ec_key_materialize(psa_ec_key *key);

#ifdef __cplusplus
}
#endif

#endif
