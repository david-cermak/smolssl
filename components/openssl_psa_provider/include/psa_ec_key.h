#ifndef SMOLSSL_PSA_EC_KEY_H
#define SMOLSSL_PSA_EC_KEY_H

#include <stddef.h>
#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PSA_EC_P256_PUB_MAX 65
#define PSA_EC_P256_PRIV_MAX 32

/* Custom OSSL_PARAM name for attaching an existing PSA key id. */
#define OSSL_PKEY_PARAM_PSA_KEY_ID "psa-key-id"

typedef struct psa_ec_key_st {
    psa_key_id_t id;
    int has_pub;
    int has_priv;
    /* opaque: private material lives only in PSA; never export priv bytes. */
    int opaque;
    /* owns_id: free/destroy PSA key when this object is freed. */
    int owns_id;
    unsigned char pub[PSA_EC_P256_PUB_MAX];
    size_t pub_len;
    unsigned char priv[PSA_EC_P256_PRIV_MAX];
    size_t priv_len;
} psa_ec_key;

/* Ensure a PSA key id exists for importable material (public or pair). */
int psa_ec_key_materialize(psa_ec_key *key);

/* Bind an existing PSA key id (optionally taking ownership). */
int psa_ec_key_bind_id(psa_ec_key *key, psa_key_id_t id, int take_ownership);

/* Clear any cached private bytes after a non-exportable PSA key is ready. */
void psa_ec_key_make_opaque(psa_ec_key *key);

#ifdef __cplusplus
}
#endif

#endif
