#ifndef SMOLSSL_PKEY_H
#define SMOLSSL_PKEY_H

#include <openssl/evp.h>
#include <psa/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Wrap an existing PSA ECC P-256 key id as an OpenSSL EVP_PKEY (provider=psa).
 * If take_ownership is non-zero, EVP_PKEY_free() destroys the PSA key.
 * The key must already exist in the PSA keystore for this process/boot.
 */
EVP_PKEY *smolssl_ec_pkey_from_psa_id(psa_key_id_t id, int take_ownership);

#ifdef __cplusplus
}
#endif

#endif
