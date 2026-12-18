#ifndef SMOLSSL_ECDSA_SIG_CODEC_H
#define SMOLSSL_ECDSA_SIG_CODEC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Convert OpenSSL DER ECDSA signature <-> PSA fixed-width r||s (P-256). */
int psa_ecdsa_der_to_p256_rs(const unsigned char *der, size_t der_len,
                             unsigned char out_rs[64]);
int psa_ecdsa_p256_rs_to_der(const unsigned char rs[64],
                             unsigned char **der, size_t *der_len);

#ifdef __cplusplus
}
#endif

#endif
