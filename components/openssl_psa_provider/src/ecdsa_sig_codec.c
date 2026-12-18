#include "ecdsa_sig_codec.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>

int psa_ecdsa_der_to_p256_rs(const unsigned char *der, size_t der_len,
                             unsigned char out_rs[64])
{
    const unsigned char *p = der;
    ECDSA_SIG *sig;
    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;

    if (der == NULL || der_len == 0 || out_rs == NULL) {
        return 0;
    }

    sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
    if (sig == NULL) {
        return 0;
    }
    /* Reject trailing garbage after the SEQUENCE. */
    if ((size_t)(p - der) != der_len) {
        ECDSA_SIG_free(sig);
        return 0;
    }

    ECDSA_SIG_get0(sig, &r, &s);
    if (r == NULL || s == NULL
        || BN_bn2binpad(r, out_rs, 32) != 32
        || BN_bn2binpad(s, out_rs + 32, 32) != 32) {
        ECDSA_SIG_free(sig);
        return 0;
    }

    ECDSA_SIG_free(sig);
    return 1;
}

int psa_ecdsa_p256_rs_to_der(const unsigned char rs[64],
                             unsigned char **der, size_t *der_len)
{
    ECDSA_SIG *sig = NULL;
    BIGNUM *r = NULL;
    BIGNUM *s = NULL;
    unsigned char *out = NULL;
    int len;

    if (rs == NULL || der == NULL || der_len == NULL) {
        return 0;
    }

    *der = NULL;
    *der_len = 0;

    sig = ECDSA_SIG_new();
    r = BN_bin2bn(rs, 32, NULL);
    s = BN_bin2bn(rs + 32, 32, NULL);
    if (sig == NULL || r == NULL || s == NULL || ECDSA_SIG_set0(sig, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(sig);
        return 0;
    }
    /* r,s owned by sig now. */

    len = i2d_ECDSA_SIG(sig, &out);
    ECDSA_SIG_free(sig);
    if (len <= 0 || out == NULL) {
        OPENSSL_free(out);
        return 0;
    }

    *der = out;
    *der_len = (size_t)len;
    return 1;
}
