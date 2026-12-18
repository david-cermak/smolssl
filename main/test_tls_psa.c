#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <psa/crypto.h>

#include "esp_log.h"

void record_test(const char *name, int ok);
#define CHECK(cond, name) record_test((name), (cond) != 0)

static const char *TAG = "smolssl_tls_psa";

static void log_openssl_errors(const char *context)
{
    unsigned long error;

    while ((error = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(error, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static void test_aes_gcm_roundtrip(void)
{
#if defined(PSA_WANT_ALG_GCM) && defined(PSA_WANT_KEY_TYPE_AES)
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16];
    unsigned char iv[12];
    unsigned char pt[] = "smolssl aes-gcm psa";
    unsigned char ct[64];
    unsigned char tag[16];
    unsigned char out[64];
    int len = 0;
    int outlen = 0;
    int ok;
    size_t taglen = sizeof(tag);

    memset(key, 0x11, sizeof(key));
    memset(iv, 0x22, sizeof(iv));

    cipher = EVP_CIPHER_fetch(NULL, "AES-128-GCM", "provider=psa");
    CHECK(cipher != NULL, "fetch AES-128-GCM provider=psa");
    if (cipher == NULL) {
        log_openssl_errors("CIPHER_fetch GCM");
        return;
    }

    ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx != NULL, "AES-GCM encrypt context");
    ok = EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) == 1;
    CHECK(ok, "AES-128-GCM EncryptInit");
    if (!ok) {
        log_openssl_errors("EncryptInit GCM");
        goto done;
    }
    ok = EVP_EncryptUpdate(ctx, NULL, &len, (unsigned char *)"aad", 3) == 1;
    CHECK(ok, "AES-128-GCM EncryptUpdate AAD");
    ok = ok
         && EVP_EncryptUpdate(ctx, ct, &len, pt, (int)sizeof(pt) - 1) == 1;
    CHECK(ok, "AES-128-GCM EncryptUpdate PT");
    outlen = 0;
    ok = ok && EVP_EncryptFinal_ex(ctx, ct + len, &outlen) == 1;
    len += outlen;
    CHECK(ok, "AES-128-GCM EncryptFinal");
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    }
    CHECK(ok && len == (int)sizeof(pt) - 1, "AES-128-GCM encrypt via PSA");
    if (!ok) {
        log_openssl_errors("Encrypt GCM");
        goto done;
    }

    EVP_CIPHER_CTX_free(ctx);
    ctx = EVP_CIPHER_CTX_new();
    {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                      tag, taglen);
        params[1] = OSSL_PARAM_construct_end();
        outlen = 0;
        ok = ctx != NULL
             && EVP_DecryptInit_ex2(ctx, cipher, key, iv, params) == 1
             && EVP_DecryptUpdate(ctx, NULL, &outlen,
                                  (unsigned char *)"aad", 3) == 1
             && EVP_DecryptUpdate(ctx, out, &outlen, ct, len) == 1
             && EVP_DecryptFinal_ex(ctx, out + outlen, &outlen) == 1
             && memcmp(out, pt, sizeof(pt) - 1) == 0;
    }
    CHECK(ok, "AES-128-GCM decrypt via PSA");
    if (!ok) {
        log_openssl_errors("Decrypt GCM");
    }

    /* Authentication failure must fail closed. */
    tag[0] ^= 0x01;
    EVP_CIPHER_CTX_free(ctx);
    ctx = EVP_CIPHER_CTX_new();
    {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                      tag, taglen);
        params[1] = OSSL_PARAM_construct_end();
        outlen = 0;
        ok = ctx != NULL
             && EVP_DecryptInit_ex2(ctx, cipher, key, iv, params) == 1
             && EVP_DecryptUpdate(ctx, NULL, &outlen,
                                  (unsigned char *)"aad", 3) == 1
             && EVP_DecryptUpdate(ctx, out, &outlen, ct, len) == 1
             && EVP_DecryptFinal_ex(ctx, out + outlen, &outlen) != 1;
        CHECK(ok, "AES-128-GCM rejects bad tag");
        ERR_clear_error();
    }

done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
#else
    CHECK(0, "PSA AES-GCM is enabled");
#endif
}

static EVP_PKEY *ecdh_keygen(void)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];
    char group[] = "prime256v1";
    char purpose[] = "ecdh";

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=psa");
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 group, 0);
    params[1] = OSSL_PARAM_construct_utf8_string("psa-purpose", purpose, 0);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx, params) != 1
        || EVP_PKEY_keygen(ctx, &pkey) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void test_ecdh_roundtrip(void)
{
#if defined(PSA_WANT_ALG_ECDH) && defined(PSA_WANT_ECC_SECP_R1_256)
    EVP_PKEY *a = NULL;
    EVP_PKEY *b = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char secret_a[32];
    unsigned char secret_b[32];
    size_t len_a = 0;
    size_t len_b = 0;
    int ok;

    a = ecdh_keygen();
    b = ecdh_keygen();
    CHECK(a != NULL && b != NULL, "generate two opaque ECDH P-256 keys");
    if (a == NULL || b == NULL) {
        log_openssl_errors("ECDH keygen");
        goto done;
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, a, "provider=psa");
    ok = ctx != NULL
         && EVP_PKEY_derive_init(ctx) == 1
         && EVP_PKEY_derive_set_peer(ctx, b) == 1
         && EVP_PKEY_derive(ctx, NULL, &len_a) == 1
         && len_a == 32
         && EVP_PKEY_derive(ctx, secret_a, &len_a) == 1;
    CHECK(ok, "ECDH derive A->B via PSA");
    if (!ok) {
        log_openssl_errors("ECDH derive A");
        goto done;
    }
    EVP_PKEY_CTX_free(ctx);

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, b, "provider=psa");
    len_b = sizeof(secret_b);
    ok = ctx != NULL
         && EVP_PKEY_derive_init(ctx) == 1
         && EVP_PKEY_derive_set_peer(ctx, a) == 1
         && EVP_PKEY_derive(ctx, secret_b, &len_b) == 1
         && len_b == len_a
         && memcmp(secret_a, secret_b, len_a) == 0;
    CHECK(ok, "ECDH shared secrets match");
    if (!ok) {
        log_openssl_errors("ECDH derive B");
    }

done:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    OPENSSL_cleanse(secret_a, sizeof(secret_a));
    OPENSSL_cleanse(secret_b, sizeof(secret_b));
#else
    CHECK(0, "PSA ECDH P-256 is enabled");
#endif
}

static void test_hmac_sha256(void)
{
#if defined(PSA_WANT_ALG_HMAC) && defined(PSA_WANT_ALG_SHA_256)
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *mctx = NULL;
    OSSL_PARAM params[3];
    char digest[] = "SHA256";
    unsigned char key[] = "smolssl-hmac-key";
    unsigned char msg[] = "hmac message";
    unsigned char out[32];
    size_t outlen = 0;
    int ok;

    mac = EVP_MAC_fetch(NULL, "HMAC", "provider=psa");
    CHECK(mac != NULL, "fetch HMAC provider=psa");
    if (mac == NULL) {
        log_openssl_errors("MAC_fetch");
        return;
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest,
                                                 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key,
                                                  sizeof(key) - 1);
    params[2] = OSSL_PARAM_construct_end();

    mctx = EVP_MAC_CTX_new(mac);
    ok = mctx != NULL
         && EVP_MAC_CTX_set_params(mctx, params) == 1
         && EVP_MAC_init(mctx, NULL, 0, NULL) == 1
         && EVP_MAC_update(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_MAC_final(mctx, out, &outlen, sizeof(out)) == 1
         && outlen == 32;
    CHECK(ok, "HMAC-SHA256 via PSA");
    if (!ok) {
        log_openssl_errors("HMAC");
    }

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(mac);
#else
    CHECK(0, "PSA HMAC-SHA256 is enabled");
#endif
}

void test_tls_psa(void)
{
    test_aes_gcm_roundtrip();
    test_ecdh_roundtrip();
    test_hmac_sha256();
}
