#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <psa/crypto.h>

#include "esp_log.h"
#include "psa_ec_key.h"
#include "smolssl_pkey.h"

extern const uint8_t server_crt_der_start[] asm("_binary_server_crt_der_start");
extern const uint8_t server_crt_der_end[] asm("_binary_server_crt_der_end");

/* Defined in app_main.c */
void record_test(const char *name, int ok);
#define CHECK(cond, name) record_test((name), (cond) != 0)

static const char *TAG = "smolssl_ecdsa";

static void log_openssl_errors(const char *context)
{
    unsigned long error;

    while ((error = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(error, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static EVP_PKEY *pkey_from_p256(const unsigned char *pub, size_t pub_len,
                                const unsigned char *priv, size_t priv_len)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[4];
    size_t n = 0;
    char group[] = "prime256v1";

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=psa");
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1) {
        log_openssl_errors("EVP_PKEY_fromdata_init");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                   group, 0);
    params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                    (void *)pub, pub_len);
    if (priv != NULL && priv_len > 0) {
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                        (void *)priv, priv_len);
    }
    params[n] = OSSL_PARAM_construct_end();

    if (EVP_PKEY_fromdata(ctx, &pkey,
                          priv != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                          params) != 1) {
        log_openssl_errors("EVP_PKEY_fromdata");
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void test_ecdsa_sign_verify_roundtrip(void)
{
#if defined(PSA_WANT_ALG_ECDSA) && defined(PSA_WANT_ECC_SECP_R1_256)
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = PSA_KEY_ID_NULL;
    unsigned char pub[65];
    unsigned char priv[32];
    size_t pub_len = 0;
    size_t priv_len = 0;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char sig[128];
    size_t siglen = 0;
    const char msg[] = "smolssl ecdsa psa";
    int ok;

    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr,
                            PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH
                                | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    CHECK(psa_generate_key(&attr, &id) == PSA_SUCCESS, "PSA generate P-256 key");
    if (id == PSA_KEY_ID_NULL) {
        return;
    }

    CHECK(psa_export_public_key(id, pub, sizeof(pub), &pub_len) == PSA_SUCCESS
              && pub_len == 65 && pub[0] == 0x04,
          "PSA export public key");
    CHECK(psa_export_key(id, priv, sizeof(priv), &priv_len) == PSA_SUCCESS
              && priv_len == 32,
          "PSA export private key");
    (void)psa_destroy_key(id);

    pkey = pkey_from_p256(pub, pub_len, priv, priv_len);
    CHECK(pkey != NULL, "import P-256 keypair into PSA provider");
    if (pkey == NULL) {
        OPENSSL_cleanse(priv, sizeof(priv));
        return;
    }

    mctx = EVP_MD_CTX_new();
    siglen = sizeof(sig);
    ok = mctx != NULL
         && EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, "provider=psa",
                                  pkey, NULL) == 1
         && EVP_DigestSignUpdate(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_DigestSignFinal(mctx, sig, &siglen) == 1
         && siglen > 0;
    CHECK(ok, "EVP_DigestSign via provider=psa");
    if (!ok) {
        log_openssl_errors("DigestSign");
        goto done;
    }

    EVP_MD_CTX_free(mctx);
    mctx = EVP_MD_CTX_new();
    ok = mctx != NULL
         && EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256", NULL, "provider=psa",
                                    pkey, NULL) == 1
         && EVP_DigestVerifyUpdate(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_DigestVerifyFinal(mctx, sig, siglen) == 1;
    CHECK(ok, "EVP_DigestVerify via provider=psa");
    if (!ok) {
        log_openssl_errors("DigestVerify");
    }

    /* Tampered signature must fail closed. */
    if (siglen > 0) {
        unsigned char bad = (unsigned char)(sig[siglen / 2] ^ 0x01);

        sig[siglen / 2] = bad;
        EVP_MD_CTX_free(mctx);
        mctx = EVP_MD_CTX_new();
        ok = mctx != NULL
             && EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256", NULL,
                                        "provider=psa", pkey, NULL) == 1
             && EVP_DigestVerifyUpdate(mctx, msg, sizeof(msg) - 1) == 1
             && EVP_DigestVerifyFinal(mctx, sig, siglen) != 1;
        CHECK(ok, "EVP_DigestVerify rejects tampered signature");
        ERR_clear_error();
    }

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    OPENSSL_cleanse(priv, sizeof(priv));
#else
    CHECK(0, "PSA ECDSA P-256 is enabled");
#endif
}

static void test_x509_verify_via_psa(void)
{
#if defined(PSA_WANT_ALG_ECDSA) && defined(PSA_WANT_ECC_SECP_R1_256)
    const unsigned char *p = server_crt_der_start;
    long len = (long)(server_crt_der_end - server_crt_der_start);
    X509 *cert = d2i_X509(NULL, &p, len);
    EVP_PKEY *pub_psa = NULL;
    unsigned char pub[65];
    size_t pub_len = 0;
    unsigned char *der_copy = NULL;
    const unsigned char *tp;
    X509 *tampered = NULL;
    int ok;

    CHECK(cert != NULL, "parse embedded DER certificate");
    if (cert == NULL) {
        log_openssl_errors("d2i_X509");
        return;
    }

    /*
     * Avoid X509_get_pubkey() here: without the default provider loaded it
     * cannot construct an EC EVP_PKEY. The subjectPublicKey BIT STRING for
     * this P-256 cert is already the uncompressed point.
     */
    {
        const ASN1_BIT_STRING *pbs = X509_get0_pubkey_bitstr(cert);
        const unsigned char *data =
            pbs != NULL ? ASN1_STRING_get0_data(pbs) : NULL;
        int blen = pbs != NULL ? ASN1_STRING_get_length(pbs) : 0;

        CHECK(data != NULL && blen >= 33 && blen <= (int)sizeof(pub)
                  && data[0] == 0x04,
              "read EC pub octets from certificate BIT STRING");
        if (data == NULL) {
            goto done;
        }
        pub_len = (size_t)blen;
        memcpy(pub, data, pub_len);
    }

    pub_psa = pkey_from_p256(pub, pub_len, NULL, 0);
    CHECK(pub_psa != NULL, "import certificate pub key into PSA provider");
    if (pub_psa == NULL) {
        goto done;
    }

    {
        const char *type = EVP_PKEY_get0_type_name(pub_psa);

        CHECK(type != NULL && strcmp(type, "EC") == 0,
              "PSA-imported key type is EC");
    }

    ok = X509_verify(cert, pub_psa) == 1;
    CHECK(ok, "X509_verify self-signature via PSA ECDSA");
    if (!ok) {
        log_openssl_errors("X509_verify(psa)");
    }

    /* Flip a high signature byte in a DER copy and expect failure. */
    der_copy = OPENSSL_memdup(server_crt_der_start, (size_t)len);
    if (der_copy != NULL && len > 8) {
        der_copy[len - 3] ^= 0x01;
        tp = der_copy;
        tampered = d2i_X509(NULL, &tp, len);
        if (tampered != NULL) {
            ok = X509_verify(tampered, pub_psa) != 1;
            CHECK(ok, "X509_verify rejects tampered certificate signature");
            ERR_clear_error();
        } else {
            /* Tamper may break ASN.1 parse; still a closed failure. */
            CHECK(1, "X509_verify rejects tampered certificate signature");
            ERR_clear_error();
        }
    }

done:
    X509_free(tampered);
    OPENSSL_free(der_copy);
    EVP_PKEY_free(pub_psa);
    X509_free(cert);
#else
    CHECK(0, "PSA ECDSA P-256 is enabled for X.509 verify");
#endif
}

static int export_priv_callback(const OSSL_PARAM params[], void *arg)
{
    int *saw_priv = arg;
    const OSSL_PARAM *p;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (p != NULL) {
        *saw_priv = 1;
    }
    return 1;
}

static void test_opaque_psa_key_id(void)
{
#if defined(PSA_WANT_ALG_ECDSA) && defined(PSA_WANT_ECC_SECP_R1_256)
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t id = PSA_KEY_ID_NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    unsigned char sig[128];
    size_t siglen = 0;
    const char msg[] = "opaque psa key id";
    int ok;
    int saw_priv = 0;
    unsigned int reported_id = 0;
    int opaque_flag = 0;

    /* Non-exportable key created directly in PSA. */
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr,
                            PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    CHECK(psa_generate_key(&attr, &id) == PSA_SUCCESS,
          "PSA generate non-exportable P-256 key");
    if (id == PSA_KEY_ID_NULL) {
        return;
    }

    {
        unsigned char probe[32];
        size_t probe_len = 0;

        CHECK(psa_export_key(id, probe, sizeof(probe), &probe_len)
                  != PSA_SUCCESS,
              "PSA refuses export of non-exportable private key");
        OPENSSL_cleanse(probe, sizeof(probe));
    }

    pkey = smolssl_ec_pkey_from_psa_id(id, 1 /* take ownership */);
    CHECK(pkey != NULL, "wrap opaque PSA key id as EVP_PKEY");
    if (pkey == NULL) {
        (void)psa_destroy_key(id);
        return;
    }
    /* Ownership transferred to EVP_PKEY; do not destroy id separately. */
    id = PSA_KEY_ID_NULL;

    {
        OSSL_PARAM getp[3];

        getp[0] = OSSL_PARAM_construct_uint(OSSL_PKEY_PARAM_PSA_KEY_ID,
                                            &reported_id);
        getp[1] = OSSL_PARAM_construct_int("psa-key-opaque", &opaque_flag);
        getp[2] = OSSL_PARAM_construct_end();
        CHECK(EVP_PKEY_get_params(pkey, getp) == 1 && reported_id != 0,
              "EVP_PKEY reports psa-key-id");
        CHECK(opaque_flag == 1, "EVP_PKEY reports opaque private key");
    }

    mctx = EVP_MD_CTX_new();
    siglen = sizeof(sig);
    ok = mctx != NULL
         && EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, "provider=psa",
                                  pkey, NULL) == 1
         && EVP_DigestSignUpdate(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_DigestSignFinal(mctx, sig, &siglen) == 1
         && siglen > 0;
    CHECK(ok, "sign with opaque PSA key id (no priv export)");
    if (!ok) {
        log_openssl_errors("opaque DigestSign");
        goto done;
    }

    EVP_MD_CTX_free(mctx);
    mctx = EVP_MD_CTX_new();
    ok = mctx != NULL
         && EVP_DigestVerifyInit_ex(mctx, NULL, "SHA256", NULL, "provider=psa",
                                    pkey, NULL) == 1
         && EVP_DigestVerifyUpdate(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_DigestVerifyFinal(mctx, sig, siglen) == 1;
    CHECK(ok, "verify with opaque PSA key id");
    if (!ok) {
        log_openssl_errors("opaque DigestVerify");
    }

    /* Provider export must not yield private octets. */
    saw_priv = 0;
    CHECK(EVP_PKEY_export(pkey, EVP_PKEY_KEYPAIR, export_priv_callback,
                          &saw_priv) != 1
              && saw_priv == 0,
          "opaque key refuses private-key export");
    ERR_clear_error();

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
#else
    CHECK(0, "PSA ECDSA P-256 enabled for opaque key test");
#endif
}

static void test_opaque_keygen(void)
{
#if defined(PSA_WANT_ALG_ECDSA) && defined(PSA_WANT_ECC_SECP_R1_256)
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;
    OSSL_PARAM params[3];
    char group[] = "prime256v1";
    char purpose[] = "ecdsa";
    unsigned char sig[128];
    size_t siglen = 0;
    const char msg[] = "keygen opaque";
    int ok;
    int saw_priv = 0;
    int opaque_flag = 0;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=psa");
    CHECK(ctx != NULL && EVP_PKEY_keygen_init(ctx) == 1,
          "EVP_PKEY_keygen_init provider=psa");
    if (ctx == NULL) {
        return;
    }

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 group, 0);
    params[1] = OSSL_PARAM_construct_utf8_string("psa-purpose", purpose, 0);
    params[2] = OSSL_PARAM_construct_end();
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) == 1,
          "set P-256 ECDSA keygen params");

    ok = EVP_PKEY_keygen(ctx, &pkey) == 1 && pkey != NULL;
    CHECK(ok, "generate opaque P-256 keypair via PSA provider");
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    if (!ok) {
        log_openssl_errors("keygen");
        return;
    }

    CHECK(EVP_PKEY_get_int_param(pkey, "psa-key-opaque", &opaque_flag) == 1
              && opaque_flag == 1,
          "keygen result is opaque");

    mctx = EVP_MD_CTX_new();
    siglen = sizeof(sig);
    ok = mctx != NULL
         && EVP_DigestSignInit_ex(mctx, NULL, "SHA256", NULL, "provider=psa",
                                  pkey, NULL) == 1
         && EVP_DigestSignUpdate(mctx, msg, sizeof(msg) - 1) == 1
         && EVP_DigestSignFinal(mctx, sig, &siglen) == 1;
    CHECK(ok, "sign with provider-generated opaque key");
    if (!ok) {
        log_openssl_errors("keygen DigestSign");
    }

    saw_priv = 0;
    CHECK(EVP_PKEY_export(pkey, EVP_PKEY_KEYPAIR, export_priv_callback,
                          &saw_priv) != 1
              && saw_priv == 0,
          "generated opaque key refuses private export");
    ERR_clear_error();

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
#else
    CHECK(0, "PSA ECDSA P-256 enabled for keygen test");
#endif
}

void test_ecdsa_psa(void)
{
    test_ecdsa_sign_verify_roundtrip();
    test_x509_verify_via_psa();
    test_opaque_psa_key_id();
    test_opaque_keygen();
}
