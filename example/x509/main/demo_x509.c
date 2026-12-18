#include "demo_x509.h"

#include <stdio.h>
#include <string.h> /* memcpy */

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include "esp_log.h"

/* Embedded by CMake EMBED_FILES (binary symbols). */
extern const uint8_t server_crt_pem_start[] asm("_binary_server_crt_pem_start");
extern const uint8_t server_crt_pem_end[] asm("_binary_server_crt_pem_end");
extern const uint8_t server_crt_der_start[] asm("_binary_server_crt_der_start");
extern const uint8_t server_crt_der_end[] asm("_binary_server_crt_der_end");
extern const uint8_t server_key_pem_start[] asm("_binary_server_key_pem_start");
extern const uint8_t server_key_pem_end[] asm("_binary_server_key_pem_end");

static const char *TAG = "demo_x509";

static void log_openssl_errors(const char *context)
{
    unsigned long err;

    while ((err = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(err, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static void print_name(const char *label, const X509_NAME *name)
{
    char buf[256];

    if (name == NULL) {
        ESP_LOGI(TAG, "  %s: (null)", label);
        return;
    }
    X509_NAME_oneline(name, buf, sizeof(buf));
    ESP_LOGI(TAG, "  %s: %s", label, buf);
}

static void describe_cert(const char *how, X509 *cert)
{
    EVP_PKEY *pkey = X509_get_pubkey(cert);
    const ASN1_INTEGER *serial = X509_get0_serialNumber(cert);
    BIGNUM *bn = NULL;
    char *serial_hex = NULL;

    ESP_LOGI(TAG, "Certificate (%s):", how);
    print_name("subject", X509_get_subject_name(cert));
    print_name("issuer", X509_get_issuer_name(cert));

    if (serial != NULL) {
        bn = ASN1_INTEGER_to_BN(serial, NULL);
        if (bn != NULL) {
            serial_hex = BN_bn2hex(bn);
        }
    }
    ESP_LOGI(TAG, "  serial: %s", serial_hex != NULL ? serial_hex : "(n/a)");
    OPENSSL_free(serial_hex);
    BN_free(bn);

    if (pkey != NULL) {
        ESP_LOGI(TAG, "  pubkey: %s, %d bits",
                 EVP_PKEY_get0_type_name(pkey), EVP_PKEY_bits(pkey));
        EVP_PKEY_free(pkey);
    }
}

static int digest_tbs_via_psa(X509 *cert)
{
    unsigned char *der = NULL;
    int der_len;
    EVP_MD *md;
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    unsigned int i;
    char hex[EVP_MAX_MD_SIZE * 2 + 1];

    der_len = i2d_re_X509_tbs(cert, &der);
    if (der_len <= 0 || der == NULL) {
        log_openssl_errors("i2d_re_X509_tbs");
        return -1;
    }

    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    if (md == NULL) {
        log_openssl_errors("EVP_MD_fetch(SHA2-256, psa)");
        OPENSSL_free(der);
        return -1;
    }

    if (EVP_Digest(der, (size_t)der_len, out, &out_len, md, NULL) != 1) {
        log_openssl_errors("EVP_Digest(TBS)");
        EVP_MD_free(md);
        OPENSSL_free(der);
        return -1;
    }

    for (i = 0; i < out_len; i++) {
        sprintf(&hex[i * 2], "%02x", out[i]);
    }
    hex[out_len * 2] = '\0';
    ESP_LOGI(TAG, "  TBS SHA-256 @ psa: %s", hex);

    EVP_MD_free(md);
    OPENSSL_free(der);
    return 0;
}

static X509 *parse_pem_cert(const uint8_t *start, const uint8_t *end)
{
    BIO *bio = BIO_new_mem_buf(start, (int)(end - start));
    X509 *cert;

    if (bio == NULL) {
        return NULL;
    }
    cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return cert;
}

static X509 *parse_der_cert(const uint8_t *start, const uint8_t *end)
{
    const unsigned char *p = start;
    long len = (long)(end - start);

    return d2i_X509(NULL, &p, len);
}

static EVP_PKEY *parse_pem_key(const uint8_t *start, const uint8_t *end)
{
    BIO *bio = BIO_new_mem_buf(start, (int)(end - start));
    EVP_PKEY *key;

    if (bio == NULL) {
        return NULL;
    }
    key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

int demo_x509_run(void)
{
    X509 *pem_cert = NULL;
    X509 *der_cert = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY *pub = NULL;
    int verify_rc;
    int failed = 0;

    ESP_LOGI(TAG, "=== X.509 / key parse ===");

    pem_cert = parse_pem_cert(server_crt_pem_start, server_crt_pem_end);
    if (pem_cert == NULL) {
        log_openssl_errors("PEM_read_bio_X509");
        failed = 1;
        goto done;
    }
    describe_cert("PEM", pem_cert);

    der_cert = parse_der_cert(server_crt_der_start, server_crt_der_end);
    if (der_cert == NULL) {
        log_openssl_errors("d2i_X509");
        failed = 1;
        goto done;
    }
    describe_cert("DER", der_cert);

    key = parse_pem_key(server_key_pem_start, server_key_pem_end);
    if (key == NULL) {
        log_openssl_errors("PEM_read_bio_PrivateKey");
        failed = 1;
        goto done;
    }
    ESP_LOGI(TAG, "Private key: %s, %d bits",
             EVP_PKEY_get0_type_name(key), EVP_PKEY_bits(key));

    pub = X509_get_pubkey(pem_cert);
    if (pub == NULL || EVP_PKEY_eq(key, pub) != 1) {
        ESP_LOGE(TAG, "embedded private key does not match certificate pubkey");
        log_openssl_errors("EVP_PKEY_eq");
        failed = 1;
        goto done;
    }
    ESP_LOGI(TAG, "Private key matches certificate public key");

    /*
     * Prefer PSA-backed ECDSA: import the cert's uncompressed EC point into
     * the psa KEYMGMT and verify with that EVP_PKEY (signature via PSA).
     */
    {
        const ASN1_BIT_STRING *pbs = X509_get0_pubkey_bitstr(pem_cert);
        const unsigned char *data =
            pbs != NULL ? ASN1_STRING_get0_data(pbs) : NULL;
        int blen = pbs != NULL ? ASN1_STRING_get_length(pbs) : 0;
        unsigned char point[65];
        size_t point_len;
        EVP_PKEY_CTX *pctx;
        EVP_PKEY *psa_pub = NULL;
        OSSL_PARAM params[3];
        char group[] = "prime256v1";

        if (data == NULL || blen < 33 || blen > (int)sizeof(point)
            || data[0] != 0x04) {
            ESP_LOGE(TAG, "certificate public key BIT STRING is not P-256");
            failed = 1;
            goto done;
        }
        point_len = (size_t)blen;
        memcpy(point, data, point_len);

        pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", "provider=psa");
        if (pctx == NULL || EVP_PKEY_fromdata_init(pctx) != 1) {
            log_openssl_errors("EVP_PKEY_fromdata_init(psa)");
            EVP_PKEY_CTX_free(pctx);
            failed = 1;
            goto done;
        }
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                     group, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                      point, point_len);
        params[2] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_fromdata(pctx, &psa_pub, EVP_PKEY_PUBLIC_KEY, params)
            != 1) {
            log_openssl_errors("EVP_PKEY_fromdata(psa pub)");
            EVP_PKEY_CTX_free(pctx);
            failed = 1;
            goto done;
        }
        EVP_PKEY_CTX_free(pctx);

        verify_rc = X509_verify(pem_cert, psa_pub);
        EVP_PKEY_free(psa_pub);
        if (verify_rc == 1) {
            ESP_LOGI(TAG, "X509_verify(self-signed): OK (ECDSA via PSA provider)");
        } else {
            ESP_LOGW(TAG, "X509_verify(self-signed): failed (%d)", verify_rc);
            log_openssl_errors("X509_verify(psa)");
            failed = 1;
        }
    }

    if (digest_tbs_via_psa(pem_cert) != 0) {
        failed = 1;
    }

done:
    EVP_PKEY_free(pub);
    EVP_PKEY_free(key);
    X509_free(der_cert);
    X509_free(pem_cert);
    return failed ? -1 : 0;
}
