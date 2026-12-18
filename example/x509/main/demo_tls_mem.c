#include "demo_tls_mem.h"

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <psa/crypto.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"

extern const uint8_t server_crt_pem_start[] asm("_binary_server_crt_pem_start");
extern const uint8_t server_crt_pem_end[] asm("_binary_server_crt_pem_end");
extern const uint8_t server_key_pem_start[] asm("_binary_server_key_pem_start");
extern const uint8_t server_key_pem_end[] asm("_binary_server_key_pem_end");

static const char *TAG = "demo_tls";

static void log_openssl_errors(const char *context)
{
    unsigned long err;

    while ((err = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(err, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static int seed_openssl_rng(void)
{
    unsigned char seed[48];

    if (psa_generate_random(seed, sizeof(seed)) != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_generate_random failed");
        return -1;
    }
    RAND_seed(seed, (int)sizeof(seed));
    return 0;
}

static X509 *load_cert(void)
{
    BIO *bio = BIO_new_mem_buf(server_crt_pem_start,
                              (int)(server_crt_pem_end - server_crt_pem_start));
    X509 *cert;

    if (bio == NULL) {
        return NULL;
    }
    cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return cert;
}

static EVP_PKEY *load_key(void)
{
    BIO *bio = BIO_new_mem_buf(server_key_pem_start,
                              (int)(server_key_pem_end - server_key_pem_start));
    EVP_PKEY *key;

    if (bio == NULL) {
        return NULL;
    }
    key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

static int pump_handshake(SSL *client, SSL *server)
{
    int i;

    for (i = 0; i < 64; i++) {
        int c_done = SSL_is_init_finished(client);
        int s_done = SSL_is_init_finished(server);
        int rc;

        if (c_done && s_done) {
            return 0;
        }

        if (!c_done) {
            rc = SSL_do_handshake(client);
            if (rc <= 0) {
                int err = SSL_get_error(client, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    ESP_LOGE(TAG, "client handshake error %d", err);
                    log_openssl_errors("SSL_do_handshake(client)");
                    return -1;
                }
            }
        }

        if (!s_done) {
            rc = SSL_do_handshake(server);
            if (rc <= 0) {
                int err = SSL_get_error(server, rc);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    ESP_LOGE(TAG, "server handshake error %d", err);
                    log_openssl_errors("SSL_do_handshake(server)");
                    return -1;
                }
            }
        }
    }

    ESP_LOGE(TAG, "handshake did not finish within iteration budget");
    return -1;
}

int demo_tls_mem_run(void)
{
    SSL_CTX *server_ctx = NULL;
    SSL_CTX *client_ctx = NULL;
    SSL *server = NULL;
    SSL *client = NULL;
    BIO *bio1 = NULL;
    BIO *bio2 = NULL;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    const SSL_CIPHER *cipher;
    int failed = 0;
    const char payload[] = "smolssl hello";
    char recv_buf[64];
    int n;

    ESP_LOGI(TAG, "=== In-memory TLS handshake (no sockets, VERIFY_NONE) ===");
    ESP_LOGI(TAG, "free heap before TLS: %lu (largest %lu)",
             (unsigned long)esp_get_free_heap_size(),
             (unsigned long)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));

    if (seed_openssl_rng() != 0) {
        return -1;
    }

    cert = load_cert();
    key = load_key();
    if (cert == NULL || key == NULL) {
        log_openssl_errors("load cert/key");
        failed = 1;
        goto done;
    }

    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());
    if (server_ctx == NULL || client_ctx == NULL) {
        log_openssl_errors("SSL_CTX_new");
        failed = 1;
        goto done;
    }

    /* Prefer modern suites; fall back to whatever default provider can do. */
    SSL_CTX_set_min_proto_version(server_ctx, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(client_ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate(server_ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(server_ctx, key) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1) {
        log_openssl_errors("SSL_CTX_use_certificate/key");
        failed = 1;
        goto done;
    }

    /* "Without authentication": client does not validate the peer cert. */
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, NULL);

    server = SSL_new(server_ctx);
    client = SSL_new(client_ctx);
    if (server == NULL || client == NULL) {
        log_openssl_errors("SSL_new");
        failed = 1;
        goto done;
    }

    /* Keep buffers small — P4 internal RAM is tight once providers are loaded. */
    if (BIO_new_bio_pair(&bio1, 4096, &bio2, 4096) != 1) {
        log_openssl_errors("BIO_new_bio_pair");
        ESP_LOGE(TAG, "free heap at BIO_new_bio_pair: %lu",
                 (unsigned long)esp_get_free_heap_size());
        failed = 1;
        goto done;
    }

    SSL_set_mode(server, SSL_MODE_RELEASE_BUFFERS);
    SSL_set_mode(client, SSL_MODE_RELEASE_BUFFERS);
    SSL_set_bio(server, bio1, bio1);
    SSL_set_bio(client, bio2, bio2);
    bio1 = NULL;
    bio2 = NULL; /* ownership transferred to SSL objects */

    SSL_set_accept_state(server);
    SSL_set_connect_state(client);

    if (pump_handshake(client, server) != 0) {
        failed = 1;
        goto done;
    }

    cipher = SSL_get_current_cipher(client);
    ESP_LOGI(TAG, "Handshake OK: %s / %s",
             SSL_get_version(client),
             cipher != NULL ? SSL_CIPHER_get_name(cipher) : "(unknown)");

    if (SSL_write(client, payload, (int)strlen(payload)) <= 0) {
        log_openssl_errors("SSL_write");
        failed = 1;
        goto done;
    }
    n = SSL_read(server, recv_buf, sizeof(recv_buf) - 1);
    if (n <= 0) {
        log_openssl_errors("SSL_read");
        failed = 1;
        goto done;
    }
    recv_buf[n] = '\0';
    ESP_LOGI(TAG, "App data after handshake: \"%s\"", recv_buf);

done:
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    BIO_free(bio1);
    BIO_free(bio2);
    return failed ? -1 : 0;
}
