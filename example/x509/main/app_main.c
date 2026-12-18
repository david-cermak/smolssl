#include <stdio.h>

#include <openssl/err.h>
#include <openssl/provider.h>
#include <psa/crypto.h>

#include "demo_tls_mem.h"
#include "demo_x509.h"
#include "esp_log.h"
#include "esp_system.h"
#include "psa_provider.h"

static const char *TAG = "smolssl_x509";

static void log_openssl_errors(const char *context)
{
    unsigned long err;

    while ((err = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(err, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static int init_openssl(void)
{
    OSSL_PROVIDER *psa;
    OSSL_PROVIDER *deflt;

    if (psa_crypto_init() != PSA_SUCCESS) {
        ESP_LOGE(TAG, "psa_crypto_init failed");
        return -1;
    }

    if (OSSL_PROVIDER_add_builtin(NULL, "psa", psa_provider_init) != 1) {
        ESP_LOGE(TAG, "OSSL_PROVIDER_add_builtin(psa) failed");
        log_openssl_errors("add_builtin");
        return -1;
    }

    psa = OSSL_PROVIDER_load(NULL, "psa");
    if (psa == NULL) {
        ESP_LOGE(TAG, "OSSL_PROVIDER_load(psa) failed");
        log_openssl_errors("PROVIDER_load(psa)");
        return -1;
    }

    /*
     * ECDSA / AEAD / KEX for cert verify and TLS still live in the default
     * provider. Load it explicitly so those ops do not silently fail once
     * psa is active. Digests used in the X.509 demo are fetched with
     * provider=psa.
     */
    deflt = OSSL_PROVIDER_load(NULL, "default");
    if (deflt == NULL) {
        ESP_LOGE(TAG, "OSSL_PROVIDER_load(default) failed");
        log_openssl_errors("PROVIDER_load(default)");
        return -1;
    }

    ESP_LOGI(TAG, "Providers loaded: psa + default");
    return 0;
}

void app_main(void)
{
    int x509_rc;
    int tls_rc;

    ESP_LOGI(TAG, "smolssl X.509 / TLS memory demo (ESP32-P4 rev < 3.0)");
    ESP_LOGI(TAG, "free heap at start: %lu",
             (unsigned long)esp_get_free_heap_size());

    if (init_openssl() != 0) {
        ESP_LOGE(TAG, "OpenSSL init failed");
        return;
    }

    /* TLS first: SSL_CTX + handshake need the most peak RAM. X.509 parse
     * leaves OpenSSL algorithm caches warm and shrinks the free heap a lot. */
    tls_rc = demo_tls_mem_run();
    ESP_LOGI(TAG, "TLS memory demo: %s (free heap %lu)",
             tls_rc == 0 ? "PASS" : "FAIL",
             (unsigned long)esp_get_free_heap_size());

    x509_rc = demo_x509_run();
    ESP_LOGI(TAG, "X.509 demo: %s (free heap %lu)",
             x509_rc == 0 ? "PASS" : "FAIL",
             (unsigned long)esp_get_free_heap_size());

    if (x509_rc == 0 && tls_rc == 0) {
        ESP_LOGI(TAG, "All demos passed");
    } else {
        ESP_LOGE(TAG, "One or more demos failed");
    }
}
