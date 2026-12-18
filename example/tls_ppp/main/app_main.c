#include <stdio.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <psa/crypto.h>

#include "demo_tls_sock.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "nvs_flash.h"
#include "ppp_uart.h"
#include "psa_provider.h"

static const char *TAG = "smolssl_tls_ppp";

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

    deflt = OSSL_PROVIDER_load(NULL, "default");
    if (deflt == NULL) {
        ESP_LOGE(TAG, "OSSL_PROVIDER_load(default) failed");
        log_openssl_errors("PROVIDER_load(default)");
        return -1;
    }

    /*
     * Prefer PSA for algorithms the provider implements (SHA-256, AES-GCM,
     * ECDH, ECDSA/EC keymgmt, HMAC). Default remains available as fallback
     * for anything PSA does not cover (e.g. PEM decoders, SHA-384).
     */
    if (EVP_set_default_properties(NULL, "?provider=psa") != 1) {
        ESP_LOGE(TAG, "EVP_set_default_properties(?provider=psa) failed");
        log_openssl_errors("set_default_properties");
        return -1;
    }

    ESP_LOGI(TAG, "Providers loaded: psa (preferred) + default");
    return 0;
}

void app_main(void)
{
    ESP_LOGI(TAG, "smolssl TLS-over-PPP demo (ESP32-P4 rev < 3.0)");
    ESP_LOGI(TAG, "free heap at start: %lu",
             (unsigned long)esp_get_free_heap_size());

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    if (init_openssl() != 0) {
        ESP_LOGE(TAG, "OpenSSL init failed");
        return;
    }

    ESP_ERROR_CHECK(ppp_uart_start());
    ESP_LOGI(TAG, "PPP started; start host smallppp on the USB-UART");
    ESP_LOGI(TAG, "TLS listen starts immediately; accept waits for PPP");

    /* Binds/listens first, then blocks in accept once PPP is up. */
    ESP_ERROR_CHECK(demo_tls_sock_server_run());
}
