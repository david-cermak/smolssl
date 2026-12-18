#include <stdio.h>

#include <openssl/err.h>
#include <openssl/provider.h>
#include <psa/crypto.h>

#include "cmd_openssl.h"
#include "esp_console.h"
#include "esp_log.h"
#include "psa_provider.h"

static const char *TAG = "smolssl_console";

static void log_openssl_errors(const char *context)
{
    unsigned long err;

    while ((err = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(err, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static int init_openssl_psa(void)
{
    OSSL_PROVIDER *psa;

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
        log_openssl_errors("PROVIDER_load");
        return -1;
    }

    ESP_LOGI(TAG, "PSA OpenSSL provider loaded");
    return 0;
}

void app_main(void)
{
    esp_console_repl_t *repl = NULL;
    esp_console_repl_config_t repl_config = ESP_CONSOLE_REPL_CONFIG_DEFAULT();

    repl_config.prompt = "openssl> ";
    repl_config.max_cmdline_length = 256;
    /* OpenSSL + PSA digest work needs a bit more than the REPL default. */
    repl_config.task_stack_size = 10240;

    if (init_openssl_psa() != 0) {
        ESP_LOGE(TAG, "OpenSSL/PSA init failed; console not started");
        return;
    }

    esp_console_register_help_command();
    register_openssl_commands();

    ESP_ERROR_CHECK(esp_console_new_repl_stdio(&repl_config, &repl));

    printf("\n"
           "smolssl OpenSSL console\n"
           "Type 'openssl help' or 'help'. Examples:\n"
           "  openssl version\n"
           "  openssl list -providers\n"
           "  openssl dgst -sha256 abc\n"
           "\n");

    ESP_ERROR_CHECK(esp_console_start_repl(repl));
}
