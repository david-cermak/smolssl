#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <psa/crypto.h>

#include "esp_log.h"
#include "psa_provider.h"

#ifndef CONFIG_IDF_TARGET_LINUX
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#endif

static const char *TAG = "smolssl";

#ifndef CONFIG_IDF_TARGET_LINUX
static void log_mem(const char *label)
{
    ESP_LOGI(TAG, "MEM %s: free=%lu largest=%lu min_ever=%lu stack_hwm=%u",
             label,
             (unsigned long)esp_get_free_heap_size(),
             (unsigned long)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT),
             (unsigned long)esp_get_minimum_free_heap_size(),
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
}
#endif

static const unsigned char kSha256Abc[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

static const unsigned char kSha256Abcd[32] = {
    0x88, 0xd4, 0x26, 0x6f, 0xd4, 0xe6, 0x33, 0x8d,
    0x13, 0xb8, 0x45, 0xfc, 0xf2, 0x89, 0x57, 0x9d,
    0x20, 0x9c, 0x89, 0x78, 0x23, 0xb9, 0x21, 0x7d,
    0xa3, 0xe1, 0x61, 0x93, 0x6f, 0x03, 0x15, 0x89
};

static const unsigned char kSha256Empty[32] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
};

static int tests_run;
static int tests_failed;

void record_test(const char *name, int ok)
{
    tests_run++;
    if (ok) {
        ESP_LOGI(TAG, "PASS: %s", name);
    } else {
        tests_failed++;
        ESP_LOGE(TAG, "FAIL: %s", name);
    }
}

void test_ecdsa_psa(void);
void test_tls_psa(void);

#define CHECK(cond, name) record_test((name), (cond) != 0)

static void log_openssl_errors(const char *context)
{
    unsigned long error;

    while ((error = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(error, buffer, sizeof(buffer));
        ESP_LOGE(TAG, "%s: %s", context, buffer);
    }
}

static int digest_oneshot(const EVP_MD *md,
                          const void *data, size_t data_len,
                          unsigned char *out, unsigned int *out_len)
{
    return EVP_Digest(data, data_len, out, out_len, md, NULL) == 1;
}

static void test_provider_setup(void)
{
    EVP_MD *md;
    OSSL_PROVIDER *psa_provider;
    const OSSL_PROVIDER *provider;
    OSSL_LIB_CTX *isolated = OSSL_LIB_CTX_new();

    /* Use a separate library context for the pre-registration check. A fetch
     * on the main context would activate OpenSSL's automatic fallback default
     * provider before we get a chance to load PSA explicitly. */
    if (isolated != NULL) {
        md = EVP_MD_fetch(isolated, "SHA2-256", "provider=psa");
        CHECK(md == NULL, "fetch fails before provider registration");
        if (md != NULL)
            EVP_MD_free(md);
        ERR_clear_error();
        OSSL_LIB_CTX_free(isolated);
    } else {
        CHECK(0, "allocate isolated OpenSSL library context");
    }

    CHECK(OSSL_PROVIDER_add_builtin(NULL, "psa", psa_provider_init) == 1,
          "register built-in PSA provider");

    psa_provider = OSSL_PROVIDER_load(NULL, "psa");
    CHECK(psa_provider != NULL, "load PSA provider");
    if (psa_provider == NULL) {
        log_openssl_errors("OSSL_PROVIDER_load");
        return;
    }

    CHECK(strcmp(OSSL_PROVIDER_get0_name(psa_provider), "psa") == 0,
          "loaded provider name is psa");

    CHECK(OSSL_PROVIDER_available(NULL, "default") == 0,
          "default provider is not activated");
    CHECK(OSSL_PROVIDER_available(NULL, "psa") == 1,
          "psa provider is available");

    md = EVP_MD_fetch(NULL, "SHA2-512", "provider=default");
    CHECK(md == NULL, "default provider is not implicitly loaded");
    if (md != NULL)
        EVP_MD_free(md);
    ERR_clear_error();

    md = EVP_MD_fetch(NULL, "SHA2-512", NULL);
    CHECK(md == NULL, "no implicit fallback for unsupported SHA2-512");
    if (md != NULL)
        EVP_MD_free(md);
    ERR_clear_error();

    md = EVP_MD_fetch(NULL, "SHA2-512", "provider=psa");
    CHECK(md == NULL, "PSA provider does not advertise unimplemented SHA2-512");
    if (md != NULL)
        EVP_MD_free(md);
    ERR_clear_error();

    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=not-a-provider");
    CHECK(md == NULL, "unknown provider property fails");
    if (md != NULL)
        EVP_MD_free(md);
    ERR_clear_error();

#ifdef SMOLSSL_FORCE_NO_SHA256
    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    CHECK(md == NULL, "SHA2-256 absent when SMOLSSL_FORCE_NO_SHA256 is set");
    if (md != NULL)
        EVP_MD_free(md);
    ERR_clear_error();
    (void)provider;
#else
    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    CHECK(md != NULL, "fetch SHA2-256 with provider=psa");
    if (md == NULL) {
        log_openssl_errors("EVP_MD_fetch(SHA2-256)");
        return;
    }

    provider = EVP_MD_get0_provider(md);
    CHECK(provider != NULL
              && strcmp(OSSL_PROVIDER_get0_name(provider), "psa") == 0,
          "fetched digest belongs to psa provider");
    CHECK(EVP_MD_get_size(md) == 32, "SHA2-256 size is 32 bytes");
    CHECK(EVP_MD_get_block_size(md) == 64, "SHA2-256 block size is 64 bytes");

    /* If the default provider had auto-loaded, this fetch would succeed. */
    {
        EVP_MD *unqualified = EVP_MD_fetch(NULL, "SHA2-256", NULL);

        CHECK(unqualified != NULL,
              "unqualified SHA2-256 resolves without loading default");
        if (unqualified != NULL) {
            const OSSL_PROVIDER *p = EVP_MD_get0_provider(unqualified);

            CHECK(p != NULL
                      && strcmp(OSSL_PROVIDER_get0_name(p), "psa") == 0,
                  "unqualified fetch resolves to PSA provider");
            EVP_MD_free(unqualified);
        }
    }

    EVP_MD_free(md);
#endif
    /* Keep the provider loaded for the remaining tests. */
    (void)psa_provider;
}

static void test_digest_kat(void)
{
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;

    if (md == NULL) {
        CHECK(0, "fetch SHA2-256 for KAT");
        return;
    }

    CHECK(digest_oneshot(md, "abc", 3, out, &out_len)
              && out_len == sizeof(kSha256Abc)
              && memcmp(out, kSha256Abc, sizeof(kSha256Abc)) == 0,
          "EVP_Digest one-shot SHA-256(abc) KAT");

    out_len = 0;
    CHECK(digest_oneshot(md, "", 0, out, &out_len)
              && out_len == sizeof(kSha256Empty)
              && memcmp(out, kSha256Empty, sizeof(kSha256Empty)) == 0,
          "EVP_Digest one-shot SHA-256(empty) KAT");

    EVP_MD_free(md);
}

static void test_digest_incremental_and_copy(void)
{
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    EVP_MD_CTX *ctx = NULL;
    EVP_MD_CTX *copy = NULL;
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    int ok = 0;

    if (md == NULL) {
        CHECK(0, "fetch SHA2-256 for incremental test");
        return;
    }

    ctx = EVP_MD_CTX_new();
    copy = EVP_MD_CTX_new();
    CHECK(ctx != NULL && copy != NULL, "allocate EVP digest contexts");
    if (ctx == NULL || copy == NULL)
        goto cleanup;

    CHECK(EVP_DigestInit_ex2(ctx, md, NULL) == 1,
          "init incremental SHA-256 context");
    CHECK(EVP_DigestUpdate(ctx, "a", 1) == 1, "update incremental chunk 1");
    CHECK(EVP_DigestUpdate(ctx, "bc", 2) == 1, "update incremental chunk 2");
    out_len = 0;
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 1
              && out_len == sizeof(kSha256Abc)
              && memcmp(out, kSha256Abc, sizeof(kSha256Abc)) == 0,
          "incremental SHA-256(abc) KAT");

    /* The finalized context must reject further provider operations. */
    CHECK(EVP_DigestUpdate(ctx, "x", 1) == 0,
          "update after final is rejected");
    ERR_clear_error();
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 0,
          "second final is rejected");
    ERR_clear_error();

    /* Exercise provider dupctx via EVP_MD_CTX_copy_ex. */
    ok = EVP_DigestInit_ex2(ctx, md, NULL) == 1
         && EVP_DigestUpdate(ctx, "ab", 2) == 1
         && EVP_MD_CTX_copy_ex(copy, ctx) == 1;
    CHECK(ok, "copy active SHA-256 context");
    if (!ok) {
        log_openssl_errors("context copy");
        goto cleanup;
    }

    CHECK(EVP_DigestUpdate(ctx, "c", 1) == 1, "update original after copy");
    out_len = 0;
    CHECK(EVP_DigestFinal_ex(ctx, out, &out_len) == 1
              && out_len == sizeof(kSha256Abc)
              && memcmp(out, kSha256Abc, sizeof(kSha256Abc)) == 0,
          "original context SHA-256(abc) after copy");

    CHECK(EVP_DigestUpdate(copy, "cd", 2) == 1, "update copy independently");
    out_len = 0;
    CHECK(EVP_DigestFinal_ex(copy, out, &out_len) == 1
              && out_len == sizeof(kSha256Abcd)
              && memcmp(out, kSha256Abcd, sizeof(kSha256Abcd)) == 0,
          "copied context SHA-256(abcd) after copy");

    /* Reject an inconsistent digest size parameter before setup. */
    {
        size_t bad_size = 16;
        OSSL_PARAM params[] = {
            OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, &bad_size),
            OSSL_PARAM_END
        };

        CHECK(EVP_DigestInit_ex2(ctx, md, params) == 0,
              "inconsistent digest size parameter is rejected");
        ERR_clear_error();
    }

cleanup:
    EVP_MD_CTX_free(ctx);
    EVP_MD_CTX_free(copy);
    EVP_MD_free(md);
}

static void test_native_psa_kat(void)
{
#if defined(PSA_WANT_ALG_SHA_256)
    unsigned char digest[32];
    size_t digest_len = 0;
    psa_status_t status = psa_crypto_init();

    CHECK(status == PSA_SUCCESS, "psa_crypto_init succeeds");
    if (status != PSA_SUCCESS)
        return;

    status = psa_hash_compute(PSA_ALG_SHA_256,
                              (const uint8_t *)"abc", 3,
                              digest, sizeof(digest), &digest_len);
    CHECK(status == PSA_SUCCESS
              && digest_len == sizeof(kSha256Abc)
              && memcmp(digest, kSha256Abc, sizeof(kSha256Abc)) == 0,
          "direct PSA SHA-256(abc) KAT");
#else
    CHECK(0, "PSA_WANT_ALG_SHA_256 is enabled");
#endif
}

void app_main(void)
{
#ifndef CONFIG_IDF_TARGET_LINUX
    int64_t t0;
    int64_t t1;
    unsigned char out[32];
    unsigned int out_len = 0;
    EVP_MD *md;
#endif

    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);

#ifndef CONFIG_IDF_TARGET_LINUX
    log_mem("boot");
#endif

    test_native_psa_kat();
    test_provider_setup();
#ifndef SMOLSSL_FORCE_NO_SHA256
    test_digest_kat();
    test_digest_incremental_and_copy();
    test_ecdsa_psa();
    test_tls_psa();
#endif

#ifndef CONFIG_IDF_TARGET_LINUX
    log_mem("after_tests");
#ifndef SMOLSSL_FORCE_NO_SHA256
    md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    if (md != NULL) {
        t0 = esp_timer_get_time();
        for (int i = 0; i < 100; ++i) {
            out_len = 0;
            (void)EVP_Digest("abc", 3, out, &out_len, md, NULL);
        }
        t1 = esp_timer_get_time();
        ESP_LOGI(TAG, "TIMING: 100x EVP SHA-256(abc) via psa = %lld us (avg %lld us)",
                 (long long)(t1 - t0), (long long)((t1 - t0) / 100));
        EVP_MD_free(md);
    }
    log_mem("after_timing");
#else
    (void)t0;
    (void)t1;
    (void)out;
    (void)out_len;
    (void)md;
#endif
#endif

    if (tests_failed == 0) {
        ESP_LOGI(TAG, "RESULT: PASS (%d tests)", tests_run);
    } else {
        ESP_LOGE(TAG, "RESULT: FAIL (%d of %d tests failed)",
                 tests_failed, tests_run);
    }

#ifdef CONFIG_IDF_TARGET_LINUX
    fflush(stdout);
    exit(tests_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
#endif
}
