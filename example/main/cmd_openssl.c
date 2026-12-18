#include "cmd_openssl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include "esp_console.h"

static void print_openssl_errors(const char *context)
{
    unsigned long err;

    while ((err = ERR_get_error()) != 0) {
        char buffer[256];

        ERR_error_string_n(err, buffer, sizeof(buffer));
        printf("%s: %s\n", context, buffer);
    }
}

static void print_usage(void)
{
    printf(
        "OpenSSL command-line primer (MCU / PSA provider)\n"
        "\n"
        "Standard commands\n"
        "version     Print OpenSSL version string\n"
        "list        List providers or digest algorithms\n"
        "dgst        Compute a message digest\n"
        "help        Show this help\n"
        "\n"
        "Usage examples (same shape as host openssl CLI):\n"
        "  openssl version\n"
        "  openssl list -providers\n"
        "  openssl list -digest-algorithms\n"
        "  openssl dgst -sha256 abc\n"
        "  openssl dgst -sha256 hello world\n");
}

static int cmd_version(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("provider: psa (SHA-256 via ESP-IDF PSA Crypto)\n");
    return 0;
}

static int cmd_list(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: openssl list -providers|-digest-algorithms\n");
        return 1;
    }

    if (strcmp(argv[1], "-providers") == 0) {
        printf("Providers:\n");
        printf("  psa\n");
        if (OSSL_PROVIDER_available(NULL, "default")) {
            printf("  default\n");
        }
        return 0;
    }

    if (strcmp(argv[1], "-digest-algorithms") == 0) {
        printf("Digest algorithms (psa):\n");
        printf("  SHA2-256 @ psa\n");
        printf("  SHA256 @ psa\n");
        return 0;
    }

    printf("unknown list option '%s'\n", argv[1]);
    printf("usage: openssl list -providers|-digest-algorithms\n");
    return 1;
}

static int digest_sha256(const unsigned char *data, size_t len)
{
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len = 0;
    unsigned int i;

    if (md == NULL) {
        print_openssl_errors("EVP_MD_fetch(SHA2-256)");
        return 1;
    }

    if (EVP_Digest(data, len, out, &out_len, md, NULL) != 1) {
        print_openssl_errors("EVP_Digest");
        EVP_MD_free(md);
        return 1;
    }

    /* Match host openssl dgst output style. */
    printf("SHA2-256(stdin)= ");
    for (i = 0; i < out_len; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    EVP_MD_free(md);
    return 0;
}

static int cmd_dgst(int argc, char **argv)
{
    const char *algo = NULL;
    int data_index = -1;
    size_t total = 0;
    int i;
    char *buf;
    size_t pos = 0;
    int rc;

    for (i = 1; i < argc; i++) {
        if (argv[i][0] == '-') {
            if (strcmp(argv[i], "-sha256") == 0 ||
                strcmp(argv[i], "-SHA256") == 0 ||
                strcmp(argv[i], "-sha2-256") == 0) {
                algo = "sha256";
            } else if (strcmp(argv[i], "-hex") == 0) {
                /* Host openssl prints hex by default; accept and ignore. */
            } else {
                printf("unknown dgst option '%s'\n", argv[i]);
                printf("usage: openssl dgst -sha256 <data...>\n");
                return 1;
            }
        } else {
            data_index = i;
            break;
        }
    }

    if (algo == NULL) {
        printf("usage: openssl dgst -sha256 <data...>\n");
        return 1;
    }

    if (data_index < 0) {
        /* Empty input, same as `openssl dgst -sha256 </dev/null` with no bytes. */
        return digest_sha256((const unsigned char *)"", 0);
    }

    for (i = data_index; i < argc; i++) {
        if (i > data_index) {
            total += 1; /* space between argv words */
        }
        total += strlen(argv[i]);
    }

    buf = malloc(total + 1);
    if (buf == NULL) {
        printf("out of memory\n");
        return 1;
    }

    for (i = data_index; i < argc; i++) {
        size_t n = strlen(argv[i]);

        if (i > data_index) {
            buf[pos++] = ' ';
        }
        memcpy(buf + pos, argv[i], n);
        pos += n;
    }
    buf[pos] = '\0';

    rc = digest_sha256((const unsigned char *)buf, pos);
    free(buf);
    return rc;
}

static int cmd_openssl(int argc, char **argv)
{
    const char *sub;

    if (argc < 2) {
        print_usage();
        return 1;
    }

    sub = argv[1];
    if (strcmp(sub, "help") == 0 || strcmp(sub, "-help") == 0 ||
        strcmp(sub, "--help") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(sub, "version") == 0) {
        return cmd_version(argc - 1, argv + 1);
    }
    if (strcmp(sub, "list") == 0) {
        return cmd_list(argc - 1, argv + 1);
    }
    if (strcmp(sub, "dgst") == 0) {
        return cmd_dgst(argc - 1, argv + 1);
    }

    printf("unknown command '%s'\n\n", sub);
    print_usage();
    return 1;
}

void register_openssl_commands(void)
{
    const esp_console_cmd_t cmd = {
        .command = "openssl",
        .help = "OpenSSL CLI primer: version | list | dgst | help",
        .hint = NULL,
        .func = &cmd_openssl,
    };

    ESP_ERROR_CHECK(esp_console_cmd_register(&cmd));
}
