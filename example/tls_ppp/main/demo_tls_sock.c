#include "demo_tls_sock.h"

#include <errno.h>
#include <string.h>

#include <lwip/sockets.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <psa/crypto.h>

#include "esp_log.h"
#include "esp_netif.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "ppp_uart.h"
#include "sdkconfig.h"
#include "ssl_sock_bio.h"

extern const uint8_t server_crt_pem_start[] asm("_binary_server_crt_pem_start");
extern const uint8_t server_crt_pem_end[] asm("_binary_server_crt_pem_end");
extern const uint8_t server_key_pem_start[] asm("_binary_server_key_pem_start");
extern const uint8_t server_key_pem_end[] asm("_binary_server_key_pem_end");

static const char *TAG = "tls_sock";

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

static int serve_one_client(SSL_CTX *ctx, int client_fd)
{
    SSL *ssl = NULL;
    char recv_buf[128];
    const char reply[] = "smolssl ppp hello";
    const SSL_CIPHER *cipher;
    int n;
    int rc = -1;

    ssl = SSL_new(ctx);
    if (ssl == NULL || SSL_set_socket_fd(ssl, client_fd) != 1) {
        log_openssl_errors("SSL_new/set_fd");
        goto done;
    }
    SSL_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS);

    if (SSL_accept(ssl) <= 0) {
        log_openssl_errors("SSL_accept");
        goto done;
    }

    cipher = SSL_get_current_cipher(ssl);
    ESP_LOGI(TAG, "TLS accept OK: %s / %s",
             SSL_get_version(ssl),
             cipher != NULL ? SSL_CIPHER_get_name(cipher) : "(unknown)");

    n = SSL_read(ssl, recv_buf, sizeof(recv_buf) - 1);
    if (n <= 0) {
        log_openssl_errors("SSL_read");
        goto done;
    }
    recv_buf[n] = '\0';
    ESP_LOGI(TAG, "client says: \"%s\"", recv_buf);

    if (SSL_write(ssl, reply, (int)strlen(reply)) <= 0) {
        log_openssl_errors("SSL_write");
        goto done;
    }

    rc = 0;

done:
    if (ssl != NULL) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    return rc;
}

static void plain_tcp_probe_task(void *arg)
{
    const int port = 3333;
    int listen_fd;
    struct sockaddr_in addr;
    int yes = 1;

    (void)arg;
    listen_fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_fd < 0) {
        ESP_LOGE(TAG, "plain TCP socket failed: %d", errno);
        vTaskDelete(NULL);
        return;
    }
    lwip_setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (lwip_bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        lwip_listen(listen_fd, 1) != 0) {
        ESP_LOGE(TAG, "plain TCP bind/listen failed: %d", errno);
        lwip_close(listen_fd);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "plain TCP probe listening on :%d", port);

    while (true) {
        int client_fd;
        char buf[64];
        int n;

        if (!ppp_uart_wait_connected(portMAX_DELAY)) {
            continue;
        }
        client_fd = lwip_accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            continue;
        }
        n = lwip_recv(client_fd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            ESP_LOGI(TAG, "plain TCP got: %s", buf);
            const char *reply = "plain-tcp-ok\n";
            lwip_send(client_fd, reply, strlen(reply), 0);
        }
        lwip_close(client_fd);
    }
}

esp_err_t demo_tls_sock_server_run(void)
{
    SSL_CTX *ctx = NULL;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    int listen_fd = -1;
    struct sockaddr_in addr;
    int yes = 1;

    /* Plain TCP on :3333 first — proves PPP routing without OpenSSL. */
    if (xTaskCreate(plain_tcp_probe_task, "tcp_probe", 4096, NULL, 5, NULL) !=
        pdPASS) {
        ESP_LOGW(TAG, "plain TCP probe task not started");
    }

    if (seed_openssl_rng() != 0) {
        return ESP_FAIL;
    }

    cert = load_cert();
    key = load_key();
    if (cert == NULL || key == NULL) {
        log_openssl_errors("load cert/key");
        goto fail;
    }

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        log_openssl_errors("SSL_CTX_new");
        goto fail;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(
        ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384");

    if (SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        log_openssl_errors("SSL_CTX_use_certificate/key");
        goto fail;
    }

    listen_fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_fd < 0) {
        ESP_LOGE(TAG, "socket failed: errno %d", errno);
        goto fail;
    }
    lwip_setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(CONFIG_PPP_TLS_SERVER_PORT);

    if (lwip_bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        lwip_listen(listen_fd, 2) != 0) {
        ESP_LOGE(TAG, "bind/listen failed: errno %d", errno);
        goto fail;
    }

    ESP_LOGI(TAG, "TLS server listening on 0.0.0.0:%d (PPP)",
             CONFIG_PPP_TLS_SERVER_PORT);

    while (true) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        int client_fd;

        if (!ppp_uart_wait_connected(portMAX_DELAY)) {
            continue;
        }

        client_fd = lwip_accept(listen_fd, (struct sockaddr *)&peer, &peer_len);
        if (client_fd < 0) {
            ESP_LOGW(TAG, "accept failed: errno %d", errno);
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }

        ESP_LOGI(TAG, "TCP accept from %s:%u",
                 inet_ntoa(peer.sin_addr),
                 (unsigned)ntohs(peer.sin_port));

        if (serve_one_client(ctx, client_fd) == 0) {
            ESP_LOGI(TAG, "TLS session OK");
        } else {
            ESP_LOGW(TAG, "TLS session failed");
        }
        lwip_close(client_fd);
    }

fail:
    if (listen_fd >= 0) {
        lwip_close(listen_fd);
    }
    SSL_CTX_free(ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    return ESP_FAIL;
}
