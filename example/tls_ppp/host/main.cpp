#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <getopt.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "lwip/sockets.h"
#include "ppp_link.h"
#include "serial_io.h"

namespace {

struct Options {
    const char *device = "/dev/ttyUSB0";
    const char *host = "192.168.11.2";
    uint16_t port = 4433;
    int baud = 115200;
    int wait_seconds = 30;
    bool verbose = false;
};

void print_usage(const char *program)
{
    std::fprintf(stderr,
                 "Usage: %s [--device PATH] [--baud RATE] [--host IP] "
                 "[--port PORT] [--wait-link SEC] [-v]\n"
                 "\n"
                 "Host smolppp PPP server + OpenSSL TLS client for\n"
                 "example/tls_ppp. Uses in-process lwIP sockets (no TUN),\n"
                 "so it works on WSL2 without pppd/sudo tuntap setup.\n",
                 program);
}

bool parse_options(int argc, char **argv, Options &options)
{
    const option long_options[] = {
        {"device", required_argument, nullptr, 'd'},
        {"baud", required_argument, nullptr, 'b'},
        {"host", required_argument, nullptr, 'H'},
        {"port", required_argument, nullptr, 'p'},
        {"wait-link", required_argument, nullptr, 'w'},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {},
    };

    int selected;
    while ((selected = getopt_long(argc, argv, "d:b:H:p:w:vh", long_options,
                                   nullptr)) != -1) {
        switch (selected) {
        case 'd': options.device = optarg; break;
        case 'b': options.baud = std::atoi(optarg); break;
        case 'H': options.host = optarg; break;
        case 'p': options.port = static_cast<uint16_t>(std::atoi(optarg)); break;
        case 'w': options.wait_seconds = std::atoi(optarg); break;
        case 'v': options.verbose = true; break;
        case 'h': print_usage(argv[0]); std::exit(0);
        default: return false;
        }
    }
    return options.baud > 0 && options.port > 0 && options.wait_seconds > 0;
}

bool wait_for_link(int seconds)
{
    for (int elapsed = 0; elapsed < seconds * 10; ++elapsed) {
        if (ppp_link_is_up()) {
            return true;
        }
        usleep(100000);
    }
    return false;
}

void log_ssl_errors(const char *context)
{
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buffer[256];
        ERR_error_string_n(err, buffer, sizeof(buffer));
        std::fprintf(stderr, "%s: %s\n", context, buffer);
    }
}

/* Pump OpenSSL memory BIOs across an lwIP socket (host OpenSSL cannot use
 * lwIP fds with SSL_set_fd / BIO_s_socket). */
int pump_bios(SSL *ssl, int fd)
{
    char buf[2048];

    while (BIO_ctrl_pending(SSL_get_wbio(ssl)) > 0) {
        int n = BIO_read(SSL_get_wbio(ssl), buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        int off = 0;
        while (off < n) {
            int w = lwip_send(fd, buf + off, (size_t)(n - off), 0);
            if (w < 0 && (errno == EWOULDBLOCK || errno == EAGAIN)) {
                fd_set wset;
                FD_ZERO(&wset);
                FD_SET(fd, &wset);
                timeval tv{.tv_sec = 1, .tv_usec = 0};
                if (lwip_select(fd + 1, nullptr, &wset, nullptr, &tv) <= 0) {
                    return -1;
                }
                continue;
            }
            if (w <= 0) {
                return -1;
            }
            off += w;
        }
    }

    for (;;) {
        int n = lwip_recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) {
            if (BIO_write(SSL_get_rbio(ssl), buf, n) != n) {
                return -1;
            }
            continue;
        }
        if (n < 0 && errno != EWOULDBLOCK && errno != EAGAIN) {
            return -1;
        }
        break;
    }
    (void)ssl;
    return 0;
}

int connect_lwip(const char *host, uint16_t port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1) {
        std::fprintf(stderr, "Invalid host: %s\n", host);
        return -1;
    }

    /* Device listeners bind before PPP; accept waits for the link. */
    usleep(500000);

    for (int attempt = 0; attempt < 30; ++attempt) {
        int fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        int nb = 1;
        if (fd < 0) {
            return -1;
        }
        lwip_ioctl(fd, FIONBIO, &nb);
        int rc = lwip_connect(fd, reinterpret_cast<sockaddr *>(&address),
                              sizeof(address));
        auto finish_connected = [fd]() {
            int nb = 0;
            lwip_ioctl(fd, FIONBIO, &nb);
            return fd;
        };
        if (rc == 0 || errno == EISCONN) {
            return finish_connected();
        }
        if (rc < 0 && (errno == EINPROGRESS || errno == EALREADY)) {
            for (int wait = 0; wait < 40; ++wait) {
                fd_set wset;
                FD_ZERO(&wset);
                FD_SET(fd, &wset);
                timeval tv{.tv_sec = 0, .tv_usec = 100000};
                int sel = lwip_select(fd + 1, nullptr, &wset, nullptr, &tv);
                if (sel > 0 && FD_ISSET(fd, &wset)) {
                    int so_err = 0;
                    socklen_t sl = sizeof(so_err);
                    lwip_getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl);
                    if (so_err == 0) {
                        return finish_connected();
                    }
                    std::fprintf(stderr, "connect SO_ERROR=%d (%s)\n", so_err,
                                 std::strerror(so_err));
                    break;
                }
            }
        } else if (rc < 0) {
            std::fprintf(stderr, "connect errno=%d (%s)\n", errno,
                         std::strerror(errno));
        }
        lwip_close(fd);
        if ((attempt % 5) == 0) {
            std::fprintf(stderr, "connect retry %d to %s:%u\n", attempt + 1, host,
                         static_cast<unsigned>(port));
        }
        usleep(200000);
    }
    std::fprintf(stderr, "lwIP TCP connect to %s:%u failed: %s\n", host,
                 static_cast<unsigned>(port), std::strerror(errno));
    return -1;
}

bool run_tls_client(int fd)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) {
        log_ssl_errors("SSL_CTX_new");
        return false;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    /* Prefer P-256 ECDHE + AES-GCM — matches the device demo cert. */
    SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384");

    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (ssl == nullptr || rbio == nullptr || wbio == nullptr) {
        log_ssl_errors("SSL_new/BIO");
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }
    SSL_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_connect_state(ssl);

    bool ok = false;
    /* UART PPP @ 115200 + software ECDSA on device can take many seconds. */
    for (int i = 0; i < 3000; ++i) {
        ERR_clear_error();
        errno = 0;
        int rc = SSL_do_handshake(ssl);
        /* SSL_get_error must run before any other I/O (pump clobbers errno). */
        int err = (rc == 1) ? 0 : SSL_get_error(ssl, rc);
        if (pump_bios(ssl, fd) != 0) {
            std::fprintf(stderr, "BIO pump failed during handshake (errno=%d)\n",
                         errno);
            break;
        }
        if (rc == 1) {
            ok = true;
            break;
        }
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            std::fprintf(stderr, "SSL_do_handshake rc=%d SSL_error=%d\n", rc, err);
            log_ssl_errors("SSL_do_handshake");
            break;
        }
        if ((i % 100) == 99) {
            std::fprintf(stderr, "TLS handshake still in progress (%d ms)\n",
                         (i + 1) * 20);
        }
        /* Wait briefly for more PPP/TCP data when we need a read. */
        if (err == SSL_ERROR_WANT_READ) {
            fd_set rset;
            FD_ZERO(&rset);
            FD_SET(fd, &rset);
            timeval tv{.tv_sec = 0, .tv_usec = 20000};
            lwip_select(fd + 1, &rset, nullptr, nullptr, &tv);
        } else {
            usleep(20000);
        }
    }

    if (!ok) {
        std::fprintf(stderr, "TLS handshake timed out or failed\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }

    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    std::printf("TLS OK: %s / %s\n", SSL_get_version(ssl),
                cipher != nullptr ? SSL_CIPHER_get_name(cipher) : "?");
    std::fflush(stdout);

    const char payload[] = "hello from host over PPP";
    ERR_clear_error();
    errno = 0;
    int wrote = SSL_write(ssl, payload, static_cast<int>(sizeof(payload) - 1));
    int write_err = (wrote > 0) ? 0 : SSL_get_error(ssl, wrote);
    if (pump_bios(ssl, fd) != 0) {
        std::fprintf(stderr, "BIO pump failed after SSL_write\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }
    if (wrote <= 0) {
        std::fprintf(stderr, "SSL_write failed err=%d\n", write_err);
        log_ssl_errors("SSL_write");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return false;
    }

    ok = false;
    for (int i = 0; i < 500; ++i) {
        ERR_clear_error();
        errno = 0;
        char buf[128];
        int n = SSL_read(ssl, buf, sizeof(buf) - 1);
        int err = (n > 0) ? 0 : SSL_get_error(ssl, n);
        if (pump_bios(ssl, fd) != 0) {
            break;
        }
        if (n > 0) {
            buf[n] = '\0';
            std::printf("server says: \"%s\"\n", buf);
            std::fflush(stdout);
            ok = true;
            break;
        }
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            log_ssl_errors("SSL_read");
            break;
        }
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(fd, &rset);
        timeval tv{.tv_sec = 0, .tv_usec = 20000};
        lwip_select(fd + 1, &rset, nullptr, nullptr, &tv);
    }

    SSL_shutdown(ssl);
    pump_bios(ssl, fd);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ok;
}

} // namespace

int main(int argc, char **argv)
{
    Options options;
    if (!parse_options(argc, argv, options)) {
        print_usage(argv[0]);
        return 1;
    }

    serial_io_t *serial =
        serial_io_open(options.device, options.baud, options.verbose ? 1 : 0);
    if (serial == nullptr) {
        return 1;
    }

    /* netdev=1: keep TCP/IP inside lwIP (no TUN / no sudo). */
    const ppp_config_t ppp{
        .mode = PPP_LINK_MODE_SERVER,
        .local_ip = "192.168.11.1",
        .peer_ip = "192.168.11.2",
        .dns_ip = "8.8.8.8",
        .ipv6 = 0,
        .netdev = 1,
    };
    const ppp_link_config_t link_config{
        .tun_dev = nullptr,
        .tun_if = nullptr,
        .ppp = &ppp,
    };
    ppp_link_t *link = ppp_link_create(&link_config);
    if (link == nullptr) {
        serial_io_close(serial);
        return 1;
    }
    serial_io_attach(link, serial);

    std::fprintf(stderr, "PPP server on %s @ %d; waiting for ESP peer\n",
                 options.device, options.baud);

    bool success = false;
    if (!wait_for_link(options.wait_seconds)) {
        std::fprintf(stderr, "PPP link timeout\n");
    } else {
        /* Plain TCP probe on :3333 before TLS. */
        std::fprintf(stderr, "PPP up; probing plain TCP %s:3333\n", options.host);
        int probe = connect_lwip(options.host, 3333);
        if (probe >= 0) {
            const char ping[] = "ping";
            char buf[64] = {};
            int nb = 0;
            lwip_ioctl(probe, FIONBIO, &nb); /* blocking for probe */
            lwip_send(probe, ping, sizeof(ping) - 1, 0);
            int n = lwip_recv(probe, buf, sizeof(buf) - 1, 0);
            if (n > 0) {
                buf[n] = '\0';
                std::printf("plain TCP OK: %s", buf);
            } else {
                std::fprintf(stderr, "plain TCP recv failed errno=%d\n", errno);
            }
            lwip_close(probe);
        } else {
            std::fprintf(stderr, "plain TCP connect failed\n");
        }

        std::fprintf(stderr, "connecting TLS to %s:%u (lwIP)\n", options.host,
                     static_cast<unsigned>(options.port));
        int fd = connect_lwip(options.host, options.port);
        if (fd >= 0) {
            success = run_tls_client(fd);
            lwip_shutdown(fd, SHUT_RDWR);
            lwip_close(fd);
        }
    }

    serial_io_close(serial);
    ppp_link_destroy(link);
    return success ? 0 : 1;
}
