#pragma once

#include <openssl/bio.h>
#include <openssl/ssl.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * OpenSSL was built with no-sock for the ESP target, so BIO_s_socket() is
 * unavailable. These helpers wrap a lwIP BSD socket fd in a custom BIO.
 */
BIO *BIO_new_socket_fd(int fd, int close_flag);
int SSL_set_socket_fd(SSL *ssl, int fd);

#ifdef __cplusplus
}
#endif
