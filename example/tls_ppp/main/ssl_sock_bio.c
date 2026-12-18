#include "ssl_sock_bio.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <lwip/sockets.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>

typedef struct {
    int fd;
    int close_flag;
} sock_bio_ctx_t;

static int sock_bio_write(BIO *bio, const char *data, int len)
{
    sock_bio_ctx_t *ctx;
    int n;

    ctx = BIO_get_data(bio);
    if (ctx == NULL || ctx->fd < 0 || data == NULL || len < 0) {
        return -1;
    }
    BIO_clear_retry_flags(bio);
    n = (int)lwip_send(ctx->fd, data, (size_t)len, 0);
    if (n < 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            BIO_set_retry_write(bio);
        }
        return -1;
    }
    return n;
}

static int sock_bio_read(BIO *bio, char *out, int outl)
{
    sock_bio_ctx_t *ctx;
    int n;

    ctx = BIO_get_data(bio);
    if (ctx == NULL || ctx->fd < 0 || out == NULL || outl < 0) {
        return -1;
    }
    BIO_clear_retry_flags(bio);
    n = (int)lwip_recv(ctx->fd, out, (size_t)outl, 0);
    if (n < 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            BIO_set_retry_read(bio);
        }
        return -1;
    }
    if (n == 0) {
        BIO_set_flags(bio, BIO_FLAGS_IN_EOF);
    }
    return n;
}

static long sock_bio_ctrl(BIO *bio, int cmd, long num, void *ptr)
{
    sock_bio_ctx_t *ctx = BIO_get_data(bio);

    (void)ptr;
    (void)num;

    switch (cmd) {
    case BIO_CTRL_FLUSH:
        return 1;
    case BIO_CTRL_EOF:
        return (BIO_get_flags(bio) & BIO_FLAGS_IN_EOF) ? 1 : 0;
    case BIO_C_GET_FD:
        if (ctx == NULL) {
            return -1;
        }
        return ctx->fd;
    default:
        return 0;
    }
}

static int sock_bio_create(BIO *bio)
{
    BIO_set_init(bio, 0);
    BIO_set_data(bio, NULL);
    return 1;
}

static int sock_bio_destroy(BIO *bio)
{
    sock_bio_ctx_t *ctx;

    if (bio == NULL) {
        return 0;
    }
    ctx = BIO_get_data(bio);
    if (ctx != NULL) {
        if (ctx->close_flag && ctx->fd >= 0) {
            lwip_close(ctx->fd);
        }
        OPENSSL_free(ctx);
        BIO_set_data(bio, NULL);
    }
    BIO_set_init(bio, 0);
    return 1;
}

static BIO_METHOD *sock_bio_method(void)
{
    static BIO_METHOD *meth;

    if (meth != NULL) {
        return meth;
    }

    meth = BIO_meth_new(BIO_get_new_index(), "lwip-socket");
    if (meth == NULL) {
        return NULL;
    }
    BIO_meth_set_write(meth, sock_bio_write);
    BIO_meth_set_read(meth, sock_bio_read);
    BIO_meth_set_ctrl(meth, sock_bio_ctrl);
    BIO_meth_set_create(meth, sock_bio_create);
    BIO_meth_set_destroy(meth, sock_bio_destroy);
    return meth;
}

BIO *BIO_new_socket_fd(int fd, int close_flag)
{
    BIO *bio;
    sock_bio_ctx_t *ctx;
    BIO_METHOD *meth = sock_bio_method();

    if (meth == NULL || fd < 0) {
        return NULL;
    }

    bio = BIO_new(meth);
    if (bio == NULL) {
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL) {
        BIO_free(bio);
        return NULL;
    }
    ctx->fd = fd;
    ctx->close_flag = close_flag;
    BIO_set_data(bio, ctx);
    BIO_set_init(bio, 1);
    return bio;
}

int SSL_set_socket_fd(SSL *ssl, int fd)
{
    BIO *bio;

    if (ssl == NULL || fd < 0) {
        return 0;
    }
    bio = BIO_new_socket_fd(fd, 0 /* SSL owns lifetime via app close */);
    if (bio == NULL) {
        return 0;
    }
    SSL_set_bio(ssl, bio, bio);
    return 1;
}
