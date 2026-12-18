#pragma once

/*
 * In-memory TLS handshake over a BIO pair (no sockets; OpenSSL built with
 * no-sock). Client uses SSL_VERIFY_NONE so peer authentication is skipped;
 * the server still presents the embedded cert for the handshake crypto.
 */
int demo_tls_mem_run(void);
