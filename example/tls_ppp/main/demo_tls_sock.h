#pragma once

#include "esp_err.h"

/* Blocking TLS server on the PPP IPv4 address. Runs forever (or until error). */
esp_err_t demo_tls_sock_server_run(void);
