idf_component_register(
    SRCS
        "app_main.c"
        "compat.c"
        "ppp_uart.c"
        "ssl_sock_bio.c"
        "demo_tls_sock.c"
    INCLUDE_DIRS "."
    EMBED_FILES
        "../certs/server.crt.pem"
        "../certs/server.key.pem"
    REQUIRES
        openssl_prebuilt
        openssl_psa_provider
        mbedtls
        nvs_flash
        esp_netif
        esp_event
        esp_driver_uart
        lwip
)

target_link_libraries(${COMPONENT_LIB} PRIVATE openssl_ssl)

target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--undefined=getuid"
    "-Wl,--undefined=geteuid"
    "-Wl,--undefined=getgid"
    "-Wl,--undefined=getegid"
)
