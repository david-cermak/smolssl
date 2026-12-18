idf_component_register(
    SRCS
        "app_main.c"
        "compat.c"
        "demo_x509.c"
        "demo_tls_mem.c"
    INCLUDE_DIRS "."
    EMBED_FILES
        "../certs/server.crt.pem"
        "../certs/server.crt.der"
        "../certs/server.key.pem"
    REQUIRES
        openssl_prebuilt
        openssl_psa_provider
        mbedtls
)

# Pull in libssl for the in-memory handshake path.
target_link_libraries(${COMPONENT_LIB} PRIVATE openssl_ssl)

target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--undefined=getuid"
    "-Wl,--undefined=geteuid"
    "-Wl,--undefined=getgid"
    "-Wl,--undefined=getegid"
)
