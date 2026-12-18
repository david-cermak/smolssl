idf_component_register(
    SRCS
        "app_main.c"
        "cmd_openssl.c"
        "compat.c"
    INCLUDE_DIRS "."
    REQUIRES
        console
        openssl_prebuilt
        openssl_psa_provider
        mbedtls
)

target_link_options(${COMPONENT_LIB} INTERFACE
    "-Wl,--undefined=getuid"
    "-Wl,--undefined=geteuid"
    "-Wl,--undefined=getgid"
    "-Wl,--undefined=getegid"
)
