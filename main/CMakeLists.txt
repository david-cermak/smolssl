idf_component_register(
    SRCS "app_main.c"
    INCLUDE_DIRS "."
    REQUIRES openssl_prebuilt openssl_psa_provider mbedtls
)

if(NOT IDF_TARGET STREQUAL "linux")
    target_sources(${COMPONENT_LIB} PRIVATE "compat.c")
    target_link_options(${COMPONENT_LIB} INTERFACE
        "-Wl,--undefined=getuid"
        "-Wl,--undefined=geteuid"
        "-Wl,--undefined=getgid"
        "-Wl,--undefined=getegid"
    )
endif()
