idf_component_register(
    SRCS "app_main.c" "test_ecdsa_psa.c" "test_tls_psa.c"
    INCLUDE_DIRS "."
    REQUIRES openssl_prebuilt openssl_psa_provider mbedtls
    EMBED_FILES "${CMAKE_SOURCE_DIR}/example/x509/certs/server.crt.der"
)

if(SMOLSSL_FORCE_NO_SHA256)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE SMOLSSL_FORCE_NO_SHA256)
endif()

if(NOT IDF_TARGET STREQUAL "linux")
    target_sources(${COMPONENT_LIB} PRIVATE "compat.c")
    idf_component_get_property(main_lib ${COMPONENT_NAME} COMPONENT_LIB)
    target_link_libraries(${main_lib} PRIVATE idf::esp_timer idf::esp_system)
    target_link_options(${COMPONENT_LIB} INTERFACE
        "-Wl,--undefined=getuid"
        "-Wl,--undefined=geteuid"
        "-Wl,--undefined=getgid"
        "-Wl,--undefined=getegid"
    )
endif()
