idf_component_register(
    SRCS
        "src/provider.c"
        "src/digest_sha256.c"
    INCLUDE_DIRS "include"
    REQUIRES openssl_prebuilt
    PRIV_REQUIRES mbedtls
)
