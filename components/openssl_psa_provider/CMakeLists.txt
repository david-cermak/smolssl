idf_component_register(
    SRCS
        "src/provider.c"
        "src/digest_sha256.c"
        "src/psa_ec_key.c"
        "src/keymgmt_ec.c"
        "src/ecdsa_sig_codec.c"
        "src/signature_ecdsa.c"
        "src/smolssl_pkey.c"
        "src/cipher_aes_gcm.c"
        "src/keyexch_ecdh.c"
        "src/mac_hmac.c"
    INCLUDE_DIRS "include"
    REQUIRES openssl_prebuilt
    PRIV_REQUIRES mbedtls
)

# Optional negative-capability build: advertise no digests even if PSA has SHA-256.
if(SMOLSSL_FORCE_NO_SHA256)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE SMOLSSL_FORCE_NO_SHA256)
endif()
