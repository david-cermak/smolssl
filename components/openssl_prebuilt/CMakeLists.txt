set(SMOLSSL_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(OPENSSL_PREBUILT_ROOT "${CMAKE_CURRENT_LIST_DIR}/prebuilt/${IDF_TARGET}")
set(OPENSSL_LIBCRYPTO "${OPENSSL_PREBUILT_ROOT}/lib/libcrypto.a")
set(OPENSSL_LIBSSL "${OPENSSL_PREBUILT_ROOT}/lib/libssl.a")
set(OPENSSL_GENERATED_INCLUDE "${OPENSSL_PREBUILT_ROOT}/include")
set(OPENSSL_SOURCE_INCLUDE "${SMOLSSL_ROOT}/impl/openssl/include")

if(NOT EXISTS "${OPENSSL_LIBCRYPTO}")
    message(FATAL_ERROR
        "Missing ${OPENSSL_LIBCRYPTO}.\n"
        "Run: scripts/build_openssl.sh ${IDF_TARGET}")
endif()

if(NOT EXISTS "${OPENSSL_SOURCE_INCLUDE}/openssl/core.h")
    message(FATAL_ERROR
        "Missing OpenSSL source headers at ${OPENSSL_SOURCE_INCLUDE}.\n"
        "Check out the supplied OpenSSL repository first.")
endif()

idf_component_register(
    INCLUDE_DIRS
        "${OPENSSL_GENERATED_INCLUDE}"
        "${OPENSSL_SOURCE_INCLUDE}"
)

add_library(openssl_crypto STATIC IMPORTED GLOBAL)
set_target_properties(openssl_crypto PROPERTIES
    IMPORTED_LOCATION "${OPENSSL_LIBCRYPTO}"
)

target_link_libraries(${COMPONENT_LIB} INTERFACE openssl_crypto)

# Optional libssl (produced by the same out-of-tree build). Examples that need
# TLS link this target explicitly; default consumers stay libcrypto-only.
if(EXISTS "${OPENSSL_LIBSSL}")
    add_library(openssl_ssl STATIC IMPORTED GLOBAL)
    set_target_properties(openssl_ssl PROPERTIES
        IMPORTED_LOCATION "${OPENSSL_LIBSSL}"
    )
    # libssl depends on libcrypto symbols.
    target_link_libraries(openssl_ssl INTERFACE openssl_crypto)
endif()
