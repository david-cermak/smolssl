cmake_minimum_required(VERSION 3.16)
project(smolssl_ppp_tls_client C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

if(NOT DEFINED ENV{LWIP_DIR})
    message(FATAL_ERROR "LWIP_DIR is not set. Source ./export.sh (with IDF_PATH) first.")
endif()

set(LWIP_DIR "$ENV{LWIP_DIR}")
set(LWIP_CONTRIB_DIR "${LWIP_DIR}/contrib")
if(NOT EXISTS "${LWIP_DIR}/src/Filelists.cmake")
    message(FATAL_ERROR "lwIP not found at LWIP_DIR=${LWIP_DIR}")
endif()

include("${LWIP_DIR}/src/Filelists.cmake")
set(LWIP_PORT_SOURCES "${LWIP_CONTRIB_DIR}/ports/unix/port/sys_arch.c")
list(REMOVE_ITEM lwipnoapps_SRCS "${LWIP_DIR}/src/netif/slipif.c")
list(REMOVE_ITEM lwipnoapps_SRCS "${LWIP_DIR}/src/core/ipv4/ip4.c")
list(REMOVE_ITEM lwipnoapps_SRCS "${LWIP_DIR}/src/core/ipv6/ip6.c")

set(LWIP_IP4_SRC "${LWIP_DIR}/src/core/ipv4/ip4.c")
set_source_files_properties("${LWIP_IP4_SRC}" PROPERTIES
    COMPILE_DEFINITIONS "ip4_input=lwip_ip4_input"
)

find_package(OpenSSL REQUIRED)

add_executable(smolssl_ppp_tls_client
    main.cpp
    ppp_link.c
    ppp_lwip.c
    serial_io.c
    netdev_fwd.c
    ip6_stub.c
    ${LWIP_IP4_SRC}
    ${lwipnoapps_SRCS}
    ${LWIP_PORT_SOURCES}
)

target_include_directories(smolssl_ppp_tls_client PRIVATE
    include
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${LWIP_DIR}/src/include"
    "${LWIP_CONTRIB_DIR}/ports/unix/port/include"
)

target_compile_options(smolssl_ppp_tls_client PRIVATE -Wall -Wextra)
target_link_libraries(smolssl_ppp_tls_client PRIVATE pthread OpenSSL::SSL OpenSSL::Crypto)
