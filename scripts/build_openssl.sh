#!/usr/bin/env bash
# Build upstream OpenSSL libcrypto and install the target-specific archive and
# generated headers into components/openssl_prebuilt/prebuilt/<target>/.
#
# Usage: scripts/build_openssl.sh [linux|esp32p4|esp32s3]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSSL_SRC="${ROOT_DIR}/impl/openssl"
IDF_DIR="${ROOT_DIR}/impl/idf"
TARGET="${1:-${IDF_TARGET:-linux}}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

case "${TARGET}" in
    linux)
        case "$(uname -m)" in
            x86_64|aarch64|riscv64)
                OPENSSL_TARGET="linux-generic64"
                ;;
            *)
                OPENSSL_TARGET="linux-generic32"
                ;;
        esac
        CROSS_PREFIX=""
        EXTRA_CFLAGS=()
        ;;
    esp32p4)
        OPENSSL_TARGET="linux-generic32"
        CROSS_PREFIX="riscv32-esp-elf-"
        # Match ESP-IDF ESP32-P4 rev <3.0 (CONFIG_ESP32P4_SELECTS_REV_LESS_V3):
        # rv32imafc + xespv2p1, no Zba/Zbb (b), no zcb/zcmt. Newer >=3.0 silicon
        # uses rv32imafcb_..._zcb_zcmt_..._xespv2p2 instead.
        EXTRA_CFLAGS=(
            "-march=rv32imafc_zicsr_zifencei_xesploop_xespv2p1"
            "-mabi=ilp32f"
            "-mtune=esp32p4"
            "-specs=picolibc.specs"
        )
        ;;
    esp32s3)
        OPENSSL_TARGET="linux-generic32"
        CROSS_PREFIX="xtensa-esp32s3-elf-"
        # ESP-IDF 6.3 uses picolibc by default for GCC targets. Match the
        # Xtensa call/section flags as well so the archive links cleanly.
        EXTRA_CFLAGS=(
            "-mlongcalls"
            "-mtext-section-literals"
            "-specs=picolibc.specs"
        )
        ;;
    *)
        echo "error: unsupported target '${TARGET}'" >&2
        echo "usage: $0 [linux|esp32p4|esp32s3]" >&2
        exit 2
        ;;
esac

if [[ ! -f "${OPENSSL_SRC}/Configure" ]]; then
    echo "error: OpenSSL checkout not found at ${OPENSSL_SRC}" >&2
    exit 1
fi

if [[ -n "${CROSS_PREFIX}" ]] && ! command -v "${CROSS_PREFIX}gcc" >/dev/null 2>&1; then
    if [[ ! -f "${IDF_DIR}/export.sh" ]]; then
        echo "error: ESP-IDF not found at ${IDF_DIR}" >&2
        exit 1
    fi
    # shellcheck disable=SC1091
    source "${IDF_DIR}/export.sh" >/dev/null
fi

if [[ -n "${CROSS_PREFIX}" ]] && ! command -v "${CROSS_PREFIX}gcc" >/dev/null 2>&1; then
    echo "error: cross compiler '${CROSS_PREFIX}gcc' not found in PATH" >&2
    exit 1
fi

BUILD_DIR="${ROOT_DIR}/build_openssl/${TARGET}"
INSTALL_DIR="${ROOT_DIR}/components/openssl_prebuilt/prebuilt/${TARGET}"

mkdir -p "${BUILD_DIR}"
pushd "${BUILD_DIR}" >/dev/null

CONFIGURE_ARGS=(
    "${OPENSSL_TARGET}"
    "-DNO_SYSLOG"
    "-Os"
    "-ffunction-sections"
    "-fdata-sections"
    "-Wno-error=incompatible-pointer-types"
    "-Wno-error=implicit-function-declaration"
    "-Wno-error=int-conversion"
    no-shared
    no-module
    no-dso
    no-threads
    no-sock
    no-stdio
    no-apps
    no-tests
    no-docs
    no-legacy
    no-asm
    no-posix-io
    no-quic
    no-autoerrinit
    no-secure-memory
    no-http
    no-ui-console
)

if [[ -n "${CROSS_PREFIX}" ]]; then
    CONFIGURE_ARGS+=("--cross-compile-prefix=${CROSS_PREFIX}")
fi
if (( ${#EXTRA_CFLAGS[@]} > 0 )); then
    CONFIGURE_ARGS+=("${EXTRA_CFLAGS[@]}")
fi

if [[ ! -f "${BUILD_DIR}/Makefile" ]]; then
    "${OPENSSL_SRC}/Configure" "${CONFIGURE_ARGS[@]}"
fi

make -j"${JOBS}" build_libs

if [[ ! -f "${BUILD_DIR}/libcrypto.a" ]]; then
    echo "error: ${BUILD_DIR}/libcrypto.a was not produced" >&2
    exit 1
fi

mkdir -p "${INSTALL_DIR}/lib" "${INSTALL_DIR}/include"
rm -rf "${INSTALL_DIR}/include"
cp -R "${BUILD_DIR}/include" "${INSTALL_DIR}/include"
cp "${BUILD_DIR}/libcrypto.a" "${INSTALL_DIR}/lib/libcrypto.a"
if [[ -f "${BUILD_DIR}/libssl.a" ]]; then
    cp "${BUILD_DIR}/libssl.a" "${INSTALL_DIR}/lib/libssl.a"
fi

popd >/dev/null

echo "Installed OpenSSL prebuilt for ${TARGET}:"
echo "  ${INSTALL_DIR}/lib/libcrypto.a"
if [[ -f "${INSTALL_DIR}/lib/libssl.a" ]]; then
    echo "  ${INSTALL_DIR}/lib/libssl.a"
fi
echo "  ${INSTALL_DIR}/include"
