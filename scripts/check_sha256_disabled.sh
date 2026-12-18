#!/usr/bin/env bash
# Rebuild the linux target with SMOLSSL_FORCE_NO_SHA256 and confirm the suite
# reports that SHA2-256 is not advertised by the PSA provider.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build-linux-nosh256"

cd "${ROOT_DIR}"
./scripts/build_openssl.sh linux >/dev/null

# shellcheck disable=SC1091
source "${ROOT_DIR}/impl/idf/export.sh"

rm -rf "${BUILD_DIR}"
idf.py --preview -B "${BUILD_DIR}" set-target linux
idf.py --preview -B "${BUILD_DIR}" -DSMOLSSL_FORCE_NO_SHA256=ON build

echo "Running disabled-SHA-256 probe..."
"${BUILD_DIR}/smolssl.elf"
