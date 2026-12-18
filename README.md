# smolssl

OpenSSL libcrypto for bare-metal and embedded systems, powered by PSA Crypto.

## Current proof-of-concept slice

- Upstream OpenSSL `libcrypto` is built statically out of tree from the supplied
  `impl/openssl` checkout. No OpenSSL or ESP-IDF sources are modified.
- A static, built-in OpenSSL provider named `psa` exposes **SHA-256**,
  **ECDSA P-256**, **AES-GCM**, **ECDH**, and **HMAC-SHA256**, with **opaque
  PSA key ids** (non-exportable private keys / `smolssl_ec_pkey_from_psa_id()`)
  backed by ESP-IDF PSA Crypto.
- The provider is registered with `OSSL_PROVIDER_add_builtin()` and loaded with
  `OSSL_PROVIDER_load()`. No dynamic modules, provider config files, or
  filesystem access are required.
- Loading the `psa` provider disables OpenSSL's automatic fallback to the
  default provider for digests that only PSA advertises.
-   Validated on ESP-IDF `linux` (`RESULT: PASS (74 tests)`), including
  `X509_verify` via PSA, opaque keys, AES-GCM/ECDH/HMAC, and negative tamper
  checks. See `docs/measurements.md`.
- Examples under `example/` cover UART primer, X.509/TLS memory, and TLS-over-PPP.

## Build and test

The supplied ESP-IDF environment is loaded from `impl/idf/export.sh`. The Linux
target in this ESP-IDF revision requires `--preview`.

### Linux target (functional validation)

```sh
./scripts/build_openssl.sh linux
source impl/idf/export.sh
idf.py --preview set-target linux
idf.py --preview build
./build/smolssl.elf
```

Expected result: all 74 tests pass and the process exits with status 0.

Disabled-SHA-256 negative check (provider must not advertise the digest):

```sh
./scripts/check_sha256_disabled.sh
```

### ESP32-P4 target

```sh
./scripts/build_openssl.sh esp32p4
source impl/idf/export.sh
idf.py --preview -B build-p4 set-target esp32p4
idf.py --preview -B build-p4 build
idf.py --preview -B build-p4 -p /dev/ttyUSB0 flash monitor
```

### Examples

| Path | What it shows |
| --- | --- |
| `example/primer` | OpenSSL console over UART |
| `example/x509` | Cert/key parse + in-memory TLS (needs PSRAM) |
| `example/tls_ppp` | TLS over PPP on the USB-UART (host smolppp) |

### Layout

- `components/openssl_prebuilt/`: imports target-specific `libcrypto.a` / `libssl.a`
  and generated headers.
- `components/openssl_psa_provider/`: statically registered `psa` provider and
  PSA-backed SHA-256 digest dispatch.
- `main/`: provider setup, KAT and negative tests, and embedded compatibility
  shims.
- `scripts/build_openssl.sh`: reproducible out-of-tree OpenSSL build script.
- `config/`: hardware-target `sdkconfig.defaults` and 3 MB application
  partition table.
- `docs/`: reconnaissance, measurements, and known gaps.
