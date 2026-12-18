# smolssl

OpenSSL libcrypto for bare-metal and embedded systems, powered by PSA Crypto.

## Current proof-of-concept slice

- Upstream OpenSSL `libcrypto` is built statically out of tree from the supplied
  `impl/openssl` checkout. No OpenSSL or ESP-IDF sources are modified.
- A static, built-in OpenSSL provider named `psa` exposes SHA-256 backed by
  ESP-IDF's native TF-PSA-Crypto / PSA Crypto implementation.
- The provider is registered with `OSSL_PROVIDER_add_builtin()` and loaded with
  `OSSL_PROVIDER_load()`. No dynamic modules, provider config files, or
  filesystem access are required.
- Loading the `psa` provider disables OpenSSL's automatic fallback to the
  default provider. Tests check that the default provider is not activated and
  that unsupported digests do not silently fall back to it.
- The X.509/DER and delegated-signature milestone is not implemented yet.

SHA-256 is the only provider algorithm in this slice. It is tested through both
direct PSA calls and OpenSSL EVP fetches, including one-shot, incremental,
empty-input, copy, parameter-validation, and negative cases.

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

Expected result: all 33 tests pass and the process exits with status 0. The
Linux target uses software PSA Crypto and the host libc, so it validates
provider behavior and API integration, not MCU resource usage or hardware
acceleration.

### ESP32-P4 target (build-only so far)

```sh
./scripts/build_openssl.sh esp32p4
source impl/idf/export.sh
idf.py --preview -B build-p4 set-target esp32p4
idf.py --preview -B build-p4 build
```

This builds and links `build-p4/smolssl.bin`. The final MCU target has not been
selected yet, and no physical device was available to run the image. The script
also contains an `esp32s3` target mapping for later target selection.

### Layout

- `components/openssl_prebuilt/`: imports target-specific `libcrypto.a` and
  generated headers.
- `components/openssl_psa_provider/`: statically registered `psa` provider and
  PSA-backed SHA-256 digest dispatch.
- `main/`: provider setup, KAT and negative tests, and embedded compatibility
  shims.
- `scripts/build_openssl.sh`: reproducible out-of-tree OpenSSL build script.
- `config/`: hardware-target `sdkconfig.defaults` and 3 MB application
  partition table.
- `docs/`: reconnaissance, measurements, and known gaps.
