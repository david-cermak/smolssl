# Reconnaissance: OpenSSL `libcrypto` + PSA provider on ESP-IDF

Status: reconnaissance complete. Build and link are verified; runtime on ESP32
hardware is **not** verified because no board is attached in this environment.

Date: 2026-12-13

## 1. Exact checkouts and toolchain

| Component | Version / revision |
| --- | --- |
| OpenSSL | `4.2.0-dev`, commit `84f4b459b43fd870f304a3b5b678da50790f372d`, branch `master` |
| OpenSSL generated version | `OpenSSL 4.2.0-dev`, API version `0x40200000` |
| ESP-IDF | `v6.3-dev-940-g2ef4b3a9efb`, commit `2ef4b3a9efb42740056f535aa2ff3312f8434c38` |
| Xtensa GCC | `xtensa-esp-elf-gcc` 16.2.0, crosstool-NG `esp-16.2.0_20261109` |
| Mbed TLS | 4.1.2 (`mbedtls-4.1.1-333-g7a40aa86cb`) |
| TF-PSA-Crypto | 1.1.2 (`TF_PSA_CRYPTO_VERSION_NUMBER == 0x01010200`) |
| First target | ESP32-S3, N8R8 (8 MB flash, 8 MB PSRAM) |
| Host iteration target | ESP-IDF `linux` target |

The supplied OpenSSL checkout is **4.2.0-dev**, while `PLAN.md` refers to
OpenSSL 3.x. The provider APIs used here still exist in 4.2, but all signatures
and semantics must continue to be checked against this checkout rather than
assumed from 3.x documentation.

## 2. Verified environment and baseline

### ESP-IDF environment

```sh
source /home/david/repos/smolssl/impl/idf/export.sh
idf.py --version
```

This succeeds and reports `ESP-IDF v6.3-dev-940-g2ef4b3a9efb`.

### Linux target

```sh
cd /tmp/opencode/hello_linux
idf.py --preview set-target linux
idf.py --preview build
./build/hello_world.elf
```

Result: configure, build, and execution all succeed. The Linux target requires
`--preview` in this ESP-IDF revision.

### Native PSA smoke test on the Linux target

A standalone ESP-IDF application (`/tmp/opencode/psa_smoke`) was built for the
`linux` target with `REQUIRES mbedtls` and exercised:

- `psa_crypto_init()`
- one-shot `psa_hash_compute(PSA_ALG_SHA_256, "abc", ...)`
- multipart `psa_hash_setup/update/finish`
- `psa_generate_random()`

Observed results:

```text
psa_crypto_init: 0
psa_hash_compute: 0, len=32
sha256(abc): ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
psa_hash multipart: 0
sha256-multipart(abc): ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
match: yes
psa_generate_random: 0
```

This proves the ESP-IDF PSA API path and build integration work, but only with
the Linux target's software-backed PSA implementation.

## 3. PSA / TF-PSA-Crypto integration facts

- PSA public header:
  `impl/idf/components/mbedtls/mbedtls/tf-psa-crypto/include/psa/crypto.h`
- TF-PSA-Crypto version header:
  `impl/idf/components/mbedtls/mbedtls/tf-psa-crypto/include/tf-psa-crypto/build_info.h`
- The ESP-IDF component is named `mbedtls`. An application component can use
  `REQUIRES mbedtls`; this was verified in the smoke test.
- ESP-IDF performs PSA initialization during startup through its Mbed TLS port
  (`components/mbedtls/port/esp_psa_crypto_init.c`). Calling
  `psa_crypto_init()` explicitly remains harmless and is recommended for a
  self-contained test.
- Relevant APIs confirmed in the checked-out header:
  - `psa_hash_compute`, `psa_hash_setup`, `psa_hash_update`,
    `psa_hash_finish`, `psa_hash_abort`
  - `psa_sign_hash`, `psa_verify_hash`
  - `psa_aead_encrypt`, `psa_aead_decrypt`, multipart AEAD
  - `psa_import_key`, `psa_generate_key`, key attributes and policies
  - `psa_generate_random`
- The default ESP32-S3 configuration enables SHA-1/SHA-256/SHA-384/SHA-512,
  AES, GCM, CCM, ECDSA, ECDH, RSA, HMAC, and the PSA random generator.
- ESP32-S3 hardware-backed PSA drivers are present for SHA, AES, MPI, and RSA
  DS. The Linux target uses software implementations; it does not prove that
  hardware acceleration is selected on the MCU.

## 4. OpenSSL provider interfaces needed

### Static registration

The supported static mechanism is:

```c
OSSL_PROVIDER_add_builtin(NULL, "psa", psa_provider_init);
OSSL_PROVIDER_load(NULL, "psa");
```

`OSSL_PROVIDER_add_builtin()` and `OSSL_PROVIDER_load()` are declared in
`impl/openssl/include/openssl/provider.h`. The provider entry point signature is
`OSSL_provider_init_fn` in `impl/openssl/include/openssl/core.h`.

Important behavior confirmed in `impl/openssl/crypto/provider.c`: any call to
`OSSL_PROVIDER_load()` disables automatic loading of the default provider. That
is useful for preventing accidental fallback, but it also means all required
algorithms must be loaded explicitly.

The application should still fetch algorithms with an explicit property query,
for example:

```c
EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", "provider=psa");
```

and verify that the result actually came from the `psa` provider using
`EVP_MD_get0_provider()` / `OSSL_PROVIDER_get0_name()`.

A host-side smoke test against the same OpenSSL 4.2 checkout verified the
registration path with a provider that advertises no algorithms yet:

```c
OSSL_PROVIDER_add_builtin(NULL, "psa", psa_provider_init);
OSSL_PROVIDER *prov = OSSL_PROVIDER_load(NULL, "psa");
```

Observed output:

```text
loaded provider: psa
unqualified SHA2-256 fetch after loading only psa: failed as intended
```

This confirms both static registration and the intended no-fallback behavior:
after the `psa` provider is loaded, an unqualified `EVP_MD_fetch()` does not
silently pull in OpenSSL's default provider.

### Provider dispatch

A minimal provider needs:

- `OSSL_FUNC_PROVIDER_GETTABLE_PARAMS`
- `OSSL_FUNC_PROVIDER_GET_PARAMS`
- `OSSL_FUNC_PROVIDER_QUERY_OPERATION`
- optionally `OSSL_FUNC_PROVIDER_TEARDOWN`

For the first algorithm, SHA-256, the digest dispatch uses:

- `OSSL_FUNC_DIGEST_NEWCTX`
- `OSSL_FUNC_DIGEST_FREECTX`
- `OSSL_FUNC_DIGEST_INIT`
- `OSSL_FUNC_DIGEST_UPDATE`
- `OSSL_FUNC_DIGEST_FINAL`
- `OSSL_FUNC_DIGEST_DIGEST`
- `OSSL_FUNC_DIGEST_DUPCTX`
- `OSSL_FUNC_DIGEST_GET_PARAMS`
- `OSSL_FUNC_DIGEST_GETTABLE_PARAMS`

The function signatures are defined with `OSSL_CORE_MAKE_FUNC` in
`impl/openssl/include/openssl/core_dispatch.h`. The provider should advertise
the canonical names used by OpenSSL 4.2:

```text
SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1
```

and report at least `OSSL_DIGEST_PARAM_SIZE` (32),
`OSSL_DIGEST_PARAM_BLOCK_SIZE` (64), and `OSSL_DIGEST_PARAM_XOF` (0) through
`OSSL_FUNC_DIGEST_GET_PARAMS`.

Later phases add these operation families, in the order required by
`PLAN.md`:

- `OSSL_OP_SIGNATURE` / `OSSL_FUNC_SIGNATURE_*`
- `OSSL_OP_KEYMGMT` / `OSSL_FUNC_KEYMGMT_*`
- `OSSL_OP_RAND` / `OSSL_FUNC_RAND_*` (only if OpenSSL's own DRBG cannot be
  safely seeded from PSA entropy)

## 5. Build strategy that was verified

### Build OpenSSL out of tree

OpenSSL was configured and built in a separate directory, leaving
`impl/openssl` unmodified. The successful ESP32-S3 configuration is:

```sh
source /home/david/repos/smolssl/impl/idf/export.sh

mkdir -p /tmp/opencode/ossl-esp32f
cd /tmp/opencode/ossl-esp32f

/home/david/repos/smolssl/impl/openssl/Configure linux-generic32 \
  --cross-compile-prefix=xtensa-esp32s3-elf- \
  -DNO_SYSLOG -Os -mlongcalls -mtext-section-literals \
  -ffunction-sections -fdata-sections \
  -Wno-error=incompatible-pointer-types \
  -Wno-error=implicit-function-declaration \
  -Wno-error=int-conversion \
  no-shared no-module no-dso no-threads no-sock no-stdio no-apps \
  no-tests no-docs no-legacy no-asm no-posix-io no-quic \
  no-autoerrinit no-secure-memory no-http no-ui-console

make -j"$(nproc)" build_libs
```

Result: static `libcrypto.a` is produced. `libssl.a` is also produced but is not
used.

Notes:

- `linux-generic32` is the closest existing upstream target. It is not an
  ESP-IDF-specific target; the cross prefix and explicit options make it work
  for this PoC. A dedicated target configuration may be justified later if the
  ad-hoc flag set becomes hard to maintain.
- `no-asm` is required because upstream OpenSSL has no Xtensa assembly port for
  this target. ESP-IDF's PSA hardware drivers remain available for the PSA
  operations themselves.
- `no-stdio` removes `ERR_print_errors_fp()`. Diagnostics must use
  `ERR_error_string_n()` or an error callback.
- `no-posix-io`, `no-sock`, `no-dso`, `no-http`, and `no-ui-console` remove
  dependencies that do not exist in the ESP-IDF newlib environment.
- `no-secure-memory` and `no-autoerrinit` avoid platform facilities that are not
  available or not wanted in this firmware.
- `-mlongcalls -mtext-section-literals` are required when
  `-ffunction-sections` is used. Without them, the Xtensa linker fails with
  `dangerous relocation: call8: call target out of range` once `libcrypto`
  spans more than the direct-call range.
- `make libcrypto.a` alone is not safe from a fresh build directory; use
  `make build_libs` or the default build target so generated headers exist.

### ESP32-S3 firmware integration

The verified prototype is in `/tmp/opencode/ossl_idf`:

- `components/openssl_prebuilt/` imports `lib/libcrypto.a` and exposes
  OpenSSL's generated headers.
- `main/main.c` calls `OpenSSL_version()`, initializes libcrypto without a
  config file, fetches `SHA2-256`, and calls `EVP_Digest()`.
- `main/compat.c` supplies `getuid/geteuid/getgid/getegid` stubs.
- `main/CMakeLists.txt` includes newlib's `libc_a-ctype_.o` so OpenSSL's
  `_ctype_` references resolve.
- `CMakeLists.txt` adds `-Wl,--undefined=_ctype_` and the uid/gid symbols to
  preserve those objects during garbage collection.
- `partitions.csv` defines a 3 MB factory application partition. The default
  ESP-IDF single-app partition is too small for this build.

This prototype builds and links for ESP32-S3. It has not been flashed or run.

### Linux host-side OpenSSL

An out-of-tree host build of the same OpenSSL checkout also succeeds. This is
useful for fast provider iteration and unit tests, but it must not replace
target testing.

## 6. Measured resource cost

Measurements are for ESP32-S3 with the default ESP-IDF debug application
optimization, `no-asm`, and the full default provider included.

| Build | Flash code (B) | Flash data (B) | DIRAM (B) | `.bin` (B) |
| --- | ---: | ---: | ---: | ---: |
| ESP-IDF `hello_world` baseline | 60,742 | 31,072 | 43,487 | 149,377 |
| OpenSSL `-O3` | 1,792,634 | 424,648 | 262,243 | 2,486,896 |
| OpenSSL `-Os` + section flags | 1,059,882 | 374,256 | 241,859 | 1,683,952 |

The size-optimized configuration saves about 803 KB of `.bin` and 20 KB of
DIRAM compared with the first working `-O3` build. It still consumes about 71%
of the 341,760 B DIRAM reported by ESP-IDF before the PSA provider, X.509 test,
or application code is added.

Detailed methodology and caveats are in `docs/measurements.md`.

## 7. Known gaps and risks

1. **No MCU runtime verification.** No ESP32 board is attached. Boot, stack,
   heap, RNG behavior, hardware accelerator selection, and timing are unproven.
2. **OpenSSL revision mismatch with the plan.** The checkout is 4.2.0-dev, not
   3.x. Provider code must be written against this checkout and revalidated if
   the revision changes.
3. **No first-class ESP-IDF OpenSSL target.** `linux-generic32` plus a cross
   prefix works for the prototype, but hidden Unix assumptions may remain.
   Every enabled feature must be checked against the actual firmware.
4. **Accidental default-provider fallback.** The default provider is still
   linked into `libcrypto.a`. Loading only the `psa` provider and fetching with
   `provider=psa` prevents fallback at runtime, but the test must assert the
   provider identity. A future size pass should exclude unneeded algorithms
   from the build or provider table.
5. **RAND is not integrated.** The current digest-only test does not need
   OpenSSL RAND. Signing, key generation, and X.509 verification will. The
   eventual implementation must seed OpenSSL's DRBG from PSA entropy or use a
   PSA-backed RAND provider; no deterministic or weak fallback is acceptable.
6. **Threading is disabled.** `no-threads` is acceptable only while OpenSSL
   objects are not shared across FreeRTOS tasks. This restriction must be
   documented or replaced by a locking strategy.
7. **Optimization flags hide type mismatches.** Xtensa defines `uint32_t` as
   `unsigned long`, while parts of OpenSSL assume `unsigned int` in a few
   pointer conversions. The current build relaxes those warnings with
   `-Wno-error=...`. This should be revisited if a clean build becomes a
   requirement.
8. **Flash and RAM headroom are limited.** A 3 MB application partition is
   required today. The PSA provider and X.509 code will add more. Algorithm
   pruning and linker garbage collection need to be measured before claiming a
   practical firmware footprint.
9. **The Linux target is only a simulator.** Its PSA implementation is
   software-backed and its memory model is unrelated to the ESP32-S3. It is
   suitable for provider logic and API iteration, not resource conclusions.

## 8. Proposed first vertical slice

Keep the OpenSSL and ESP-IDF checkouts pristine. Generate `libcrypto.a` into a
build directory and import it into ESP-IDF.

```text
components/
  openssl_prebuilt/
    CMakeLists.txt          # imported libcrypto.a + generated headers
  openssl_psa_provider/
    CMakeLists.txt
    include/psa_provider.h
    src/provider.c          # init, query, teardown
    src/digest_sha256.c     # PSA-backed digest dispatch
    src/errors.c            # PSA -> OpenSSL error mapping (minimal)
main/
  CMakeLists.txt
  app_main.c                # register, load, fetch, KAT, negative checks
scripts/
  build_openssl_esp32s3.sh
config/
  sdkconfig.defaults
  partitions.csv
docs/
  reconnaissance.md
  measurements.md
```

Implementation order:

1. Reproduce the already-verified imported-`libcrypto.a` digest application in
   the repository, with a script that builds OpenSSL out of tree.
2. Add a provider skeleton with no algorithms. Register it with
   `OSSL_PROVIDER_add_builtin()` and load it. Verify its name and that loading
   it disables default-provider fallback.
3. Add SHA-256 digest methods backed by `psa_hash_*`. Advertise the algorithm
   only when `PSA_WANT_ALG_SHA_256` is enabled.
4. Run a known-answer test through `EVP_Digest()` after
   `EVP_MD_fetch(NULL, "SHA2-256", "provider=psa")`, assert the provider name,
   and compare the output with a direct `psa_hash_compute()` call.
5. Add negative tests: wrong provider query, unsupported algorithm, PSA error
   paths, and repeated init/update/final/free cycles.
6. Record the provider-enabled size and, once hardware is available, heap,
   stack, timing, and hardware-acceleration evidence.
7. Only then start ECDSA/key management and the DER/X.509 demonstration.

## 9. Commands for a clean reproduction

```sh
# Host-side build check
source /home/david/repos/smolssl/impl/idf/export.sh
cd /tmp/opencode/hello_linux
idf.py --preview set-target linux
idf.py --preview build
./build/hello_world.elf

# Target build check
cd /tmp/opencode/ossl_idf
idf.py set-target esp32s3
idf.py build
idf.py size
```

For the repository version, the OpenSSL build and ESP-IDF build should be
wrapped by scripts so that the exact `Configure` options and paths are recorded
in one place.

## 10. Implementation update (2026-12-18)

The repository now contains the first proof-of-concept slice based on the
findings above:

- `scripts/build_openssl.sh` builds upstream static `libcrypto.a` out of tree
  for `linux`, `esp32p4`, and `esp32s3` and installs generated headers under
  `components/openssl_prebuilt/prebuilt/<target>/`.
- `components/openssl_psa_provider/` implements a statically registered `psa`
  provider with SHA-256 delegated to `psa_hash_*`.
- `main/app_main.c` registers and loads the provider and runs 33 positive and
  negative tests. On the ESP-IDF `linux` target all tests pass and the process
  exits 0.
- `components/openssl_prebuilt/CMakeLists.txt` imports the target-specific
  archive and generated headers. `main/compat.c` supplies the uid/gid shims
  needed by embedded builds.

An additional target finding: ESP-IDF 6.3 defaults to picolibc for GCC
firmware targets. The ESP32-P4 OpenSSL archive must therefore be compiled with
the matching target architecture/tuning flags and `-specs=picolibc.specs`.
Without those specs, OpenSSL is compiled against newlib `<ctype.h>` macros
that reference `_ctype_`, which picolibc does not provide. With the matching
specs, the ESP32-P4 application builds, links, and produces a 1,744,480 B
`smolssl.bin`.

No ESP32 hardware has been run yet, so MCU boot, heap/stack, timing, RNG, and
hardware-acceleration validation remain pending.
