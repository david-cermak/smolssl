# Measurements

Status: first proof-of-concept slice (PSA SHA-256 provider) validated on the
ESP-IDF `linux` target **and** on ESP32-P4 rev v1.0 hardware. Heap, stack, and
digest timing recorded below. Hardware SHA acceleration attribution is still
indirect (timing only).

Date: 2026-12-18 (MCU runtime added)

## Current proof-of-concept slice (2026-12-18)

### Configuration under test

| Item | Value |
| --- | --- |
| Functional validation target | ESP-IDF `linux` (host target) |
| Build-only target | ESP32-P4 (final MCU target not selected) |
| ESP-IDF | `v6.3-dev-940-g2ef4b3a9efb`, commit `2ef4b3a9efb42740056f535aa2ff3312f8434c38` |
| OpenSSL | `4.2.0-dev`, commit `84f4b459b43fd870f304a3b5b678da50790f372d` |
| Mbed TLS | 4.1.2 |
| TF-PSA-Crypto | 1.1.2 |
| ESP32-P4 toolchain | `riscv32-esp-elf-gcc` 16.2.0, `esp-16.2.0_20261109` |
| ESP32-P4 libc | picolibc (`-specs=picolibc.specs`) |
| Flash size | 8 MB |
| Partition table | custom, 3 MB factory app |
| Application compile setting | ESP-IDF default `CONFIG_COMPILER_OPTIMIZATION_DEBUG=y` |
| OpenSSL assembly | `no-asm` |
| OpenSSL default provider | included in `libcrypto.a`, not activated at runtime |
| PSA provider | static built-in `psa`, SHA-256 only |
| OpenSSL `libcrypto.a` size | Linux: 13,007,914 B; ESP32-P4: 13,181,512 B |

The OpenSSL build is driven by `scripts/build_openssl.sh`. Both builds use
`-Os`, `-ffunction-sections`, `-fdata-sections`, `no-shared`, `no-module`,
`no-dso`, `no-threads`, `no-sock`, `no-stdio`, `no-apps`, `no-tests`, `no-docs`,
`no-legacy`, `no-asm`, `no-posix-io`, `no-quic`, `no-autoerrinit`,
`no-secure-memory`, `no-http`, and `no-ui-console`. The ESP32-P4 build matches
the IDF target flags:

```sh
-march=rv32imafcb_zicsr_zifencei_zcb_zcmt_xesploop_xespv2p2
-mabi=ilp32f
-mtune=esp32p4
-specs=picolibc.specs
```

The picolibc specs are required because ESP-IDF 6.3 links with picolibc. An
earlier archive compiled against newlib headers referenced `_ctype_`, which
does not exist in picolibc; matching the IDF compile ABI fixed the link without
changing OpenSSL or ESP-IDF.

### Linux target functional result

Commands:

```sh
./scripts/build_openssl.sh linux
source impl/idf/export.sh
idf.py --preview set-target linux
idf.py --preview build
./build/smolssl.elf
```

Result: `RESULT: PASS (33 tests)`, exit status 0.

Covered behavior:

- direct `psa_crypto_init()` and PSA SHA-256 known-answer test,
- failed fetch before provider registration in an isolated library context,
- built-in `psa` provider registration and loading,
- provider name, digest ownership, and SHA-256 size/block-size metadata,
- default provider remains unavailable after loading `psa`,
- explicit `provider=default`, unqualified, and `provider=psa` negative fetches
  for unimplemented SHA2-512 do not fall back,
- unknown provider property rejection,
- explicit and unqualified SHA2-256 fetches resolve to the `psa` provider,
- EVP one-shot SHA-256(`abc`) and SHA-256(empty) KATs,
- incremental SHA-256(`abc`) KAT and post-final update/final rejection,
- `EVP_MD_CTX_copy_ex()` / provider `dupctx` behavior,
- invalid digest-size parameter rejection.

The Linux executable is 5,512,152 B (ELF with debug info). These results validate
provider logic and OpenSSL integration on a host simulation; they do not
measure MCU memory, timing, or hardware acceleration.

### ESP32-P4 hardware result (rev v1.0)

Commands:

```sh
./scripts/build_openssl.sh esp32p4
source impl/idf/export.sh
idf.py --preview -B build-p4 set-target esp32p4
idf.py --preview -B build-p4 build
idf.py --preview -B build-p4 -p /dev/ttyUSB0 flash
# capture UART0 console through RESULT line
```

Result (Phase 2): `RESULT: PASS (33 tests)` on device for SHA-256 provider
suite. After Phase 3A ECDSA: `RESULT: PASS (46 tests)` including
`X509_verify` via PSA (software ECDSA on rev v1.0; peripheral unsupported).

| Metric | Value |
| --- | ---: |
| `smolssl.bin` | 1,768,560 B (partition 3 MB, ~44% free) |
| Flash used (`idf.py size`) | 1,514,232 B |
| `.text` in flash | 1,123,940 B |
| `.rodata` | 389,952 B |
| DIRAM used | 265,582 B (46.4% of 572,368 B) |
| DIRAM remaining | 306,786 B |
| Free heap at boot | 409,720 B (largest block 294,912 B) |
| Free heap after tests | 369,484 B (largest 253,952 B) |
| Min-ever free heap | 346,188 B |
| Main task stack HWM after tests | 1,900 words |
| 100× EVP SHA-256("abc") via `provider=psa` | 4,267 µs total (~42 µs avg) |

Chip: ESP32-P4 rev v1.0 @ 360 MHz, GD SPI flash, console UART0.

Per-archive contributions from `idf.py size-components`:

| Archive | Total (B) | Flash (B) | DIRAM (B) |
| --- | ---: | ---: | ---: |
| `libcrypto.a` | 1,396,997 | 1,206,055 | 190,942 |
| `libopenssl_psa_provider.a` | 1,965 | 1,965 | 0 |
| `libmain.a` | 2,736 | 2,728 | 8 |

`libcrypto.a` still contains the default provider, so most of the flash and
DIRAM cost is currently upstream OpenSSL code rather than the PSA provider or
test application. The APP partition has 45% free space, and P4 DIRAM has
316,948 B remaining in this build-only configuration.

### Disabled-SHA-256 negative check

```sh
./scripts/check_sha256_disabled.sh
```

Builds the linux target with `-DSMOLSSL_FORCE_NO_SHA256=ON`. Expected:
`PASS: SHA2-256 absent when SMOLSSL_FORCE_NO_SHA256 is set` and
`RESULT: PASS (13 tests)`. Direct PSA SHA-256 still works; only the OpenSSL
provider stops advertising the digest.

### Not measured / caveats

- Explicit proof that SHA uses hardware acceleration vs software PSA (timing
  only; no driver trace).
- RNG/entropy path beyond `psa_crypto_init` success.
- PSA failure injection / mocked error paths inside the provider.
- Sustained flash/PSRAM stress (main suite does not enable SPIRAM).

Do not compare the Linux target's host performance with MCU performance.

## Earlier ESP32-S3 build-only reconnaissance (2026-12-13)

This section preserves the initial build-only measurements from the earlier
prototype, made before the PSA provider and test application were integrated.
No ESP32-S3 hardware was available for these measurements either.

| Item | Value |
| --- | --- |
| Target | ESP32-S3 (N8R8) |
| ESP-IDF | `v6.3-dev-940-g2ef4b3a9efb` |
| OpenSSL | `4.2.0-dev`, commit `84f4b459b43fd870f304a3b5b678da50790f372d` |
| Toolchain | `xtensa-esp-elf-gcc` 16.2.0, `esp-16.2.0_20261109` |
| Flash size | 8 MB |
| Partition table | custom, 3 MB factory app |
| Application compile setting | ESP-IDF default `CONFIG_COMPILER_OPTIMIZATION_DEBUG=y` |
| OpenSSL assembly | `no-asm` |
| OpenSSL default provider | included |
| PSA provider | not yet included |

### OpenSSL configurations compared

First working build (`-O3`): OpenSSL's default release flags added `-O3`;
`libcrypto.a` was 11,628,500 B.

Size-optimized build (`-Os` plus `-ffunction-sections -fdata-sections`,
`-mlongcalls -mtext-section-literals`): `libcrypto.a` was 14,321,500 B. The
archive grew because of per-section metadata and Xtensa call sequences, while
the linked firmware shrank because unused sections could be discarded.

### Firmware results

| Build | Flash code (B) | Flash data (B) | DIRAM used (B) | DIRAM free (B) | `.bin` (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `hello_world` baseline | 60,742 | 31,072 | 43,487 | 298,273 | 149,377 |
| OpenSSL `-O3` | 1,792,634 | 424,648 | 262,243 | 79,517 | 2,486,896 |
| OpenSSL `-Os` + sections | 1,059,882 | 374,256 | 241,859 | 99,901 | 1,683,952 |

DIRAM total reported by ESP-IDF for that S3 configuration was 341,760 B. The
size-optimized build reduced `.bin` size by 802,944 B and DIRAM by 20,384 B
compared with the `-O3` build.
