# openssl_prebuilt

Imported upstream OpenSSL `libcrypto` for ESP-IDF.

The archive and generated headers are produced out of tree by
`scripts/build_openssl.sh` and installed under `prebuilt/<idf-target>/`:

```text
prebuilt/<target>/lib/libcrypto.a
prebuilt/<target>/lib/libssl.a      # optional; installed when the build produces it
prebuilt/<target>/include/...
```

`libcrypto` is always linked. Examples that need TLS can also link the imported
`openssl_ssl` target (see `example/x509`).

Non-generated OpenSSL headers are included directly from the supplied
`impl/openssl/include` checkout. Generated artifacts are ignored by git; build
the matching target before configuring the ESP-IDF project:

```sh
./scripts/build_openssl.sh linux
./scripts/build_openssl.sh esp32p4
./scripts/build_openssl.sh esp32s3
```

The script builds upstream OpenSSL with `-Os`, section garbage collection,
`no-shared`, `no-module`, `no-dso`, and the minimum platform features needed by
this proof of concept. For embedded targets it uses the target toolchain's
picolibc specs so headers and libc ABI match ESP-IDF's firmware link (ESP-IDF
6.3 defaults to picolibc for GCC targets). The ESP32-P4 mapping also matches
the ESP-IDF P4 architecture and tuning flags. Rebuild the archive whenever the
target, ESP-IDF toolchain, or libc configuration changes.

The prebuilt archive does not support dynamic provider loading. The application
registers its provider statically with `OSSL_PROVIDER_add_builtin()`.
