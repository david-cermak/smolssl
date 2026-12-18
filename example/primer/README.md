# smolssl OpenSSL console example

Minimal UART console that exposes a few **host-style** `openssl …` commands on
ESP32-P4, backed by the static `psa` provider (SHA-256 only in this slice).

## Build and flash (ESP32-P4 rev &lt; 3.0)

```sh
# from repo root, once per toolchain/target
./scripts/build_openssl.sh esp32p4
source impl/idf/export.sh

cd example/primer
idf.py --preview set-target esp32p4
idf.py --preview -p /dev/ttyUSB0 flash monitor
```

`sdkconfig.defaults` already selects P4 rev v1.0 (`ESP32P4_SELECTS_REV_LESS_V3`
+ `ESP32P4_REV_MIN_100`) and the shared 3 MB app partition table.

## Try it

At the `openssl>` prompt:

```text
openssl version
openssl list -providers
openssl list -digest-algorithms
openssl dgst -sha256 abc
openssl help
```

`openssl dgst -sha256` joins remaining arguments with spaces and digests that
byte string (no filesystem `-in` yet).
