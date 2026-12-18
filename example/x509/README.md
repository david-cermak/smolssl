# smolssl X.509 + in-memory TLS example

Goes one step past the UART `openssl` primer: real certificate/key parsing and
an in-memory TLS handshake on **ESP32-P4 rev &lt; 3.0** (same silicon flags as
the primer).

## What it exercises

1. **X.509 / key parse** (`libcrypto`)
   - PEM and DER certificate decode from embedded blobs
   - PEM private key decode
   - Key/cert match check
   - Self-signature verify (`X509_verify`) via the OpenSSL **default** provider
   - TBS digest with `SHA2-256` fetched from the **psa** provider

2. **In-memory TLS handshake** (`libssl` + memory BIO pair)
   - No sockets (`OPENSSL_NO_SOCK`); client and server talk through `BIO_new_bio_pair`
   - Client uses `SSL_VERIFY_NONE` (handshake without peer authentication)
   - Server still presents the embedded EC cert (TLS still needs a server identity for the suite)
   - Short encrypted app-data exchange after the handshake

## Honest limits on this P4 slice

| Piece | Status on P4 rev v1.0 |
| --- | --- |
| ASN.1 / PEM / DER parse | **PASS** on device |
| SHA-256 via PSA provider | **PASS** (TBS digest) |
| ECDSA verify / AEAD / ECDHE | Uses OpenSSL **default** provider (not PSA yet) |
| In-memory TLS 1.3 handshake | **PASS** with PSRAM (`TLS_AES_256_GCM_SHA384`) |
| Full network TLS client | Not in this example (`no-sock` OpenSSL build) |
| PSA-backed signatures / ciphers | Not implemented yet (PLAN Phase 4–5) |

**RAM:** without PSRAM, internal heap (~350 KiB) is enough for X.509 but the
TLS handshake hits `ERR_R_MALLOC_FAILURE`. This example enables hex PSRAM
(32 MB on the board used here). Disable `CONFIG_SPIRAM` only if you drop the
TLS path.

**Flash:** ~2.3 MB app image in the 3 MB factory partition (~27% free).

## Build and flash

```sh
# from repo root
./scripts/build_openssl.sh esp32p4   # installs libcrypto.a + libssl.a
source impl/idf/export.sh

cd example/x509
idf.py --preview set-target esp32p4
idf.py --preview -p /dev/ttyUSB0 flash monitor
```

`sdkconfig.defaults` selects P4 rev v1.0 (`ESP32P4_SELECTS_REV_LESS_V3` +
`ESP32P4_REV_MIN_100`) and the shared 3 MB partition table.

## Regenerating demo credentials

```sh
cd example/x509/certs
openssl ecparam -name prime256v1 -genkey -noout -out server.key.pem
openssl req -new -x509 -key server.key.pem -out server.crt.pem \
  -days 3650 -subj "/CN=smolssl-p4-demo" -sha256
openssl x509 -in server.crt.pem -outform DER -out server.crt.der
```
