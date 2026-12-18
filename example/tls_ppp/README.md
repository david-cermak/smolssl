# smolssl TLS over PPP (UART)

Real TCP sockets + OpenSSL `libssl` handshake on ESP32-P4 rev &lt; 3.0, with the
network path being **PPP over the USB-UART** (no Ethernet / Wi-Fi). Host side
uses the same **smolppp** stack as `ext/zigbee-remote/zb_rpc_client` because
`pppd` does not work well on WSL2.

Crypto: both the `psa` and `default` providers are loaded; default properties
are `?provider=psa` so TLS prefers PSA for SHA-256, AES-GCM (incl. TLS AAD),
ECDH ephemeral P-256 keygen, and HMAC when the PSA provider implements them.
PEM cert/key decoding still uses the default provider.

## Topology

```text
  WSL2 host                         ESP32-P4
  ------------                      ------------
  smolppp PPP server  <--- UART0 --->  lwIP PPP client
  192.168.11.1                         192.168.11.2
  OpenSSL TLS client  ---- TCP/4433 --> OpenSSL TLS server
```

Default wiring (single USB-UART cable):

| Role | Port | Notes |
| --- | --- | --- |
| Flash + PPP | `/dev/ttyUSB0` → UART0 (GPIO37 TX / GPIO38 RX) | After flash, **do not** leave `idf.py monitor` on this port — host smolppp owns it |
| Logs (optional) | USB Serial/JTAG | `CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG` |

OpenSSL on the MCU is built with `no-sock`; the example wraps lwIP `send`/`recv`
in a custom `BIO` (`ssl_sock_bio.c`). The host keeps TCP/IP inside lwIP
(`netdev=1`) so no TUN device or `sudo` is required on WSL2.

## Build firmware

```sh
# repo root
./scripts/build_openssl.sh esp32p4
source impl/idf/export.sh

cd example/tls_ppp
idf.py --preview set-target esp32p4
idf.py --preview -p /dev/ttyUSB0 flash
# do NOT leave `monitor` running — the host needs the serial port
```

Logs (if the board’s native USB-JTAG is connected):

```sh
idf.py --preview -p /dev/ttyACM0 monitor   # device node may vary
```

## Build / run host (smolppp + TLS client)

```sh
cd example/tls_ppp/host
source ../../../impl/idf/export.sh   # sets IDF_PATH
source ./export.sh                   # sets LWIP_DIR from IDF
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# after the firmware is running and waiting for PPP
./build/smolssl_ppp_tls_client --device /dev/ttyUSB0
```

Expected host output:

```text
PPP server on /dev/ttyUSB0 @ 115200; waiting for ESP peer
ppp: link up
   local  192.168.11.1
   peer   192.168.11.2
   ...
PPP up; probing plain TCP 192.168.11.2:3333
plain TCP OK: plain-tcp-ok
connecting TLS to 192.168.11.2:4433 (lwIP)
TLS OK: TLSv1.2 / ECDHE-ECDSA-AES128-GCM-SHA256
server says: "smolssl ppp hello"
```

## Two-cable / monitor-on-UART0 variant

```sh
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.monitor-uart0" \
  --preview fullclean set-target esp32p4
idf.py --preview -p /dev/ttyUSB0 flash monitor
# PPP on UART1 (GPIO10/11) → second adapter, e.g. /dev/ttyUSB1
./build/smolssl_ppp_tls_client --device /dev/ttyUSB1
```
