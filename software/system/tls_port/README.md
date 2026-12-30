# Port layer for the module's TLS session engine

`software/wifi/tls/tls_engine.c` is the ESP32 module's engine. Built with `-DTLS_ENGINE_PORT` and this directory
first on the include path, it runs outside ESP-IDF against Mbed TLS 4.1.2 with the configuration of
`software/system/mbedtls`.

**This include directory is private to `tls_engine.c` and `tls_port*.c`.** It holds stand-ins under ESP-IDF's and the
module's header names (`rpc_calls.h`, `sntp.h`, `wifi_modem.h`, `cmd_buffer.h`), which must not shadow the firmware's
headers of those names in other objects.

| Object | Where |
|---|---|
| `software/wifi/tls/tls_engine.c` | host and firmware |
| `tls_port.c` | host and firmware |
| `tls_port_freertos.c` | firmware |
| `tls_port_roots.c` | firmware: the table trust mode BUNDLE reads (a host test gives its own) |
| `../trust_roots/{root_table,root_bundle,roots_mbedtls}.c` | host and firmware: the roots, their lookup, the Mbed TLS CA callback |
| `../tls_time.cc` | host and firmware: the one clock, `sntp_utc_now()` |
| `../tls_drbg_check.c` | host and firmware: every draw asks the TRNG first |

What the engine needs before `tls_open()` and this directory does not do (start-up code):
`mbedtls_threading_set_alt()`, the ECC driver's lock and attach, and the Mbed TLS `mbedtls_ms_time()`.

`check_no_time.sh` must pass over every object of the library path: the firmware's own `time()` writes through its
argument, so `time(NULL)` writes to address 0.
