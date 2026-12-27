# Registering the field engine driver with TF-PSA-Crypto 1.1.2

`0001-u1541-ecc-driver.patch` adds the driver of `../ecc_psa_driver.c` to the
driver wrapper templates of a pristine TF-PSA-Crypto 1.1.2 (the crypto part of
Mbed TLS 4.1.2). There is no run time registration in the library.

    cd <mbedtls>/tf-psa-crypto
    git apply <this directory>/0001-u1541-ecc-driver.patch      # or: patch -p1 < ...
    python3 scripts/generate_driver_wrappers.py                 # regenerate the wrappers

The generator needs the Python packages jinja2 and jsonschema. It rewrites
`psa_crypto_driver_wrappers.h` and `psa_crypto_driver_wrappers_no_static.c`;
release archives ship those two generated files, so they must be generated again
there too.

What the patch holds:

- `u1541_ecc_transparent_driver.json`, listed in `driverlist.json`. It names the
  header and generates the `export_public_key` call.
- The `key_agreement` and `verify_hash` calls, written into the `.h` template
  by hand: the library does not generate these from JSON.

The other context lines of the patch are the library's (Apache-2.0 OR
GPL-2.0-or-later).

## Build configuration

Add `software/system` to the include path of the library, and compile
`ecc_psa_driver.c`, `ecc_fe.c` and `field_engine.c`.

| Macro | |
|---|---|
| `U1541_ECC_DRIVER_ENABLED` | define, in the crypto configuration, for FPGA targets that may have the engine |
| `PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT` | do not set by hand; `ecc_psa_driver.h` defines it |
| `PSA_WANT_ALG_ECDH`, `PSA_WANT_ALG_ECDSA`, `PSA_WANT_ECC_SECP_R1_256`, the `PSA_WANT_KEY_TYPE_ECC_*` in use | define, as for software only |
| `MBEDTLS_PSA_ACCEL_*` | do not define: it removes the built-in code that is the fallback |
| `MBEDTLS_ECP_RESTARTABLE` | leave off: the interruptible functions do not reach drivers |
| `MBEDTLS_PSA_P256M_DRIVER_ENABLED`, `PSA_CRYPTO_DRIVER_TEST` | leave off |

## Run time

The integration supplies `ecc_psa_driver_lock()` / `_unlock()` (a mutex with
priority inheritance), and calls `ecc_psa_driver_attach()` with the engine once
the FPGA is known to have it. Never probe for the engine: on an FPGA without it,
its address is DRAM.
