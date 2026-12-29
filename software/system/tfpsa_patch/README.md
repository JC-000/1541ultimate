# Registering the field engine driver with TF-PSA-Crypto 1.1.2

`0001-u1541-ecc-driver.patch` adds the driver of `../ecc_psa_driver.c` to the
driver wrapper templates of a pristine TF-PSA-Crypto 1.1.2 (the crypto part of
Mbed TLS 4.1.2). There is no run time registration in the library.

    ../mbedtls/fetch_mbedtls.sh <dir>                   # the pinned release
    ../mbedtls/prepare_tfpsa.sh <dir>/mbedtls-4.1.2 <output>

The second script copies TF-PSA-Crypto, applies the patch with `patch -p1`,
regenerates `core/psa_crypto_driver_wrappers.h` and
`psa_crypto_driver_wrappers_no_static.c` (python3 with jinja2 and jsonschema),
and fails unless all five entry points are called in them. Do not apply the
patch with `git apply`: when the library lies inside another repository it skips
every file and exits 0, and the build then runs everything in software.

What the patch holds:

- `u1541_ecc_transparent_driver.json`, listed in `driverlist.json`. It names the
  header and generates the `import_key` and `export_public_key` calls.
- The `generate_key`, `key_agreement` and `verify_hash` calls, written into the
  `.h` template by hand: the library does not generate these from JSON.

The other context lines of the patch are the library's (Apache-2.0 OR
GPL-2.0-or-later).

## Build configuration

The configuration is `../mbedtls/u1541_mbedtls_config.h` and
`u1541_crypto_config.h`. Add `software/system` to the include path of the
library, and compile `ecc_psa_driver.c`, `ecc_engine.c`, `ecc_fe.c`,
`x25519_fe.c` and `field_engine.c`. The entropy callback is `trng_mbedtls.c`
with `trng.c`.

| Macro | |
|---|---|
| `U1541_ECC_DRIVER_ENABLED` | set in the crypto configuration; for FPGA targets that may have the engine |
| `U1541_ECC_NO_SOFTWARE_FALLBACK` | off by default. Set for a build without software ECC: it turns on the `MBEDTLS_PSA_ACCEL_*` of the three curves, and without the engine every operation on them fails with `PSA_ERROR_NOT_SUPPORTED`. A client only: nothing signs ECDSA, and compressed points in certificates are not read |
| `PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT` | do not set by hand; `ecc_psa_driver.h` defines it |
| `MBEDTLS_ECP_RESTARTABLE` | leave off: the interruptible functions do not reach drivers |
| `MBEDTLS_PSA_P256M_DRIVER_ENABLED`, `PSA_CRYPTO_DRIVER_TEST` | leave off |

## Run time

The integration supplies `ecc_psa_driver_lock()` / `_unlock()` (a mutex with
priority inheritance), enables the engine with `ecc_engine_enable()` once the
FPGA is known to have it, and gives it to `ecc_psa_driver_attach()` only when
that returned `ECC_FE_OK`. Never probe for the engine: on an FPGA without it, its
address is DRAM.

An engine that fails afterwards gives `PSA_ERROR_HARDWARE_FAILURE`. A wrong
status register leaves it failed for every operation until it is enabled again.
A TLS handshake fails with whatever error the library makes of it at that step,
which in most steps does not name the engine (host test: only a fault at the key
share arrived as `PSA_ERROR_HARDWARE_FAILURE`);
`ecc_psa_driver_engine_errors()` tells whether the engine was the cause.

## Tests

    make -C ../tests psa-test TF_PSA_CRYPTO=<dir>/mbedtls-4.1.2/tf-psa-crypto
    make -C ../tests psa-lib-test MBEDTLS=<dir>/mbedtls-4.1.2
