# Registering the field engine driver with TF-PSA-Crypto 1.1.2

This directory adds the driver of `../ecc_psa_driver.c` to the driver wrapper
templates of TF-PSA-Crypto 1.1.2 (the crypto part of Mbed TLS 4.1.2). There is
no run time registration in the library.

    ../mbedtls/fetch_mbedtls.sh <dir>                   # the pinned release
    ../mbedtls/prepare_tfpsa.sh <dir>/mbedtls-4.1.2 <output>

The second script then:

1. `apply.py check` compares the release with `inputs.sha256`: the two version
   strings, and the SHA-256 of every library file the driver depends on. That is
   what the generator reads, the generator, and the files whose behaviour the
   driver or the start-up check copies; the file says why for each.
2. It copies TF-PSA-Crypto to a new directory beside the output, and `apply.py
   insert` puts in our code. Nothing is located by line number: each call goes in
   front of an anchor line that must stand exactly once inside the named wrapper
   function. It also makes one library fix, in `drivers/builtin/src/entropy.c`
   (see "ENTROPY" in `apply.py`): an allocation that failed in a reseed left the
   next one writing through a null pointer. To be reported upstream. And it lets the configuration switch off the
   parsing of compressed EC points (`U1541_NO_COMPRESSED_POINTS`), which the library otherwise turns on whenever
   `ECP_C` is on.
3. The library's generator writes `core/psa_crypto_driver_wrappers.h` and
   `psa_crypto_driver_wrappers_no_static.c` (python3 with jinja2 and jsonschema).
4. `check_wrappers.py` checks that each of the five entry points is called once,
   in its own wrapper function, ahead of the built-in code.
5. `core/psa_crypto.c` and the `_no_static.c` file are compiled (`${CC:-cc}
   -Wall -Werror`, both settings of the software fallback), and
   `check_wrappers.py --objects` checks with `${NM:-nm}` that the objects refer to
   all five entry points. The text check does not see an `#if`; this does.
6. The new directory is renamed to the output. A directory that was there is
   moved to `<output>.old.*` first and is not deleted.

When a step fails, the new directory is removed and the output is what it was
before: the previous good tree, or nothing. No library source is edited by hand;
the generated wrapper files are C that is compiled into the library. The
library's context lines that the generated files hold are Apache-2.0 OR
GPL-2.0-or-later.

A firmware build compiles these two files again, with another compiler and its own
options. It has to run the object check on its own objects:

    check_wrappers.py --objects <target nm> psa_crypto.o psa_crypto_driver_wrappers_no_static.o

No firmware makefile builds the library yet.

What is inserted:

- `u1541_ecc_transparent_driver.json`, listed in `driverlist.json`. It names the
  header and generates the `import_key` and `export_public_key` calls.
- `generate_key.h.jinja`, `key_agreement.h.jinja`, `verify_hash.h.jinja` into the
  `.h` template: the library does not generate these calls from JSON.

## On a library update

`apply.py` refuses any other release: by its version strings, and by the hashes.
Before the pins in `inputs.sha256` are changed, somebody has to:

1. read the ChangeLog, and the differences of every file listed there;
2. for a change in `psa_crypto_ecp.c`, `ecp.c`, `ecdsa.c` or `psa_crypto.c`,
   decide whether `../ecc_psa_driver.c` still answers as the library does;
3. for a change in `pk.c`, `pk_wrap.c` or the TLS files, check that certificates
   and handshake signatures still reach `psa_verify_hash()` as
   `../ecc_psa_wiring.c` assumes;
4. compare the wrapper functions of the new templates with the inserted text;
5. look for new or renamed source files of elliptic curve code (`run.sh` counts a
   fixed list);
6. run `make -C ../tests psa-lib-test MBEDTLS=<dir>`, which is mandatory on every
   update: a release can change the verify path so that only this test notices.
   Also `psa-test`, `psa-tsan` and `patch_check.sh`.
7. for a change in `rsa.c`, `bignum.c` or `bignum_core*`, or in any pin: check what `../tls_rsa_public.c` relies on
   (`mbedtls_mpi_core_montmul` and which of its arguments may be one, its working memory, a result below N, what
   `mbedtls_mpi_exp_mod_unsafe` answers and who calls it), and run `test/tls_engine/run_rsa.sh <dir>/mbedtls-4.1.2
   <prepared TF-PSA-Crypto> <output>` (`rsa_public_test`, 64 and 32 bit limbs; `run_port.sh` ends with it). The
   library tests above build the library's own `rsa.o` and do not see our function.

A missing or repeated anchor, a call that does not end up in its function, a
warning in the wrappers or an entry point that the objects do not refer to still
stops the script with new pins. 4.3.0 was tried by review: it needs two small
edits, the `driverlist.json` anchor in `apply.py` (the list's layout changed) and
one more include directory in the compile step of `prepare_tfpsa.sh`.
`../tests/psa/patch_check.sh <mbedtls directory>` tests the refusals.

## Build configuration

The configuration is `../mbedtls/u1541_mbedtls_config.h` and
`u1541_crypto_config.h`. Add `software/system` to the include path of the
library, and compile `ecc_psa_driver.c`, `ecc_psa_wiring.c`, `ecc_engine.c`, `ecc_fe.c`,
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
priority inheritance, set up first) and, once the FPGA is known to have the
engine, calls `ecc_psa_driver_enable()`, at start-up and again after a fault.
It runs the known answer test and takes the lock, so tasks may be using the
library. Do not call `ecc_engine_enable()` on an engine the driver has, and
never probe for the engine: on an FPGA without it, its address is DRAM.

After `psa_crypto_init()` and a successful enable it calls
`ecc_psa_driver_check_wiring()` (`../ecc_psa_wiring.c`), once, before other tasks
use the library, and serves no TLS unless that returns `PSA_SUCCESS`: a library
that does not call the driver would otherwise do everything in software without a
word. The check verifies a signature the way TLS does and counts the calls; on
failure the driver refuses every operation on our curves. The whole contract of
the platform file is in `../ecc_psa_driver.h`.

| State of the driver | Operations on our curves |
|---|---|
| never had a usable engine (none, or the first enable failed) | NOT_SUPPORTED: software, unless the build has none |
| engine enabled | on the engine; P-384 on a too narrow one in software; the square root of a compressed point in software |
| after a wrong status register | `PSA_ERROR_HARDWARE_FAILURE` |
| the start-up check failed | `PSA_ERROR_HARDWARE_FAILURE`, also without an engine, until a check succeeds |
| an enable failed or was refused, or `ecc_psa_driver_attach(NULL)`, after there was an engine | `PSA_ERROR_HARDWARE_FAILURE` |
| a later enable succeeded | on the engine |

A wrong result caught by a check on it is `PSA_ERROR_HARDWARE_FAILURE` for that
operation. A TLS handshake fails with whatever error the library makes of it at
that step, which in most steps does not name the engine (host test: only a fault
at the key share arrived as `PSA_ERROR_HARDWARE_FAILURE`);
`ecc_psa_driver_engine_errors()` tells whether the engine was the cause.

## Tests

    make -C ../tests psa-test TF_PSA_CRYPTO=<dir>/mbedtls-4.1.2/tf-psa-crypto
    make -C ../tests psa-lib-test MBEDTLS=<dir>/mbedtls-4.1.2
    sh ../tests/psa/patch_check.sh <dir>/mbedtls-4.1.2
