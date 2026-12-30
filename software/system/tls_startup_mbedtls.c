/*
 * tls_startup_mbedtls.c
 *
 * The start-up of Mbed TLS with the ECC driver, in the order of ecc_psa_driver.h:
 * the locks, psa_crypto_init(), the driver's enable, the wiring check.
 *
 * After a failed check nothing is freed: psa_crypto_init() may be repeated, and the
 * driver refuses its operations until a later check succeeds. The one exception is
 * a psa_crypto_init() that succeeded without one of its mutexes: the library cannot
 * make it later, so it is freed here, before any key exists, and built again at
 * the next open. Whenever the generator goes, trng_mbedtls.c is told.
 */
#include <stddef.h>
#include "tls_startup_lib.h"
#include "ecc_psa_driver.h"
#include "trng_mbedtls.h"
#include "psa/crypto.h"

int tls_platform_mbedtls_locks(void); // tls_platform_mbedtls.c
int tls_platform_mbedtls_mutex_missing(void);

static field_engine_t engine;

static tls_soft_result_t init(void)
{
    (void)tls_platform_mbedtls_mutex_missing(); // of an earlier time
    // The first seed is the TRNG's alone: a module that does not answer would be
    // waited for twice. before_handshake() adds its bytes.
    trng_mbedtls_new_generator(); // wolfSSL's may have had the large batches
    trng_mbedtls_hold_second_source(1);
    uint32_t refused = trng_mbedtls_failures();
    psa_status_t status = psa_crypto_init();
    trng_mbedtls_hold_second_source(0);
    int missing = tls_platform_mbedtls_mutex_missing();
    if (status == PSA_SUCCESS && !missing) {
        return TLS_SOFT_OK;
    }
    if (status == PSA_SUCCESS) {
        mbedtls_psa_crypto_free();
    } // else the library has freed it already
    trng_mbedtls_generator_dropped();
    if (missing) {
        return TLS_SOFT_FAILED; // whatever the library made of it
    }
    // as in before_handshake(): no memory in the first seed reads as no entropy
    return (status == PSA_ERROR_INSUFFICIENT_ENTROPY && trng_mbedtls_failures() != refused) ? TLS_SOFT_NO_ENTROPY
                                                                                            : TLS_SOFT_FAILED;
}

static int engine_enable(int available)
{
    return (ecc_psa_driver_enable(&engine, available) == ECC_FE_OK) ? 0 : -1;
}

static int wiring_check(void)
{
    return (ecc_psa_driver_check_wiring() == PSA_SUCCESS) ? 0 : -1;
}

// The one full reseed of a handshake: the TRNG, with the WiFi module's bytes hashed in
// behind it when it can be asked. The draws of the handshake then only read the TRNG
// (tls_drbg_check.c). A failed reseed leaves the generator usable.
static int before_handshake(void)
{
    uint32_t refused = trng_mbedtls_failures();
    if (psa_random_reseed(NULL, 0) == PSA_SUCCESS) {
        return TLS_SOFT_OK;
    }
    // The library blames the entropy whatever went wrong; only the callback knows whether it was that
    return (trng_mbedtls_failures() != refused) ? TLS_SOFT_ENTROPY_LOST : TLS_SOFT_FAILED;
}

// As at the start: the enable runs the known answer test
static int recover(void)
{
    return (engine_enable(1) == 0 && wiring_check() == 0) ? 0 : -1;
}

const tls_soft_library_t tls_soft_mbedtls = {
    tls_platform_mbedtls_locks, init, engine_enable, wiring_check, NULL, before_handshake,
    ecc_psa_driver_ready, recover
};
