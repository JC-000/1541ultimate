/*
 * tls_startup_mbedtls.c
 *
 * The start-up of Mbed TLS with the ECC driver, in the order of ecc_psa_driver.h:
 * the locks, psa_crypto_init(), the driver's enable, the wiring check.
 *
 * Nothing is freed after a failure: mbedtls_psa_crypto_free() is never called (see
 * trng_mbedtls.h), psa_crypto_init() may be repeated, and the driver refuses its
 * operations after a failed check until a later one succeeds.
 */
#include <stddef.h>
#include "tls_startup_lib.h"
#include "ecc_psa_driver.h"
#include "trng_mbedtls.h"
#include "psa/crypto.h"

int tls_platform_mbedtls_locks(void); // tls_platform_mbedtls.c

static field_engine_t engine;

static tls_soft_result_t init(void)
{
    psa_status_t status = psa_crypto_init();
    if (status == PSA_SUCCESS) {
        return TLS_SOFT_OK;
    }
    return (status == PSA_ERROR_INSUFFICIENT_ENTROPY) ? TLS_SOFT_NO_ENTROPY : TLS_SOFT_FAILED;
}

static int engine_enable(int available)
{
    return (ecc_psa_driver_enable(&engine, available) == ECC_FE_OK) ? 0 : -1;
}

static int wiring_check(void)
{
    return (ecc_psa_driver_check_wiring() == PSA_SUCCESS) ? 0 : -1;
}

static void reseed(void)
{
    (void)psa_random_reseed(NULL, 0); // a failure leaves the generator usable
}

static void before_handshake(void)
{
    (void)trng_mbedtls_make_up_second_source(reseed);
}

const tls_soft_library_t tls_soft_mbedtls = {
    tls_platform_mbedtls_locks, init, engine_enable, wiring_check, NULL, before_handshake
};
