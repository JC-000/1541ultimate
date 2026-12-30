/*
 * tls_startup_wolfssl.c
 *
 * The start-up of wolfSSL with the engine as its crypto callback device
 * (wolf_ecc_cb.h): wolfSSL_Init(), then wolf_ecc_register(), which runs the known
 * answer test. The library is built SINGLE_THREADED and has no locks of its own;
 * the engine's is field_engine_lock(). It seeds a generator per connection from
 * the one that init() starts here (wolf_seed.c).
 */
#include <stddef.h>
#include "tls_startup_lib.h"
#include "trng_mbedtls.h"
#include "wolf_ecc_cb.h"
#include "wolf_seed.h"

static int locks(void)
{
    return 0;
}

static tls_soft_result_t init(void)
{
    if (wolfSSL_Init() != WOLFSSL_SUCCESS) { // wolfCrypt_Init() is in it
        return TLS_SOFT_FAILED;
    }
    // The first seed is the TRNG's alone: a module that does not answer would be waited for. A handshake's seed adds
    // its bytes
    trng_mbedtls_hold_second_source(1);
    uint32_t refused = trng_mbedtls_failures();
    int ret = wolf_seed_start();
    trng_mbedtls_hold_second_source(0);
    if (ret == 0) {
        return TLS_SOFT_OK;
    }
    (void)wolfSSL_Cleanup();
    return (trng_mbedtls_failures() != refused) ? TLS_SOFT_NO_ENTROPY : TLS_SOFT_FAILED;
}

// A failed test registers nothing
static int engine_enable(int available)
{
    return wolf_ecc_register(available);
}

// The handshake's seed is made by wolfSSL_new() (wolf_seed.c). Asked before it: a source that has died, or has failed a
// health test, since the start
static int before_handshake(void)
{
    return (trng_mbedtls_health() == 0) ? TLS_SOFT_OK : TLS_SOFT_ENTROPY_LOST;
}

static void unwind(void)
{
    wolf_seed_stop();
    (void)wolfSSL_Cleanup(); // wolfSSL_Init() counts
}

const tls_soft_library_t tls_soft_wolfssl = {
    locks, init, engine_enable, NULL, unwind, before_handshake, wolf_ecc_usable, wolf_ecc_recover
};
