/*
 * tls_startup_wolfssl.c
 *
 * The start-up of wolfSSL with the engine as its crypto callback device
 * (wolf_ecc_cb.h): wolfSSL_Init(), then wolf_ecc_register(), which runs the known
 * answer test. The library is built SINGLE_THREADED and has no locks of its own;
 * the engine's is field_engine_lock(). It seeds a generator per connection
 * (wolf_seed.c), so there is nothing to do before a handshake.
 */
#include <stddef.h>
#include "tls_startup_lib.h"
#include "wolf_ecc_cb.h"

static int locks(void)
{
    return 0;
}

static tls_soft_result_t init(void)
{
    return (wolfSSL_Init() == WOLFSSL_SUCCESS) ? TLS_SOFT_OK : TLS_SOFT_FAILED;
}

// A failed test registers nothing
static int engine_enable(int available)
{
    return wolf_ecc_register(available);
}

static void unwind(void)
{
    (void)wolfSSL_Cleanup(); // wolfSSL_Init() counts
}

const tls_soft_library_t tls_soft_wolfssl = {
    locks, init, engine_enable, NULL, unwind, NULL, wolf_ecc_usable, wolf_ecc_recover
};
