/* env_mbedtls.c: engine_table.c's environment for tls_engine.c in the port (software/system/tls_port) on Mbed TLS with
 * the field engine driver, the engine model in place of the engine and a stubbed seed CSR under the shipping TRNG
 * driver and entropy callback. The clock runs through platform_time.cc from sntp_utc_now() in env_clock.cc. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "ecc_psa_driver.h"
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/threading.h"
#include "psa/crypto.h"
#include "tls_port.h"
#include "trng.h"
#include "table_env.h"

static field_engine_t fe;
static pthread_mutex_t driver_mutex = PTHREAD_MUTEX_INITIALIZER;
static int dead_trng;

void ecc_psa_driver_lock(void)
{
    pthread_mutex_lock(&driver_mutex);
}

void ecc_psa_driver_unlock(void)
{
    pthread_mutex_unlock(&driver_mutex);
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (mbedtls_ms_time_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int64_t tls_port_time_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

uint32_t trng_read_seed(void)
{
    static uint32_t prng = 0x2545F491;
    if (dead_trng) {
        return (uint32_t)TRNG_DEAD << 30;
    }
    prng ^= prng << 13;
    prng ^= prng >> 17;
    prng ^= prng << 5;
    return ((uint32_t)TRNG_ES16 << 30) | (uint16_t)prng;
}

static int mutex_init(mbedtls_platform_mutex_t *m) { return pthread_mutex_init(&m->handle, NULL); }
static void mutex_destroy(mbedtls_platform_mutex_t *m) { pthread_mutex_destroy(&m->handle); }
static int mutex_lock(mbedtls_platform_mutex_t *m) { return pthread_mutex_lock(&m->handle); }
static int mutex_unlock(mbedtls_platform_mutex_t *m) { return pthread_mutex_unlock(&m->handle); }
static int cond_nothing(mbedtls_platform_condition_variable_t *c) { (void)c; return 0; }
static void cond_destroy(mbedtls_platform_condition_variable_t *c) { (void)c; }
static int cond_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
    (void)c;
    pthread_mutex_unlock(&m->handle);
    return pthread_mutex_lock(&m->handle);
}

void env_init(void)
{
    mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock,
                              cond_nothing, cond_destroy, cond_nothing, cond_nothing, cond_wait);
    fem_init(32, 4);
    if (ecc_psa_driver_enable(&fe, 1) != ECC_FE_OK) {
        printf("env: the engine model did not enable\n");
        exit(2);
    }
}

void env_entropy(int alive)
{
    dead_trng = !alive;
    // A dead source shows only at a reseed: ask for one before every draw while it is dead
    if (psa_random_set_prediction_resistance(!alive) != PSA_SUCCESS) {
        // The generator is not set up yet: its first seed will find the source dead
        return;
    }
}

int env_has_bundle(void)
{
    return 0;
}

int env_offers_ecdsa_sha512(void)
{
    return 0; // Mbed TLS ties 0x0603 to secp521r1 while TLS 1.3 is offered (ssl_misc.h, sig_alg_is_supported)
}

int env_has_hybrid(void)
{
    return 0; // Mbed TLS 4.1 has no ML-KEM
}

// What Mbed TLS 4.1.2 offers with this configuration when TLS 1.3 and 1.2 are both allowed: ECDSA on P-256 and P-384,
// RSA-PSS and PKCS#1 v1.5 with SHA-2. No 0x0603 (see above)
int env_sigalgs(const uint16_t **list)
{
    static const uint16_t algs[] = { 0x0403, 0x0503, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401 };
    *list = algs;
    return (int)(sizeof(algs) / sizeof(algs[0]));
}
