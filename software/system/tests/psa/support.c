/*
 * The integration's side of the library on the host: the functions that the
 * configuration (system/mbedtls) asks for, the driver's lock, the engine model in
 * place of the engine, and a stubbed seed CSR under the shipping TRNG driver and
 * entropy callback.
 */
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include "support.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/threading.h"
#include "trng.h"

static field_engine_t fe;
static pthread_mutex_t driver_mutex;
static int dead_trng;

void ecc_psa_driver_lock(void)
{
    if (pthread_mutex_lock(&driver_mutex)) {
        abort(); // taken twice
    }
}

void ecc_psa_driver_unlock(void)
{
    if (pthread_mutex_unlock(&driver_mutex)) {
        abort();
    }
}

time_t u1541_tls_time(time_t *timer)
{
    time_t now = time(NULL);
    if (timer) {
        *timer = now;
    }
    return now;
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (mbedtls_ms_time_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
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

void trng_dead(int dead)
{
    dead_trng = dead;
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

void platform_setup(void)
{
    pthread_mutexattr_t attribute;
    pthread_mutexattr_init(&attribute);
    pthread_mutexattr_settype(&attribute, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&driver_mutex, &attribute);
    mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock,
                              cond_nothing, cond_destroy, cond_nothing, cond_nothing, cond_wait);
    psa_status_t status = psa_crypto_init();
    CHECK(status == PSA_SUCCESS, "psa_crypto_init: %d", (int)status);
}

void engine_up(int word_bits, int stride_bits)
{
    ecc_psa_driver_attach(NULL);
    fem_init(word_bits, stride_bits);
    CHECK(ecc_psa_driver_enable(&fe, 1) == ECC_FE_OK, "engine enable");
}

void engine_absent(void)
{
    ecc_psa_driver_test_reset();
}

void engine_enable_fails(void)
{
    ecc_psa_driver_test_reset();
    CHECK(ecc_psa_driver_enable(&fe, 0) != ECC_FE_OK, "enable without an engine");
}
