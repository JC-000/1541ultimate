/*
 * tls_startup.c
 *
 * See tls_startup.h. The order: locks, the TRNG and the engine of this FPGA, a read
 * of the TRNG, the library, the engine's known answer test, the wiring check. A
 * library is ready only when all of it passed; until then every step is done again
 * at the next open, and each is harmless to repeat. A fault of the engine afterwards
 * makes the library not ready again: the next open has its driver test the engine
 * once more, one attempt for each open.
 *
 * Nothing here touches the engine's addresses: engine_detect_start() never does,
 * and engine_enable() is called only after it said yes.
 */
#include <stdio.h>
#include <stddef.h>
#include "FreeRTOS.h"
#include "task.h"
#include "tls_startup_lib.h"
#include "engine_detect.h"

static const tls_soft_library_t *const libraries[TLS_SOFT_LIB_COUNT] = {
#ifdef TLS_SOFT_MBEDTLS
    [TLS_SOFT_LIB_MBEDTLS] = &tls_soft_mbedtls,
#endif
#ifdef TLS_SOFT_WOLFSSL
    [TLS_SOFT_LIB_WOLFSSL] = &tls_soft_wolfssl,
#endif
};

static char ready[TLS_SOFT_LIB_COUNT];
// initialised, and the engine tested; the wiring check may still be due (abort)
static char enabled[TLS_SOFT_LIB_COUNT];
static TaskHandle_t worker;

static const tls_soft_library_t *library(tls_soft_lib_t lib)
{
    return ((unsigned)lib < TLS_SOFT_LIB_COUNT) ? libraries[lib] : NULL;
}

// The TRNG delivers now. A second source never stands in for it.
static int trng_delivers(void)
{
    uint32_t word;
    return trng_read(&word, sizeof(word)) == TRNG_OK;
}

static tls_soft_result_t failed(const tls_soft_library_t *l, const char *what)
{
    printf("TLS: %s\n", what);
    if (l->unwind) {
        l->unwind();
    }
    return TLS_SOFT_FAILED;
}

// The library, then the engine and its known answer test
static tls_soft_result_t enable(const tls_soft_library_t *l)
{
    tls_soft_result_t result = l->init();
    if (result != TLS_SOFT_OK) {
        printf("TLS: library start-up failed\n");
        return result;
    }
    if (l->engine_enable(1) != 0) {
        return failed(l, "the engine's self test failed");
    }
    return TLS_SOFT_OK;
}

tls_soft_result_t tls_soft_prepare(tls_soft_lib_t lib, bool (*cancelled)(void *context), void *context)
{
    const tls_soft_library_t *l = library(lib);
    if (!l) {
        return TLS_SOFT_NOT_AVAILABLE;
    }
    worker = xTaskGetCurrentTaskHandle();
    if (tls_platform_locks() != 0 || l->locks() != 0) {
        printf("TLS: no memory for the locks\n");
        return TLS_SOFT_FAILED;
    }
    // The engine first: without it the device has no TLS (90), whatever its TRNG
    // does, and with ENGINE_DETECT=1 no TRNG and no engine are the same FPGA.
    if (!engine_detect_start()) { // also gets the TRNG's presence
        return TLS_SOFT_NOT_AVAILABLE;
    }
    if (!trng_present()) {
        return TLS_SOFT_NO_ENTROPY;
    }
    if (!trng_delivers()) {
        return TLS_SOFT_NO_ENTROPY;
    }
    if (!ready[lib]) {
        if (!enabled[lib]) {
            tls_soft_result_t result = enable(l);
            if (result != TLS_SOFT_OK) {
                return result;
            }
            enabled[lib] = 1;
            // the first point after the self test where an abort can be taken
            if (l->wiring_check && cancelled && cancelled(context)) {
                return TLS_SOFT_CANCELLED;
            }
        }
        if (l->wiring_check && l->wiring_check() != 0) {
            enabled[lib] = 0;
            return failed(l, "the library does not use the engine");
        }
        ready[lib] = 1;
        printf("TLS: ready, %u bytes of stack were never used\n", tls_soft_stack_free());
    } else if (!l->usable() && l->recover() != 0) {
        printf("TLS: the engine is still faulty\n");
        return TLS_SOFT_FAILED;
    }
    return (cancelled && cancelled(context)) ? TLS_SOFT_CANCELLED : TLS_SOFT_OK;
}

tls_soft_result_t tls_soft_before_handshake(tls_soft_lib_t lib)
{
    const tls_soft_library_t *l = library(lib);
    if (!l || !ready[lib] || !l->usable()) {
        return TLS_SOFT_FAILED;
    }
    if (!trng_delivers()) {
        return TLS_SOFT_ENTROPY_LOST;
    }
    int before = l->before_handshake ? l->before_handshake() : 0;
    if (before != 0) {
        return (before == TLS_SOFT_FAILED) ? TLS_SOFT_FAILED : TLS_SOFT_ENTROPY_LOST;
    }
    return TLS_SOFT_OK;
}

int tls_soft_entropy_lost(void)
{
    return !trng_delivers();
}

unsigned tls_soft_stack_free(void)
{
    TaskStatus_t status;

    if (!worker) {
        return 0;
    }
    // any state but eInvalid: the state is not asked for
    vTaskGetInfo(worker, &status, pdTRUE, eReady);
    return status.usStackHighWaterMark * sizeof(StackType_t);
}
