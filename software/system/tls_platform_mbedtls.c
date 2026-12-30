/*
 * tls_platform_mbedtls.c
 *
 * What the configuration of Mbed TLS (system/mbedtls) asks of the firmware, apart
 * from the entropy callback (trng_mbedtls.c) and the time of day (tls_time.cc):
 * the mutexes of MBEDTLS_THREADING_ALT, the millisecond clock, and the lock of the
 * ECC driver (ecc_psa_driver.h).
 */
#include <stddef.h>
#include "FreeRTOS.h"
#include "semphr.h"
#include "task.h"
#include "tls_startup_lib.h"
#include "ecc_psa_driver.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/threading.h"

static SemaphoreHandle_t driver_mutex;
// The library does not report a mutex it could not create, neither from
// mbedtls_threading_set_alt() nor always from psa_crypto_init()
static char mutex_missing;

void ecc_psa_driver_lock(void)
{
    configASSERT(driver_mutex);
    xSemaphoreTake(driver_mutex, portMAX_DELAY);
}

void ecc_psa_driver_unlock(void)
{
    xSemaphoreGive(driver_mutex);
}

static int mutex_init(mbedtls_platform_mutex_t *mutex)
{
    mutex->handle = xSemaphoreCreateMutex();
    if (!mutex->handle) {
        mutex_missing = 1;
    }
    return mutex->handle ? 0 : MBEDTLS_ERR_THREADING_USAGE_ERROR;
}

static void mutex_destroy(mbedtls_platform_mutex_t *mutex)
{
    if (mutex->handle) {
        vSemaphoreDelete(mutex->handle);
        mutex->handle = NULL;
    }
}

static int mutex_lock(mbedtls_platform_mutex_t *mutex)
{
    if (!mutex->handle || xSemaphoreTake(mutex->handle, portMAX_DELAY) != pdTRUE) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return 0;
}

static int mutex_unlock(mbedtls_platform_mutex_t *mutex)
{
    if (!mutex->handle || xSemaphoreGive(mutex->handle) != pdTRUE) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    return 0;
}

// Condition variables: a wait may end without a signal, so a tick's sleep is one
static int condition_nothing(mbedtls_platform_condition_variable_t *condition)
{
    (void)condition;
    return 0;
}

static void condition_destroy(mbedtls_platform_condition_variable_t *condition)
{
    (void)condition;
}

static int condition_wait(mbedtls_platform_condition_variable_t *condition, mbedtls_platform_mutex_t *mutex)
{
    (void)condition;
    int result = mutex_unlock(mutex);
    if (result == 0) {
        vTaskDelay(1);
        result = mutex_lock(mutex);
    }
    return result;
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)xTaskGetTickCount() * portTICK_PERIOD_MS;
}

int tls_platform_mbedtls_mutex_missing(void)
{
    int missing = mutex_missing;
    mutex_missing = 0;
    return missing;
}

// The driver's mutex and the thread functions, which the library needs before
// psa_crypto_init(). Once it has worked: a second mbedtls_threading_set_alt()
// would make the library's own mutexes again. Without one of those it is taken
// back, so that the next open makes all of them anew.
int tls_platform_mbedtls_locks(void)
{
    static char threading_set;

    if (!driver_mutex) {
        driver_mutex = xSemaphoreCreateMutex();
    }
    if (!driver_mutex) {
        return -1;
    }
    if (!threading_set) {
        mutex_missing = 0;
        mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock, condition_nothing,
                                  condition_destroy, condition_nothing, condition_nothing, condition_wait);
        if (tls_platform_mbedtls_mutex_missing()) {
            mbedtls_threading_free_alt();
            return -1;
        }
        threading_set = 1;
    }
    return 0;
}
