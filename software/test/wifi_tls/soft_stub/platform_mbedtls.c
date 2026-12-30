/* In place of system/tls_platform_mbedtls.c in net_soft_test: on the host the library's mutex type is pthread's
 * (system/mbedtls/threading_alt.h), so the firmware's file does not build against it; tlsstartup covers that one.
 * The driver's lock stays a counted mutex of the test, which sees whether it is left held. */
#include <pthread.h>
#include <stddef.h>
#include "semphr.h"
#include "task.h"
#include "tls_startup_lib.h"
#include "ecc_psa_driver.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/threading.h"

static SemaphoreHandle_t driver_mutex;

void ecc_psa_driver_lock(void) { xSemaphoreTake(driver_mutex, portMAX_DELAY); }
void ecc_psa_driver_unlock(void) { xSemaphoreGive(driver_mutex); }

static int mutex_init(mbedtls_platform_mutex_t *m) { return pthread_mutex_init(&m->handle, NULL); }
static void mutex_destroy(mbedtls_platform_mutex_t *m) { pthread_mutex_destroy(&m->handle); }
static int mutex_lock(mbedtls_platform_mutex_t *m) { return pthread_mutex_lock(&m->handle); }
static int mutex_unlock(mbedtls_platform_mutex_t *m) { return pthread_mutex_unlock(&m->handle); }
static int condition_nothing(mbedtls_platform_condition_variable_t *c) { (void)c; return 0; }
static void condition_destroy(mbedtls_platform_condition_variable_t *c) { (void)c; }
static int condition_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
    (void)c;
    pthread_mutex_unlock(&m->handle);
    return pthread_mutex_lock(&m->handle);
}

mbedtls_ms_time_t mbedtls_ms_time(void) { return (mbedtls_ms_time_t)xTaskGetTickCount() * portTICK_PERIOD_MS; }

int tls_platform_mbedtls_mutex_missing(void) { return 0; }

int tls_platform_mbedtls_locks(void)
{
    if (!driver_mutex) {
        driver_mutex = xSemaphoreCreateMutex();
        if (!driver_mutex) {
            return -1; // as the firmware's file
        }
        mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock, condition_nothing,
                                  condition_destroy, condition_nothing, condition_nothing, condition_wait);
    }
    return 0;
}
