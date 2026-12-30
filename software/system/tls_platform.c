/*
 * tls_platform.c
 *
 * The lock of the field engine (field_engine.h) on FreeRTOS, for a firmware with
 * TLS in software; field_engine.c is then built with FIELD_ENGINE_EXTERNAL_LOCK.
 * A mutex, so that the owner inherits the priority of a task that waits.
 * tls_soft_prepare() creates it before anything can use the engine.
 */
#include <stddef.h>
#include "FreeRTOS.h"
#include "semphr.h"
#include "tls_startup_lib.h"
#include "field_engine.h"

static SemaphoreHandle_t engine_mutex;

int tls_platform_locks(void)
{
    if (!engine_mutex) {
        engine_mutex = xSemaphoreCreateMutex();
    }
    return engine_mutex ? 0 : -1;
}

void field_engine_lock(void)
{
    configASSERT(engine_mutex);
    xSemaphoreTake(engine_mutex, portMAX_DELAY);
}

void field_engine_unlock(void)
{
    xSemaphoreGive(engine_mutex);
}
