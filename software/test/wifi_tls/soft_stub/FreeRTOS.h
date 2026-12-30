/* FreeRTOS for the start-up of TLS in software in net_soft_test.cc: one thread, so a mutex is a count, and the test
 * sees whether any is left held. */
#ifndef SOFT_FREERTOS_H
#define SOFT_FREERTOS_H
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t TickType_t;
typedef uint32_t StackType_t;
typedef long BaseType_t;
typedef void *TaskHandle_t;
#define pdTRUE  1
#define pdFALSE 0
#define configTICK_RATE_HZ 200
#define portTICK_PERIOD_MS (1000 / configTICK_RATE_HZ)
#define portMAX_DELAY 0xffffffffUL
#define configASSERT(x) assert(x)
#endif
