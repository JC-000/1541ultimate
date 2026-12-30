// Host double of the parts of FreeRTOS that the TLS start-up uses
#ifndef STUB_FREERTOS_H
#define STUB_FREERTOS_H
#include <stddef.h>
#include <stdint.h>
typedef uint32_t TickType_t;
typedef int BaseType_t;
typedef uint32_t StackType_t;
typedef void *TaskHandle_t;
#define pdTRUE 1
#define pdFALSE 0
#define pdPASS 1
#define portMAX_DELAY 0xFFFFFFFFu
#define portTICK_PERIOD_MS 5
#define configASSERT(x) do { if (!(x)) stub_assert_failed(#x); } while (0)
void stub_assert_failed(const char *what);
#endif
