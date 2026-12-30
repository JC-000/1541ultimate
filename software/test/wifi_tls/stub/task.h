#ifndef TASK_H_STUB
#define TASK_H_STUB
#include "FreeRTOS.h"
TickType_t xTaskGetTickCount(void);
void vTaskSuspendAll(void);
BaseType_t xTaskResumeAll(void);
void vTaskDelay(TickType_t ticks);
BaseType_t xTaskCreate(void (*code)(void *), const char *name, uint16_t stack, void *arg, UBaseType_t priority, TaskHandle_t *handle);
// net_soft_test.cc (tls_local.cc lowers the worker while it computes)
extern "C" UBaseType_t uxTaskPriorityGet(TaskHandle_t task);
extern "C" void vTaskPrioritySet(TaskHandle_t task, UBaseType_t priority);
#endif
