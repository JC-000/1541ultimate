#ifndef STUB_TASK_H
#define STUB_TASK_H
#include "FreeRTOS.h"
typedef enum { eRunning, eReady } eTaskState;
typedef struct { uint16_t usStackHighWaterMark; } TaskStatus_t;
TaskHandle_t xTaskGetCurrentTaskHandle(void);
TickType_t xTaskGetTickCount(void);
void vTaskDelay(TickType_t ticks);
void vTaskGetInfo(TaskHandle_t task, TaskStatus_t *status, BaseType_t free_stack, eTaskState state);
#endif
