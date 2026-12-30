#ifndef SOFT_TASK_H
#define SOFT_TASK_H
#include "FreeRTOS.h"
typedef struct {
    unsigned usStackHighWaterMark;
} TaskStatus_t;
typedef enum { eReady } eTaskState;
/* the test's clock, net_world's */
TickType_t soft_tick_count(void);
#define xTaskGetTickCount soft_tick_count
void soft_delay(TickType_t ticks);
#define vTaskDelay soft_delay
TaskHandle_t xTaskGetCurrentTaskHandle(void);
void vTaskGetInfo(TaskHandle_t task, TaskStatus_t *status, BaseType_t free_stack, eTaskState state);
#endif
