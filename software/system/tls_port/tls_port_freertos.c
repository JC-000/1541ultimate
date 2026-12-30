/* tls_port_freertos.c: the firmware's part of the port. The handshake time is reported in ms, the tick is 5 ms. */
#include "FreeRTOS.h"
#include "task.h"
#include "tls_port.h"

int64_t tls_port_time_us(void)
{
    return (int64_t)xTaskGetTickCount() * portTICK_PERIOD_MS * 1000;
}
