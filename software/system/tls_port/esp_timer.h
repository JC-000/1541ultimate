#ifndef TLS_PORT_ESP_TIMER_H
#define TLS_PORT_ESP_TIMER_H
#include "tls_port.h"
static inline int64_t esp_timer_get_time(void) { return tls_port_time_us(); }
#endif
