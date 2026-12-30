/* The engine's log lines, on the console. Its formats use only %d, %u, %s, %x and %04x. */
#ifndef TLS_PORT_ESP_LOG_H
#define TLS_PORT_ESP_LOG_H
#include <stdio.h>
#define ESP_LOGE(tag, fmt, ...) printf("E %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) printf("W %s: " fmt "\n", tag, ##__VA_ARGS__)
#endif
