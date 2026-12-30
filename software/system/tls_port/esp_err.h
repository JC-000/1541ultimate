/* The esp_err_t values the engine returns, with ESP-IDF's numbers: the back end's caller decodes the same ones. */
#ifndef TLS_PORT_ESP_ERR_H
#define TLS_PORT_ESP_ERR_H
typedef int esp_err_t;
#define ESP_OK                0
#define ESP_FAIL              (-1)
#define ESP_ERR_NO_MEM        0x101
#define ESP_ERR_INVALID_ARG   0x102
#define ESP_ERR_INVALID_STATE 0x103
#define ESP_ERR_NOT_FOUND     0x105
#define ESP_ERR_NOT_SUPPORTED 0x106
#endif
