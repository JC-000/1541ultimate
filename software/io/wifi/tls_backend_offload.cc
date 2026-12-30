// tls_backend_offload.cc: the WiFi module as a TLS back end: the calls of wifi_tls.h as they are.

#include "tls_backend.h"

const tls_backend_t tls_backend_offload = {
    TLS_BACKEND_ID_MODULE,
    "module",
    wifi_tls_module_available,
    wifi_tls_module_version,
    wifi_tls_generation,
    wifi_tls_open,
    wifi_tls_step,
    wifi_tls_close,
    wifi_tls_close_send,
    wifi_tls_stats,
    wifi_tls_close_all,
    wifi_tls_set_ca,
    nullptr, // no diagnostics: the reply of $23 $FF has its 16 bytes
};
