// tls_backend.h: what the network target's TLS commands need from whatever runs the TLS sessions, as a table of
// function pointers. The request, reply and code types are those of wifi_tls.h, the contract's first implementation;
// every back end keeps their meaning. All calls are made on the UCI Network worker, never on the UCI Server task.

#ifndef TLS_BACKEND_H_
#define TLS_BACKEND_H_

#include "wifi_tls.h"

// What $23 reports for diagnostics ($23 $FF byte 15, $23 h byte 44). The module is 0, the value those bytes always had.
#define TLS_BACKEND_ID_MODULE  0
#define TLS_BACKEND_ID_MBEDTLS 1
#define TLS_BACKEND_ID_WOLFSSL 2

struct tls_backend_t {
    uint8_t id;
    const char *name;
    bool (*available)(void);                             // false: TLS commands answer 90, and nothing is called
    void (*version)(uint16_t *major, uint16_t *minor);   // $23 $FF bytes 6-8
    uint32_t (*generation)(void);                        // a change says that every session and the CA are gone
    int (*open)(const wifi_tls_open_t *open, uint32_t timeout_ms, const wifi_tls_cancel_t *cancel, int *esp_err,
                uint8_t *reason);
    int (*step)(uint8_t slot, uint16_t tag, wifi_tls_step_t *step, uint32_t timeout_ms,
                const wifi_tls_cancel_t *cancel);
    int (*close)(uint8_t slot, uint16_t tag, uint8_t *ct_out, uint16_t room, uint16_t *ct_out_len, int *esp_err,
                 uint32_t timeout_ms, const wifi_tls_cancel_t *cancel);
    int (*close_send)(uint8_t slot, uint16_t tag);
    int (*stats)(uint8_t slot, uint16_t tag, wifi_tls_stats_t *stats, int *esp_err, uint32_t timeout_ms,
                 const wifi_tls_cancel_t *cancel);
    int (*close_all)(int *esp_err, uint32_t timeout_ms);
    int (*set_ca)(const uint8_t *der, uint16_t der_len, uint16_t ca_tag, int *esp_err, uint8_t *reject,
                  uint32_t timeout_ms, const wifi_tls_cancel_t *cancel);
};

extern const tls_backend_t tls_backend_offload; // the WiFi module (io/wifi/tls_backend_offload.cc)

// The policy: the back end that new work should use. Never NULL. The network target decides when it may take over.
const tls_backend_t *tls_backend_wanted(void);

#endif /* TLS_BACKEND_H_ */
