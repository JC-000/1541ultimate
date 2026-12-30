// tls_soft_gate.h: the start-up of TLS in software (system/tls_startup.h) as a back end of tls_backend.h reports it.
// A back end on this processor calls tls_soft_open_gate() first in its open() and tls_soft_ca_gate() first in its
// set_ca(), and returns what they return when that is not 0. Both run on the UCI Network worker, as every call of the
// table does. A program sees what the WiFi module answers in the same case:
//
//   start-up                     $21 / $24 (module)                        $22 (module)
//   no engine or library         90, handle unchanged (no TLS in it)       90 (the same)
//   no entropy                   87, handle unchanged (no source on)       17 (never: it needs none to parse; its
//                                                                              failed psa_crypto_init() is 17)
//   locks, library, engine test  17, handle gone (psa_crypto_init failed)  17 (the same)
#ifndef TLS_SOFT_GATE_H_
#define TLS_SOFT_GATE_H_

#include "tls_startup.h"
#include "wifi_tls.h"

static inline int tls_soft_open_gate(tls_soft_lib_t lib, const wifi_tls_cancel_t *cancel, int *esp_err, uint8_t *reason)
{
    *esp_err = 0;
    *reason = 0;
    switch (tls_soft_prepare(lib, cancel ? cancel->cancelled : NULL, cancel ? cancel->context : NULL)) {
        case TLS_SOFT_OK:
            return 0;
        case TLS_SOFT_CANCELLED:
            return WIFI_TLS_BUSY; // as a wait for the module that an abort ends
        case TLS_SOFT_NO_ENTROPY:
            *reason = WIFI_TLS_REASON_NO_ENTROPY;
            *esp_err = WIFI_TLS_ESP_INVALID_STATE;
            break;
        case TLS_SOFT_NOT_AVAILABLE:
            *esp_err = WIFI_TLS_ESP_NOT_SUPPORTED;
            break;
        default:
            *esp_err = WIFI_TLS_ESP_FAIL;
            break;
    }
    return WIFI_TLS_REFUSED;
}

static inline int tls_soft_ca_gate(tls_soft_lib_t lib, const wifi_tls_cancel_t *cancel, int *esp_err, uint8_t *reject)
{
    *esp_err = 0;
    *reject = WIFI_TLS_REJECT_NONE;
    switch (tls_soft_prepare(lib, cancel ? cancel->cancelled : NULL, cancel ? cancel->context : NULL)) {
        case TLS_SOFT_OK:
            return 0;
        case TLS_SOFT_CANCELLED:
            return WIFI_TLS_BUSY; // as a wait for the module that an abort ends
        case TLS_SOFT_NOT_AVAILABLE:
            *esp_err = WIFI_TLS_ESP_NOT_SUPPORTED;
            break;
        default:
            // never a code of -2 or below: $22 reports that as a certificate that did not parse
            *esp_err = WIFI_TLS_ESP_INVALID_STATE;
            break;
    }
    return WIFI_TLS_REFUSED;
}

#endif /* TLS_SOFT_GATE_H_ */
