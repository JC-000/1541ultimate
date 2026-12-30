/*
 * tls_x509_rules.h: what the Mbed TLS engine asks of a chain that Mbed TLS 4.1 does not ask itself, so that it refuses
 * what the wolfSSL engine refuses. Called from the engine's verify callback, which the library calls for every
 * certificate of the chain it built, from the top down to the server's own (depth 0).
 */
#ifndef TLS_X509_RULES_H
#define TLS_X509_RULES_H

#include <stdint.h>
#include "mbedtls/x509_crt.h"

#ifdef __cplusplus
extern "C" {
#endif

// The certificates of one verification seen so far. Zero it for a new handshake
typedef struct {
    uint8_t seen; // of this verification
} tls_x509_rules_t;

// Adds verify bits for what the certificate at 'depth' breaks. trusted: the library found no fault of trust with it
// (before the engine's own handling of the bit)
void tls_x509_rules(tls_x509_rules_t *rules, const mbedtls_x509_crt *crt, int depth, int trusted, uint32_t *flags);

#ifdef __cplusplus
}
#endif

#endif
