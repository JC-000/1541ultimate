/* tls_port.h: what tls_engine.c needs that ESP-IDF gives it on the module. See README.md. */
#ifndef TLS_PORT_H
#define TLS_PORT_H

#include <stdint.h>
#include <time.h>
#include "root_table.h"

#ifdef __cplusplus
extern "C" {
#endif

// UTC seconds from sntp_utc_now(), 0 while it is not set. Never time().
time_t tls_port_now(void);

// The roots trust mode BUNDLE verifies against (tls_port_roots.c): the table of software/system/trust_roots
const root_table_t *tls_port_roots(void);

// Microseconds for the handshake time; only differences are used. Given by the platform.
int64_t tls_port_time_us(void);
// Once, after psa_crypto_init(): makes every later random draw reseed from the TRNG. 1: done
int tls_port_psa_ready(void);

#ifdef __cplusplus
}
#endif

#endif
