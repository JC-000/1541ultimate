/* table_env.h: what engine_table.c asks of the build under test, one file per implementation of tls_engine.h. */
#ifndef TABLE_ENV_H
#define TABLE_ENV_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void env_init(void);                     // once, before the first engine call
void env_set_clock(uint32_t unix_time);  // what the one clock answers; 0: not set
// 0: the entropy source is dead, and the next random draw finds that out. 1: alive again
void env_entropy(int alive);
// Whether trust mode BUNDLE verifies against anything in this build
int env_has_bundle(void);
// The roots BUNDLE verifies against from now on (DER, copied), in place of the shipped table. No session may be open.
// Called only when env_has_bundle()
void env_set_roots(const uint8_t *const der[], const int len[], int count);
// Whether a ClientHello that also offers TLS 1.3 can offer ecdsa+SHA-512 (0x0603) without secp521r1
int env_offers_ecdsa_sha512(void);
// Whether the ClientHello offers a hybrid post-quantum group (and then maybe a share of it)
int env_has_hybrid(void);
// The ClientHello's signature_algorithms in order, to be pinned; returns their number, or 0 to pin nothing
int env_sigalgs(const uint16_t **list);

#ifdef __cplusplus
}
#endif

#endif
