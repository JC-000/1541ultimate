/*
 * tls_startup.h
 *
 * Start-up of TLS in software on the RiscV CPU: locks, presence of the TRNG and of
 * the field engine, the library's initialisation and the engine's known answer
 * test. It runs once per library, at the first TLS open or CA upload, and again at
 * the next one after a failure. A back end calls it through
 * io/network/tls_soft_gate.h, which turns a refusal into the command's status.
 *
 * Every function here is called on the "UCI Network" worker task and on no other:
 * never on the UCI Server task, never at boot. The first call takes the time of the
 * engine's self test (about 190 ms). The one exception is tls_soft_stack_free().
 *
 * Built with TLS_SOFT=mbedtls, wolfssl or both (system/tls_soft.mk). Without, every
 * call answers that there is no TLS in software, and nothing is linked.
 */
#ifndef TLS_STARTUP_H
#define TLS_STARTUP_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TLS_SOFT_LIB_MBEDTLS,
    TLS_SOFT_LIB_WOLFSSL,
    TLS_SOFT_LIB_COUNT
} tls_soft_lib_t;

// What the command code answers (doc/uci_tls.md)
typedef enum {
    TLS_SOFT_OK = 0,
    TLS_SOFT_NO_ENTROPY,    // at the open: 87,NO ENTROPY SOURCE
    TLS_SOFT_NOT_AVAILABLE, // at the open: 90,TLS NOT AVAILABLE (no engine, library not built)
    TLS_SOFT_FAILED,        // 17,TLS MODULE NOT RESPONDING, as the module (locks, library or engine test failed)
    TLS_SOFT_ENTROPY_LOST,  // after the open: 13,TLS HANDSHAKE FAILED: NO ENTROPY
    TLS_SOFT_CANCELLED,     // the command was aborted: no status is read
} tls_soft_result_t;

#if defined(TLS_SOFT_MBEDTLS) || defined(TLS_SOFT_WOLFSSL)

// The start-up call, at every OPEN_TLS and START_TLS before anything is sent, and
// at the end of a CA upload ($22) before the certificate is parsed: the library
// cannot parse an EC key before it. It
// does the start-up when this library has not completed it yet, and reads the TRNG
// every time. Anything but TLS_SOFT_OK refuses the open; the next open tries again.
// 'cancelled' (NULL for none) is the command's cancel predicate. The engine's known
// answer test cannot be cut short; it is asked right after it, and at the end.
tls_soft_result_t tls_soft_prepare(tls_soft_lib_t lib, bool (*cancelled)(void *context), void *context);

// Before each handshake, after a successful tls_soft_prepare(): reads the TRNG and,
// with Mbed TLS, reseeds the generator once, from the TRNG and the WiFi module.
// TLS_SOFT_ENTROPY_LOST when the TRNG has died since the open, TLS_SOFT_FAILED
// when the engine has had a fault. The start-up never waits for the WiFi module:
// this call does, up to TRNG_SECOND_SOURCE_MAX_WAIT_MS for one that is ready and
// does not answer, so ask the command's cancel predicate before it.
tls_soft_result_t tls_soft_before_handshake(tls_soft_lib_t lib);

// After a handshake or a connection object has failed: non zero when the TRNG no
// longer delivers, which is then the cause to report (TLS_SOFT_ENTROPY_LOST).
int tls_soft_entropy_lost(void);

// The smallest amount of stack, in bytes, that the worker has ever had free. 0
// before the first tls_soft_prepare(). Any task; for the bench.
unsigned tls_soft_stack_free(void);

#else

static inline tls_soft_result_t tls_soft_prepare(tls_soft_lib_t lib, bool (*cancelled)(void *context), void *context)
{
    (void)lib;
    (void)cancelled;
    (void)context;
    return TLS_SOFT_NOT_AVAILABLE;
}
static inline tls_soft_result_t tls_soft_before_handshake(tls_soft_lib_t lib) { (void)lib; return TLS_SOFT_NOT_AVAILABLE; }
static inline int tls_soft_entropy_lost(void) { return 0; }
static inline unsigned tls_soft_stack_free(void) { return 0; }

#endif

#ifdef __cplusplus
}
#endif

#endif
