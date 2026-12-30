/*
 * tls_startup_lib.h
 *
 * What tls_startup.c needs of each library, and of the platform. Private to the
 * start-up files.
 */
#ifndef TLS_STARTUP_LIB_H
#define TLS_STARTUP_LIB_H

#include "tls_startup.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    // Creates the library's locks. Calling again is harmless. 0 on success.
    int (*locks)(void);
    // TLS_SOFT_OK, TLS_SOFT_NO_ENTROPY or TLS_SOFT_FAILED. Calling again is harmless.
    tls_soft_result_t (*init)(void);
    // Enables the engine and runs its known answer test. 0 on success.
    int (*engine_enable)(int available);
    // NULL, or a check that the library really uses the engine. 0 on success.
    int (*wiring_check)(void);
    // NULL, or what takes init() and engine_enable() back after a failure
    void (*unwind)(void);
    // NULL, or what to do before each handshake. 0 on success; TLS_SOFT_FAILED, or anything else for no entropy
    int (*before_handshake)(void);
    // Non zero while the library's driver has a working engine
    int (*usable)(void);
    // After a fault of the engine: tests it again and takes it back. 0 on success.
    int (*recover)(void);
} tls_soft_library_t;

extern const tls_soft_library_t tls_soft_mbedtls;
extern const tls_soft_library_t tls_soft_wolfssl;

// The lock of the field engine (field_engine_lock()). 0 on success; calling again
// is harmless. In tls_platform.c.
int tls_platform_locks(void);

#ifdef __cplusplus
}
#endif

#endif
