/*
 * engine_detect.h
 *
 * Says whether this FPGA has the field engine (field_engine.vhd). The engine has no
 * presence bit, and on a core without it its address range is ordinary DRAM, so
 * nothing here ever reads or writes that range.
 *
 * The build chooses where the answer comes from, with ENGINE_DETECT:
 *
 * ENGINE_DETECT_NEVER (default)  no engine
 * ENGINE_DETECT_TRNG             trng_present() says yes, so the core was built with
 *                                g_trng. The TRNG is only a stand-in for the engine:
 *                                the two are separate generics. Set this only for a
 *                                product whose FPGA images with the TRNG also have
 *                                the engine, and only after a device has shown that
 *                                the CSR reads zero on the old core and not on the
 *                                new one; that has not been measured.
 * ENGINE_DETECT_CORE_VERSION     the FPGA core version is at least
 *                                ENGINE_MIN_CORE_VERSION. No released version number
 *                                separates the two kinds of core yet.
 * ENGINE_DETECT_ALWAYS           the builder knows that the core has the engine
 *
 * Every method but NEVER is refused on a CPU other than the RiscV one. Which core
 * version has the engine differs per product, and some RiscV products (U2+, U2) have
 * no engine at any version: the choice belongs in each product's Makefile.
 *
 * A positive answer only permits the known answer test of the engine; it does not
 * say that the engine computes correctly.
 *
 * Start-up: call engine_detect_start() once, before anything else here or in
 * trng_present() matters to anyone, and hand its result to the driver:
 *     ecc_engine_enable(&fe, engine_detect_start(), &work);
 * Link trng.c on the RiscV CPU whatever ENGINE_DETECT is.
 */
#ifndef ENGINE_DETECT_H
#define ENGINE_DETECT_H

#include <stdint.h>
#include "trng.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ENGINE_DETECT_NEVER        0
#define ENGINE_DETECT_TRNG         1
#define ENGINE_DETECT_CORE_VERSION 2
#define ENGINE_DETECT_ALWAYS       3

#ifndef ENGINE_DETECT
#define ENGINE_DETECT ENGINE_DETECT_NEVER
#endif

typedef struct {
    int (*trng_present)(void);     // may be 0 unless the method is TRNG
    uint8_t (*core_version)(void); // may be 0 unless the method is CORE_VERSION
} engine_detect_probe_t;

// The decision itself, without any state. Returns 1 when the engine may be used.
// Anything it cannot answer (unknown method, missing function) gives 0.
int engine_detect_decide(int method, unsigned min_core_version, const engine_detect_probe_t *probe);

// The decision for this build and this FPGA: 1 when the engine may be used, else 0.
// Made on the first call and kept until reset. It never reads or writes the engine's
// addresses. Any task may call it at any time; it takes no lock and does not wait for
// another task. Only the first call costs anything, and only with the TRNG method
// before trng_present() has its answer (see trng.h).
int engine_available(void);

// The start-up call. Gets the answers of trng_present() (not on the Nios II, which
// has no TRNG) and engine_available() made and kept, so that later callers of either
// only read them, and returns engine_available(). Calling it again is harmless. It
// does not test or touch the engine: that is the caller's next step, only if the
// result is 1.
int engine_detect_start(void);

#ifdef __cplusplus
}
#endif

#endif
