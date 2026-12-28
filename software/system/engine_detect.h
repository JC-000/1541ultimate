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
 * ENGINE_DETECT_TRNG             the 'seed' CSR of the CPU answers, so the core was
 *                                built with g_trng. Only for products of which every
 *                                FPGA image with the TRNG also has the engine: C64
 *                                Ultimate / Ultimate 64 Elite II and U2+L.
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
 * say that the engine computes correctly. The intended call is
 *     ecc_engine_enable(&fe, engine_available(), &work);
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

// Reads of the 'seed' CSR before the TRNG is taken to be absent. A pass of the loop
// takes at least four clock cycles, so this covers at least 64 periods in which a
// TRNG makes a word.
#define ENGINE_DETECT_SEED_POLLS (16 * TRNG_CLOCKS_PER_WORD)

typedef struct {
    uint32_t (*read_seed)(void);   // may be 0 unless the method is TRNG
    uint8_t (*core_version)(void); // may be 0 unless the method is CORE_VERSION
} engine_detect_probe_t;

// The decision itself, without any state. Returns 1 when the engine may be used.
// Anything it cannot answer (unknown method, missing function) gives 0.
int engine_detect_decide(int method, unsigned min_core_version, const engine_detect_probe_t *probe);

// The decision for this build and this FPGA. Made on the first call and kept until
// reset. Make the first call during start-up, before a second task can.
int engine_available(void);

#ifdef __cplusplus
}
#endif

#endif
