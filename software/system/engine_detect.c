/*
 * engine_detect.c
 *
 * See engine_detect.h.
 *
 * Why the TRNG can stand for the engine: the 'seed' CSR of a core without g_trng
 * reads as zero and is not trapped (csr.vhd). With g_trng its two top bits leave
 * the start-up state within a few windows, whether the noise source is healthy
 * (WAIT, ES16) or broken (DEAD). So any value other than zero proves a TRNG.
 */
#include "engine_detect.h"

#if (ENGINE_DETECT < ENGINE_DETECT_NEVER) || (ENGINE_DETECT > ENGINE_DETECT_ALWAYS)
#error "ENGINE_DETECT must be 0 (never), 1 (TRNG), 2 (core version) or 3 (always)"
#endif
// The Nios II (U64, U64 Elite) has neither TRNG nor engine
#if (ENGINE_DETECT != ENGINE_DETECT_NEVER) && !defined(__riscv) && !defined(RUNS_ON_PC)
#error "Any ENGINE_DETECT method other than NEVER needs the RiscV CPU"
#endif
#if ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION
#ifndef ENGINE_MIN_CORE_VERSION
#error "ENGINE_DETECT_CORE_VERSION needs ENGINE_MIN_CORE_VERSION"
#endif
#endif
#ifndef ENGINE_MIN_CORE_VERSION
#define ENGINE_MIN_CORE_VERSION 0
#endif

int engine_detect_decide(int method, unsigned min_core_version, const engine_detect_probe_t *probe)
{
    switch (method) {
    case ENGINE_DETECT_ALWAYS:
        return 1;
    case ENGINE_DETECT_TRNG:
        if (!probe || !probe->read_seed) {
            return 0;
        }
        // A word that happens to be read is thrown away
        for (int i = 0; i < ENGINE_DETECT_SEED_POLLS; i++) {
            if (probe->read_seed() != 0) {
                return 1;
            }
        }
        return 0;
    case ENGINE_DETECT_CORE_VERSION:
        if (!probe || !probe->core_version || !min_core_version) {
            return 0;
        }
        return probe->core_version() >= min_core_version;
    default:
        return 0;
    }
}

#if ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION
#ifdef RUNS_ON_PC
uint8_t engine_detect_core_version(void); // from the test
#elif defined(U64) && (U64 > 0)
#include "u64.h"
static uint8_t engine_detect_core_version(void) { return C64_CORE_VERSION; }
#else
#include "itu.h"
static uint8_t engine_detect_core_version(void) { return getFpgaVersion(); }
#endif
#endif

int engine_available(void)
{
    static int8_t decision = -1;

    if (decision < 0) {
        engine_detect_probe_t probe = { 0, 0 };
#if ENGINE_DETECT == ENGINE_DETECT_TRNG
        probe.read_seed = trng_read_seed;
#elif ENGINE_DETECT == ENGINE_DETECT_CORE_VERSION
        probe.core_version = engine_detect_core_version;
#endif
        decision = (int8_t)engine_detect_decide(ENGINE_DETECT, ENGINE_MIN_CORE_VERSION, &probe);
    }
    return decision;
}
