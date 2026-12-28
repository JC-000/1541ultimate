/*
 * trng.h
 *
 * Driver for the true random number generator in the rvlite CPU, which is read
 * through the 'seed' CSR of the RiscV Zkr extension (see trng.vhd). The FPGA has
 * to be built with g_trng. When it is not, all functions time out.
 */
#ifndef TRNG_H
#define TRNG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The hardware makes one 16 bit word from this number of CPU clock cycles
#define TRNG_CLOCKS_PER_WORD 4096

// State of the generator; bits 31..30 of the CSR
#define TRNG_STATE(seed) ((seed) >> 30)
#define TRNG_BIST 0 // start up, or a health test failed since the last read
#define TRNG_WAIT 1 // no new word yet
#define TRNG_ES16 2 // bits 15..0 are a random word
#define TRNG_DEAD 3 // the health tests keep failing; this only ends with a reset

typedef enum {
    TRNG_OK = 0,
    TRNG_TIMEOUT = -1, // no random word in time: not in this FPGA, or never healthy
    TRNG_FAILURE = -2, // the hardware reports that the noise source is broken
} trng_result_t;

// Reads the CSR once. A random word is given only once: reading clears it. As this
// is a single instruction, two tasks never get the same word.
uint32_t trng_read_seed(void);

// Fills the buffer. When the result is not TRNG_OK, the buffer is cleared.
trng_result_t trng_read(void *buffer, size_t length);

// 1: this CPU has a TRNG, 0: it has none. This says nothing about the health of the
// noise source: a broken one is present, and trng_read() reports the failure.
// Any value other than zero read from the CSR, here or in trng_read(), proves a
// TRNG; a full search that read only zeros means there is none. The first of the two
// is kept until reset.
// Any task may call this at any time; it takes no lock and does not wait for
// another task. While no answer is kept it reads the CSR until it knows: once on a
// CPU with a TRNG, apart from start up, and 65,536 times on one without (at least
// 2.6 ms at 100 MHz and 5.2 ms at 50 MHz). Call it at start-up to get that over
// with. It takes the CSR's word if there is one and throws it away.
// Only for the rvlite CPU: other CPUs do not have this CSR.
int trng_present(void);

#ifdef __cplusplus
}
#endif

#endif
