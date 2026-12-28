/*
 * trng.c
 *
 * Driver for the true random number generator in the rvlite CPU; see trng.h.
 */
#include <string.h>
#include "trng.h"

// Number of times to look for one word. A pass of the loop takes at least four clock
// cycles, so this is at least 64 times the period in which the hardware makes a word.
#define TRNG_MAX_POLLS (16 * TRNG_CLOCKS_PER_WORD)

// -1: not known yet, 0: no TRNG, 1: TRNG. Never changed once it is 0 or 1.
static volatile int8_t trng_presence = -1;

static void trng_remember(int present)
{
    if (trng_presence < 0) {
        trng_presence = (int8_t)present;
    }
}

#ifndef RUNS_ON_PC
uint32_t trng_read_seed(void)
{
    uint32_t seed;
    // Only the form that writes is allowed for this CSR. The number is used, because
    // the assembler does not know the name.
    __asm__ volatile ("csrrw %0, 0x015, x0" : "=r" (seed));
    return seed;
}
#endif

static trng_result_t trng_read_word(uint16_t *word)
{
    uint32_t seen = 0; // all values read, combined

    for (int i = 0; i < TRNG_MAX_POLLS; i++) {
        uint32_t seed = trng_read_seed();
        seen |= seed;
        if (seed) {
            trng_remember(1);
        }
        switch (TRNG_STATE(seed)) {
        case TRNG_ES16:
            *word = (uint16_t)seed;
            return TRNG_OK;
        case TRNG_DEAD:
            return TRNG_FAILURE;
        default: // the hardware starts again by itself after a failed health test
            break;
        }
    }
    if (!seen) {
        trng_remember(0);
    }
    return TRNG_TIMEOUT;
}

trng_result_t trng_read(void *buffer, size_t length)
{
    uint8_t *dest = (uint8_t *)buffer;
    size_t done = 0;

    while (done < length) {
        uint16_t word = 0;
        trng_result_t result = trng_read_word(&word);
        if (result != TRNG_OK) {
            memset(buffer, 0, length);
            return result;
        }
        dest[done++] = (uint8_t)word;
        if (done < length) {
            dest[done++] = (uint8_t)(word >> 8);
        }
    }
    return TRNG_OK;
}

int trng_present(void)
{
    // A word that happens to be read is thrown away
    for (int i = 0; trng_presence < 0 && i < TRNG_MAX_POLLS; i++) {
        if (trng_read_seed() != 0) {
            trng_remember(1);
        }
    }
    trng_remember(0); // no effect if the answer is known by now
    return trng_presence;
}
