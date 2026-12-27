/*
 * trng_mbedtls.c
 *
 * Entropy source for Mbed TLS 4 (TF-PSA-Crypto). Build the library with:
 *
 *   #define MBEDTLS_PSA_DRIVER_GET_ENTROPY
 *   (and without MBEDTLS_PSA_BUILTIN_GET_ENTROPY)
 *
 * The library then calls mbedtls_platform_get_entropy() to seed and to reseed its
 * random generator, on the task that asked for random data. It accepts only a
 * result with full entropy for every byte.
 */
#include <string.h>
#include "trng.h"
#include "trng_mbedtls.h"

#define CHUNK 32

static const trng_second_source_t *second;
static trng_second_stats_t stats;

// The words must not stay on the stack
static void wipe(void *buffer, size_t length)
{
    for (volatile uint8_t *p = (volatile uint8_t *)buffer; length; length--) {
        *p++ = 0;
    }
}

int trng_mbedtls_set_second_source(const trng_second_source_t *source)
{
    if (source && (!source->ready || !source->may_wait || !source->fetch)) {
        return -1;
    }
    second = source;
    return 0;
}

const trng_second_stats_t *trng_mbedtls_second_stats(void)
{
    return &stats;
}

// XORs the second source over output that already has full entropy from the TRNG.
// Nothing here can fail the callback. Its own function, so that its buffer is only
// on the stack while it is used.
static void mix_second_source(uint8_t *output, size_t output_size)
{
    const trng_second_source_t *source = second;
    uint8_t bytes[TRNG_SECOND_SOURCE_MAX_BYTES];

    if (!source) {
        stats.absent++;
        return;
    }
    if (!source->may_wait()) {
        stats.no_wait++;
        return;
    }
    if (!source->ready()) {
        stats.absent++;
        return;
    }
    for (size_t done = 0; done < output_size; done += sizeof(bytes)) {
        size_t n = (output_size - done < sizeof(bytes)) ? output_size - done : sizeof(bytes);
        // Zeros change nothing, should a source claim bytes it did not write
        memset(bytes, 0, sizeof(bytes));
        int got = source->fetch(bytes, n);
        if (got != (int)n) {
            // One wait is enough: the rest is not asked for
            if (got < 0) {
                stats.failed++;
            } else {
                stats.short_read++;
            }
            wipe(bytes, sizeof(bytes));
            return;
        }
        for (size_t i = 0; i < n; i++) {
            output[done + i] ^= bytes[i];
        }
    }
    wipe(bytes, sizeof(bytes));
    stats.mixed++;
}

int mbedtls_platform_get_entropy(uint32_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size)
{
    uint8_t words[CHUNK];

    *estimate_bits = 0;
    if (flags != 0) {
        return TRNG_ENTROPY_NOT_SUPPORTED;
    }
    memset(output, 0, output_size);

    for (int pass = 0; pass < TRNG_WORDS_PER_OUTPUT_WORD; pass++) {
        for (size_t done = 0; done < output_size; done += CHUNK) {
            size_t n = (output_size - done < CHUNK) ? output_size - done : CHUNK;
            if (trng_read(words, n) != TRNG_OK) {
                // ---- DECISION POINT: dead or missing TRNG, healthy second source ----
                // The callback FAILS. The second source is not asked and cannot
                // stand in for the TRNG: its entropy is not counted.
                wipe(words, sizeof(words));
                memset(output, 0, output_size);
                return TRNG_ENTROPY_INSUFFICIENT;
            }
            for (size_t i = 0; i < n; i++) {
                output[done + i] ^= words[i];
            }
        }
    }
    wipe(words, sizeof(words));
    mix_second_source(output, output_size);
    // From the TRNG alone
    *estimate_bits = 8 * output_size;
    return 0;
}
