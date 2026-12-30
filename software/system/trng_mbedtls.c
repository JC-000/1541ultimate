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
 * result for which 8 bits of entropy per byte are claimed.
 */
#include <string.h>
#include "trng.h"
#include "trng_mbedtls.h"

#define CHUNK 32

#ifdef TRNG_MBEDTLS_WIPE_HOOK
void trng_mbedtls_test_wiped(const void *buffer, size_t length);
#endif

static const trng_second_source_t *second;
static trng_second_stats_t stats;
static uint32_t failures;
static uint32_t health_checks;
// The library's generator has been given bytes of the second source
static uint8_t holds_second;
static uint8_t held; // the second source is left alone

// The words must not stay on the stack
static void wipe(void *buffer, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)buffer;
    for (size_t i = 0; i < length; i++) {
        p[i] = 0;
    }
#ifdef TRNG_MBEDTLS_WIPE_HOOK // the host test looks at what was cleared
    trng_mbedtls_test_wiped(buffer, length);
#endif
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

void trng_mbedtls_generator_dropped(void)
{
    holds_second = 0;
}

void trng_mbedtls_hold_second_source(int hold)
{
    held = (hold != 0);
}

uint32_t trng_mbedtls_failures(void)
{
    return failures;
}

uint32_t trng_mbedtls_health_checks(void)
{
    return health_checks;
}

int trng_mbedtls_health(void)
{
    uint8_t word[2];

    health_checks++;
    // the same answer to a dead TRNG as the callback's: see its decision point
    if (trng_read(word, sizeof(word)) != TRNG_OK) {
        failures++;
        return TRNG_ENTROPY_INSUFFICIENT;
    }
    wipe(word, sizeof(word));
    return 0;
}

int trng_mbedtls_make_up_second_source(void (*reseed)(void))
{
    const trng_second_source_t *source = second;
    // May this task wait comes first, as in the callback
    if (held || holds_second || !source || !source->may_wait() || !source->ready()) {
        return 0;
    }
    reseed();
    return 1;
}

// XORs the second source over output whose estimate comes from the TRNG.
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
    if (held || !source->may_wait()) {
        stats.no_wait++;
        return;
    }
    if (!source->ready()) {
        stats.absent++;
        return;
    }
    // One fetch per callback, so that the callback waits for the source once at most.
    // Output past what one fetch gives is the TRNG's alone; the library asks for no
    // more than that.
    size_t n = (output_size < sizeof(bytes)) ? output_size : sizeof(bytes);
    // Zeros change nothing, should a source claim bytes it did not write
    memset(bytes, 0, sizeof(bytes));
    int got = source->fetch(bytes, n);
    if (got == (int)n) {
        uint8_t any = 0;
        for (size_t i = 0; i < n; i++) {
            any |= bytes[i];
            output[i] ^= bytes[i];
        }
        // All zeros is a source that wrote nothing: it added nothing
        if (any) {
            holds_second = 1;
            stats.mixed++;
        } else {
            stats.empty++;
        }
    } else if (got < 0) {
        stats.failed++;
    } else {
        stats.short_read++;
    }
    wipe(bytes, sizeof(bytes));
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
                // The same choice is made for UCI GET_RANDOM, in draw_random()
                // (network_target.cc), and for the entropy_source() of the software
                // TLS port: change all three together.
                wipe(words, sizeof(words));
                memset(output, 0, output_size);
                // A first seed that fails leaves no generator, whatever it was
                // given before. After a failed reseed this costs one more reseed.
                holds_second = 0;
                failures++;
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
