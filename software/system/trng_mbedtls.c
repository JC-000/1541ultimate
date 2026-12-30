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

// ---- health tests -------------------------------------------------------------
// The hardware tests its raw bits (trng.vhd); these test the words that come out of
// the CSR, so that a fault behind those tests, or a core that wires the CSR wrongly,
// does not seed the generator with a constant.
//
// Assumption: at least 4 bits of min-entropy per 16-bit word. The entropy of the
// words has not been measured (only the designer has characterised the source), and
// this is the least with which the callback's own claim holds at all (4 words are
// XORed into 16 bits claimed, TRNG_WORDS_PER_OUTPUT_WORD). A source that meets it
// fails one of the tests below with a probability of about 2^-40 per word at most:
// with 300 words or so for a handshake, under 1 in 10^9 handshakes.
//
// Repetition count test (SP 800-90B 4.4.1): 1 + ceil(40 / 4) equal words in a row.
#define RCT_CUTOFF 11
// Adaptive proportion test (4.4.2): the first word of a window of 512 found this
// often in it; P(Binomial(511, 1/16) >= 78) is 4.5e-13.
#define APT_WINDOW 512
#define APT_CUTOFF 79
// The two above pass a source that goes through a few values. In every block of 32
// words there have to be 5 different words, and 5 different differences between one
// word and the next (which a counter does not have). At the assumed entropy:
// P <= C(32,4) (4/16)^28 = 5e-13, and C(31,4) (4/16)^27 = 2e-12.
#define BLOCK_WORDS 32
#define BLOCK_DISTINCT 5

static struct {
    uint16_t block[BLOCK_WORDS], steps[BLOCK_WORDS];
    uint16_t last, apt_word, apt_hits, apt_seen;
    uint8_t run, filled, failed;
} health;

static int distinct(const uint16_t *words)
{
    int n = 0;
    for (int i = 0; i < BLOCK_WORDS; i++) {
        int j = 0;
        while (j < i && words[j] != words[i]) {
            j++;
        }
        n += (j == i);
    }
    return n;
}

static void health_word(uint16_t word)
{
    health.run = (health.run && word == health.last) ? (uint8_t)(health.run + 1) : 1;
    if (health.apt_seen == 0) {
        health.apt_word = word;
        health.apt_hits = 0;
    }
    health.apt_hits += (word == health.apt_word);
    health.apt_seen = (uint16_t)((health.apt_seen + 1) % APT_WINDOW);
    if (health.run >= RCT_CUTOFF || health.apt_hits >= APT_CUTOFF) {
        health.failed = 1;
    }
    health.block[health.filled] = word;
    health.steps[health.filled] = (uint16_t)(word - health.last);
    health.last = word;
    if (++health.filled == BLOCK_WORDS) {
        health.filled = 0;
        if (distinct(health.block) < BLOCK_DISTINCT || distinct(health.steps) < BLOCK_DISTINCT) {
            health.failed = 1;
        }
    }
}

// Takes the words of a read of the TRNG. 0 when the source has failed a test, now or before.
static int healthy(const uint8_t *bytes, size_t length)
{
    for (size_t i = 0; i + 1 < length; i += 2) {
        health_word((uint16_t)(bytes[i] | (bytes[i + 1] << 8)));
    }
    return !health.failed;
}

int trng_mbedtls_health_failed(void)
{
    return health.failed;
}

void trng_mbedtls_health_reset(void)
{
    memset(&health, 0, sizeof(health));
}

// Every byte of it the same
static int one_value(const uint8_t *p, size_t length)
{
    for (size_t i = 1; i < length; i++) {
        if (p[i] != p[0]) {
            return 0;
        }
    }
    return 1;
}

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
    if (trng_read(word, sizeof(word)) != TRNG_OK || !healthy(word, sizeof(word))) {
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
        // One byte over and over is a source that wrote nothing, or a stuck one:
        // it is not mixed in, and does not count as held
        if (n >= 16 && one_value(bytes, n)) {
            stats.empty++;
        } else {
            for (size_t i = 0; i < n; i++) {
                output[i] ^= bytes[i];
            }
            holds_second = 1;
            stats.mixed++;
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
            if (trng_read(words, n) != TRNG_OK || !healthy(words, n)) {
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
    // Words that pass and still fold to all zeros or all ones: no seed (2^-127 by chance)
    if (output_size >= 16 && (output[0] == 0x00 || output[0] == 0xFF) && one_value(output, output_size)) {
        memset(output, 0, output_size);
        holds_second = 0;
        failures++;
        return TRNG_ENTROPY_INSUFFICIENT;
    }
    mix_second_source(output, output_size);
    // From the TRNG alone
    *estimate_bits = 8 * output_size;
    return 0;
}
