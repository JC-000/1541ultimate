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
 *
 * The output is conditioned: every block of 64 bytes is the SHA-512 (trng_hash.h) of
 * its own batch of raw TRNG words, with the second source's bytes hashed in behind
 * them. No words are combined in any other way. The library then does its own
 * standard steps: the SHA-512 entropy accumulator (mbedtls_entropy_func) and the
 * AES-256 CTR_DRBG with its derivation function (SP 800-90A). A reseed of CTR_DRBG
 * XORs the new seed material over the output of the old key and counter, so it adds
 * to the state and does not replace it.
 *
 * UCI GET_RANDOM takes its bytes from blocks of the same kind (trng_mbedtls_conditioned),
 * without the library. Its blocks are also hashed with a label of their own, a block
 * number and a pool of TRNG words, so that none of them is one of a seed.
 */
#include <string.h>
#include "trng.h"
#include "trng_hash.h"
#include "trng_mbedtls.h"

#define CHUNK 32 // bytes of one read of the TRNG
_Static_assert(TRNG_BLOCK_WORDS > 0, "a block of conditioned output needs words");

#ifdef TRNG_MBEDTLS_WIPE_HOOK
void trng_mbedtls_test_wiped(const void *buffer, size_t length);
#endif

static const trng_second_source_t *second;
static trng_second_stats_t stats;
static uint32_t failures;
static uint32_t health_checks;
// The library's generator has been given bytes of the second source
static uint8_t holds_second;
// Words hashed for the generator since it was last started, up to TRNG_START_WORDS
static uint16_t start_words;
static uint8_t held; // the second source is left alone
static uint32_t health_refusals;
static uint16_t seed_words;  // of the last seed or reseed
static uint16_t seed_second; // the second source's bytes in it
// Of trng_mbedtls_conditioned()
static uint8_t pool[TRNG_BLOCK_OUTPUT]; // of TRNG_START_WORDS words: made once, never given out
static uint8_t pool_made;
static uint32_t blocks_started;         // the number of the next block, never reset
static uint32_t output_refusals;        // refused because a health test failed

// ---- health tests -------------------------------------------------------------
// The hardware tests its raw bits (trng.vhd); these test the words that come out of
// the CSR, so that a fault behind those tests, or a core that wires the CSR wrongly,
// does not seed the generator with a constant.
//
// The words they see are conditioned: each is the CRC-16 of 4,096 XORed ring samples
// (trng.vhd), and the samples themselves are not readable in a normal FPGA build. What the
// tests can find there:
//  - a constant word. A constant sample stream gives one (0x0000 for zeros, 0xC080 for
//    ones), though the FPGA's own tests on the samples refuse that before;
//  - a cycle of up to 64 words. Samples that repeat with a period of p clocks give a cycle
//    of p words with its factors of two removed: one ring of 3, 5 or 7 inverters without
//    jitter, alone, gives 3, 5 or 7 words in turn.
// What they cannot find: a longer cycle (several rings without jitter together), one dead
// ring among others that jitter, and too little entropy behind the CRC. They say nothing
// about how much entropy a word has: many sources with almost none pass them.
//
// The cutoffs assume at least 4 bits of min-entropy per 16-bit word, which has not been
// measured (only the designer has characterised the source). A source that meets it fails
// one of them with a probability of about 2^-40 per word at most: under 1 in 10^8 for the
// start-up's 3,200 words and under 1 in 10^9 for a handshake. A source that has much less
// fails closed. A failure is not retried.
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
// A cycle of up to LAG_MAX words passes all of the above when its words look like noise.
// For each distance 1..LAG_MAX, the words of a window of 256 that equal the word so far
// before them are counted. A cycle reaches the cutoff within LAG_CUTOFF words and a
// period. At the assumed entropy P(Binomial(256, 1/16) >= 64) is 8.5e-22, for all
// distances together under 6e-20 per window.
#define LAG_MAX    64
#define LAG_WINDOW 256
#define LAG_CUTOFF 64

static struct {
    uint16_t block[BLOCK_WORDS], steps[BLOCK_WORDS];
    uint16_t ring[LAG_MAX], lag_hits[LAG_MAX];
    uint16_t last, apt_word, apt_hits, apt_seen, lag_seen;
    uint8_t run, filled, failed, ring_at, ring_filled;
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
    for (int lag = 1; lag <= health.ring_filled; lag++) {
        if (health.ring[(health.ring_at + LAG_MAX - lag) % LAG_MAX] == word &&
                ++health.lag_hits[lag - 1] >= LAG_CUTOFF) {
            health.failed = 1;
        }
    }
    health.ring[health.ring_at] = word;
    health.ring_at = (uint8_t)((health.ring_at + 1) % LAG_MAX);
    health.ring_filled = (uint8_t)(health.ring_filled + (health.ring_filled < LAG_MAX));
    if (++health.lag_seen == LAG_WINDOW) {
        health.lag_seen = 0;
        memset(health.lag_hits, 0, sizeof(health.lag_hits));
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

void trng_mbedtls_new_generator(void)
{
    start_words = 0;
}

void trng_mbedtls_generator_dropped(void)
{
    holds_second = 0;
    start_words = 0;
    seed_words = 0;
    seed_second = 0;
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

void trng_mbedtls_seed_status(trng_seed_status_t *status)
{
    status->health_refusals = health_refusals;
    status->words = seed_words;
    status->second_bytes = (seed_second > 255) ? 255 : (uint8_t)seed_second;
    status->holds_second = holds_second;
}

int trng_mbedtls_health(void)
{
    uint8_t word[2];

    health_checks++;
    // the same answer to a dead TRNG as the callback's: see its decision point
    if (trng_read(word, sizeof(word)) != TRNG_OK || !healthy(word, sizeof(word))) {
        failures++;
        health_refusals += (health.failed != 0);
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

// Hashes the second source's bytes in behind the TRNG's words. Nothing here can fail
// the callback. Its own function, so that its buffer is only on the stack while it is
// used.
static void add_second_source(trng_hash_t *hash, size_t output_size)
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
    // One fetch per callback, so that the callback waits for the source once at most
    size_t n = (output_size < sizeof(bytes)) ? output_size : sizeof(bytes);
    memset(bytes, 0, sizeof(bytes));
    int got = source->fetch(bytes, n);
    if (got == (int)n) {
        // One byte over and over is a source that wrote nothing, or a stuck one:
        // it does not count as held
        if (n >= 16 && one_value(bytes, n)) {
            stats.empty++;
        } else {
            trng_hash_update(hash, bytes, n);
            holds_second = 1;
            seed_second = (uint16_t)(seed_second + n);
            stats.mixed++;
        }
    } else if (got < 0) {
        stats.failed++;
    } else {
        stats.short_read++;
    }
    wipe(bytes, sizeof(bytes));
}

// Reads 'count' raw words, tests them and hashes them. 0 when the TRNG fails.
static int hash_words(trng_hash_t *hash, size_t count)
{
    uint8_t words[CHUNK];
    int good = 1;

    while (good && count) {
        size_t n = (count < CHUNK / 2) ? count : CHUNK / 2;
        good = trng_read(words, 2 * n) == TRNG_OK && healthy(words, 2 * n);
        if (good) {
            trng_hash_update(hash, words, 2 * n);
            count -= n;
        }
    }
    wipe(words, sizeof(words));
    return good;
}

// What is hashed in behind the words of a block: the one that gives the 'n' bytes of the output from 'at' on
typedef void (*behind_t)(trng_hash_t *hash, size_t at, size_t n, void *context);

// What is hashed in front of the words of a block; NULL: nothing
typedef void (*front_t)(trng_hash_t *hash);

// Every block of 64 bytes of 'output' is the SHA-512 of what 'front' adds, of 'per_block' words and of what 'behind'
// adds. The last block is
// made first, so the callback's second source, which goes into the first one, is asked only when the TRNG has
// delivered for the others. 0 when the TRNG or the hash fails; 'output' then holds blocks that must not be used.
static int conditioned_blocks(uint8_t *output, size_t output_size, size_t per_block, front_t front, behind_t behind,
                              void *context)
{
    trng_hash_t hash;
    uint8_t digest[TRNG_BLOCK_OUTPUT];
    int good = 1;
    size_t blocks = (output_size + TRNG_BLOCK_OUTPUT - 1) / TRNG_BLOCK_OUTPUT;

    for (size_t block = blocks; good && block-- > 0;) {
        size_t at = block * TRNG_BLOCK_OUTPUT;
        size_t n = (output_size - at < TRNG_BLOCK_OUTPUT) ? output_size - at : TRNG_BLOCK_OUTPUT;
        trng_hash_start(&hash);
        if (front) {
            front(&hash);
        }
        good = hash_words(&hash, per_block);
        if (good) {
            behind(&hash, at, n, context);
        }
        good &= trng_hash_finish(&hash, digest) == 0; // also clears the hash
        if (good) {
            memcpy(output + at, digest, n);
        }
    }
    wipe(digest, sizeof(digest));
    return good;
}

// All of a seed's blocks go into one generator, so the second source's bytes are in the first one only
static void behind_seed(trng_hash_t *hash, size_t at, size_t n, void *context)
{
    (void)n;
    if (at == 0) {
        add_second_source(hash, *(const size_t *)context);
    }
}

typedef struct {
    int (*fetch)(uint8_t *buf, uint16_t len);
    uint8_t *bytes;
    uint16_t size;
    uint8_t asked, got;
} fetched_t;

// The blocks of an output are handed out one by one, so each gets its own part of the fetched bytes: every byte of the
// output depends on both sources. One request for all of them, when the TRNG has delivered for the first block made.
static void behind_fetched(trng_hash_t *hash, size_t at, size_t n, void *context)
{
    fetched_t *f = (fetched_t *)context;

    if (!f->asked) {
        f->asked = 1;
        f->got = f->fetch(f->bytes, f->size) == 0;
    }
    if (f->got) {
        trng_hash_update(hash, f->bytes + at, n);
    }
}

// The pool: what a block of GET_RANDOM has of the TRNG beyond its own words. It is made of as many words as the first
// seed of a generator, whose sizing holds for it too (trng_mbedtls.h). Kept until the firmware restarts.
// 0 when the TRNG or the hash fails: there is none then, and the next request tries again, unless a health test
// failed: that stays latched until the firmware restarts.
static int make_pool(void)
{
    static const char label[] = "1541U GETRANDOM POOL"; // with its zero
    trng_hash_t hash;

    trng_hash_start(&hash);
    trng_hash_update(&hash, (const uint8_t *)label, sizeof(label));
    int good = hash_words(&hash, TRNG_START_WORDS);
    good &= trng_hash_finish(&hash, pool) == 0;
    if (good) {
        pool_made = 1;
    } else {
        wipe(pool, sizeof(pool));
    }
    return good;
}

// In front of the words of every block that leaves the firmware. The label keeps such a block apart from a seed's (unless
// the TRNG's words spelled it), and the number apart from the other blocks of any 2^32 in a row, whatever the words do.
static void label_block(trng_hash_t *hash)
{
    static const uint8_t label[16] = "1541U GETRANDOM"; // with its zero
    const uint32_t n = blocks_started++;
    const uint8_t number[4] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24) };

    trng_hash_update(hash, label, sizeof(label));
    trng_hash_update(hash, number, sizeof(number));
    trng_hash_update(hash, pool, sizeof(pool));
}

int trng_mbedtls_conditioned(uint8_t *output, uint16_t size, int (*fetch)(uint8_t *buf, uint16_t len),
                             uint8_t *fetched)
{
    fetched_t f = { fetch, fetched, size, 0, 0 };
    int good = (pool_made || make_pool()) &&
               conditioned_blocks(output, size, TRNG_BLOCK_WORDS, label_block, behind_fetched, &f);

    wipe(fetched, size);
    if (!good) {
        memset(output, 0, size);
        output_refusals += (health.failed != 0);
        return TRNG_ENTROPY_INSUFFICIENT;
    }
    return 0;
}

uint32_t trng_mbedtls_conditioned_refusals(void)
{
    return output_refusals;
}

int mbedtls_platform_get_entropy(uint32_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size)
{
    *estimate_bits = 0;
    if (flags != 0) {
        return TRNG_ENTROPY_NOT_SUPPORTED;
    }
    memset(output, 0, output_size);

    // The first seed of a generator gets the large batch
    int starting = start_words < TRNG_START_WORDS;
    size_t words = starting ? TRNG_START_CALL_WORDS : TRNG_RESEED_WORDS;
    size_t blocks = (output_size + TRNG_BLOCK_OUTPUT - 1) / TRNG_BLOCK_OUTPUT;
    size_t per_block = 0;
    while (per_block * blocks < words) { // no divide instruction on the rvlite CPU
        per_block++;
    }
    if (!starting || start_words == 0) {
        seed_words = 0;
        seed_second = 0;
    }
    if (!conditioned_blocks(output, output_size, per_block, NULL, behind_seed, &output_size)) {
        // ---- DECISION POINT: dead or missing TRNG, healthy second source ----
        // The callback FAILS. The second source cannot stand in for the TRNG: its
        // entropy is not counted.
        // The same choice is made for UCI GET_RANDOM, in draw_random()
        // (network_target.cc), and for the entropy_source() of the software
        // TLS port: change all three together.
        memset(output, 0, output_size);
        // A first seed that fails leaves no generator, whatever it was
        // given before. After a failed reseed this costs one more reseed.
        holds_second = 0;
        start_words = 0;
        seed_words = 0;
        seed_second = 0;
        failures++;
        health_refusals += (health.failed != 0);
        return TRNG_ENTROPY_INSUFFICIENT;
    }
    seed_words = (uint16_t)(seed_words + per_block * blocks);
    if (starting) {
        start_words = (uint16_t)(start_words + words);
    }
    // From the TRNG alone
    *estimate_bits = 8 * output_size;
    return 0;
}
