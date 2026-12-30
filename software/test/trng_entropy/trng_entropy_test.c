/*
 * Host test of the entropy callback for Mbed TLS (software/system/trng_mbedtls.c),
 * with the TRNG driver that ships and a stubbed seed CSR.
 */
#include <stdio.h>
#include <string.h>
#include "trng.h"
#include "trng_mbedtls.h"

static int checks, failures;
#define CHECK(x) do { checks++; if (!(x)) { failures++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

// ---- the seed CSR -------------------------------------------------------------
typedef enum { RNG_GOOD, RNG_SILENT, RNG_DEAD, RNG_PATTERN } rng_mode_t;
static uint16_t (*pattern)(long i); // RNG_PATTERN: the i-th word
static long pattern_at;
static rng_mode_t rng_mode;
static int words_left = -1;           // then 'rng_mode' becomes RNG_DEAD; -1: never
static uint32_t prng = 1;
static uint16_t given[8192];          // the words handed out since reset_rng()
static int given_count;

static void reset_rng(rng_mode_t mode)
{
    rng_mode = mode;
    words_left = -1;
    prng = 0x2545F491;
    given_count = 0;
}

uint32_t trng_read_seed(void)
{
    if (words_left == 0) {
        rng_mode = RNG_DEAD;
    }
    if (rng_mode == RNG_DEAD) {
        return (uint32_t)TRNG_DEAD << 30;
    }
    if (rng_mode == RNG_SILENT) {
        return (uint32_t)TRNG_WAIT << 30;
    }
    if (words_left > 0) {
        words_left--;
    }
    prng ^= prng << 13;
    prng ^= prng >> 17;
    prng ^= prng << 5;
    uint16_t word = (rng_mode == RNG_PATTERN) ? pattern(pattern_at++) : (uint16_t)prng;
    if (given_count < (int)(sizeof(given) / sizeof(given[0]))) {
        given[given_count++] = word;
    }
    return ((uint32_t)TRNG_ES16 << 30) | word;
}

// What the callback makes of the words handed out, for an output of 'len' bytes
static void fold(uint8_t *out, size_t len)
{
    size_t words = (len + 1) / 2;
    memset(out, 0, len);
    for (size_t i = 0; i < len; i++) {
        for (int pass = 0; pass < TRNG_WORDS_PER_OUTPUT_WORD; pass++) {
            out[i] ^= (uint8_t)(given[pass * words + i / 2] >> (8 * (i & 1)));
        }
    }
}

static int all_zero(const uint8_t *p, size_t len)
{
    while (len--) {
        if (*p++) {
            return 0;
        }
    }
    return 1;
}

// ---- the wipes ------------------------------------------------------------------
// The callback's buffers are on its stack, so they are looked at when it says that
// it has cleared them.
static int word_wipes, source_wipes, dirty_wipes;
static const void *fetch_buffer, *wiped_source_buffer;

void trng_mbedtls_test_wiped(const void *buffer, size_t length)
{
    if (!all_zero(buffer, length)) {
        dirty_wipes++;
    }
    if (length == TRNG_SECOND_SOURCE_MAX_BYTES) {
        source_wipes++;
        wiped_source_buffer = buffer;
    } else {
        word_wipes++;
    }
}

static void reset_wipes(void)
{
    word_wipes = source_wipes = dirty_wipes = 0;
    fetch_buffer = wiped_source_buffer = NULL;
}

// ---- the second source ----------------------------------------------------------
typedef enum { SRC_GOOD, SRC_CONSTANT, SRC_ECHO, SRC_SILENT_SUCCESS, SRC_BUSY, SRC_TIMEOUT, SRC_ERROR,
        SRC_SHORT, SRC_LONG } src_mode_t;
static src_mode_t src_mode;
static int src_ready = 1, src_may_wait = 1;
static int ready_calls, fetch_calls;
static size_t fetch_bytes;

static int fake_ready(void)
{
    ready_calls++;
    return src_ready;
}

static int fake_may_wait(void)
{
    return src_may_wait;
}

static int fake_fetch(uint8_t *buf, size_t len)
{
    fetch_calls++;
    fetch_bytes += len;
    fetch_buffer = buf;
    switch (src_mode) {
    case SRC_GOOD:
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(i * 37 + 11);
        }
        return (int)len;
    case SRC_CONSTANT:
        memset(buf, 0x5A, len);
        return (int)len;
    case SRC_ECHO:
        fold(buf, len);
        return (int)len;
    case SRC_SILENT_SUCCESS:
        return (int)len;
    case SRC_SHORT:
        memset(buf, 0xFF, len - 1);
        return (int)len - 1;
    case SRC_LONG:
        memset(buf, 0xFF, len);
        return (int)len + 1;
    default: // busy, timeout, error: a source may leave bytes behind
        memset(buf, 0xFF, len);
        return -1 - (int)(src_mode - SRC_BUSY);
    }
}

static const trng_second_source_t fake = { fake_ready, fake_may_wait, fake_fetch };

static void reset_source(src_mode_t mode)
{
    src_mode = mode;
    src_ready = src_may_wait = 1;
    ready_calls = fetch_calls = 0;
    fetch_bytes = 0;
}

// One callback with a good TRNG. It succeeds with the TRNG's estimate whatever the
// second source does; 'xored' is the difference to what the TRNG alone gives, and
// the counters that moved are in 'delta'.
static void run(size_t len, uint8_t *out, uint8_t *xored, trng_second_stats_t *delta)
{
    uint8_t trng[512];
    size_t bits = 999;
    trng_second_stats_t before = *trng_mbedtls_second_stats();

    reset_rng(RNG_GOOD);
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, len) == 0);
    CHECK(bits == 8 * len);
    fold(trng, len);
    for (size_t i = 0; i < len; i++) {
        xored[i] = out[i] ^ trng[i];
    }
    const trng_second_stats_t *after = trng_mbedtls_second_stats();
    delta->mixed = after->mixed - before.mixed;
    delta->absent = after->absent - before.absent;
    delta->no_wait = after->no_wait - before.no_wait;
    delta->failed = after->failed - before.failed;
    delta->short_read = after->short_read - before.short_read;
    delta->empty = after->empty - before.empty;
}

#define CHECK_COUNTS(m, a, n, f, s) CHECK(d.mixed == (m) && d.absent == (a) && d.no_wait == (n) && \
        d.failed == (f) && d.short_read == (s))

static void expect_failure(void);

static void test_second_source(void)
{
    uint8_t out[512], x[512], first[128], pattern[128];
    trng_second_stats_t d;

    // none registered
    reset_source(SRC_GOOD);
    run(128, out, x, &d);
    CHECK(all_zero(x, 128));
    CHECK_COUNTS(0, 1, 0, 0, 0);
    CHECK(fetch_calls == 0);

    // an incomplete one is refused, and a missing may_wait does not mean "may wait"
    trng_second_source_t bad = fake;
    bad.may_wait = NULL;
    CHECK(trng_mbedtls_set_second_source(&bad) == -1);
    bad = fake;
    bad.ready = NULL;
    CHECK(trng_mbedtls_set_second_source(&bad) == -1);
    bad = fake;
    bad.fetch = NULL;
    CHECK(trng_mbedtls_set_second_source(&bad) == -1);
    run(128, out, x, &d);
    CHECK_COUNTS(0, 1, 0, 0, 0);

    CHECK(trng_mbedtls_set_second_source(&fake) == 0);

    // present and good: the same number of bytes, XORed
    reset_source(SRC_GOOD);
    run(128, out, x, &d);
    for (int i = 0; i < 128; i++) {
        pattern[i] = (uint8_t)(i * 37 + 11);
    }
    CHECK(memcmp(x, pattern, 128) == 0);
    CHECK(fetch_calls == 1 && fetch_bytes == 128);
    CHECK_COUNTS(1, 0, 0, 0, 0);

    // one fetch per callback, so that its wait has one bound whatever the size: the
    // bytes past what one fetch gives are the TRNG's alone
    reset_source(SRC_GOOD);
    run(300, out, x, &d);
    CHECK(fetch_calls == 1 && fetch_bytes == 128);
    CHECK(memcmp(x, pattern, 128) == 0 && all_zero(x + 128, 172));
    CHECK_COUNTS(1, 0, 0, 0, 0);

    // constant bytes: the output still varies with the TRNG
    reset_source(SRC_CONSTANT);
    run(128, first, x, &d);
    size_t bits;
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, 128) == 0); // the TRNG goes on
    CHECK(memcmp(first, out, 128) != 0);
    // ... and they are not mixed in: an answer of one repeated byte is no answer
    reset_source(SRC_CONSTANT);
    run(128, out, x, &d);
    CHECK(all_zero(x, 128) && d.empty == 1 && d.mixed == 0); // the TRNG's words and nothing else

    // The TRNG's own bytes cancel: the output is zero. That is what XOR does with
    // correlated sources. The module cannot produce this: it is sent a length
    // and never sees TRNG output.
    reset_source(SRC_ECHO);
    run(128, out, x, &d);
    CHECK(all_zero(out, 128));

    // success without writing anything leaves the TRNG's bytes
    reset_source(SRC_SILENT_SUCCESS);
    run(128, out, x, &d);
    CHECK(all_zero(x, 128));
    CHECK_COUNTS(0, 0, 0, 0, 0); // and is not counted as mixed
    CHECK(d.empty == 1);

    // not ready
    reset_source(SRC_GOOD);
    src_ready = 0;
    run(128, out, x, &d);
    CHECK(all_zero(x, 128) && fetch_calls == 0);
    CHECK_COUNTS(0, 1, 0, 0, 0);

    // the no wait rule: the source is not asked at all, not even whether it is ready
    reset_source(SRC_GOOD);
    src_may_wait = 0;
    run(128, out, x, &d);
    CHECK(all_zero(x, 128) && fetch_calls == 0 && ready_calls == 0);
    CHECK_COUNTS(0, 0, 1, 0, 0);

    static const src_mode_t errors[] = { SRC_BUSY, SRC_TIMEOUT, SRC_ERROR };
    for (int i = 0; i < 3; i++) {
        reset_source(errors[i]);
        run(128, out, x, &d);
        CHECK(all_zero(x, 128) && fetch_calls == 1);
        CHECK_COUNTS(0, 0, 0, 1, 0);
    }

    static const src_mode_t wrong[] = { SRC_SHORT, SRC_LONG };
    for (int i = 0; i < 2; i++) {
        reset_source(wrong[i]);
        run(128, out, x, &d);
        CHECK(all_zero(x, 128) && fetch_calls == 1);
        CHECK_COUNTS(0, 0, 0, 0, 1);
    }

    // a failing source is asked once
    reset_source(SRC_ERROR);
    run(512, out, x, &d);
    CHECK(fetch_calls == 1);
    CHECK_COUNTS(0, 0, 0, 1, 0);

    // a dead or missing TRNG fails although the source is healthy, and it is not asked
    reset_source(SRC_GOOD);
    reset_rng(RNG_DEAD);
    expect_failure();
    reset_rng(RNG_SILENT);
    expect_failure();
    reset_rng(RNG_GOOD);
    words_left = 100;
    expect_failure();
    CHECK(fetch_calls == 0);

    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
    reset_source(SRC_GOOD);
    run(128, out, x, &d);
    CHECK(all_zero(x, 128) && fetch_calls == 0);
}

// ---- making up a seed without the second source ---------------------------------
static int reseed_calls;

// What psa_random_reseed() does to the callback: one call
static void fake_reseed(void)
{
    uint8_t out[128];
    size_t bits;
    reseed_calls++;
    reset_rng(RNG_GOOD);
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == 0);
}

// One callback, as at a seed
static void gather(void)
{
    uint8_t out[128], x[128];
    trng_second_stats_t d;
    run(128, out, x, &d);
}

static void dead_trng(void)
{
    reset_rng(RNG_DEAD);
    expect_failure();
}

static void test_make_up(void)
{
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
    dead_trng(); // no generator holds anything
    reseed_calls = 0;
    reset_source(SRC_GOOD);
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0); // no source

    CHECK(trng_mbedtls_set_second_source(&fake) == 0);
    // the first seed: the module is not there yet
    src_ready = 0;
    gather();
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 0);
    // it is there, but this task must not wait: nothing is asked of the source
    src_ready = 1;
    src_may_wait = 0;
    ready_calls = 0;
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 0);
    CHECK(ready_calls == 0);
    // a reseed that the module does not answer is tried again the next time
    src_may_wait = 1;
    src_mode = SRC_TIMEOUT;
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 1 && reseed_calls == 1);
    src_mode = SRC_GOOD;
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 1 && reseed_calls == 2);
    // once mixed, never again, also when a later seed misses
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 2);
    src_mode = SRC_TIMEOUT;
    gather();
    src_mode = SRC_GOOD;
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 2);

    // A first seed that mixed and then failed for the TRNG leaves no generator: the
    // next one that misses is made up
    dead_trng();
    src_mode = SRC_TIMEOUT;
    gather();
    src_mode = SRC_GOOD;
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 1 && reseed_calls == 3);

    // the generator that holds bytes of the source is given up: owed again
    gather();
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 3);
    trng_mbedtls_generator_dropped();
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 1 && reseed_calls == 4);

    // held off (during the start-up): the source is not asked, not even whether it
    // is there, and the make-up stays owed
    trng_mbedtls_generator_dropped();
    trng_mbedtls_hold_second_source(1);
    ready_calls = 0;
    gather();
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 0 && reseed_calls == 4);
    CHECK(ready_calls == 0);
    trng_mbedtls_hold_second_source(0);
    CHECK(trng_mbedtls_make_up_second_source(fake_reseed) == 1 && reseed_calls == 5);
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
}

// ---- tests ----------------------------------------------------------------------
static void test_wipes(void)
{
    uint8_t out[128], x[128];
    trng_second_stats_t d;
    static const src_mode_t modes[] = { SRC_GOOD, SRC_ERROR, SRC_SHORT };

    CHECK(trng_mbedtls_set_second_source(&fake) == 0);
    for (int i = 0; i < 3; i++) {
        reset_source(modes[i]);
        reset_wipes();
        run(128, out, x, &d);
        CHECK(word_wipes == 1 && source_wipes == 1 && dirty_wipes == 0);
        CHECK(fetch_buffer && (wiped_source_buffer == fetch_buffer));
    }
    // a TRNG that dies with words already in the buffer
    size_t bits;
    reset_rng(RNG_GOOD);
    words_left = 100;
    reset_wipes();
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(word_wipes == 1 && source_wipes == 0 && dirty_wipes == 0);
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
}

static void test_trng_alone(void)
{
    static const size_t sizes[] = { 1, 31, 32, 33, 64, 128, 130, 512 };
    uint8_t out[514], want[512];
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t len = sizes[s], bits = 999;
        reset_rng(RNG_GOOD);
        memset(out, 0xA5, sizeof(out));
        CHECK(mbedtls_platform_get_entropy(0, &bits, out + 1, len) == 0);
        CHECK(bits == 8 * len);
        // Every pass reads whole chunks of 32 bytes and one rest
        CHECK(given_count == TRNG_WORDS_PER_OUTPUT_WORD * (int)((len + 1) / 2));
        fold(want, len);
        CHECK(memcmp(out + 1, want, len) == 0);
        CHECK(out[0] == 0xA5 && out[1 + len] == 0xA5);
    }
}

static void expect_failure(void)
{
    uint8_t out[128];
    size_t bits = 999;
    memset(out, 0xA5, sizeof(out));
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(bits == 0);
    CHECK(all_zero(out, sizeof(out)));
}

static void test_trng_fails(void)
{
    reset_rng(RNG_SILENT); // times out: no TRNG in the FPGA
    expect_failure();
    reset_rng(RNG_DEAD);
    expect_failure();
    reset_rng(RNG_GOOD);   // dies in the last pass
    words_left = 64 * TRNG_WORDS_PER_OUTPUT_WORD - 1;
    expect_failure();
}

static void test_flags(void)
{
    uint8_t out[16];
    size_t bits = 999;
    reset_rng(RNG_GOOD);
    memset(out, 0xA5, sizeof(out));
    CHECK(mbedtls_platform_get_entropy(1, &bits, out, sizeof(out)) == TRNG_ENTROPY_NOT_SUPPORTED);
    CHECK(bits == 0);
    CHECK(out[0] == 0xA5 && out[15] == 0xA5);
    CHECK(given_count == 0);
}

// ---- health tests on the words (NIST SP 800-90B 4.4, and two on blocks) ----------
static uint16_t at_zero(long i) { (void)i; return 0; }
static uint16_t at_one(long i) { (void)i; return 0xFFFF; }
static uint16_t one_word(long i) { (void)i; return 0xA5C3; }
static uint16_t two_words(long i) { return (i & 1) ? 0x1234 : 0xBEEF; }
static uint16_t counter(long i) { return (uint16_t)(100 + i); }
static uint16_t counter_3(long i) { return (uint16_t)(100 + i / 3); }
static uint16_t counter_16(long i) { return (uint16_t)(100 + i / 16); }
static uint16_t mixed_word(uint32_t x)
{
    x *= 0x9E3779B1u;
    x ^= x >> 15;
    x *= 0x85EBCA77u;
    return (uint16_t)(x >> 8);
}
// healthy words that a 128-byte callback folds to nothing: its four passes of 64 words are the same 64
static uint16_t folds_to_zero(long i) { return mixed_word((uint32_t)(i % 64)); }
// ... to all ones: the last pass is the others' complement
static uint16_t folds_to_ones(long i)
{
    uint16_t w = mixed_word((uint32_t)(i % 64));
    return (i % 256) >= 192 ? (uint16_t)~w : w;
}
// a source at the assumed limit: 4 bits of min-entropy, 16 values
static uint16_t four_bits(long i) { return (uint16_t)(0x1111 * (mixed_word((uint32_t)i) >> 12)); }

// Rows that one test alone can fail: the others pass these words
// 11 equal words in the middle of good ones: the repetition count
static uint16_t a_run(long i) { return mixed_word((uint32_t)((i >= 100 && i < 111) ? 100 : i)); }
// ... 10 are one short of it
static uint16_t a_short_run(long i) { return mixed_word((uint32_t)((i >= 100 && i < 110) ? 100 : i)); }
// every fourth word the same, from a window's first word on: the proportion
static uint16_t one_in_four(long i) { return (i % 4) ? mixed_word((uint32_t)i) : 0x5A5A; }
// four values in no order: too few words in a block (the proportion needs more than one seed's 256 words for it)
static uint16_t four_values(long i) { return (uint16_t)(0x1111 * (mixed_word((uint32_t)i) & 3)); }

// Seeds 'calls' times from the words of p; 1 when every one succeeded
static int seeds(uint16_t (*p)(long), int calls)
{
    uint8_t out[128];
    size_t bits = 0;
    int good = 0;
    trng_mbedtls_health_reset();
    reset_rng(RNG_PATTERN);
    pattern = p;
    pattern_at = 0;
    for (int i = 0; i < calls; i++) {
        good += mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == 0;
    }
    return good == calls;
}

static void health_row(const char *name, uint16_t (*p)(long))
{
    uint8_t out[128];
    size_t bits = 999;
    trng_mbedtls_health_reset();
    reset_rng(RNG_PATTERN);
    pattern = p;
    pattern_at = 0;
    uint32_t before = trng_mbedtls_failures();
    int rc = mbedtls_platform_get_entropy(0, &bits, out, sizeof(out));
    checks++;
    if (rc != TRNG_ENTROPY_INSUFFICIENT || bits != 0 || !all_zero(out, sizeof(out)) || trng_mbedtls_failures() == before) {
        failures++;
        printf("FAIL health row, seed: %s (%d, %zu bits)\n", name, rc, bits);
    }
    // the draw check, one word at a time, from a fresh start
    trng_mbedtls_health_reset();
    pattern_at = 0;
    int draws = 0;
    while (draws < 600 && trng_mbedtls_health() == 0) {
        draws++;
    }
    checks++;
    if (p != folds_to_zero && p != folds_to_ones && draws >= 64) {
        failures++;
        printf("FAIL health row, draw check: %s passed %d draws\n", name, draws);
    }
}

static void test_health(void)
{
    uint8_t out[128];
    size_t bits = 0;
    health_row("stuck at zero", at_zero);
    health_row("stuck at one", at_one);
    health_row("one repeated word", one_word);
    health_row("two words in turn", two_words);
    health_row("a counter", counter);
    health_row("a counter that steps every 3 words", counter_3);
    health_row("a counter that steps every 16 words", counter_16);
    health_row("output of all zeros", folds_to_zero);
    health_row("output of all ones", folds_to_ones);

    CHECK(!seeds(a_run, 1));
    CHECK(seeds(a_short_run, 1));
    CHECK(!seeds(one_in_four, 2));
    CHECK(!seeds(four_values, 1));

    // a failure stays until reset, whatever the source does next
    trng_mbedtls_health_reset();
    reset_rng(RNG_PATTERN);
    pattern = one_word;
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(trng_mbedtls_health_failed());
    reset_rng(RNG_GOOD);
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(trng_mbedtls_health() == TRNG_ENTROPY_INSUFFICIENT);

    // good sources pass: 4 million words through the callback, 100,000 draws, and one at the assumed limit
    trng_mbedtls_health_reset();
    reset_rng(RNG_GOOD);
    int bad = 0;
    for (int i = 0; i < 16000; i++) {
        bad += mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) != 0;
    }
    for (int i = 0; i < 100000; i++) {
        bad += trng_mbedtls_health() != 0;
    }
    CHECK(bad == 0 && !trng_mbedtls_health_failed());
    trng_mbedtls_health_reset();
    reset_rng(RNG_PATTERN);
    pattern = four_bits;
    pattern_at = 0;
    for (int i = 0; i < 4000; i++) {
        bad += mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) != 0;
    }
    CHECK(bad == 0);
    trng_mbedtls_health_reset();
    reset_rng(RNG_GOOD);
}

int main(void)
{
    test_trng_alone();
    test_trng_fails();
    test_flags();
    test_health();
    test_wipes();
    test_second_source(); // from here on a source is registered
    test_make_up();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
