/*
 * Host test of the entropy callback for Mbed TLS (software/system/trng_mbedtls.c),
 * with the TRNG driver that ships and a stubbed seed CSR.
 */
#define _POSIX_C_SOURCE 200809L // fork()
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "trng.h"
#include "trng_hash.h"
#include "trng_mbedtls.h"

void trng_mbedtls_test_set_block_number(uint32_t n); // trng_mbedtls_access.c

static int checks, failures;
#define CHECK(x) do { checks++; if (!(x)) { failures++; printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

// ---- the seed CSR -------------------------------------------------------------
typedef enum { RNG_GOOD, RNG_SILENT, RNG_DEAD, RNG_PATTERN } rng_mode_t;
static uint16_t (*pattern)(long i); // RNG_PATTERN: the i-th word
static long pattern_at;
static rng_mode_t rng_mode;
static int words_left = -1;           // then 'rng_mode' becomes RNG_DEAD; -1: never
static int fails_once_at = -1;        // one read says DEAD when this many words are out, the next are good again
static uint32_t prng = 1;
static uint16_t given[8192];          // the words handed out since reset_rng()
static int given_count;

static void reset_rng(rng_mode_t mode)
{
    rng_mode = mode;
    words_left = -1;
    fails_once_at = -1;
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
    if (fails_once_at == given_count) {
        fails_once_at = -1;
        return (uint32_t)TRNG_DEAD << 30;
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

// What the callback makes of the words handed out, for an output of 'len' bytes: every
// block of 64 bytes is the SHA-512 of its own batch, the last block's batch first, and
// the second source's bytes behind the batch of the first block
static void conditioned(uint8_t *out, size_t len, const uint8_t *module, size_t module_len)
{
    size_t blocks = (len + 63) / 64, per = (size_t)given_count / blocks, at = 0;
    for (size_t b = blocks; b-- > 0; at += per) {
        uint8_t digest[64];
        trng_hash_t h;
        trng_hash_start(&h);
        for (size_t i = 0; i < per; i++) {
            uint8_t bytes[2] = { (uint8_t)given[at + i], (uint8_t)(given[at + i] >> 8) };
            trng_hash_update(&h, bytes, 2);
        }
        if (b == 0 && module_len) {
            trng_hash_update(&h, module, module_len);
        }
        trng_hash_finish(&h, digest);
        size_t n = (len - 64 * b < 64) ? len - 64 * b : 64;
        memcpy(out + 64 * b, digest, n);
    }
}

// The words one callback takes for an output of 'len' bytes and a batch of 'words'
static int batch(size_t len, int words)
{
    int blocks = (int)((len + 63) / 64);
    return (words + blocks - 1) / blocks * blocks;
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

static uint16_t mixed_word(uint32_t x);
static uint16_t mixed_at(long i) { return mixed_word((uint32_t)i); }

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

// The hash of this build (trng_hash_builtin.c) says when it starts and what it clears: its state, and the schedule
// (128 bytes) and working variables (64) of each block
static int hashes_started, states_cleared, schedules_cleared, variables_cleared, dirty_hash_clears;

void trng_hash_test_started(void)
{
    hashes_started++;
}

void trng_hash_test_cleared(const void *buffer, size_t length)
{
    if (!all_zero(buffer, length)) {
        dirty_hash_clears++;
    }
    states_cleared += (length == sizeof(trng_hash_t));
    schedules_cleared += (length == 128);
    variables_cleared += (length == 64);
}

static void reset_hash_counts(void)
{
    hashes_started = states_cleared = schedules_cleared = variables_cleared = dirty_hash_clears = 0;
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
        memcpy(buf, given, len);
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

// The output with the good source's bytes hashed in
static int took_the_source(const uint8_t *out, size_t len)
{
    uint8_t want[512], module[128];
    for (int i = 0; i < 128; i++) {
        module[i] = (uint8_t)(i * 37 + 11);
    }
    conditioned(want, len, module, len < 128 ? len : 128);
    return memcmp(out, want, len) == 0;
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
    conditioned(trng, len, NULL, 0);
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
    uint8_t out[512], x[512], first[128];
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

    // present and good: its bytes go through the same hash as the TRNG's words
    reset_source(SRC_GOOD);
    run(128, out, x, &d);
    CHECK(took_the_source(out, 128) && !all_zero(x, 64));
    CHECK(fetch_calls == 1 && fetch_bytes == 128);
    CHECK_COUNTS(1, 0, 0, 0, 0);

    // one fetch per callback, so that its wait has one bound whatever the size: it is
    // hashed into the first block, the others are the TRNG's alone
    reset_source(SRC_GOOD);
    run(300, out, x, &d);
    CHECK(fetch_calls == 1 && fetch_bytes == 128);
    CHECK(took_the_source(out, 300) && !all_zero(x, 64) && all_zero(x + 64, 236));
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

    // bytes that are the TRNG's own do not cancel anything: they are hashed behind them
    reset_source(SRC_ECHO);
    run(128, out, x, &d);
    CHECK(!all_zero(out, 64) && !all_zero(x, 64) && d.mixed == 1);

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
        // the words of both blocks and the digest
        CHECK(word_wipes == 3 && source_wipes == 1 && dirty_wipes == 0);
        CHECK(fetch_buffer && (wiped_source_buffer == fetch_buffer));
    }
    // a TRNG that dies with words already in the buffer
    size_t bits;
    reset_rng(RNG_GOOD);
    words_left = 100;
    reset_wipes();
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(word_wipes == 2 && source_wipes == 0 && dirty_wipes == 0);
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
}

// trng_mbedtls_conditioned(), which GET_RANDOM uses
static const uint8_t *conditioned_fetched;
static int conditioned_answer;

static uint8_t fetched_byte(size_t i)
{
    return (uint8_t)(i * 7 + (i >> 6) + 3);
}

static int fetch_for_output(uint8_t *buf, uint16_t len)
{
    fetch_calls++;
    conditioned_fetched = buf;
    if (conditioned_answer == 0) {
        for (size_t i = 0; i < len; i++) {
            buf[i] = fetched_byte(i);
        }
    }
    return conditioned_answer;
}

// What GET_RANDOM has to make of the words handed out since reset_rng(). Every block of 64 bytes is the SHA-512 of the
// label, a number that goes up by one for every block ever started, the pool, TRNG_BLOCK_WORDS words and, when there
// are any ('mixed'), the fetched bytes of that block's place. The pool is made by the first request, from the words
// in front of its blocks' words.
static uint32_t next_block; // the number of the next block
static uint8_t pool[64];    // of the model
static int have_pool;

static void hash_given(trng_hash_t *h, int from, int count)
{
    for (int i = from; i < from + count; i++) {
        uint8_t bytes[2] = { (uint8_t)given[i], (uint8_t)(given[i] >> 8) };
        trng_hash_update(h, bytes, 2);
    }
}

static void sliced(uint8_t *out, size_t len, int mixed)
{
    size_t blocks = (len + 63) / 64;
    int at = 0;

    if (!have_pool) {
        static const char name[] = "1541U GETRANDOM POOL"; // with its zero
        trng_hash_t h;
        trng_hash_start(&h);
        trng_hash_update(&h, (const uint8_t *)name, sizeof(name));
        hash_given(&h, 0, TRNG_START_WORDS);
        trng_hash_finish(&h, pool);
        have_pool = 1;
        at = TRNG_START_WORDS;
    }
    for (size_t b = blocks; b-- > 0; at += TRNG_BLOCK_WORDS, next_block++) {
        static const uint8_t label[16] = "1541U GETRANDOM"; // with its zero
        uint8_t count[4] = { (uint8_t)next_block, (uint8_t)(next_block >> 8), (uint8_t)(next_block >> 16),
                             (uint8_t)(next_block >> 24) };
        uint8_t digest[64];
        size_t n = (len - 64 * b < 64) ? len - 64 * b : 64;
        trng_hash_t h;
        trng_hash_start(&h);
        trng_hash_update(&h, label, sizeof(label));
        trng_hash_update(&h, count, sizeof(count));
        trng_hash_update(&h, pool, sizeof(pool));
        hash_given(&h, at, TRNG_BLOCK_WORDS);
        for (size_t i = 0; mixed && i < n; i++) {
            uint8_t byte = fetched_byte(64 * b + i);
            trng_hash_update(&h, &byte, 1);
        }
        trng_hash_finish(&h, digest);
        memcpy(out + 64 * b, digest, n);
    }
}

static void test_conditioned_output(void)
{
    static const uint16_t sizes[] = { 1, 64, 65, 128, 512 };
    uint8_t out[514], want[512], fetched[512];
    trng_seed_status_t before, after;

    trng_mbedtls_generator_dropped();
    trng_mbedtls_seed_status(&before);
    uint32_t refused = trng_mbedtls_failures();
    for (int answer = 0; answer <= 1; answer++) {
        for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            uint16_t len = sizes[s];
            reset_rng(RNG_GOOD);
            reset_wipes();
            fetch_calls = 0;
            conditioned_answer = answer;
            memset(out, 0xA5, sizeof(out));
            memset(fetched, 0x77, sizeof(fetched));
            CHECK(trng_mbedtls_conditioned(out + 1, len, fetch_for_output, fetched) == 0);
            CHECK(given_count == (len + 63) / 64 * TRNG_BLOCK_WORDS + (have_pool ? 0 : TRNG_START_WORDS));
            sliced(want, len, !answer);
            CHECK(memcmp(out + 1, want, len) == 0);
            CHECK(out[0] == 0xA5 && out[1 + len] == 0xA5);
            CHECK(fetch_calls == 1 && conditioned_fetched == fetched && all_zero(fetched, len));
            CHECK(dirty_wipes == 0 && word_wipes + source_wipes > 0);
        }
    }
    // a TRNG that dies after blocks have been written
    reset_rng(RNG_GOOD);
    words_left = 3 * TRNG_BLOCK_WORDS + 1;
    reset_wipes();
    fetch_calls = 0;
    memset(out, 0xA5, sizeof(out));
    CHECK(trng_mbedtls_conditioned(out + 1, 512, fetch_for_output, fetched) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(all_zero(out + 1, 512) && out[0] == 0xA5 && out[513] == 0xA5);
    CHECK(fetch_calls == 1 && all_zero(fetched, 512));
    CHECK(dirty_wipes == 0);
    // one failed read refuses the whole request, although the TRNG is good again after it
    reset_rng(RNG_GOOD);
    fails_once_at = TRNG_BLOCK_WORDS + 1;
    fetch_calls = 0;
    memset(out, 0xA5, sizeof(out));
    CHECK(trng_mbedtls_conditioned(out + 1, 512, fetch_for_output, fetched) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(fetch_calls == 1 && all_zero(out + 1, 512) && all_zero(fetched, 512));
    CHECK(given_count < 2 * TRNG_BLOCK_WORDS);
    // one that fails in the first block it makes: nothing is fetched
    reset_rng(RNG_GOOD);
    words_left = TRNG_BLOCK_WORDS - 1;
    fetch_calls = 0;
    CHECK(trng_mbedtls_conditioned(out + 1, 512, fetch_for_output, fetched) == TRNG_ENTROPY_INSUFFICIENT);
    CHECK(fetch_calls == 0 && all_zero(out + 1, 512));
    // the blocks that were started for those three requests have their numbers too: 4, 2 and 1
    next_block += 7;
    reset_rng(RNG_GOOD);
    conditioned_answer = 0;
    CHECK(trng_mbedtls_conditioned(out + 1, 128, fetch_for_output, fetched) == 0);
    sliced(want, 128, 1);
    CHECK(memcmp(out + 1, want, 128) == 0);
    // the block number counts on past one and two bytes of it
    for (int i = 0; i < 8200; i++, next_block += 8) {
        reset_rng(RNG_GOOD);
        CHECK(trng_mbedtls_conditioned(out + 1, 512, fetch_for_output, fetched) == 0);
    }
    CHECK(next_block > 65536);
    reset_rng(RNG_GOOD);
    CHECK(trng_mbedtls_conditioned(out + 1, 128, fetch_for_output, fetched) == 0);
    sliced(want, 128, 1);
    CHECK(memcmp(out + 1, want, 128) == 0);
    // none of this is the generator's business
    trng_mbedtls_seed_status(&after);
    CHECK(after.words == 0 && after.second_bytes == 0 && after.holds_second == 0);
    CHECK(after.health_refusals == before.health_refusals && trng_mbedtls_failures() == refused);
    reset_rng(RNG_GOOD);
    size_t bits;
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, 128) == 0 && given_count == TRNG_START_CALL_WORDS);
    trng_mbedtls_generator_dropped();
}

// ---- GET_RANDOM, each case from a fresh start ------------------------------------
// The pool and the block number live as long as the firmware: a case runs in a child process, which starts with neither.
static void in_child(void (*test)(int report), int *report)
{
    int fd[2], sums[2] = { 0, 0 }, state = 0;
    fflush(stdout);
    CHECK(pipe(fd) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        checks = failures = 0;
        test(fd[1]);
        sums[0] = checks;
        sums[1] = failures;
        fflush(stdout);
        _exit(write(fd[1], sums, sizeof(sums)) == sizeof(sums) ? 0 : 1);
    }
    close(fd[1]);
    if (report) {
        CHECK(read(fd[0], report, 64) == 64);
    }
    CHECK(read(fd[0], sums, sizeof(sums)) == sizeof(sums));
    close(fd[0]);
    CHECK(waitpid(pid, &state, 0) == pid && WIFEXITED(state) && WEXITSTATUS(state) == 0);
    checks += sums[0];
    failures += sums[1];
}

static int no_module(uint8_t *buf, uint16_t len)
{
    (void)buf;
    (void)len;
    return -1;
}

static int draw(uint8_t *out, uint16_t len)
{
    uint8_t fetched[512];
    return trng_mbedtls_conditioned(out, len, no_module, fetched);
}

// Words that pass the health tests and repeat: longer than the 64 words the cycle test looks back
static long cycle_length;
static uint16_t long_cycle(long i) { return mixed_word((uint32_t)(i % cycle_length) + 7000); }

// The words from 'at' of the cycle on. The health tests start anew: the jump itself is nothing a TRNG does
static void from_word(long at)
{
    trng_mbedtls_health_reset();
    pattern_at = at;
}

// Two replies of 512 bytes from the same words, and the blocks of a reseed from them at every phase of the cycle
static void repeated_words(int report)
{
    static const long lengths[] = { 65, 96, 192, 256 };
    uint8_t replies[2][512], seed[128];
    size_t bits;

    (void)report;
    for (size_t l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
        cycle_length = lengths[l];
        reset_rng(RNG_PATTERN);
        pattern = long_cycle;
        from_word(0);
        CHECK(draw(replies[0], 64) == 0); // the first request of the case takes more words
        for (int r = 0; r < 2; r++) {
            from_word(0);
            CHECK(draw(replies[r], 512) == 0);
        }
        int equal = 0;
        for (int i = 0; i < 16; i++) {
            for (int j = 0; j < i; j++) {
                equal += !memcmp(replies[i / 8] + 64 * (i % 8), replies[j / 8] + 64 * (j % 8), 64);
            }
        }
        CHECK(equal == 0);
        trng_mbedtls_generator_dropped();
        from_word(0);
        CHECK(mbedtls_platform_get_entropy(0, &bits, seed, sizeof(seed)) == 0);
        CHECK(mbedtls_platform_get_entropy(0, &bits, seed, sizeof(seed)) == 0);
        int shared = 0;
        for (long phase = 0; phase < cycle_length; phase++) {
            from_word(phase);
            CHECK(mbedtls_platform_get_entropy(0, &bits, seed, sizeof(seed)) == 0);
            for (int i = 0; i < 32; i++) {
                shared += !memcmp(replies[i / 16] + 64 * (i % 8), seed + 64 * ((i / 8) % 2), 64);
            }
        }
        CHECK(shared == 0);
    }
}

// Two runs whose words differ from word 200 to the end of the pool's only
static long pool_offset;
static uint16_t pool_differs(long i)
{
    return mixed_word((uint32_t)(i + ((i >= 200 && i < TRNG_START_WORDS) ? pool_offset : 0)));
}

static void one_reply(int report)
{
    uint8_t out[64];
    reset_rng(RNG_PATTERN);
    pattern = pool_differs;
    pattern_at = 0;
    CHECK(draw(out, sizeof(out)) == 0);
    CHECK(write(report, out, sizeof(out)) == sizeof(out));
}

static void test_pool_matters(void)
{
    uint8_t first[64], second[64];
    pool_offset = 0;
    in_child(one_reply, (int *)first);
    pool_offset = 100000;
    in_child(one_reply, (int *)second);
    CHECK(memcmp(first, second, sizeof(first)) != 0);
}

// The words of the pool go wrong: the TRNG stops, or they fail a health test
static uint16_t stuck_later(long i) { return mixed_word((uint32_t)(i < 300 ? i : 300)); }

static void pool_fails(int report)
{
    uint8_t out[64];

    (void)report;
    reset_rng(RNG_GOOD);
    words_left = 1000;
    memset(out, 0xA5, sizeof(out));
    CHECK(draw(out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT && all_zero(out, sizeof(out)));
    reset_rng(RNG_PATTERN);
    pattern = stuck_later;
    pattern_at = 0;
    memset(out, 0xA5, sizeof(out));
    CHECK(draw(out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT && all_zero(out, sizeof(out)));
    // the health test's failure stays: a good TRNG after it is still refused
    reset_rng(RNG_GOOD);
    memset(out, 0xA5, sizeof(out));
    CHECK(draw(out, sizeof(out)) == TRNG_ENTROPY_INSUFFICIENT && all_zero(out, sizeof(out)));
    // a health test's failure stays until the next start, which this stands for
    trng_mbedtls_health_reset();
    reset_rng(RNG_GOOD);
    CHECK(draw(out, sizeof(out)) == 0);
    CHECK(given_count == TRNG_START_WORDS + TRNG_BLOCK_WORDS); // there was no pool: it is made now
}

// Nothing of what TLS knows about its generator changes, whatever GET_RANDOM does
static void seeds_left_alone(int report)
{
    uint8_t out[512], fetched[512];
    trng_seed_status_t before, after;
    size_t bits;

    (void)report;
    CHECK(trng_mbedtls_set_second_source(&fake) == 0);
    reset_source(SRC_GOOD);
    reset_rng(RNG_GOOD);
    for (int i = 0; i < 2; i++) {
        CHECK(mbedtls_platform_get_entropy(0, &bits, out, 128) == 0);
    }
    trng_mbedtls_seed_status(&before);
    trng_second_stats_t stats_before = *trng_mbedtls_second_stats();
    uint32_t refused = trng_mbedtls_failures();
    conditioned_answer = 0;
    int bad = 0;
    for (int i = 0; i < 1000; i++) {
        bad += trng_mbedtls_conditioned(out, (uint16_t)(1 + i % 512), fetch_for_output, fetched) != 0;
    }
    CHECK(bad == 0);
    trng_mbedtls_seed_status(&after);
    CHECK(before.words == after.words && before.second_bytes == after.second_bytes);
    CHECK(before.holds_second == 1 && after.holds_second == 1);
    CHECK(before.health_refusals == after.health_refusals && trng_mbedtls_failures() == refused);
    CHECK(!memcmp(&stats_before, trng_mbedtls_second_stats(), sizeof(stats_before)));
    // nor does a request that is refused: the next callback is still a reseed, of a generator that holds the source
    reset_rng(RNG_GOOD);
    words_left = 10;
    CHECK(draw(out, 64) == TRNG_ENTROPY_INSUFFICIENT);
    trng_mbedtls_seed_status(&after);
    CHECK(before.words == after.words && before.second_bytes == after.second_bytes && after.holds_second == 1);
    CHECK(before.health_refusals == after.health_refusals && trng_mbedtls_failures() == refused);
    reset_rng(RNG_GOOD);
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, 128) == 0 && given_count == TRNG_RESEED_WORDS);
}

// Words that fail: every hash that was started is cleared, and the refusals by a health test are counted apart
static void refusals(int report)
{
    uint8_t out[512];
    trng_seed_status_t before, after;
    size_t bits;

    (void)report;
    trng_mbedtls_seed_status(&before);
    reset_rng(RNG_GOOD);
    words_left = 1000; // in the pool
    reset_hash_counts();
    CHECK(draw(out, 64) != 0);
    CHECK(hashes_started == 1 && states_cleared == 1 && dirty_hash_clears == 0);
    reset_rng(RNG_GOOD);
    words_left = TRNG_START_WORDS + 200; // in the second block
    reset_hash_counts();
    CHECK(draw(out, 512) != 0);
    CHECK(hashes_started == 3 && states_cleared == 3 && dirty_hash_clears == 0);
    reset_rng(RNG_DEAD);
    reset_hash_counts();
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, 128) != 0);
    CHECK(hashes_started == 1 && states_cleared == 1);
    CHECK(trng_mbedtls_conditioned_refusals() == 0); // no words is not a health test's refusal
    reset_rng(RNG_PATTERN);
    pattern = stuck_later;
    pattern_at = 300;
    CHECK(draw(out, 64) != 0 && draw(out, 64) != 0);
    CHECK(trng_mbedtls_conditioned_refusals() == 2);
    trng_mbedtls_seed_status(&after);
    CHECK(after.health_refusals == before.health_refusals);
}

// Two requests whose blocks get the same words
static void same_words_twice(int report)
{
    uint8_t first[64], second[64];

    (void)report;
    reset_rng(RNG_PATTERN);
    pattern = mixed_at;
    pattern_at = 0;
    CHECK(draw(first, sizeof(first)) == 0);
    pattern_at = 5000;
    CHECK(draw(first, sizeof(first)) == 0);
    pattern_at = 5000;
    CHECK(draw(second, sizeof(second)) == 0);
    CHECK(memcmp(first, second, sizeof(first)) != 0);
}

// All four bytes of the block number are hashed, and after the last number comes 0
static void high_numbers(int report)
{
    static const uint32_t from[] = { 0x01020304u, 0xFFFFFFFCu };
    uint8_t out[512], want[512], fetched[512];

    (void)report;
    for (size_t i = 0; i < sizeof(from) / sizeof(from[0]); i++) {
        trng_mbedtls_test_set_block_number(from[i]);
        next_block = from[i];
        reset_rng(RNG_GOOD);
        conditioned_answer = 0;
        CHECK(trng_mbedtls_conditioned(out, sizeof(out), fetch_for_output, fetched) == 0);
        sliced(want, sizeof(want), 1);
        CHECK(memcmp(out, want, sizeof(out)) == 0);
    }
    CHECK(next_block == 4);
}

static void test_get_random_fresh(void)
{
    in_child(repeated_words, NULL);
    test_pool_matters();
    in_child(pool_fails, NULL);
    in_child(seeds_left_alone, NULL);
    in_child(same_words_twice, NULL);
    in_child(refusals, NULL);
    in_child(high_numbers, NULL);
}

static void test_trng_alone(void)
{
    static const size_t sizes[] = { 1, 31, 32, 33, 64, 128, 130, 512 };
    uint8_t out[514], want[512];
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t len = sizes[s], bits = 999;
        reset_rng(RNG_GOOD);
        memset(out, 0xA5, sizeof(out));
        trng_mbedtls_generator_dropped();
        CHECK(mbedtls_platform_get_entropy(0, &bits, out + 1, len) == 0);
        CHECK(bits == 8 * len);
        CHECK(given_count == batch(len, TRNG_START_CALL_WORDS));
        conditioned(want, len, NULL, 0);
        CHECK(memcmp(out + 1, want, len) == 0);
        CHECK(out[0] == 0xA5 && out[1 + len] == 0xA5);
    }
}

// The words the next callback of 128 bytes takes
static int next_batch(void)
{
    uint8_t out[128];
    size_t bits;
    reset_rng(RNG_GOOD);
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == 0);
    return given_count;
}

// 3,200 words for the first seed of a generator, its two callbacks; 256 afterwards
static void test_batches(void)
{
    CHECK(TRNG_START_WORDS == 3200 && TRNG_RESEED_WORDS == 256);
    trng_mbedtls_generator_dropped();
    CHECK(next_batch() == 1600 && next_batch() == 1600);
    CHECK(next_batch() == 256 && next_batch() == 256);
    trng_mbedtls_generator_dropped();
    CHECK(next_batch() == 1600 && next_batch() == 1600 && next_batch() == 256);
    // a TRNG that failed: the next one is a start again
    reset_rng(RNG_DEAD);
    expect_failure();
    CHECK(next_batch() == 1600 && next_batch() == 1600 && next_batch() == 256);
}

// SHA-512 of the build without a library (FIPS 180-4's examples)
static void test_hash(void)
{
    static const struct { const char *text; uint8_t first[8], last[8]; } known[] = {
        { "abc", { 0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba }, { 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f } },
        { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          { 0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda }, { 0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09 } },
    };
    for (int i = 0; i < 2; i++) {
        uint8_t digest[64];
        trng_hash_t h;
        trng_hash_start(&h);
        reset_hash_counts();
        for (const char *p = known[i].text; *p; p++) {
            trng_hash_update(&h, (const uint8_t *)p, 1);
        }
        CHECK(trng_hash_finish(&h, digest) == 0);
        CHECK(!memcmp(digest, known[i].first, 8) && !memcmp(digest + 56, known[i].last, 8));
        // nothing is left: not the state, not the working memory of the one or two blocks
        CHECK(all_zero((const uint8_t *)&h, sizeof(h)));
        CHECK(states_cleared == 1 && schedules_cleared == i + 1 && variables_cleared == i + 1 && dirty_hash_clears == 0);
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
    reset_rng(RNG_GOOD);   // dies with the last word
    trng_mbedtls_generator_dropped();
    words_left = TRNG_START_CALL_WORDS - 1;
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
// a source at the assumed limit: 4 bits of min-entropy, 16 values
static uint16_t four_bits(long i) { return (uint16_t)(0x1111 * (mixed_word((uint32_t)i) >> 12)); }

// Rows that one test alone can fail: the others pass these words
// 11 equal words in the middle of good ones, across two reads of the TRNG: the repetition count
static uint16_t a_run(long i) { return mixed_word((uint32_t)((i >= 106 && i < 117) ? 106 : i)); }
// ... 10 are one short of it
static uint16_t a_short_run(long i) { return mixed_word((uint32_t)((i >= 106 && i < 116) ? 106 : i)); }
// One word, in no order, 'others' times besides the first of a window of 512: the proportion
static uint16_t in_window(long i, int others)
{
    long at = i % 512;
    int rank = 0;
    for (long j = 1; j < 512; j++) { // the 'others' places with the smallest hashes
        rank += mixed_word((uint32_t)j + 5000) < mixed_word((uint32_t)at + 5000);
    }
    return (at == 0 || rank < others) ? 0x5A5A : mixed_word((uint32_t)i);
}
static uint16_t seventy_nine(long i) { return in_window(i, 78); }
static uint16_t seventy_eight(long i) { return in_window(i, 77); }
// one block of 32 with four values in no order: too few words in a block
static uint16_t four_values(long i)
{
    return (i >= 320 && i < 352) ? (uint16_t)(0x1111 * (mixed_word((uint32_t)i) & 3)) : mixed_word((uint32_t)i);
}

// short cycles of words that look like noise (review D2, N2)
static uint16_t cycle_2(long i) { return mixed_word((uint32_t)(i % 2) + 7000); }
static uint16_t cycle_5(long i) { return mixed_word((uint32_t)(i % 5) + 7000); }
static uint16_t cycle_7(long i) { return mixed_word((uint32_t)(i % 7) + 7000); }
static uint16_t cycle_16(long i) { return mixed_word((uint32_t)(i % 16) + 7000); }
static uint16_t cycle_64(long i) { return mixed_word((uint32_t)(i % 64) + 7000); }

// The word of trng.vhd for window k of a sample stream that repeats every 'period' clocks: a CRC (0x6801) from zero
// over 4,095 of the window's 4,096 samples. high(phase) says what the stream is.
static uint16_t window_crc(long k, int period, int high)
{
    uint16_t crc = 0;
    for (long i = 0; i < 4095; i++) {
        int bit = ((4096 * k + i) % period) < high;
        int back = (crc >> 15) ^ bit;
        crc = (uint16_t)(crc << 1);
        if (back) {
            crc ^= 0x6801;
        }
    }
    return crc;
}
// a stream of constant ones, and one ring of 3, 5 or 7 inverters without jitter (period: twice the inverters)
static uint16_t crc_of_ones(long i) { return window_crc(i, 1, 1); }
static uint16_t crc_of_ring3(long i) { return window_crc(i % 3, 6, 3); }
static uint16_t crc_of_ring5(long i) { return window_crc(i % 5, 10, 5); }
static uint16_t crc_of_ring7(long i) { return window_crc(i % 7, 14, 7); }

// Seeds 'calls' times from the words of p, from a new generator; 1 when every one succeeded
static int seeds(uint16_t (*p)(long), int calls)
{
    uint8_t out[128];
    size_t bits = 0;
    int good = 0;
    trng_mbedtls_generator_dropped();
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
    trng_mbedtls_generator_dropped();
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
    if (draws >= 200) {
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
    CHECK(window_crc(0, 1, 0) == 0x0000 && crc_of_ones(0) == 0xC080 && crc_of_ones(1) == 0xC080);
    CHECK(crc_of_ring3(0) == 0x2400 && crc_of_ring3(1) == 0xC900 && crc_of_ring3(2) == 0x5280);
    health_row("the CRC of constant ones", crc_of_ones);
    health_row("the CRC of a ring of 3 without jitter", crc_of_ring3);
    health_row("the CRC of a ring of 5 without jitter", crc_of_ring5);
    health_row("the CRC of a ring of 7 without jitter", crc_of_ring7);
    health_row("a cycle of 2", cycle_2);
    health_row("a cycle of 5", cycle_5);
    health_row("a cycle of 7", cycle_7);
    health_row("a cycle of 16", cycle_16);
    health_row("a cycle of 64", cycle_64);

    // the words are hashed, not folded: a source of 16 values does not give an output of 16 values
    trng_mbedtls_health_reset();
    reset_rng(RNG_PATTERN);
    pattern = four_bits;
    pattern_at = 0;
    CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizeof(out)) == 0);
    int values = 0;
    for (int i = 0; i < 64; i++) {
        int j = 0;
        while (j < i && memcmp(out + 2 * i, out + 2 * j, 2)) {
            j++;
        }
        values += (j == i);
    }
    CHECK(values > 16);
    CHECK(given_count >= 1600);

    CHECK(!seeds(a_run, 1));
    CHECK(seeds(a_short_run, 1));
    CHECK(!seeds(seventy_nine, 1));
    CHECK(seeds(seventy_eight, 1));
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

// What the last seed was made of
static int seeded_with(int words, int second_bytes, int holds)
{
    trng_seed_status_t s;
    trng_mbedtls_seed_status(&s);
    return s.words == words && s.second_bytes == second_bytes && s.holds_second == holds;
}

static void test_status(void)
{
    trng_seed_status_t before, s;
    CHECK(trng_mbedtls_set_second_source(&fake) == 0);
    reset_source(SRC_GOOD);
    trng_mbedtls_generator_dropped();
    CHECK(seeded_with(0, 0, 0));
    trng_mbedtls_hold_second_source(1); // as at the start-up
    next_batch();
    CHECK(seeded_with(1600, 0, 0));
    next_batch();
    CHECK(seeded_with(3200, 0, 0));
    trng_mbedtls_hold_second_source(0);
    next_batch();
    CHECK(seeded_with(256, 128, 1));
    src_mode = SRC_ERROR;
    next_batch();
    CHECK(seeded_with(256, 0, 1));
    // two fetches of a start add up, to what a byte holds
    trng_mbedtls_generator_dropped();
    src_mode = SRC_GOOD;
    next_batch();
    next_batch();
    CHECK(seeded_with(3200, 255, 1));
    trng_mbedtls_seed_status(&before);
    reset_rng(RNG_DEAD); // no words is not a health test's refusal
    expect_failure();
    trng_mbedtls_seed_status(&s);
    CHECK(s.health_refusals == before.health_refusals && seeded_with(0, 0, 0));
    reset_rng(RNG_PATTERN);
    pattern = one_word;
    expect_failure();
    CHECK(trng_mbedtls_health() == TRNG_ENTROPY_INSUFFICIENT);
    trng_mbedtls_seed_status(&s);
    CHECK(s.health_refusals == before.health_refusals + 2);
    trng_mbedtls_health_reset();
    reset_rng(RNG_GOOD);
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
}

// The callback's output for fixed words and a fixed second source, as one digest over many calls. What the TLS seeds
// are made of does not change without somebody saying so here. The value was taken from the callback as it was before
// GET_RANDOM came to share its block loop (59f60f9fc).
static void test_seed_output_pinned(void)
{
    static const uint8_t pinned[64] = {
        0x1d, 0x17, 0x14, 0x29, 0xac, 0x64, 0x65, 0xb6, 0x00, 0x18, 0x97, 0xa0,
        0x41, 0x4b, 0x97, 0xe9, 0x93, 0x81, 0x53, 0xa2, 0xf8, 0x71, 0xb1, 0x71,
        0x99, 0xde, 0xca, 0x87, 0x9b, 0x68, 0x51, 0xe9, 0xbd, 0x99, 0xa9, 0xf5,
        0x58, 0xc7, 0x06, 0xae, 0xa2, 0x15, 0x79, 0xf5, 0x72, 0xa8, 0x55, 0xb4,
        0x47, 0x45, 0xa6, 0x24, 0x1e, 0xb6, 0x16, 0x69, 0x9b, 0x68, 0x55, 0x44,
        0x2c, 0x10, 0xea, 0x9c
    };
    static const size_t sizes[] = { 1, 64, 128, 130, 512 };
    uint8_t out[512], digest[64];
    size_t bits;
    trng_hash_t all;

    trng_hash_start(&all);
    for (int with_source = 0; with_source <= 1; with_source++) {
        CHECK(trng_mbedtls_set_second_source(with_source ? &fake : NULL) == 0);
        for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            trng_mbedtls_generator_dropped();
            trng_mbedtls_health_reset();
            reset_rng(RNG_GOOD);
            reset_source(SRC_GOOD);
            for (int call = 0; call < 3; call++) { // the two calls of a first seed, then a reseed
                CHECK(mbedtls_platform_get_entropy(0, &bits, out, sizes[s]) == 0);
                trng_hash_update(&all, out, sizes[s]);
            }
        }
    }
    CHECK(trng_hash_finish(&all, digest) == 0);
    CHECK(memcmp(digest, pinned, sizeof(digest)) == 0);
    if (memcmp(digest, pinned, sizeof(digest)) != 0) {
        for (int i = 0; i < 64; i++) {
            printf("0x%02x,%s", digest[i], (i % 12 == 11) ? "\n" : " ");
        }
        printf("\n");
    }
    CHECK(trng_mbedtls_set_second_source(NULL) == 0);
    trng_mbedtls_generator_dropped();
}

int main(void)
{
    test_hash();
    test_trng_alone();
    test_batches();
    test_trng_fails();
    test_flags();
    test_health();
    test_status();
    test_wipes();
    test_get_random_fresh(); // before anything here has made a pool
    test_conditioned_output();
    test_second_source(); // from here on a source is registered
    test_make_up();
    test_seed_output_pinned();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
