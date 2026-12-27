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
typedef enum { RNG_GOOD, RNG_SILENT, RNG_DEAD } rng_mode_t;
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
    given[given_count++] = (uint16_t)prng;
    return ((uint32_t)TRNG_ES16 << 30) | (uint16_t)prng;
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

// ---- tests ----------------------------------------------------------------------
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

int main(void)
{
    test_trng_alone();
    test_trng_fails();
    test_flags();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
