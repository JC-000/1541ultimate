// Shared by the two client tests: the engine model, a seed CSR and the clock
#ifndef GLUE_TEST_H
#define GLUE_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/random.h>
#include "wolf_ecc_cb.h"
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/random.h>
#include "field_engine_model.h"
#include "trng.h"

static int checks, failures;
#define CHECK(cond, ...)                                                          \
    do {                                                                          \
        checks++;                                                                 \
        if (!(cond)) {                                                            \
            failures++;                                                           \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                           \
            printf(__VA_ARGS__);                                                  \
            printf("\n");                                                         \
        }                                                                         \
    } while (0)

static time_t test_time_offset;
static int test_time_unset; // the clock was never set: it says 0
time_t wolf_glue_time(time_t *t)
{
    time_t now = test_time_unset ? 0 : time(NULL) + test_time_offset;
    if (t) {
        *t = now;
    }
    return now;
}

// The seed CSR of the TRNG (trng.c reads it through this)
static int trng_dead;
static unsigned long trng_reads;
static unsigned long trng_dies_at; // dead from this read on, when not zero
uint32_t trng_read_seed(void)
{
    uint16_t word;
    trng_reads++;
    if (trng_dead || (trng_dies_at && trng_reads > trng_dies_at)) {
        return (uint32_t)TRNG_DEAD << 30;
    }
    if (getentropy(&word, sizeof(word))) {
        abort();
    }
    return ((uint32_t)TRNG_ES16 << 30) | word;
}

static int report(const char *name)
{
    printf("%s: %d checks, %d failures\n", name, checks, failures);
    return failures ? 1 : 0;
}

#endif
