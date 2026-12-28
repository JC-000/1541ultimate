/*
 * trng_present_test.c
 *
 * trng_present() of trng.c with a stubbed 'seed' CSR. The answer is kept, so each
 * case is run in a process of its own: the argument is the number of the case.
 */
#include <stdio.h>
#include <stdlib.h>
#include "trng.h"
#include "test_util.h"

#define EXPECT(c) CHECK(c, "%s", #c)

// Reads in one full search
#define SEARCH (16 * TRNG_CLOCKS_PER_WORD)

#define BIST 0x00000000u
#define WAIT 0x40000000u
#define ES16 0x80001234u
#define DEAD 0xC0000000u

static int reads;
static int first_count;         // reads that give first_value, after that then_value
static uint32_t first_value;
static uint32_t then_value;

uint32_t trng_read_seed(void)
{
    reads++;
    if (first_count > 0) {
        first_count--;
        return first_value;
    }
    return then_value;
}

static void csr(uint32_t first, int count, uint32_t then)
{
    first_value = first;
    first_count = count;
    then_value = then;
    reads = 0;
}

int main(int argc, char **argv)
{
    uint8_t buffer[4];
    int which = argc > 1 ? atoi(argv[1]) : 0;

    switch (which) {
    case 1: // no TRNG: one bounded search, and the answer is kept
        csr(BIST, 0, BIST);
        EXPECT(trng_present() == 0);
        EXPECT(reads == SEARCH);
        csr(WAIT, 0, WAIT);
        EXPECT(trng_present() == 0);
        EXPECT(reads == 0);
        break;
    case 2: // the first value other than zero decides
        csr(WAIT, 0, WAIT);
        EXPECT(trng_present() == 1);
        EXPECT(reads == 1);
        csr(BIST, 0, BIST);
        EXPECT(trng_present() == 1);
        EXPECT(reads == 0);
        break;
    case 3: // broken noise source from boot: the TRNG is there
        csr(DEAD, 0, DEAD);
        EXPECT(trng_present() == 1);
        break;
    case 4: // start up, up to the last read of the search
        csr(BIST, SEARCH - 1, WAIT);
        EXPECT(trng_present() == 1);
        EXPECT(reads == SEARCH);
        break;
    case 5: // one read later is too late
        csr(BIST, SEARCH, WAIT);
        EXPECT(trng_present() == 0);
        break;
    case 6: // trng_read() got words: no further read is needed
        csr(ES16, 2, BIST);
        EXPECT(trng_read(buffer, 4) == TRNG_OK);
        reads = 0;
        EXPECT(trng_present() == 1);
        EXPECT(reads == 0);
        break;
    case 7: // trng_read() timed out, but the CSR answered
        csr(BIST, 3, WAIT);
        EXPECT(trng_read(buffer, 4) == TRNG_TIMEOUT);
        reads = 0;
        EXPECT(trng_present() == 1);
        EXPECT(reads == 0);
        break;
    case 8: // trng_read() timed out on zeros only: that was a full search
        csr(BIST, 0, BIST);
        EXPECT(trng_read(buffer, 4) == TRNG_TIMEOUT);
        reads = 0;
        EXPECT(trng_present() == 0);
        EXPECT(reads == 0);
        break;
    case 9: // trng_read() met a broken noise source
        csr(DEAD, 0, DEAD);
        EXPECT(trng_read(buffer, 4) == TRNG_FAILURE);
        EXPECT(trng_present() == 1);
        break;
    case 10: // 'absent' is kept whatever is read later
        csr(BIST, 0, BIST);
        EXPECT(trng_present() == 0);
        csr(ES16, 0, ES16);
        EXPECT(trng_read(buffer, 4) == TRNG_OK);
        EXPECT(trng_present() == 0);
        break;
    default:
        EXPECT(!"unknown case");
    }
    return test_report("trng_present_test");
}
