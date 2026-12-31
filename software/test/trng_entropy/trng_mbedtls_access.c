// The code under test, with a way for the host test to set the number of GET_RANDOM's next block, which counting
// alone would take too long to reach.
#include "trng_mbedtls.c"

void trng_mbedtls_test_set_block_number(uint32_t n)
{
    blocks_started = n;
}
