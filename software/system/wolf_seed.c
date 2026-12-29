/*
 * wolf_seed.c
 *
 * CUSTOM_RAND_GENERATE_SEED of wolfSSL: the seed of its Hash-DRBG from the TRNG,
 * with the second source mixed in (trng_mbedtls.h; the name is from the library
 * it was written for, the code needs none). A TRNG that does not answer is a
 * failure, and the second source does not stand in for it.
 *
 * wolfSSL seeds one generator per connection (wolfSSL_new), so this runs on the
 * task of the connection every time, and a make-up reseed for a missed second
 * source is not needed.
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/memory.h>
#include "trng_mbedtls.h"

int wolf_glue_seed(unsigned char *output, unsigned int size)
{
    unsigned int done = 0;

    while (done < size) {
        // In pieces the second source covers completely
        unsigned int n = size - done;
        if (n > TRNG_SECOND_SOURCE_MAX_BYTES) {
            n = TRNG_SECOND_SOURCE_MAX_BYTES;
        }
        size_t bits = 0;
        if (mbedtls_platform_get_entropy(0, &bits, output + done, n) != 0 || bits < 8 * (size_t)n) {
            wc_ForceZero(output, size);
            return WC_HW_E;
        }
        done += n;
    }
    return 0;
}
