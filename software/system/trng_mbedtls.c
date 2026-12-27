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
 * result with full entropy for every byte.
 */
#include <string.h>
#include "trng.h"
#include "trng_mbedtls.h"

#define CHUNK 32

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
                memset(output, 0, output_size);
                return TRNG_ENTROPY_INSUFFICIENT;
            }
            for (size_t i = 0; i < n; i++) {
                output[done + i] ^= words[i];
            }
        }
    }
    // The words must not stay on the stack
    for (volatile uint8_t *p = words; p < words + CHUNK; p++) {
        *p = 0;
    }
    *estimate_bits = 8 * output_size;
    return 0;
}
