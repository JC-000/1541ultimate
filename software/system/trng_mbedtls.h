/*
 * trng_mbedtls.h
 *
 * The entropy callback of Mbed TLS 4 (TF-PSA-Crypto) for the rvlite CPU; see
 * trng_mbedtls.c. This header needs no Mbed TLS headers, so that trngtest
 * builds without the library.
 */
#ifndef TRNG_MBEDTLS_H
#define TRNG_MBEDTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// TRNG words that are XORed into one word of output. The library takes only full
// entropy (8 bits per byte), and no figure is published for the words of this TRNG.
// What sets the number: the min-entropy per 16 bit word, estimated with NIST SP
// 800-90B from raw samples (g_trng_raw, doc/trng_test.md). Until then 4 is a
// margin, not a result: it takes 512 bytes of TRNG output for the 128 bytes that
// the library asks for, about 10 ms at 100 MHz and 21 ms at 50 MHz.
#ifndef TRNG_WORDS_PER_OUTPUT_WORD
#define TRNG_WORDS_PER_OUTPUT_WORD 4
#endif

// The values of the PSA_ERROR_ codes of the same name
#define TRNG_ENTROPY_NOT_SUPPORTED (-134)
#define TRNG_ENTROPY_INSUFFICIENT  (-148)

// Same declaration as in mbedtls/platform.h, where the type of 'flags' is a
// uint32_t under the name psa_driver_get_entropy_flags_t
int mbedtls_platform_get_entropy(uint32_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size);

#ifdef __cplusplus
}
#endif

#endif
