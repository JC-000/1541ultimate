/*
 * trng_hash.h
 *
 * SHA-512, the conditioning function of the entropy callback (trng_mbedtls.c). It
 * is used before the library is set up, so not through PSA.
 *
 * A build with Mbed TLS takes the library's own SHA-512 (trng_hash_mbedtls.c). A
 * build without that library (wolfSSL alone, trngtest, the host tests of the callback) takes
 * trng_hash_builtin.c.
 */
#ifndef TRNG_HASH_H
#define TRNG_HASH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t space[34];
} trng_hash_t;

void trng_hash_start(trng_hash_t *h);
void trng_hash_update(trng_hash_t *h, const uint8_t *data, size_t length);
// The digest, and h cleared. 0, or -1 when a step failed (the digest is then not to be used).
int trng_hash_finish(trng_hash_t *h, uint8_t digest[64]);

#ifdef __cplusplus
}
#endif

#endif
