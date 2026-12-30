/*
 * trng_hash_mbedtls.c: trng_hash.h with the SHA-512 of TF-PSA-Crypto, which is what
 * its own entropy accumulator uses.
 */
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <string.h>
#include "mbedtls/private/sha512.h"
#include "mbedtls/platform_util.h"
#include "trng_hash.h"

typedef struct {
    mbedtls_sha512_context sha;
    int failed;
} state_t;

_Static_assert(sizeof(state_t) <= sizeof(trng_hash_t), "trng_hash_t is too small");
_Static_assert(_Alignof(state_t) <= _Alignof(trng_hash_t), "trng_hash_t is not aligned for it");

void trng_hash_start(trng_hash_t *h)
{
    state_t *s = (state_t *)h;
    mbedtls_sha512_init(&s->sha);
    s->failed = mbedtls_sha512_starts(&s->sha, 0) != 0;
}

void trng_hash_update(trng_hash_t *h, const uint8_t *data, size_t length)
{
    state_t *s = (state_t *)h;
    s->failed |= mbedtls_sha512_update(&s->sha, data, length) != 0;
}

int trng_hash_finish(trng_hash_t *h, uint8_t digest[64])
{
    state_t *s = (state_t *)h;
    int failed = s->failed | (mbedtls_sha512_finish(&s->sha, digest) != 0);
    mbedtls_platform_zeroize(h, sizeof(*h));
    return failed ? -1 : 0;
}
