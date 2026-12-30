/*
 * trng_hash_wolfssl.c: trng_hash.h with the SHA-512 of wolfSSL, for a build with
 * wolfSSL and without Mbed TLS.
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/memory.h>
#include "trng_hash.h"

typedef struct {
    wc_Sha512 sha;
    int failed;
} state_t;

_Static_assert(sizeof(state_t) <= sizeof(trng_hash_t), "trng_hash_t is too small");
_Static_assert(_Alignof(state_t) <= _Alignof(trng_hash_t), "trng_hash_t is not aligned for it");

void trng_hash_start(trng_hash_t *h)
{
    state_t *s = (state_t *)h;
    s->failed = wc_InitSha512(&s->sha) != 0;
}

void trng_hash_update(trng_hash_t *h, const uint8_t *data, size_t length)
{
    state_t *s = (state_t *)h;
    if (!s->failed) {
        s->failed = wc_Sha512Update(&s->sha, data, (word32)length) != 0;
    }
}

int trng_hash_finish(trng_hash_t *h, uint8_t digest[64])
{
    state_t *s = (state_t *)h;
    int failed = s->failed || (wc_Sha512Final(&s->sha, digest) != 0);
    wc_Sha512Free(&s->sha);
    wc_ForceZero(h, sizeof(*h));
    return failed ? -1 : 0;
}
