/*
 * trng_hash_builtin.c: trng_hash.h for builds without a TLS library. SHA-512 as
 * FIPS 180-4 states it; test/trng_entropy checks it against published digests.
 */
#include <string.h>
#include "trng_hash.h"

typedef struct {
    uint64_t h[8];
    uint64_t bytes;
    uint8_t block[128];
} state_t;

_Static_assert(sizeof(state_t) <= sizeof(trng_hash_t), "trng_hash_t is too small");

static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

#ifdef TRNG_HASH_TEST_HOOK // the host test looks at what was cleared
void trng_hash_test_started(void);
void trng_hash_test_cleared(const void *buffer, size_t length);
#endif

// What is hashed, and what comes of it, is secret
static void clear(void *buffer, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)buffer;
    for (size_t i = 0; i < length; i++) {
        p[i] = 0;
    }
#ifdef TRNG_HASH_TEST_HOOK
    trng_hash_test_cleared(buffer, length);
#endif
}

static void compress(state_t *s)
{
    uint64_t w[16], v[8];
    memcpy(v, s->h, sizeof(v));
    for (int i = 0; i < 80; i++) {
        if (i < 16) {
            uint64_t x = 0;
            for (int j = 0; j < 8; j++) {
                x = (x << 8) | s->block[8 * i + j];
            }
            w[i] = x;
        } else {
            uint64_t a = w[(i - 15) & 15], b = w[(i - 2) & 15];
            w[i & 15] += (ROR(a, 1) ^ ROR(a, 8) ^ (a >> 7)) + w[(i - 7) & 15] + (ROR(b, 19) ^ ROR(b, 61) ^ (b >> 6));
        }
        uint64_t t1 = v[7] + (ROR(v[4], 14) ^ ROR(v[4], 18) ^ ROR(v[4], 41)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) +
                      K[i] + w[i & 15];
        uint64_t t2 = (ROR(v[0], 28) ^ ROR(v[0], 34) ^ ROR(v[0], 39)) +
                      ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof(v[0]));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) {
        s->h[i] += v[i];
    }
    // the schedule gives back the block, the working variables the digest
    clear(w, sizeof(w));
    clear(v, sizeof(v));
}

void trng_hash_start(trng_hash_t *h)
{
    static const uint64_t initial[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    state_t *s = (state_t *)h;
    memcpy(s->h, initial, sizeof(initial));
    s->bytes = 0;
#ifdef TRNG_HASH_TEST_HOOK
    trng_hash_test_started();
#endif
}

void trng_hash_update(trng_hash_t *h, const uint8_t *data, size_t length)
{
    state_t *s = (state_t *)h;
    while (length--) {
        s->block[s->bytes++ & 127] = *data++;
        if ((s->bytes & 127) == 0) {
            compress(s);
        }
    }
}

int trng_hash_finish(trng_hash_t *h, uint8_t digest[64])
{
    state_t *s = (state_t *)h;
    uint64_t bits = s->bytes * 8;
    uint8_t byte = 0x80;
    do {
        trng_hash_update(h, &byte, 1);
        byte = 0;
    } while ((s->bytes & 127) != 112);
    for (int i = 15; i >= 0; i--) { // the length in 128 bits
        byte = (i < 8) ? (uint8_t)(bits >> (8 * i)) : 0;
        trng_hash_update(h, &byte, 1);
    }
    for (int i = 0; i < 64; i++) {
        digest[i] = (uint8_t)(s->h[i / 8] >> (8 * (7 - (i & 7))));
    }
    clear(h, sizeof(*h));
    return 0;
}
