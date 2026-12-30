/*
 * What AES-GCM (wolf_gcm.c) leaves on the stack, on the CPU it is for: the
 * frames of rv32 -Os decide how far the scrub has to reach, and the host test
 * cannot see that.
 *
 * Each call is made twice on a painted stack, with another key, nonce and data.
 * Every byte below the caller that differs depends on one of them: none may be
 * left. No pattern to search for is needed. Run by run.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "wolf_gcm.h"

#define DEVID 0x1541
#define DEPTH 8192
#define MOST 802

time_t wolf_glue_time(time_t *t)
{
    if (t) {
        *t = 0;
    }
    return 0;
}

int wolf_glue_seed(unsigned char *out, unsigned int size)
{
    memset(out, 1, size);
    return 0;
}

static void put(const char *s)
{
    while (*s) {
        *(volatile unsigned char *)0x10000000 = (unsigned char)*s++;
    }
}

// As wolf_ecc_cb() passes it on
static int device(int devId, wc_CryptoInfo *info, void *ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type == WC_ALGO_TYPE_CIPHER && info->cipher.type == WC_CIPHER_AES_GCM) {
        return wolf_gcm_cipher(info);
    }
    return CRYPTOCB_UNAVAILABLE;
}

static byte key[32], nonce[12], plain[MOST], data[MOST], tag[16], aad[5] = { 23, 3, 3, 3, 34 };
static byte seen[2][DEPTH], now[DEPTH];
static Aes aes;

enum { ENCRYPT, DECRYPT, WRONG_TAG, OPERATIONS };

// Painting and copying happen in this frame, so nothing but the call is below it
static __attribute__((noinline)) int measure(int op, int n)
{
    register uint8_t *sp __asm__("sp");
    volatile uint8_t *below = sp - DEPTH;
    int ret;

    for (int i = 0; i < DEPTH; i++) {
        below[i] = 0xA5;
    }
    // The callees save these, and main() keeps counters of the runs in them
    __asm__ volatile("li s0,0\n li s1,0\n li s2,0\n li s3,0\n li s4,0\n li s5,0\n li s6,0\n li s7,0\n"
                     "li s8,0\n li s9,0\n li s10,0\n li s11,0"
                     ::: "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11");
    if (op == ENCRYPT) {
        ret = wc_AesGcmEncrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, 5);
    } else {
        ret = wc_AesGcmDecrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, 5);
    }
    for (int i = 0; i < DEPTH; i++) {
        now[i] = below[i];
    }
    return ret;
}

static void fill(byte *out, int n, uint32_t seed)
{
    for (int i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        out[i] = (byte)(seed >> 16);
    }
}

int main(void)
{
    static const int lengths[] = { 16, 240, 241, MOST };
    int left = 0, deepest = 0, errors = 0;
    char line[96];

    errors |= wolfCrypt_Init() | wc_CryptoCb_RegisterDevice(DEVID, device, NULL);
    errors |= wc_AesInit(&aes, NULL, DEVID);
    for (int bytes = 16; bytes <= 32; bytes += 16) {
        for (unsigned l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
            for (int op = 0; op < OPERATIONS; op++) {
                int n = lengths[l], differing = 0, depth = 0;
                for (unsigned run = 0; run < 2; run++) {
                    fill(key, sizeof(key), 11 + run);
                    fill(nonce, sizeof(nonce), 23 + run);
                    fill(plain, n, 37 + run);
                    errors |= wc_AesGcmSetKey(&aes, key, (word32)bytes);
                    memcpy(data, plain, (size_t)n);
                    if (op != ENCRYPT) {
                        errors |= wc_AesGcmEncrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, 5);
                        tag[0] ^= (op == WRONG_TAG);
                    }
                    int ret = measure(op, n);
                    memcpy(seen[run], now, DEPTH);
                    errors |= ret != (op == WRONG_TAG ? AES_GCM_AUTH_E : 0);
                }
                for (int i = 0; i < DEPTH; i++) {
                    if (seen[0][i] != seen[1][i]) {
                        differing++;
                        if (DEPTH - i > depth) {
                            depth = DEPTH - i;
                        }
                    }
                }
                left += differing;
                if (depth > deepest) {
                    deepest = depth;
                }
            }
        }
    }
    snprintf(line, sizeof(line), "residue_rv32: errors %d, secret dependent bytes %d, deepest %d\n", errors != 0,
             left, deepest);
    put(line);
    return errors ? 2 : left != 0;
}
