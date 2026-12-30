/*
 * What AES-GCM (wolf_gcm.c) leaves on the stack, on the CPU it is for: the
 * frames of rv32 -Os decide how far the scrub has to reach, and the host test
 * cannot see that.
 *
 * Each call is made twice on a painted stack, with another key, nonce and data.
 * Every byte below the caller that differs depends on one of them: none may be
 * left. No pattern to search for is needed. Run by run.sh.
 *
 * TLS 1.2: a record with its 13 bytes of additional data is among the AES-GCM
 * cases. The key derivation (the PRF calls of the library for the master secret
 * and the key block) is not scrubbed by itself: what it leaves has to lie within
 * reach of the scrub of the connection wrappers.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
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

static byte key[32], nonce[12], plain[MOST], data[MOST], tag[16];
// TLS 1.3 authenticates the record header, TLS 1.2 the sequence number with it
static byte aad[13] = { 23, 3, 3, 3, 34, 0, 0, 1, 23, 3, 3, 3, 34 };
static word32 aad_size;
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
        ret = wc_AesGcmEncrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, aad_size);
    } else {
        ret = wc_AesGcmDecrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, aad_size);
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

#ifndef WOLFSSL_NO_TLS12
// The two derivations of a TLS 1.2 handshake, called as the library calls them.
// 'pms' is as long as a P-384 shared secret
static byte pms[48], derived[104], seed[64];

static __attribute__((noinline)) int measure_prf(int master, int hash)
{
    register uint8_t *sp __asm__("sp");
    volatile uint8_t *below = sp - DEPTH;
    static const byte label_master[] = "extended master secret", label_keys[] = "key expansion";
    int ret;

    for (int i = 0; i < DEPTH; i++) {
        below[i] = 0xA5;
    }
    __asm__ volatile("li s0,0\n li s1,0\n li s2,0\n li s3,0\n li s4,0\n li s5,0\n li s6,0\n li s7,0\n"
                     "li s8,0\n li s9,0\n li s10,0\n li s11,0"
                     ::: "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11");
    if (master) {
        ret = wc_PRF_TLS(derived, 48, pms, 48, label_master, sizeof(label_master) - 1, seed,
                         hash == sha384_mac ? 48 : 32, 1, hash, NULL, DEVID);
    } else {
        ret = wc_PRF_TLS(derived, sizeof(derived), pms, 48, label_keys, sizeof(label_keys) - 1, seed, 64, 1, hash,
                         NULL, DEVID);
    }
    for (int i = 0; i < DEPTH; i++) {
        now[i] = below[i];
    }
    return ret;
}

// How far down the derivations write, and through 'secret' how far down a byte
// depends on the secret
static int prf_reach(int *errors, int *secret)
{
    int deepest = 0;
    *secret = 0;

    for (int master = 0; master < 2; master++) {
        for (int hash = sha256_mac; hash <= sha384_mac; hash++) {
            for (unsigned run = 0; run < 2; run++) {
                fill(pms, sizeof(pms), 41 + run);
                fill(seed, sizeof(seed), 5); // public: the same
                *errors |= measure_prf(master, hash) != 0;
                memcpy(seen[run], now, DEPTH);
            }
            for (int i = 0; i < DEPTH; i++) {
                if (seen[0][i] != 0xA5 && DEPTH - i > deepest) {
                    deepest = DEPTH - i;
                }
                if (seen[0][i] != seen[1][i] && DEPTH - i > *secret) {
                    *secret = DEPTH - i;
                }
            }
        }
    }
    return deepest;
}
#endif

int main(void)
{
    static const int lengths[] = { 16, 240, 241, MOST };
    int left = 0, deepest = 0, errors = 0;
    char line[96];

    errors |= wolfCrypt_Init() | wc_CryptoCb_RegisterDevice(DEVID, device, NULL);
    errors |= wc_AesInit(&aes, NULL, DEVID);
    for (int bytes = 16; bytes <= 32; bytes += 16) {
        for (unsigned l = 0; l < 2 * sizeof(lengths) / sizeof(lengths[0]); l++) {
            aad_size = (l & 1) ? 13 : 5;
            for (int op = 0; op < OPERATIONS; op++) {
                int n = lengths[l / 2], differing = 0, depth = 0;
                for (unsigned run = 0; run < 2; run++) {
                    fill(key, sizeof(key), 11 + run);
                    fill(nonce, sizeof(nonce), 23 + run);
                    fill(plain, n, 37 + run);
                    errors |= wc_AesGcmSetKey(&aes, key, (word32)bytes);
                    memcpy(data, plain, (size_t)n);
                    if (op != ENCRYPT) {
                        errors |= wc_AesGcmEncrypt(&aes, data, data, (word32)n, nonce, 12, tag, 16, aad, aad_size);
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
#ifndef WOLFSSL_NO_TLS12
    // wolf_ecc_scrub_stack() clears more than 4096 bytes below the caller of
    // wolfSSL_connect(). Above the PRF there stand the frames of the handshake,
    // for which this leaves 2048
    int secret = 0;
    int reach = prf_reach(&errors, &secret);
    snprintf(line, sizeof(line), "residue_rv32: errors %d, TLS 1.2 PRF writes %d of 2048, secret %d\n", errors != 0,
             reach, secret);
    put(line);
    left += reach > 2048;
#endif
    return errors ? 2 : left != 0;
}
