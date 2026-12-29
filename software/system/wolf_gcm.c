/*
 * wolf_gcm.c
 *
 * See wolf_gcm.h.
 */
#include <stdint.h>
#include "wolf_gcm.h"
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/aes.h> // GHASH(), private to the library

#ifndef WC_AES_BITSLICED

int wolf_gcm_cipher(wc_CryptoInfo *info)
{
    (void)info;
    return CRYPTOCB_UNAVAILABLE;
}

#else

#define NONCE_BYTES 12
// What the bitsliced AES encrypts in one run
#define BATCH BS_BLOCK_SIZE
// More than the AES below gcm() reaches. How much more is a matter of rv32 -Os
// frames: test/wolf_glue/rv32/run.sh pins it, with a shorter scrub
#ifndef WOLF_GCM_SCRUB_MARGIN
#define WOLF_GCM_SCRUB_MARGIN 0 // for that test only
#endif
#define SCRUB_BYTES (BATCH + 1792 - WOLF_GCM_SCRUB_MARGIN)

// The keystream of the next BS_WORD_SIZE counter blocks. Always a whole batch: in
// a shorter one the library fills the rest with zero blocks, which encrypt to H
static int keystream(Aes *aes, byte *out, const byte *nonce, word32 *counter)
{
    for (int i = 0; i < BATCH; i += WC_AES_BLOCK_SIZE) {
        word32 n = (*counter)++;
        XMEMCPY(out + i, nonce, NONCE_BYTES);
        out[i + 12] = (byte)(n >> 24);
        out[i + 13] = (byte)(n >> 16);
        out[i + 14] = (byte)(n >> 8);
        out[i + 15] = (byte)n;
    }
    return wc_AesEcbEncrypt(aes, out, out, BATCH);
}

// 'expected' is the tag to compare with when decrypting, else NULL and the tag is
// written to 'tag'
static __attribute__((noinline)) int gcm(Aes *aes, byte *out, const byte *in, word32 sz, const byte *nonce,
                                         const byte *aad, word32 aad_size, const byte *expected, byte *tag,
                                         word32 tag_size)
{
    byte stream[BATCH], first[WC_AES_BLOCK_SIZE], hash[WC_AES_BLOCK_SIZE];
    // The caller's may lie in 'out', and every batch needs it
    byte iv[NONCE_BYTES];
    word32 counter = 1; // the block of the tag, then those of the data
    word32 used = WC_AES_BLOCK_SIZE;
    XMEMCPY(iv, nonce, sizeof(iv));
    int ret = keystream(aes, stream, iv, &counter);

    XMEMCPY(first, stream, sizeof(first));
    // The tag is checked before any of 'out' is written. All of it is compared
    if (ret == 0 && expected) {
        byte difference = 0;
        GHASH(&aes->gcm, aad, aad_size, in, sz, hash, sizeof(hash));
        for (word32 i = 0; i < tag_size; i++) {
            difference |= (byte)(hash[i] ^ first[i] ^ expected[i]);
        }
        if (difference) {
            ret = AES_GCM_AUTH_E;
        }
    }
    // Forwards, a byte at a time: 'out' may start before 'in'
    for (word32 done = 0; ret == 0 && done < sz;) {
        if (used == BATCH) {
            ret = keystream(aes, stream, iv, &counter);
            used = 0;
        } else {
            word32 n = (sz - done < BATCH - used) ? sz - done : BATCH - used;
            for (word32 i = 0; i < n; i++) {
                out[done + i] = (byte)(in[done + i] ^ stream[used + i]);
            }
            done += n;
            used += n;
        }
    }
    if (ret == 0 && !expected) {
        GHASH(&aes->gcm, aad, aad_size, out, sz, hash, sizeof(hash));
        for (word32 i = 0; i < tag_size; i++) {
            tag[i] = (byte)(hash[i] ^ first[i]);
        }
    }
    wc_ForceZero(iv, sizeof(iv));
    wc_ForceZero(stream, sizeof(stream));
    wc_ForceZero(first, sizeof(first));
    wc_ForceZero(hash, sizeof(hash));
    return ret;
}

// What the library's AES and GHASH left below gcm(): keystream, round keys mixed
// with it, H
static __attribute__((noinline)) void scrub(void)
{
    byte below[SCRUB_BYTES];
    wc_ForceZero(below, sizeof(below));
}

static int run(Aes *aes, byte *out, const byte *in, word32 sz, const byte *nonce, word32 nonce_size,
               const byte *aad, word32 aad_size, const byte *expected, byte *tag, word32 tag_size)
{
    uintptr_t ahead = (uintptr_t)out - (uintptr_t)in;

    if (nonce_size != NONCE_BYTES || tag_size < WOLFSSL_MIN_AUTH_TAG_SZ || tag_size > WC_AES_BLOCK_SIZE) {
        return CRYPTOCB_UNAVAILABLE;
    }
    if (ahead != 0 && ahead < sz) {
        return BAD_FUNC_ARG;
    }
    // An encryption reads the additional data after it has written all of 'out',
    // and there is no bound on its length to copy it first
    if (!expected && sz && aad_size && (uintptr_t)aad < (uintptr_t)out + sz &&
        (uintptr_t)out < (uintptr_t)aad + aad_size) {
        return BAD_FUNC_ARG;
    }
    if (!WC_AES_KEY_IS_SET(aes)) {
        return MISSING_KEY;
    }
    int ret = gcm(aes, out, in, sz, nonce, aad, aad_size, expected, tag, tag_size);
    scrub();
    return ret;
}

int wolf_gcm_cipher(wc_CryptoInfo *info)
{
    if (info->cipher.enc) {
        return run(info->cipher.aesgcm_enc.aes, info->cipher.aesgcm_enc.out, info->cipher.aesgcm_enc.in,
                   info->cipher.aesgcm_enc.sz, info->cipher.aesgcm_enc.iv, info->cipher.aesgcm_enc.ivSz,
                   info->cipher.aesgcm_enc.authIn, info->cipher.aesgcm_enc.authInSz, NULL,
                   info->cipher.aesgcm_enc.authTag, info->cipher.aesgcm_enc.authTagSz);
    }
    return run(info->cipher.aesgcm_dec.aes, info->cipher.aesgcm_dec.out, info->cipher.aesgcm_dec.in,
               info->cipher.aesgcm_dec.sz, info->cipher.aesgcm_dec.iv, info->cipher.aesgcm_dec.ivSz,
               info->cipher.aesgcm_dec.authIn, info->cipher.aesgcm_dec.authInSz, info->cipher.aesgcm_dec.authTag,
               NULL, info->cipher.aesgcm_dec.authTagSz);
}

#endif
