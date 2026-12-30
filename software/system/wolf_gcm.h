/*
 * wolf_gcm.h
 *
 * AES-GCM of the bitsliced build, for the crypto callback device. TLS 1.3
 * encrypts and decrypts records in place, and there the library runs its
 * bitsliced AES once for every 16 byte block. This gives it full batches: the
 * counters are encrypted in a small buffer and XORed into the data. The block
 * cipher and GHASH are the library's.
 */
#ifndef WOLF_GCM_H
#define WOLF_GCM_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#ifdef __cplusplus
extern "C" {
#endif

// A WC_CIPHER_AES_GCM request. Returns what wc_AesGcmEncrypt() or _Decrypt()
// is to return, or CRYPTOCB_UNAVAILABLE for what is left to the library: a
// nonce that is not 12 bytes, a tag shorter than the library takes, and every call of a build without
// WC_AES_BITSLICED.
//
// 'out' may be 'in', or start before it. An 'out' that starts inside 'in' is
// refused (BAD_FUNC_ARG). Decryption writes nothing before the tag has matched.
// The nonce, the tag and, when decrypting, the additional data may lie anywhere,
// in 'out' too: they are read before it is written. An encryption whose
// additional data overlaps 'out' is refused (BAD_FUNC_ARG).
int wolf_gcm_cipher(wc_CryptoInfo *info);

#ifdef __cplusplus
}
#endif

#endif
