/*
 * x25519_fe.h
 *
 * X25519 (RFC 7748) on the field engine (field_engine.h). It depends on no crypto
 * library. Keys and the shared secret are 32 byte strings as in the RFC, little
 * endian; any private key is clamped as the RFC says, the top bit of a peer value
 * is ignored and values from p to 2^255 - 1 are taken modulo p.
 *
 * With a private key, the sequence of engine accesses and the memory addresses used
 * do not depend on the key.
 *
 * As the functions of ecc_fe.h: the engine must have been enabled by
 * ecc_engine_enable(), the result is checked before it is returned (which does not
 * cover the scalar the engine was made to use, see x25519_fe.c), the calling task
 * is blocked, and an x25519_fe_t must not be used by two tasks at once.
 */
#ifndef X25519_FE_H
#define X25519_FE_H

#include "ecc_fe.h"

#ifdef __cplusplus
extern "C" {
#endif

#define X25519_FE_BYTES 32

typedef struct {
    field_engine_t *fe;
    uint8_t have_p;
    field_engine_modulus_t p;
} x25519_fe_t;

void x25519_fe_init(x25519_fe_t *x25519, field_engine_t *fe); // no engine access

// public_key = X25519(private_key, 9). Cleared when the result is not ECC_FE_OK.
ecc_fe_result_t x25519_fe_public_key(x25519_fe_t *x25519, const uint8_t *private_key, uint8_t *public_key);

// shared = X25519(private_key, peer_public_key). A peer value of small order gives
// an all zero secret, which RFC 8446 section 7.4.2 requires to be refused: the
// result is ECC_FE_BAD_PUBLIC_KEY. Cleared when the result is not ECC_FE_OK.
ecc_fe_result_t x25519_fe_shared_secret(x25519_fe_t *x25519, const uint8_t *private_key,
                                        const uint8_t *peer_public_key, uint8_t *shared);

#ifdef __cplusplus
}
#endif

#endif
