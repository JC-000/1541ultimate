/*
 * ecc_fe.h
 *
 * Elliptic curve operations on the field engine (field_engine.h), for short
 * Weierstrass curves y^2 = x^3 - 3x + b with cofactor 1: P-256 and P-384. It depends
 * on no crypto library.
 *
 * All numbers are big endian byte arrays of curve->bytes; a public key is X
 * followed by Y (2 * curve->bytes). The point at infinity has no such form.
 *
 * With a private key, the sequence of engine accesses and the memory addresses used
 * do not depend on the key. Signature verification handles public data only and
 * takes a variable time.
 *
 * The engine must have been enabled by ecc_engine_enable() (ecc_engine.h), else
 * every function returns ECC_FE_UNAVAILABLE. A point computed here is checked
 * against the curve equation before it is returned, and the bytes returned against
 * that point (ECC_FE_ENGINE_ERROR). These checks find engine faults; they are no
 * protection against induced ones. ecdsa_verify and the check of a public key
 * accept only after a second computation, which does not use R^2 or the b loaded
 * for the first, and a zero test that must say no, so that one wrong zero flag
 * cannot turn a refusal into ECC_FE_OK. The two share the modulus and, in verify,
 * the computed point, which must be on the curve. With a private key,
 * the accumulated point is also checked before every addition to be at infinity
 * exactly while the digits of the key say so.
 *
 * The functions take field_engine_lock() themselves. They block the calling task:
 * there is no yield while the engine works. An ecc_fe_t must not be used by two
 * tasks at once.
 */
#ifndef ECC_FE_H
#define ECC_FE_H

#include "field_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ECC_FE_MAX_BYTES 48
#define ECC_FE_MAX_LIMBS (ECC_FE_MAX_BYTES / 4)
#define ECC_FE_TABLE     16 // multiples 0..15 of a point, for windows of 4 bits

typedef struct {
    uint16_t bytes; // of a coordinate and of the group order
    const uint8_t *p, *n, *b, *gx, *gy;
} ecc_fe_curve_t;

extern const ecc_fe_curve_t ecc_fe_p256;
extern const ecc_fe_curve_t ecc_fe_p384;

// Working memory and cached constants; about 5 KB, do not put it on a small stack
typedef struct {
    field_engine_t *fe;
    const ecc_fe_curve_t *curve;
    uint8_t have_p, have_n;
    field_engine_modulus_t p, n;
    // projective points in Montgomery form; public data only
    uint32_t table[2][ECC_FE_TABLE][3][ECC_FE_MAX_LIMBS];
} ecc_fe_t;

typedef enum {
    ECC_FE_OK = 0,
    ECC_FE_UNAVAILABLE = -1,     // no field engine, not enabled, or too narrow for the curve
    ECC_FE_BAD_PUBLIC_KEY = -2,  // coordinate >= p, or not on the curve
    ECC_FE_BAD_PRIVATE_KEY = -3, // not in 1 .. n-1
    ECC_FE_BAD_SIGNATURE = -4,
    ECC_FE_ENGINE_ERROR = -5,
} ecc_fe_result_t;

// 'fe' is set up by ecc_engine_enable(). No engine access.
void ecc_fe_init(ecc_fe_t *ecc, field_engine_t *fe, const ecc_fe_curve_t *curve);

ecc_fe_result_t ecc_fe_validate_public_key(ecc_fe_t *ecc, const uint8_t *public_key);

// public_key = private_key * G. Cleared when the result is not ECC_FE_OK.
ecc_fe_result_t ecc_fe_public_key(ecc_fe_t *ecc, const uint8_t *private_key, uint8_t *public_key);

// shared_x = x coordinate of private_key * peer_public_key, after validating the
// peer key. Cleared when the result is not ECC_FE_OK.
ecc_fe_result_t ecc_fe_ecdh(ecc_fe_t *ecc, const uint8_t *private_key, const uint8_t *peer_public_key,
                            uint8_t *shared_x);

// ECDSA verification; of a hash longer than curve->bytes the leftmost bytes count
ecc_fe_result_t ecc_fe_ecdsa_verify(ecc_fe_t *ecc, const uint8_t *public_key, const uint8_t *hash,
                                    size_t hash_length, const uint8_t *r, const uint8_t *s);

#ifdef __cplusplus
}
#endif

#endif
