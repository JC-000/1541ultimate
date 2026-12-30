/*
 * x25519_fe.c
 *
 * See x25519_fe.h.
 *
 * The ladder and the constant a24 = (486662 - 2) / 4 are those of RFC 7748 section
 * 5. All coordinates are in Montgomery form. The conditional swap is done on the
 * engine: d = (a - b) * swap, a -= d, b += d, where the register 'swap' holds 0 or
 * the Montgomery form of 1. The CPU only writes that register, so no coordinate
 * passes through CPU memory and the accesses are the same for both values.
 *
 * Check of the result: the ladder ends with u(kP) = X2/Z2 and u((k+1)P) = X3/Z3.
 * For x1 = u(P), x2 and x3 satisfy
 *     (x1 - x2)^2 x3^2 - 2 ((x1 x2 + 1)(x1 + x2) + 2A x1 x2) x3 + (x1 x2 - 1)^2 = 0
 * because x(P+Q) and x(P-Q) have that sum and product (P. L. Montgomery, "Speeding
 * the Pollard and elliptic curve methods of factorization", 1987; C. Costello,
 * B. Smith, "Montgomery curves and their arithmetic", 2017). It holds for u on the
 * curve and on its twist, so peer values are covered too, and needs no y.
 *
 * That relation holds for whatever u is in X1 and whatever scalar the ladder ran
 * over, so three more things are compared: the points after the first step with
 * what bit 254 of the scalar makes them, u loaded a second time with X1, and the
 * bytes returned, converted back, with the checked quotient.
 *
 * Nor does it cover a24: with a wrong one the ladder runs on another curve, and for
 * a peer of small order there the relation still holds, so that the result follows
 * the key. a24 is therefore compared with 121665 after the ladder has used it.
 */
#include <string.h>
#include "x25519_fe.h"

#define LIMBS (X25519_FE_BYTES / 4)

// Engine registers
enum {
    X1,             // u of the input point
    X2, Z2, X3, Z3, // the two points of the ladder
    A, AA, B, BB, E, C, D, DA, CB,
    SWAP,           // 0, or 1 in Montgomery form
    A24,            // 121665
    TWO_A,          // 2 * 486662
    T0, T1, T2,
    U0,             // scratch
};

#define MUL(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_MUL, d, a, b)
#define ADD(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_ADD, d, a, b)
#define SUB(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_SUB, d, a, b)

// Swap X2 with X3 and Z2 with Z3 when SWAP is set, then one step of the ladder
static const uint32_t ladder_step[] = {
    SUB(T0, X2, X3), MUL(T1, T0, SWAP), SUB(X2, X2, T1), ADD(X3, X3, T1),
    SUB(T0, Z2, Z3), MUL(T1, T0, SWAP), SUB(Z2, Z2, T1), ADD(Z3, Z3, T1),
    ADD(A, X2, Z2),  MUL(AA, A, A),     SUB(B, X2, Z2),  MUL(BB, B, B),
    SUB(E, AA, BB),  ADD(C, X3, Z3),    SUB(D, X3, Z3),  MUL(DA, D, A),
    MUL(CB, C, B),   ADD(T0, DA, CB),   MUL(X3, T0, T0), SUB(T0, DA, CB),
    MUL(T1, T0, T0), MUL(Z3, X1, T1),   MUL(X2, AA, BB), MUL(T0, A24, E),
    ADD(T0, AA, T0), MUL(Z2, E, T0),
};
#define SWAP_ONLY 8 // the first commands of ladder_step

// T0 = the relation between X1, X2/Z2 and X3/Z3, zero when it holds
static const uint32_t ladder_check[] = {
    MUL(T0, X1, Z2), SUB(T0, T0, X2), MUL(T0, T0, X3), MUL(T0, T0, T0), // ((x1 z2 - x2) x3)^2
    MUL(T1, X1, X2), SUB(T1, T1, Z2), MUL(T1, T1, Z3), MUL(T1, T1, T1), // ((x1 x2 - z2) z3)^2
    ADD(T0, T0, T1),
    MUL(T1, X1, X2), ADD(T1, T1, Z2), MUL(T2, X1, Z2), ADD(T2, T2, X2),
    MUL(T1, T1, T2),                                                    // (x1 x2 + z2)(x1 z2 + x2)
    MUL(T2, X1, X2), MUL(T2, T2, Z2), MUL(T2, T2, TWO_A), ADD(T1, T1, T2),
    MUL(T1, T1, X3), MUL(T1, T1, Z3), ADD(T1, T1, T1),
    SUB(T0, T0, T1),
};

#define RUN(list, count) field_engine_run(list, count)
#define COUNT(list) (sizeof(list) / sizeof(list[0]))

// 2^255 - 19, big endian
static const uint8_t p25519[X25519_FE_BYTES] = {
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed };

// The u of small order on the curve and its twist, bit 255 clear, little endian:
// 0, 1, the two of order 8, p - 1, p and p + 1. For these the secret is zero with
// every key.
static const uint8_t small_order[7][X25519_FE_BYTES] = {
    { 0x00 },
    { 0x01 },
    { 0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
      0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00 },
    { 0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
      0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57 },
    { 0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
    { 0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
    { 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f },
};

// Whether the peer value, which is public, has small order. Decided before the
// engine is used: the ladder and the quotient have no check that would keep one
// fault from turning the zero secret into another.
static int has_small_order(const uint8_t *peer)
{
    uint8_t u[X25519_FE_BYTES];

    memcpy(u, peer, sizeof(u));
    u[31] &= 0x7F; // as load_u()
    for (int i = 0; i < 7; i++) {
        if (!memcmp(u, small_order[i], sizeof(u))) {
            return 1;
        }
    }
    return 0;
}

static void load_le(uint32_t *limbs, const uint8_t *bytes)
{
    for (int i = 0; i < LIMBS; i++) {
        limbs[i] = (uint32_t)bytes[4 * i] | ((uint32_t)bytes[4 * i + 1] << 8) |
                   ((uint32_t)bytes[4 * i + 2] << 16) | ((uint32_t)bytes[4 * i + 3] << 24);
    }
}

// reg = a small public number, as it is
static void write_small(x25519_fe_t *x25519, int reg, uint32_t value)
{
    uint32_t limbs[LIMBS] = { value };
    field_engine_write_limbs(x25519->fe, reg, limbs);
}

// reg = a small public number in Montgomery form
static void set_constant(x25519_fe_t *x25519, int reg, uint32_t value)
{
    write_small(x25519, U0, value);
    field_engine_to_mont(reg, U0);
}

// reg = u of the peer in Montgomery form; a NULL peer is the base point, u = 9
static void load_u(x25519_fe_t *x25519, int reg, const uint8_t *peer)
{
    uint32_t limbs[LIMBS] = { 9 };

    if (peer) {
        load_le(limbs, peer);
        limbs[LIMBS - 1] &= 0x7FFFFFFFu;
    }
    // may be p or more: the product in to_mont is still fully reduced
    field_engine_write_limbs(x25519->fe, U0, limbs);
    field_engine_to_mont(reg, U0);
}

// Whether X1 still is u of the peer
static int u_loaded(x25519_fe_t *x25519, const uint8_t *peer)
{
    load_u(x25519, T0, peer);
    field_engine_sub(T0, T0, X1);
    return field_engine_is_zero(x25519->fe, T0);
}

// Whether A24 still holds 121665 in Montgomery form. A24 times the plain number 1
// is 121665 as written, so neither R^2 nor the engine's number 1 is used, and a
// wrong R^2 or modulus does not pass either. Decided on two differences computed
// apart, each from numbers written anew. Nothing writes A24 after the ladder.
static int a24_holds(x25519_fe_t *x25519)
{
    for (int pass = 0; pass < 2; pass++) {
        write_small(x25519, U0, 121665);
        write_small(x25519, T1, 1);
        field_engine_mul(T0, A24, T1);
        // the differences in both orders; a lost SUB leaves 121665, not zero
        const int d = pass ? U0 : T0;
        field_engine_sub(d, d, pass ? T0 : U0);
        if (!field_engine_is_zero(x25519->fe, d)) {
            return 0;
        }
    }
    return 1;
}

static void write_swap(x25519_fe_t *x25519, uint32_t swap)
{
    // 2^256 mod p = 38, the number 1 in Montgomery form
    uint32_t limbs[LIMBS] = { 38u & (0u - swap) };
    field_engine_write_limbs(x25519->fe, SWAP, limbs);
    field_engine_cleanse(limbs, sizeof(limbs));
}

// Bit 254 of a clamped scalar is 1, so the first step must leave u(P) in X3/Z3 and
// twice P in X2/Z2, whatever the key. Twice P is at infinity (Z2 = 0) only for
// u = 0. Three zero tests when the step holds, on T0, Z2 and X1. Each result is used
// at once where it can be: it comes from secret numbers, and one kept across a call
// is stored on the stack.
static int first_step_holds(x25519_fe_t *x25519)
{
    field_engine_t *fe = x25519->fe;

    field_engine_mul(T0, X1, Z3);
    field_engine_sub(T0, T0, X3);
    if (!field_engine_is_zero(fe, T0)) {
        return 0;
    }
    int infinity = field_engine_is_zero(fe, Z2);
    int u_is_zero = field_engine_is_zero(fe, X1);
    return (infinity ^ 1) | u_is_zero;
}

// X2/Z2 = k u(P) and X3/Z3 = (k + 1) u(P) for u(P) in X1. 0 when the first step
// did not give what it must: the relation checked at the end cannot see that.
static int ladder(x25519_fe_t *x25519, const uint8_t *k)
{
    uint32_t swap = 0;

    set_constant(x25519, X2, 1);
    field_engine_sub(Z2, X2, X2);
    field_engine_cpy(X3, X1);
    field_engine_cpy(Z3, X2);
    for (int t = 254; t >= 0; t--) {
        uint32_t bit = (k[t / 8] >> (t % 8)) & 1u;
        write_swap(x25519, swap ^ bit);
        swap = bit;
        RUN(ladder_step, COUNT(ladder_step));
        if (t == 254 && !first_step_holds(x25519)) {
            return 0;
        }
    }
    write_swap(x25519, swap);
    RUN(ladder_step, SWAP_ONLY);
    return 1;
}

// out = X2/Z2, after checking the ladder and then the quotient
static ecc_fe_result_t affine_result(x25519_fe_t *x25519, uint8_t *out)
{
    uint32_t exponent[FIELD_ENGINE_MAX_LIMBS], limbs[LIMBS];
    field_engine_t *fe = x25519->fe;

    RUN(ladder_check, COUNT(ladder_check));
    if (!field_engine_is_zero(fe, T0)) {
        return ECC_FE_ENGINE_ERROR;
    }
    // u = X2 Z2^(p-2), which is 0 for Z2 = 0 (a peer value of small order)
    memcpy(exponent, x25519->p.n, sizeof(exponent));
    exponent[0] -= 2;
    field_engine_pow(fe, U0, Z2, exponent);
    field_engine_mul(T0, X2, U0);
    if (!field_engine_is_zero(fe, Z2)) {
        field_engine_mul(T1, T0, Z2);
        field_engine_sub(T1, T1, X2);
        if (!field_engine_is_zero(fe, T1)) {
            return ECC_FE_ENGINE_ERROR;
        }
    }
    // not in place: a repeated command would divide by R a second time
    field_engine_from_mont(T1, T0);
    field_engine_read_limbs(fe, T1, limbs);
    for (int i = 0; i < LIMBS; i++) {
        out[4 * i] = (uint8_t)limbs[i];
        out[4 * i + 1] = (uint8_t)(limbs[i] >> 8);
        out[4 * i + 2] = (uint8_t)(limbs[i] >> 16);
        out[4 * i + 3] = (uint8_t)(limbs[i] >> 24);
    }
    // the bytes returned, in Montgomery form again, must be the quotient in T0
    load_le(limbs, out);
    field_engine_write_limbs(fe, U0, limbs);
    field_engine_to_mont(T1, U0);
    field_engine_sub(T1, T1, T0);
    field_engine_cleanse(limbs, sizeof(limbs));
    return field_engine_is_zero(fe, T1) ? ECC_FE_OK : ECC_FE_ENGINE_ERROR;
}

void x25519_fe_init(x25519_fe_t *x25519, field_engine_t *fe)
{
    memset(x25519, 0, sizeof(*x25519));
    x25519->fe = fe;
}

static ecc_fe_result_t select_field(x25519_fe_t *x25519)
{
    field_engine_result_t result;

    if (x25519->have_p) {
        result = field_engine_select(x25519->fe, &x25519->p);
    } else {
        result = field_engine_modulus_prepare(x25519->fe, &x25519->p, p25519, sizeof(p25519));
        x25519->have_p = (result == FIELD_ENGINE_OK);
    }
    return (result == FIELD_ENGINE_OK) ? ECC_FE_OK : ECC_FE_ENGINE_ERROR;
}

// out = private_key * peer; a NULL peer is the base point, u = 9. Not inlined:
// field_engine_wipe_stack() has to cover the frames of this function and its callees.
static __attribute__((noinline)) ecc_fe_result_t x25519_multiply(x25519_fe_t *x25519, const uint8_t *private_key,
                                                                 const uint8_t *peer, uint8_t *out)
{
    field_engine_t *fe = x25519->fe;
    uint8_t k[X25519_FE_BYTES];
    ecc_fe_result_t result;

    if (!fe->available || !fe->tested) {
        result = ECC_FE_UNAVAILABLE;
    } else if (peer && has_small_order(peer)) {
        result = ECC_FE_BAD_PUBLIC_KEY;
    } else {
        memcpy(k, private_key, sizeof(k));
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        field_engine_lock();
        result = select_field(x25519);
        if (result == ECC_FE_OK) {
            load_u(x25519, X1, peer);
            set_constant(x25519, A24, 121665);
            set_constant(x25519, TWO_A, 2 * 486662);
            int started = ladder(x25519, k);
            result = started && u_loaded(x25519, peer) && a24_holds(x25519) ? affine_result(x25519, out)
                                                                           : ECC_FE_ENGINE_ERROR;
        }
        if (field_engine_wipe(fe) != FIELD_ENGINE_OK) {
            result = ECC_FE_ENGINE_ERROR;
        }
        if (result != ECC_FE_OK) {
            x25519->have_p = 0; // computed again by an engine that may work by then
        }
        field_engine_unlock();
        field_engine_cleanse(k, sizeof(k));
    }
    if (result == ECC_FE_OK) {
        uint8_t any = 0;
        for (int i = 0; i < X25519_FE_BYTES; i++) {
            any |= out[i];
        }
        if (!any) {
            result = ECC_FE_BAD_PUBLIC_KEY;
        }
    }
    if (result != ECC_FE_OK) {
        field_engine_cleanse(out, X25519_FE_BYTES);
    }
    return result;
}

ecc_fe_result_t x25519_fe_public_key(x25519_fe_t *x25519, const uint8_t *private_key, uint8_t *public_key)
{
    ecc_fe_result_t result = x25519_multiply(x25519, private_key, NULL, public_key);
    field_engine_wipe_stack();
    return result;
}

ecc_fe_result_t x25519_fe_shared_secret(x25519_fe_t *x25519, const uint8_t *private_key,
                                        const uint8_t *peer_public_key, uint8_t *shared)
{
    ecc_fe_result_t result = x25519_multiply(x25519, private_key, peer_public_key, shared);
    field_engine_wipe_stack();
    return result;
}
