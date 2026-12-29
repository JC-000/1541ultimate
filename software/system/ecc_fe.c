/*
 * ecc_fe.c
 *
 * See ecc_fe.h.
 *
 * Points are in homogeneous projective coordinates (X:Y:Z), x = X/Z, y = Y/Z,
 * infinity = (0:1:0), with all coordinates in Montgomery form. Addition and doubling
 * are Algorithms 4 and 6 of J. Renes, C. Costello, L. Batina, "Complete addition
 * formulas for prime order elliptic curves" (EUROCRYPT 2016, ePrint 2015/1060), for
 * a = -3. They hold for every pair of points of the group, infinity and equal
 * points included, so there are no special cases to branch on.
 *
 * Multiplication by a private scalar uses a fixed window of 4 bits: four doublings
 * and one addition per digit, zero digits included, with the addend picked from a
 * table by reading all of it (no index or branch depends on the digit). The table
 * is in CPU memory because the engine has no conditional operation and its register
 * numbers are part of the command.
 */
#include <string.h>
#include "ecc_fe.h"

// Engine registers
enum {
    QX, QY, QZ,          // accumulated point
    SX, SY, SZ,          // point to add
    RX, RY, RZ,          // result of a point operation
    T0, T1, T2, T3, T4,  // temporaries
    CB,                  // curve constant b, Montgomery form
    U0,                  // scratch
    V0, V1, V2, V3, V4, V5, // the second computations of a verdict
};

#define MUL(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_MUL, d, a, b)
#define ADD(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_ADD, d, a, b)
#define SUB(d, a, b) FIELD_ENGINE_CMD(FIELD_ENGINE_OP_SUB, d, a, b)
#define CPY(d, a)    FIELD_ENGINE_CMD(FIELD_ENGINE_OP_CPY, d, a, 0)

// Q = Q + S (Algorithm 4)
static const uint32_t point_add[] = {
    MUL(T0, QX, SX), MUL(T1, QY, SY), MUL(T2, QZ, SZ),
    ADD(T3, QX, QY), ADD(T4, SX, SY), MUL(T3, T3, T4),
    ADD(T4, T0, T1), SUB(T3, T3, T4), ADD(T4, QY, QZ),
    ADD(RX, SY, SZ), MUL(T4, T4, RX), ADD(RX, T1, T2),
    SUB(T4, T4, RX), ADD(RX, QX, QZ), ADD(RY, SX, SZ),
    MUL(RX, RX, RY), ADD(RY, T0, T2), SUB(RY, RX, RY),
    MUL(RZ, CB, T2), SUB(RX, RY, RZ), ADD(RZ, RX, RX),
    ADD(RX, RX, RZ), SUB(RZ, T1, RX), ADD(RX, T1, RX),
    MUL(RY, CB, RY), ADD(T1, T2, T2), ADD(T2, T1, T2),
    SUB(RY, RY, T2), SUB(RY, RY, T0), ADD(T1, RY, RY),
    ADD(RY, T1, RY), ADD(T1, T0, T0), ADD(T0, T1, T0),
    SUB(T0, T0, T2), MUL(T1, T4, RY), MUL(T2, T0, RY),
    MUL(RY, RX, RZ), ADD(RY, RY, T2), MUL(RX, T3, RX),
    SUB(RX, RX, T1), MUL(RZ, T4, RZ), MUL(T1, T3, T0),
    ADD(RZ, RZ, T1),
    CPY(QX, RX), CPY(QY, RY), CPY(QZ, RZ),
};

// Q = 2 Q (Algorithm 6)
static const uint32_t point_double[] = {
    MUL(T0, QX, QX), MUL(T1, QY, QY), MUL(T2, QZ, QZ),
    MUL(T3, QX, QY), ADD(T3, T3, T3), MUL(RZ, QX, QZ),
    ADD(RZ, RZ, RZ), MUL(RY, CB, T2), SUB(RY, RY, RZ),
    ADD(RX, RY, RY), ADD(RY, RX, RY), SUB(RX, T1, RY),
    ADD(RY, T1, RY), MUL(RY, RX, RY), MUL(RX, RX, T3),
    ADD(T3, T2, T2), ADD(T2, T2, T3), MUL(RZ, CB, RZ),
    SUB(RZ, RZ, T2), SUB(RZ, RZ, T0), ADD(T3, RZ, RZ),
    ADD(RZ, RZ, T3), ADD(T3, T0, T0), ADD(T0, T3, T0),
    SUB(T0, T0, T2), MUL(T0, T0, RZ), ADD(RY, RY, T0),
    MUL(T0, QY, QZ), ADD(T0, T0, T0), MUL(RZ, T0, RZ),
    SUB(RX, RX, RZ), MUL(RZ, T0, T1), ADD(RZ, RZ, RZ),
    ADD(RZ, RZ, RZ),
    CPY(QX, RX), CPY(QY, RY), CPY(QZ, RZ),
};

#define RUN(list) field_engine_run(list, sizeof(list) / sizeof(list[0]))

static const uint8_t p256_p[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t p256_n[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51 };
static const uint8_t p256_b[32] = {
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b };
static const uint8_t p256_gx[32] = {
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96 };
static const uint8_t p256_gy[32] = {
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5 };

const ecc_fe_curve_t ecc_fe_p256 = { 32, p256_p, p256_n, p256_b, p256_gx, p256_gy };

// FIPS 186-4, appendix D.1.2.4
static const uint8_t p384_p[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff };
static const uint8_t p384_n[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73 };
static const uint8_t p384_b[48] = {
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef };
static const uint8_t p384_gx[48] = {
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7 };
static const uint8_t p384_gy[48] = {
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f };

const ecc_fe_curve_t ecc_fe_p384 = { 48, p384_p, p384_n, p384_b, p384_gx, p384_gy };

// All ones when a == b, for a and b below 2^31, without a branch
static uint32_t equal_mask(uint32_t a, uint32_t b)
{
    uint32_t mask = 0u - (((a ^ b) - 1u) >> 31);
    __asm__ volatile ("" : "+r" (mask)); // keep the compiler from deriving a branch
    return mask;
}

// 1 when a < b, both big endian, in a time that does not depend on the values
static uint32_t less_than(const uint8_t *a, const uint8_t *b, size_t bytes)
{
    uint32_t borrow = 0;
    for (size_t i = bytes; i-- > 0; ) {
        borrow = ((uint32_t)a[i] - b[i] - borrow) >> 31;
    }
    return borrow;
}

// 1 when 0 < a < n
static uint32_t in_range(const uint8_t *a, const uint8_t *n, size_t bytes)
{
    uint32_t any = 0;
    for (size_t i = 0; i < bytes; i++) {
        any |= a[i];
    }
    return less_than(a, n, bytes) & ((0u - any) >> 31);
}

static void write_number(ecc_fe_t *ecc, int reg, const uint8_t *number)
{
    uint32_t limbs[ECC_FE_MAX_LIMBS];
    field_engine_bytes_to_limbs(limbs, number, ecc->curve->bytes);
    field_engine_write_limbs(ecc->fe, reg, limbs);
    field_engine_cleanse(limbs, sizeof(limbs));
}

static void read_number(ecc_fe_t *ecc, int reg, uint8_t *number)
{
    uint32_t limbs[ECC_FE_MAX_LIMBS];
    field_engine_read_limbs(ecc->fe, reg, limbs);
    field_engine_limbs_to_bytes(number, limbs, ecc->curve->bytes);
    field_engine_cleanse(limbs, sizeof(limbs));
}

// The plain number 1, written anew
static void write_one(ecc_fe_t *ecc, int reg)
{
    uint32_t limbs[ECC_FE_MAX_LIMBS] = { 1 };
    field_engine_write_limbs(ecc->fe, reg, limbs);
}

// The number 1 in Montgomery form
static void set_mont_one(int reg)
{
    field_engine_mul(reg, FIELD_ENGINE_REG_R2, FIELD_ENGINE_REG_ONE);
}

static void store_point(ecc_fe_t *ecc, uint32_t entry[3][ECC_FE_MAX_LIMBS], int x)
{
    for (int i = 0; i < 3; i++) {
        field_engine_read_limbs(ecc->fe, x + i, entry[i]);
    }
}

static void load_point(ecc_fe_t *ecc, int x, uint32_t entry[3][ECC_FE_MAX_LIMBS])
{
    for (int i = 0; i < 3; i++) {
        field_engine_write_limbs(ecc->fe, x + i, entry[i]);
    }
}

// Digit i of a big endian number, counted from the top; i is public
static uint32_t digit4(const uint8_t *number, int i)
{
    return (number[i / 2] >> ((i & 1) ? 0 : 4)) & 15u;
}

// Loads table[d], for digit i = d of the secret number, into x, x+1, x+2, reading
// every entry. The digit is read here, after the last call that could make the
// compiler store it on the stack.
static void select_point(ecc_fe_t *ecc, int x, uint32_t table[ECC_FE_TABLE][3][ECC_FE_MAX_LIMBS],
                         const uint8_t *number, int digit_index)
{
    uint32_t point[3][ECC_FE_MAX_LIMBS];
    memset(point, 0, sizeof(point));
    uint32_t digit = digit4(number, digit_index);
    for (uint32_t i = 0; i < ECC_FE_TABLE; i++) {
        uint32_t mask = equal_mask(i, digit);
        for (int c = 0; c < 3; c++) {
            for (int l = 0; l < ecc->fe->limbs; l++) {
                point[c][l] |= table[i][c][l] & mask;
            }
        }
    }
    load_point(ecc, x, point);
    field_engine_cleanse(point, sizeof(point));
}

static void set_infinity(int x)
{
    field_engine_sub(x, FIELD_ENGINE_REG_ONE, FIELD_ENGINE_REG_ONE);
    set_mont_one(x + 1);
    field_engine_cpy(x + 2, x);
}

// Multiples 0..15 of the point in S. Uses Q.
static void build_table(ecc_fe_t *ecc, uint32_t table[ECC_FE_TABLE][3][ECC_FE_MAX_LIMBS])
{
    set_infinity(QX);
    store_point(ecc, table[0], QX);
    store_point(ecc, table[1], SX);
    field_engine_cpy(QX, SX);
    field_engine_cpy(QY, SY);
    field_engine_cpy(QZ, SZ);
    for (int i = 2; i < ECC_FE_TABLE; i++) {
        RUN(point_add);
        store_point(ecc, table[i], QX);
    }
}

// Selects a modulus, computing its constants the first time
static ecc_fe_result_t use_modulus(ecc_fe_t *ecc, field_engine_modulus_t *mod, uint8_t *have,
                                   const uint8_t *number)
{
    field_engine_result_t result;
    if (*have) {
        result = field_engine_select(ecc->fe, mod);
    } else {
        result = field_engine_modulus_prepare(ecc->fe, mod, number, ecc->curve->bytes);
        *have = (result == FIELD_ENGINE_OK);
    }
    return (result == FIELD_ENGINE_OK) ? ECC_FE_OK : ECC_FE_ENGINE_ERROR;
}

// Selects the field of the curve and loads b
static ecc_fe_result_t select_field(ecc_fe_t *ecc)
{
    ecc_fe_result_t result = use_modulus(ecc, &ecc->p, &ecc->have_p, ecc->curve->p);
    if (result == ECC_FE_OK) {
        write_number(ecc, U0, ecc->curve->b);
        field_engine_to_mont(CB, U0);
    }
    return result;
}

// Whether there is an engine that has passed ecc_engine_enable() and whose
// registers are wide enough for the curve
static int enabled(const ecc_fe_t *ecc)
{
    return ecc->fe->available && ecc->fe->tested &&
           8u * ecc->curve->bytes <= ((uint32_t)ecc->fe->word_bits << ecc->fe->stride_bits);
}

// Takes the lock and selects the field, unless there is no usable engine
static ecc_fe_result_t begin(ecc_fe_t *ecc)
{
    if (!enabled(ecc)) {
        return ECC_FE_UNAVAILABLE;
    }
    field_engine_lock();
    return select_field(ecc);
}

// After a failure, compute the field constants again next time: they were cached
// from an engine that may have been wrong then
static void forget_on_failure(ecc_fe_t *ecc, ecc_fe_result_t result)
{
    if (result != ECC_FE_OK) {
        ecc->have_p = 0;
        ecc->have_n = 0;
    }
}

// Whether the affine point in registers x, y (Montgomery form) satisfies the curve
// equation
static int on_curve(ecc_fe_t *ecc, int x, int y)
{
    field_engine_mul(T0, x, x);
    field_engine_mul(T0, T0, x);
    field_engine_sub(T0, T0, x);
    field_engine_sub(T0, T0, x);
    field_engine_sub(T0, T0, x);
    field_engine_add(T0, T0, CB);
    field_engine_mul(T1, y, y);
    field_engine_sub(T1, T1, T0);
    return field_engine_is_zero(ecc->fe, T1);
}

// The curve equation again, for plain numbers x in V0 and y in V1. Both sides carry
// 1/R^2, so it uses neither R^2 nor b as select_field() left it: only the modulus,
// which the caller selects anew, and b and 1 written here. One fault in the
// constants of the engine or in b cannot make this and on_curve() agree on another
// curve. Every step works in place, so a lost command leaves a number which is not
// zero.
static int on_curve_plain(ecc_fe_t *ecc)
{
    write_number(ecc, V2, ecc->curve->b);
    write_one(ecc, V3);
    field_engine_mul(V4, V0, V0);
    field_engine_mul(V4, V4, V0); // x^3 / R^2
    field_engine_mul(V5, V0, V3);
    field_engine_mul(V5, V5, V3); // x / R^2
    field_engine_sub(V4, V4, V5);
    field_engine_sub(V4, V4, V5);
    field_engine_sub(V4, V4, V5);
    field_engine_mul(V2, V2, V3);
    field_engine_mul(V2, V2, V3); // b / R^2
    field_engine_add(V4, V4, V2);
    field_engine_mul(V1, V1, V1);
    field_engine_mul(V1, V1, V3); // y^2 / R^2
    field_engine_sub(V1, V1, V4);
    return field_engine_is_zero(ecc->fe, V1);
}

// S = the affine point (x, y), which must satisfy the curve equation
static ecc_fe_result_t load_public_point(ecc_fe_t *ecc, const uint8_t *public_key)
{
    const size_t bytes = ecc->curve->bytes;

    if (!less_than(public_key, ecc->curve->p, bytes) || !less_than(public_key + bytes, ecc->curve->p, bytes)) {
        return ECC_FE_BAD_PUBLIC_KEY;
    }
    write_number(ecc, SX, public_key);
    write_number(ecc, SY, public_key + bytes);
    field_engine_to_mont(SX, SX);
    field_engine_to_mont(SY, SY);
    set_mont_one(SZ);

    if (!on_curve(ecc, SX, SY)) {
        return ecc->fe->fault ? ECC_FE_ENGINE_ERROR : ECC_FE_BAD_PUBLIC_KEY;
    }
    // One fault must not accept a key: the equation again, for the bytes loaded into
    // other registers, under constants loaded anew, and a zero test of the number 1,
    // which must say no
    ecc_fe_result_t result = use_modulus(ecc, &ecc->p, &ecc->have_p, ecc->curve->p);
    if (result != ECC_FE_OK) {
        return result;
    }
    write_number(ecc, V0, public_key);
    write_number(ecc, V1, public_key + bytes);
    int again = on_curve_plain(ecc);
    if (field_engine_is_zero(ecc->fe, SZ) || !again) {
        return ECC_FE_ENGINE_ERROR;
    }
    return ECC_FE_OK;
}

// Q = scalar * S, in constant time, for a scalar in 1 .. n-1. Q is at infinity
// exactly while all digits so far are zero, as the number they make is below n. A
// command lost in an addition with a point at infinity can leave Q there, or at a
// point off the curve which the doublings take there, and the check of the result
// cannot see that: the multiple of the remaining digits is on the curve. So this is
// compared before every addition (the last one is covered by affine_result()). 0
// when it did not hold.
static int multiply_secret(ecc_fe_t *ecc, const uint8_t *scalar)
{
    uint32_t seen = 0, bad = 0;

    build_table(ecc, ecc->table[0]);
    set_infinity(QX);
    for (int i = 0; i < 2 * ecc->curve->bytes; i++) {
        for (int k = 0; k < 4; k++) {
            RUN(point_double);
        }
        bad |= (uint32_t)field_engine_is_zero(ecc->fe, QZ) ^ (equal_mask(seen, 0) & 1u);
        select_point(ecc, SX, ecc->table[0], scalar, i);
        seen |= digit4(scalar, i);
        RUN(point_add);
    }
    return !bad;
}

// Whether 'number', converted into Montgomery form again, is what reg holds. For a
// result: covers the conversion out of that form, the read of the words and their
// conversion to bytes.
static int matches(ecc_fe_t *ecc, int reg, const uint8_t *number)
{
    write_number(ecc, U0, number);
    field_engine_to_mont(U0, U0);
    field_engine_sub(U0, U0, reg);
    return field_engine_is_zero(ecc->fe, U0);
}

// Affine coordinates of Q, which is not at infinity; y may be NULL. The point is
// checked against the curve equation, and each number returned against the point:
// an engine that computes wrongly (an FPGA without the fix for repeated accesses,
// for one) reports nothing in its status register.
static ecc_fe_result_t affine_result(ecc_fe_t *ecc, uint8_t *x, uint8_t *y)
{
    uint32_t exponent[ECC_FE_MAX_LIMBS];

    if (field_engine_is_zero(ecc->fe, QZ)) {
        return ECC_FE_ENGINE_ERROR; // cannot happen for a scalar in 1 .. n-1
    }
    // 1/Z = Z^(p-2)
    memcpy(exponent, ecc->p.n, sizeof(exponent));
    exponent[0] -= 2; // no borrow: p is odd and its lowest limb is above 1 for these curves
    field_engine_pow(ecc->fe, U0, QZ, exponent);

    field_engine_mul(SX, QX, U0);
    field_engine_mul(SY, QY, U0);
    if (!on_curve(ecc, SX, SY)) {
        return ECC_FE_ENGINE_ERROR;
    }
    field_engine_from_mont(T0, SX);
    read_number(ecc, T0, x);
    if (!matches(ecc, SX, x)) {
        return ECC_FE_ENGINE_ERROR;
    }
    if (y) {
        field_engine_from_mont(T1, SY);
        read_number(ecc, T1, y);
        if (!matches(ecc, SY, y)) {
            return ECC_FE_ENGINE_ERROR;
        }
    }
    // The check above used the b and R^2 the point was computed with: what leaves
    // is checked against the curve with constants loaded anew. y of a shared secret
    // stays in the engine.
    if (use_modulus(ecc, &ecc->p, &ecc->have_p, ecc->curve->p) != ECC_FE_OK) {
        return ECC_FE_ENGINE_ERROR;
    }
    write_number(ecc, V0, x);
    if (y) {
        write_number(ecc, V1, y);
    } else {
        write_one(ecc, V3);
        field_engine_mul(V1, SY, V3);
    }
    return on_curve_plain(ecc) ? ECC_FE_OK : ECC_FE_ENGINE_ERROR;
}

void ecc_fe_init(ecc_fe_t *ecc, field_engine_t *fe, const ecc_fe_curve_t *curve)
{
    memset(ecc, 0, sizeof(*ecc));
    ecc->fe = fe;
    ecc->curve = curve;
}

ecc_fe_result_t ecc_fe_validate_public_key(ecc_fe_t *ecc, const uint8_t *public_key)
{
    ecc_fe_result_t result = begin(ecc);
    if (result == ECC_FE_UNAVAILABLE) {
        return result;
    }
    if (result == ECC_FE_OK) {
        result = load_public_point(ecc, public_key);
    }
    if (field_engine_sync(ecc->fe) != FIELD_ENGINE_OK) {
        result = ECC_FE_ENGINE_ERROR;
    }
    forget_on_failure(ecc, result);
    field_engine_unlock();
    return result;
}

// out_x (and out_y) = private_key * point; a NULL point is the generator. Not
// inlined: field_engine_wipe_stack() has to cover the frames of this function and its callees.
static __attribute__((noinline)) ecc_fe_result_t scalar_multiply(ecc_fe_t *ecc, const uint8_t *private_key, const uint8_t *point,
                                       uint8_t *out_x, uint8_t *out_y)
{
    const size_t bytes = ecc->curve->bytes;
    ecc_fe_result_t result;

    if (!enabled(ecc)) {
        result = ECC_FE_UNAVAILABLE;
    } else if (!in_range(private_key, ecc->curve->n, bytes)) {
        result = ECC_FE_BAD_PRIVATE_KEY;
    } else {
        result = begin(ecc);
        if (result == ECC_FE_OK) {
            if (point) {
                result = load_public_point(ecc, point);
            } else {
                write_number(ecc, SX, ecc->curve->gx);
                write_number(ecc, SY, ecc->curve->gy);
                field_engine_to_mont(SX, SX);
                field_engine_to_mont(SY, SY);
                set_mont_one(SZ);
            }
        }
        if (result == ECC_FE_OK) {
            result = multiply_secret(ecc, private_key) ? affine_result(ecc, out_x, out_y) : ECC_FE_ENGINE_ERROR;
        }
        if (field_engine_wipe(ecc->fe) != FIELD_ENGINE_OK) {
            result = ECC_FE_ENGINE_ERROR;
        }
        forget_on_failure(ecc, result);
        field_engine_unlock();
    }
    if (result != ECC_FE_OK) {
        field_engine_cleanse(out_x, bytes);
        if (out_y) {
            field_engine_cleanse(out_y, bytes);
        }
    }
    return result;
}

ecc_fe_result_t ecc_fe_public_key(ecc_fe_t *ecc, const uint8_t *private_key, uint8_t *public_key)
{
    ecc_fe_result_t result = scalar_multiply(ecc, private_key, NULL, public_key, public_key + ecc->curve->bytes);
    field_engine_wipe_stack();
    return result;
}

ecc_fe_result_t ecc_fe_ecdh(ecc_fe_t *ecc, const uint8_t *private_key, const uint8_t *peer_public_key,
                            uint8_t *shared_x)
{
    ecc_fe_result_t result = scalar_multiply(ecc, private_key, peer_public_key, shared_x, NULL);
    field_engine_wipe_stack();
    return result;
}

// Whether Q, as the multiplication left it, is on the curve: Y^2 Z = X (X^2 - 3 Z^2)
// + b Z^3. One command lost in the last addition, the copy of Z for one, leaves a
// point which is not, and whoever chooses the hash could make its x equal to r.
static int q_on_curve(ecc_fe_t *ecc)
{
    field_engine_mul(T2, QZ, QZ);
    field_engine_mul(T1, QX, QX);
    field_engine_sub(T1, T1, T2);
    field_engine_sub(T1, T1, T2);
    field_engine_sub(T1, T1, T2);
    field_engine_mul(T1, T1, QX);
    field_engine_mul(T2, T2, QZ);
    field_engine_mul(T2, T2, CB);
    field_engine_add(T1, T1, T2);
    field_engine_mul(T0, QY, QY);
    field_engine_mul(T0, T0, QZ);
    field_engine_sub(T0, T0, T1);
    return field_engine_is_zero(ecc->fe, T0);
}

// Whether x(Q) equals candidate modulo p, without inverting Z, for Q not at
// infinity: ECC_FE_OK, ECC_FE_BAD_SIGNATURE, or ECC_FE_ENGINE_ERROR. It accepts on
// two differences computed apart, which must both be zero, and a zero test of Z,
// which must say no, so that no one flipped or stuck zero flag gives OK. Only the
// first difference uses R^2.
static ecc_fe_result_t x_equals(ecc_fe_t *ecc, const uint8_t *candidate)
{
    write_number(ecc, U0, candidate);
    field_engine_to_mont(U0, U0);
    field_engine_mul(U0, U0, QZ);
    field_engine_sub(U0, QX, U0);
    if (!field_engine_is_zero(ecc->fe, U0)) {
        return ECC_FE_BAD_SIGNATURE;
    }
    // The same difference without R^2, so that a wrong R^2 cannot make both agree
    write_number(ecc, T0, candidate);
    write_one(ecc, V0);
    field_engine_mul(T0, T0, QZ); // candidate Z
    field_engine_mul(T1, QX, V0); // X
    field_engine_sub(T1, T0, T1);
    int again = field_engine_is_zero(ecc->fe, T1);
    // also the second look at infinity, where X and Z are zero and any candidate fits
    int infinity = field_engine_is_zero(ecc->fe, QZ);
    return (again && !infinity) ? ECC_FE_OK : ECC_FE_ENGINE_ERROR;
}

// Whether u s = c modulo the group order, which is selected, for u as the CPU has
// it: an engine command lost on the way to u leaves a number there that whoever
// made the signature can know in advance, and then x(Q) = r can be arranged. Both
// sides carry one factor 1/R, so neither R^2 nor the engine's number 1 is used.
// Decided on two differences computed apart, each from numbers written anew.
static int product_holds(ecc_fe_t *ecc, const uint8_t *u, const uint8_t *s, const uint8_t *c)
{
    int holds = 1;

    for (int pass = 0; pass < 2; pass++) {
        write_number(ecc, V0, u);
        write_number(ecc, V1, s);
        write_number(ecc, V2, c); // may be above the order: the product is still reduced
        write_one(ecc, V3);
        field_engine_mul(V0, V0, V1); // u s / R
        field_engine_mul(V2, V2, V3); // c / R
        // the differences in both orders; a lost SUB leaves a product, not zero
        const int d = pass ? V2 : V0;
        field_engine_sub(d, d, pass ? V0 : V2);
        holds &= field_engine_is_zero(ecc->fe, d);
    }
    return holds;
}

static ecc_fe_result_t verify_locked(ecc_fe_t *ecc, const uint8_t *public_key, const uint8_t *z,
                                     const uint8_t *r, const uint8_t *s)
{
    const ecc_fe_curve_t *curve = ecc->curve;
    const size_t bytes = curve->bytes;
    uint8_t u1[ECC_FE_MAX_BYTES], u2[ECC_FE_MAX_BYTES];
    uint32_t exponent[ECC_FE_MAX_LIMBS];

    ecc_fe_result_t result = load_public_point(ecc, public_key);
    if (result != ECC_FE_OK) {
        return result; // before spending time on the rest
    }

    // u1 = z / s, u2 = r / s modulo the group order
    result = use_modulus(ecc, &ecc->n, &ecc->have_n, curve->n);
    if (result != ECC_FE_OK) {
        return result;
    }
    write_number(ecc, T0, s);
    field_engine_to_mont(T1, T0);
    memcpy(exponent, ecc->n.n, sizeof(exponent));
    exponent[0] -= 2; // as above, no borrow
    field_engine_pow(ecc->fe, T2, T1, exponent);
    write_number(ecc, T0, z);        // may be above n: the product is still reduced
    field_engine_mul(T3, T0, T2);
    read_number(ecc, T3, u1);
    write_number(ecc, T0, r);
    field_engine_mul(T3, T0, T2);
    read_number(ecc, T3, u2);
    if (!product_holds(ecc, u1, s, z) || !product_holds(ecc, u2, s, r)) {
        return ECC_FE_ENGINE_ERROR;
    }

    // Q = u1 G + u2 P, variable time
    // S (the public point) and b are still in their registers
    result = use_modulus(ecc, &ecc->p, &ecc->have_p, curve->p);
    if (result != ECC_FE_OK) {
        return result;
    }
    build_table(ecc, ecc->table[1]);
    write_number(ecc, SX, curve->gx);
    write_number(ecc, SY, curve->gy);
    field_engine_to_mont(SX, SX);
    field_engine_to_mont(SY, SY);
    set_mont_one(SZ);
    build_table(ecc, ecc->table[0]);

    set_infinity(QX);
    for (int i = 0; i < 2 * (int)bytes; i++) {
        for (int k = 0; k < 4; k++) {
            RUN(point_double);
        }
        uint32_t d1 = digit4(u1, i);
        uint32_t d2 = digit4(u2, i);
        if (d1) {
            load_point(ecc, SX, ecc->table[0][d1]);
            RUN(point_add);
        }
        if (d2) {
            load_point(ecc, SX, ecc->table[1][d2]);
            RUN(point_add);
        }
    }

    if (field_engine_is_zero(ecc->fe, QZ)) {
        return ECC_FE_BAD_SIGNATURE;
    }
    if (!q_on_curve(ecc)) {
        return ECC_FE_ENGINE_ERROR;
    }
    // x(Q) mod n == r: x(Q) is r or, when that is still below p, r + n
    result = x_equals(ecc, r);
    if (result != ECC_FE_BAD_SIGNATURE) {
        return result;
    }
    uint8_t sum[ECC_FE_MAX_BYTES];
    uint32_t carry = 0;
    for (size_t i = bytes; i-- > 0; ) {
        uint32_t v = (uint32_t)r[i] + curve->n[i] + carry;
        sum[i] = (uint8_t)v;
        carry = v >> 8;
    }
    if (!carry && less_than(sum, curve->p, bytes)) {
        return x_equals(ecc, sum);
    }
    return ECC_FE_BAD_SIGNATURE;
}

ecc_fe_result_t ecc_fe_ecdsa_verify(ecc_fe_t *ecc, const uint8_t *public_key, const uint8_t *hash,
                                    size_t hash_length, const uint8_t *r, const uint8_t *s)
{
    const size_t bytes = ecc->curve->bytes;
    uint8_t z[ECC_FE_MAX_BYTES] = { 0 };

    if (!enabled(ecc)) {
        return ECC_FE_UNAVAILABLE;
    }
    if (!in_range(r, ecc->curve->n, bytes) || !in_range(s, ecc->curve->n, bytes)) {
        return ECC_FE_BAD_SIGNATURE;
    }
    if (hash_length >= bytes) {
        memcpy(z, hash, bytes);
    } else if (hash_length) {
        memcpy(z + bytes - hash_length, hash, hash_length);
    }

    ecc_fe_result_t result = begin(ecc);
    if (result == ECC_FE_OK) {
        result = verify_locked(ecc, public_key, z, r, s);
    }
    if (field_engine_sync(ecc->fe) != FIELD_ENGINE_OK) {
        result = ECC_FE_ENGINE_ERROR;
    }
    forget_on_failure(ecc, result);
    field_engine_unlock();
    return result;
}
