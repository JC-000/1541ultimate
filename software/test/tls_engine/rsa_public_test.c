/*
 * rsa_public_test.c: u1541_rsa_public_exp() (system/tls_rsa_public.c) against the library's
 * mbedtls_mpi_exp_mod_unsafe(), which it stands for: the same return value and the same number, for moduli of many
 * sizes, the exponents certificates carry and those at its limits, the bases at theirs, and the result written over
 * the base.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "mbedtls/private/bignum.h"
#include "bignum_internal.h"
#include "tls_rsa_public.h"

static int checks, failures;
static uint64_t state = 0x1541154115411541ull;

static void fill(unsigned char *p, size_t n)
{
    while (n--) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *p++ = (unsigned char) state;
    }
}

// a random number of exactly that many bits, from a buffer of bytes
static void number(mbedtls_mpi *X, size_t bits)
{
    unsigned char b[520];
    size_t n = (bits + 7) / 8;
    fill(b, n);
    b[0] &= 0xff >> (8 * n - bits);
    b[0] |= 0x80 >> (8 * n - bits);
    if (mbedtls_mpi_read_binary(X, b, n) != 0) {
        failures++;
    }
}

static void one(const mbedtls_mpi *A, const mbedtls_mpi *E, const mbedtls_mpi *N, const char *what, size_t bits)
{
    mbedtls_mpi want, got, alias;
    mbedtls_mpi_init(&want);
    mbedtls_mpi_init(&got);
    mbedtls_mpi_init(&alias);
    int rw = mbedtls_mpi_exp_mod_unsafe(&want, A, E, N, NULL);
    int rg = u1541_rsa_public_exp(&got, A, E, N, NULL);
    int ra = mbedtls_mpi_copy(&alias, A);
    ra = ra ? ra : u1541_rsa_public_exp(&alias, &alias, E, N, NULL);
    checks++;
    if (rw != rg || rw != ra || (rw == 0 && (mbedtls_mpi_cmp_mpi(&want, &got) || mbedtls_mpi_cmp_mpi(&want, &alias)))) {
        failures++;
        printf("FAIL %s, %u bits: %d %d %d\n", what, (unsigned) bits, rw, rg, ra);
    }
    mbedtls_mpi_free(&want);
    mbedtls_mpi_free(&got);
    mbedtls_mpi_free(&alias);
}

int main(void)
{
    static const size_t sizes[] = { 2,  3,  17,  31,  32,  33,   63,   64,   65,   127,  128,  129,  255, 256,
                                    257, 512, 521, 1024, 1025, 2047, 2048, 2049, 3072, 4064, 4095, 4096 };
    mbedtls_mpi N, A, E;
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&A);
    mbedtls_mpi_init(&E);
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t bits = sizes[s];
        for (int round = 0; round < 4; round++) {
            number(&N, bits);
            (void) mbedtls_mpi_set_bit(&N, 0, 1);
            if (round == 1) { // just above a power of two
                (void) mbedtls_mpi_lset(&N, 1);
                (void) mbedtls_mpi_shift_l(&N, bits - 1);
                (void) mbedtls_mpi_add_int(&N, &N, 1);
            } else if (round == 2) { // all ones
                (void) mbedtls_mpi_lset(&N, 1);
                (void) mbedtls_mpi_shift_l(&N, bits);
                (void) mbedtls_mpi_sub_int(&N, &N, 1);
            }
            number(&A, bits);
            (void) mbedtls_mpi_mod_mpi(&A, &A, &N);
            static const int small[] = { 1, 2, 3, 4, 17, 65537, 65536 };
            for (size_t e = 0; e < sizeof small / sizeof small[0]; e++) {
                (void) mbedtls_mpi_lset(&E, small[e]);
                one(&A, &E, &N, "small exponent", bits);
            }
            (void) mbedtls_mpi_lset(&E, 65537);
            (void) mbedtls_mpi_lset(&A, 0);
            one(&A, &E, &N, "base 0", bits);
            (void) mbedtls_mpi_lset(&A, 1);
            one(&A, &E, &N, "base 1", bits);
            (void) mbedtls_mpi_sub_int(&A, &N, 1);
            one(&A, &E, &N, "base N-1", bits);
            one(&N, &E, &N, "base N", bits);
            number(&A, bits);
            (void) mbedtls_mpi_mod_mpi(&A, &A, &N);
            // 64 bits is the longest it computes itself, 65 the library's
            for (size_t ebits = 33; ebits <= 65; ebits += 16) {
                number(&E, ebits);
                one(&A, &E, &N, "long exponent", bits);
            }
            (void) mbedtls_mpi_lset(&E, 0);
            one(&A, &E, &N, "exponent 0", bits);
            (void) mbedtls_mpi_lset(&E, -3);
            one(&A, &E, &N, "negative exponent", bits);
            (void) mbedtls_mpi_lset(&E, 3);
            (void) mbedtls_mpi_set_bit(&N, 0, 0);
            one(&A, &E, &N, "even modulus", bits);
        }
    }
    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&A);
    mbedtls_mpi_free(&E);
    printf("rsa_public_test: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
