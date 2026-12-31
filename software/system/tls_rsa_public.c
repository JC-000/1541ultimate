/*
 * tls_rsa_public.c: see tls_rsa_public.h.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS // the limbs of an mbedtls_mpi
#include <stddef.h>
#include <string.h>
#include "mbedtls/platform.h"
#include "bignum_core.h"
#include "bignum_internal.h"
#include "tls_rsa_public.h"

#define LIMB_BITS (8 * sizeof(mbedtls_mpi_uint))

// The static bound of the working memory: N has no more than this many limbs (checked below), a whole number of them
_Static_assert(MBEDTLS_MPI_MAX_BITS % LIMB_BITS == 0, "MBEDTLS_MPI_MAX_BITS is not a whole number of limbs");

// x = 2x mod N, for x < N
static void double_mod(mbedtls_mpi_uint *x, const mbedtls_mpi_uint *N, size_t n)
{
    mbedtls_mpi_uint carry = mbedtls_mpi_core_add(x, x, x, n);
    if (carry || mbedtls_mpi_core_lt_ct(x, N, n) == MBEDTLS_CT_FALSE) {
        (void) mbedtls_mpi_core_sub(x, x, N, n);
    }
}

int u1541_rsa_public_exp(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *E, const mbedtls_mpi *N,
                         mbedtls_mpi *prec_RR)
{
    size_t bits = mbedtls_mpi_bitlen(N);
    size_t ebits = mbedtls_mpi_bitlen(E);
    if (N->s != 1 || bits < 2 || bits > MBEDTLS_MPI_MAX_BITS || mbedtls_mpi_get_bit(N, 0) == 0 || E->s != 1 || ebits == 0 || ebits > 64 ||
        A->s != 1 || mbedtls_mpi_cmp_abs(A, N) >= 0) {
        return mbedtls_mpi_exp_mod_unsafe(X, A, E, N, prec_RR);
    }

    size_t n = (bits + LIMB_BITS - 1) / LIMB_BITS;
    // a, the result x, R^2, A in Montgomery form, 1, and what montmul needs
    size_t limbs = 5 * n + mbedtls_mpi_core_montmul_working_limbs(n);
    mbedtls_mpi_uint *work = mbedtls_calloc(limbs, sizeof(mbedtls_mpi_uint));
    if (work == NULL) {
        return MBEDTLS_ERR_MPI_ALLOC_FAILED;
    }
    mbedtls_mpi_uint *a = work;
    mbedtls_mpi_uint *x = a + n;
    mbedtls_mpi_uint *rr = x + n;
    mbedtls_mpi_uint *am = rr + n;
    mbedtls_mpi_uint *one = am + n;
    mbedtls_mpi_uint *T = one + n;

    const mbedtls_mpi_uint *m = N->p;
    mbedtls_mpi_uint mm = mbedtls_mpi_core_montmul_init(m);
    memcpy(a, A->p, (A->n < n ? A->n : n) * sizeof(mbedtls_mpi_uint));
    one[0] = 1;

    // R = 2^(n * LIMB_BITS). R * 2^k by doubling from 2^(bits - 1) < N, then each Montgomery square makes R * 2^(2k)
    // of it: k is halved while that leaves it at n or more
    size_t k = n * LIMB_BITS;
    unsigned squares = 0;
    while ((k & 1) == 0 && k / 2 >= n) {
        k /= 2;
        squares++;
    }
    rr[(bits - 1) / LIMB_BITS] = (mbedtls_mpi_uint) 1 << ((bits - 1) % LIMB_BITS);
    for (size_t i = n * LIMB_BITS - (bits - 1) + k; i > 0; i--) {
        double_mod(rr, m, n);
    }
    while (squares--) {
        mbedtls_mpi_core_montmul(rr, rr, rr, n, m, n, mm, T);
    }

    // left to right; the leading 1 of the exponent is A itself
    mbedtls_mpi_core_montmul(am, a, rr, n, m, n, mm, T);
    memcpy(x, am, n * sizeof(mbedtls_mpi_uint));
    int montgomery = 1;
    for (size_t i = ebits - 1; i-- > 0;) {
        mbedtls_mpi_core_montmul(x, x, x, n, m, n, mm, T);
        if (mbedtls_mpi_get_bit(E, i)) {
            // the last multiplication by A instead of A * R also leaves the Montgomery form
            mbedtls_mpi_core_montmul(x, x, i == 0 ? a : am, n, m, n, mm, T);
            montgomery = i != 0;
        }
    }
    if (montgomery) {
        mbedtls_mpi_core_montmul(x, x, one, n, m, n, mm, T);
    }

    // X may be A: it is written only now. (N or E would do here too, but not where the call is handed on: the library's
    // function writes over X before it is done with N)
    int ret = mbedtls_mpi_grow(X, n);
    if (ret == 0) {
        memset(X->p, 0, X->n * sizeof(mbedtls_mpi_uint));
        memcpy(X->p, x, n * sizeof(mbedtls_mpi_uint));
        X->s = 1;
    }
    mbedtls_free(work);
    return ret;
}
