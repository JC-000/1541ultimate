/*
 * tls_rsa_public.h
 *
 * The RSA public key operation of Mbed TLS (mbedtls_rsa_public), faster. The library's own computes R^2 mod N by long
 * division each time (a PSA verification starts from the DER key, so nothing is kept), and its exponentiation
 * multiplies for every bit of the exponent, zero bits included: for 65537 and 4096 bits about 8 of 25 million
 * instructions go to the first and about 7 million to the second.
 *
 * The library's file is not changed: extras of it are renamed per object, as for tls_verify_guard.h
 * (tls_soft.mk, test/tls_engine/run_port.sh, both check the object):
 *   drivers/builtin/src/rsa.c   mbedtls_mpi_exp_mod_unsafe -> u1541_rsa_public_exp
 *
 * Public values only: the time taken depends on every argument, as the library's "unsafe" function's does.
 */
#ifndef TLS_RSA_PUBLIC_H
#define TLS_RSA_PUBLIC_H

#include "mbedtls/private/bignum.h"

#ifdef __cplusplus
extern "C" {
#endif

/* X = A^E mod N, as mbedtls_mpi_exp_mod_unsafe(). For anything but an odd N > 1 of at most MBEDTLS_MPI_MAX_BITS bits,
 * 0 <= A < N and 0 < E of at most 64 bits, that function is called and answers (it refuses a longer N). prec_RR is read and written by that function only. X may be A,
 * not N or E. */
int u1541_rsa_public_exp(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *E, const mbedtls_mpi *N,
                         mbedtls_mpi *prec_RR);

#ifdef __cplusplus
}
#endif

#endif
