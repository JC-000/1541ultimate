/* Mbed TLS configuration of the benchmark kit.
 *
 * Only the modules the operations need are enabled. The two variants differ
 * in the elliptic curve settings only (selected with CONFIG=small|default in
 * the Makefile, which defines BENCH_ECP_SMALL):
 *
 *   small    MBEDTLS_ECP_WINDOW_SIZE 2, MBEDTLS_ECP_FIXED_POINT_OPTIM 0
 *            The "small memory" settings described in the PR #936
 *            discussion for the Ultimate's own CPU.
 *   default  MBEDTLS_ECP_WINDOW_SIZE 4, MBEDTLS_ECP_FIXED_POINT_OPTIM 1
 *            The Mbed TLS defaults. The ESP32 sdkconfig files in the
 *            1541ultimate tree also enable FIXED_POINT_OPTIM.
 *
 * MBEDTLS_ECP_NIST_OPTIM is on in both. MBEDTLS_HAVE_ASM is off in both, so
 * every port runs the portable C multiply-accumulate loop.
 */
#ifndef BENCH_MBEDTLS_CONFIG_H
#define BENCH_MBEDTLS_CONFIG_H

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_MD_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_CHACHAPOLY_C

#if BENCH_ECP_SMALL
#define MBEDTLS_ECP_WINDOW_SIZE 2
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#else
#define MBEDTLS_ECP_WINDOW_SIZE 4
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 1
#endif

#endif
