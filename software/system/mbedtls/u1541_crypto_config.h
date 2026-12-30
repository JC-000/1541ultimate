/* TF-PSA-Crypto 1.1.2 configuration: TLS 1.2/1.3 client, 1541 Ultimate RISC-V. */
#ifndef PSA_CRYPTO_CONFIG_H
#define PSA_CRYPTO_CONFIG_H

#define TF_PSA_CRYPTO_CONFIG_VERSION 0x01000000

/* Key agreement and signature verification (curves below). */
#define PSA_WANT_ALG_ECDH                       1
#define PSA_WANT_ALG_ECDSA                      1
#define PSA_WANT_ALG_RSA_PKCS1V15_SIGN          1
#define PSA_WANT_ALG_RSA_PSS                    1

/* Record protection. */
#define PSA_WANT_ALG_GCM                        1
#define PSA_WANT_ALG_CHACHA20_POLY1305          1

/* Hashes: SHA-256/384 for TLS and X.509; SHA-512 for chains signed with it and for the DRBG seed. */
#define PSA_WANT_ALG_SHA_256                    1
#define PSA_WANT_ALG_SHA_384                    1
#define PSA_WANT_ALG_SHA_512                    1
/* SHA-1 to parse certificates that are signed with it: trust roots that signed themselves so, and the old roots some
 * servers still send along (a TLS 1.3 handshake fails on one Mbed TLS 4.1.2 cannot parse, when it comes last). The
 * verification profile accepts no SHA-1 signature, and the client offers none. */
#define PSA_WANT_ALG_SHA_1                      1

/* Key derivation: TLS 1.2 PRF, TLS 1.3 HKDF, Finished MAC. */
#define PSA_WANT_ALG_HMAC                       1
#define PSA_WANT_ALG_TLS12_PRF                  1
#define PSA_WANT_ALG_HKDF_EXTRACT               1
#define PSA_WANT_ALG_HKDF_EXPAND                1

/* Curves. */
#define PSA_WANT_ECC_SECP_R1_256                1
#define PSA_WANT_ECC_SECP_R1_384                1
#define PSA_WANT_ECC_MONTGOMERY_255             1
/* P-521 to verify signatures that servers' certificates carry (a P-521 root, or an intermediate nobody needs but that
 * would end the handshake if it could not be read). Software only: the field engine has no 521 bits, the driver
 * declines it. The library has no switch for "verify only"; TLS offers no secp521r1 group (tls_engine.c). The
 * signature algorithm ecdsa_secp521r1_sha512 is offered. Not in the build without software ECC. */
#if !defined(U1541_ECC_NO_SOFTWARE_FALLBACK)
#define PSA_WANT_ECC_SECP_R1_521                1
#endif

/* Key types. RSA_KEY_PAIR_BASIC is required by the 4.1.2 config check for
 * ECDHE-RSA although a client never holds an RSA private key. */
#define PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_BASIC    1
#define PSA_WANT_KEY_TYPE_AES                   1
#define PSA_WANT_KEY_TYPE_CHACHA20              1
#define PSA_WANT_KEY_TYPE_HMAC                  1
#define PSA_WANT_KEY_TYPE_DERIVE                1
#define PSA_WANT_KEY_TYPE_RAW_DATA              1
#define PSA_WANT_KEY_TYPE_RSA_PUBLIC_KEY        1
#define PSA_WANT_KEY_TYPE_ECC_PUBLIC_KEY        1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_BASIC    1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_IMPORT   1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_EXPORT   1
#define PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_GENERATE 1

/* PSA core, the internal DRBG (AES-256 CTR_DRBG), and our platform entropy callback.
 * BUILTIN_GET_ENTROPY stays off: it is Unix/Windows only. */
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY

/* Public keys and certificates: parsing only. PEM is off (bundle and tests use DER).
 * MD is the hash layer PK/X.509 use; ASN1 write converts ECDSA signature formats. */
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
/* No MBEDTLS_PK_PARSE_EC_COMPRESSED: a certificate with a compressed point costs a square root in software to
 * parse, and a server chooses what its list holds (tls_verify_guard.h). None of the roots of the table has one
 * (test/tls_engine/root_table_test.c parses them all). The library would turn it on by itself (ECP_C); the copy made by
 * tfpsa_patch takes this: */
#define U1541_NO_COMPRESSED_POINTS
#define MBEDTLS_MD_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

/* Platform: allocator is the firmware's calloc/free (already linker-wrapped onto heap_4). */
#define MBEDTLS_PLATFORM_C

/* Time: certificate dates are checked. Both clocks come from our own functions,
 * because the firmware has no _gettimeofday and no clock_gettime. */
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_PLATFORM_TIME_ALT
#define MBEDTLS_PLATFORM_MS_TIME_ALT
/* The default of the library's time pointer. Without this it is time(), and the
 * firmware's time(NULL) writes to address 0. Returns SNTP UTC, 0 before the first answer. */
#include <time.h>
#ifdef __cplusplus
extern "C" {
#endif
time_t u1541_tls_time(time_t *timer);
#ifdef __cplusplus
}
#endif
#define MBEDTLS_PLATFORM_STD_TIME               u1541_tls_time

/* More than one task will use PSA: FreeRTOS mutexes and condition variables. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT

/* Speed/size: NIST reduction (software ECC is the fallback path); HAVE_ASM has no RISC-V code in
 * bn_mul.h and is kept only as the default. AES tables are computed into RAM, fewer of them. */
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_AES_FEWER_TABLES

/* Sizes: RSA up to 4096 bits; no permanent comb table RAM. ECP_RESTARTABLE must stay
 * off, or verification bypasses PSA drivers. */
#define MBEDTLS_MPI_MAX_SIZE                    512
#define MBEDTLS_ECP_FIXED_POINT_OPTIM           0

/* Volatile keys are limited by the heap, not by a fixed table of slots. */
#define MBEDTLS_PSA_KEY_STORE_DYNAMIC

/* The elliptic curve driver for the field engine (system/ecc_psa_driver.c). The
 * built-in software ECC stays and takes over on an FPGA without the engine. */
#define U1541_ECC_DRIVER_ENABLED

/* Build option: no software ECC at all. Without the engine every elliptic curve
 * operation then fails with PSA_ERROR_NOT_SUPPORTED. For a TLS client only:
 * ECDSA signing is not in the driver. */
#if defined(U1541_ECC_NO_SOFTWARE_FALLBACK)
#define MBEDTLS_PSA_ACCEL_ALG_ECDH                       1
#define MBEDTLS_PSA_ACCEL_ALG_ECDSA                      1
#define MBEDTLS_PSA_ACCEL_ECC_SECP_R1_256                1
#define MBEDTLS_PSA_ACCEL_ECC_SECP_R1_384                1
#define MBEDTLS_PSA_ACCEL_ECC_MONTGOMERY_255             1
#define MBEDTLS_PSA_ACCEL_KEY_TYPE_ECC_PUBLIC_KEY        1
#define MBEDTLS_PSA_ACCEL_KEY_TYPE_ECC_KEY_PAIR_BASIC    1
#define MBEDTLS_PSA_ACCEL_KEY_TYPE_ECC_KEY_PAIR_IMPORT   1
#define MBEDTLS_PSA_ACCEL_KEY_TYPE_ECC_KEY_PAIR_EXPORT   1
#define MBEDTLS_PSA_ACCEL_KEY_TYPE_ECC_KEY_PAIR_GENERATE 1
#endif

/* Off on purpose: PSA key storage and ITS files, FS_IO, self tests, memory buffer
 * allocator, P256-M, Everest, DETERMINISTIC_ECDSA, static key slots. */

#endif /* PSA_CRYPTO_CONFIG_H */
