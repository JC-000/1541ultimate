/*
 * user_settings.h
 *
 * wolfSSL 5.9.6 configuration of the TLS client that runs on the rvlite CPU.
 * Build the library with -DWOLFSSL_USER_SETTINGS and this directory on the
 * include path. The library sources are not changed.
 *
 * A TLS client: 1.3, and 1.2 with ECDHE and an AEAD suite (no CBC, no static RSA
 * or DHE key exchange, no renegotiation, no tickets, no client certificate: a
 * request for one is answered with an empty list). ECC (P-256, P-384) and X25519 exist only as callbacks to
 * the field engine (wolf_ecc_cb.c): the software code for them is not compiled,
 * so an operation that does not reach the engine fails.
 *
 * Switches, all off by default:
 *   WOLF_GLUE_NO_PQ     no ML-KEM-768 and no X25519MLKEM768
 *   WOLF_GLUE_NO_RSA    no RSA verification (most public chains need it)
 *   WOLF_GLUE_MLDSA     ML-DSA verification
 *   WOLF_GLUE_AES_FAST  AES-GCM with table lookups that leak through the cache
 *   WOLF_GLUE_NO_MUL    for a CPU without a hardware multiplier
 *   WOLF_GLUE_NO_TLS12  TLS 1.3 only
 */
#ifndef WOLF_GLUE_USER_SETTINGS_H
#define WOLF_GLUE_USER_SETTINGS_H

/* protocol */
#define WOLFSSL_TLS13
#ifdef WOLF_GLUE_NO_TLS12
  #define WOLFSSL_NO_TLS12
#else
  /* The extended master secret is offered, not required: servers without it are
   * taken, and wolf_ecc_ems() says which a connection is */
  #define HAVE_EXTENDED_MASTER
  /* Sends an empty renegotiation_info and requires the server's; it does not
   * renegotiate. HAVE_SECURE_RENEGOTIATION stays undefined: a HelloRequest is
   * answered with the no_renegotiation warning. The library does that once;
   * wolf_ecc_read() sees to the ones after it, and counts them in ex_data */
  #define HAVE_SERVER_RENEGOTIATION_INFO
  #define HAVE_EX_DATA
#endif
#define NO_OLD_TLS
#define NO_WOLFSSL_SERVER
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI
#define HAVE_HKDF
/* WOLFSSL_NO_CLIENT_AUTH must stay undefined: with it a CertificateRequest is
 * ignored, and a TLS 1.2 server that asks for a certificate, even optionally,
 * ends the handshake. Without it the client answers with an empty Certificate
 * message. It never loads a certificate or a private key, so it sends neither,
 * and no CertificateVerify. */
/* The verify callback is told about the server's certificate when it passes too:
 * an application learns the key of a server from it (wolf_ecc_set_cert_observer) */
#define WOLFSSL_ALWAYS_VERIFY_CB
#define NO_PSK
#define NO_SESSION_CACHE
#define NO_CLIENT_CACHE
/* A server may send certificates that are not on the path to a trusted root,
 * the cross certificate of a new root among them. Without this every one of them
 * has to have a known signer. */
#define WOLFSSL_ALT_CERT_CHAINS
/* The one use: trust mode BUNDLE picks its roots once it has the certificates the
 * server sent. The callback is in place until then, never accepts, takes itself
 * away and suspends the handshake, and the library verifies as it always does
 * (wolf_ecc_connection_anchors). Such a callback that returns 0 REPLACES all
 * verification: wolf_ecc_cb.h forbids setting one anywhere else. */
#define WOLFSSL_CHAIN_VERIFY_CB
/* A self issued certificate without authority key identifier that is loaded as a
 * trust anchor is not asked to prove its own signature: the trust is in its being
 * loaded. One signature check less for 84 of the 112 roots of the table */
#define WOLFSSL_CA_NO_SELF_SIG_VERIFY
/* Serial number 0 is taken in every certificate, not only in a root loaded as an
 * anchor: without it a server that sends such an old root along (archive.org does)
 * cannot be read at all */
#define WOLFSSL_ASN_ALLOW_0_SERIAL

/* platform: all calls on one task, the application does the socket I/O */
/* Unnamed unions in the library's structs, whatever C standard a file is compiled
 * with: the library decides it by __STDC_VERSION__, and a file built as C11 would
 * see another layout of wc_CryptoInfo than one built as C99 */
#define HAVE_ANONYMOUS_INLINE_AGGREGATES 1
#define SINGLE_THREADED
#define WOLFSSL_USER_IO
#define WOLFSSL_NO_SOCK
#define NO_WRITEV
#define NO_FILESYSTEM
#define NO_WOLFSSL_DIR
#define NO_MAIN_DRIVER
#define NO_ERROR_STRINGS
#define WOLFSSL_SMALL_STACK
/* WOLFSSL_SMALL_CERT_VERIFY must stay undefined: with it the signatures of a chain
 * are checked without the device id of the context (asn.c,
 * CheckCertSignature_ex). */

/* A server's name may be one label ("nas"): a server in the home network */
#define WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME
/* The application gives the time (UTC seconds). The firmware's time() must not be
 * used on this CPU. */
#define USER_TIME
#define HAVE_TIME_T_TYPE
#define HAVE_TM_TYPE
#include <time.h>
#ifdef __cplusplus
extern "C" {
#endif
time_t wolf_glue_time(time_t *t);
/* wolf_seed.c: the TRNG, with the second entropy source mixed in */
int wolf_glue_seed(unsigned char *output, unsigned int size);
#ifdef __cplusplus
}
#endif
#define XTIME(t) wolf_glue_time(t)
#define CUSTOM_RAND_GENERATE_SEED wolf_glue_seed

/* hooks */
#define WOLF_CRYPTO_CB
/* For the calls that carry no device id, such as the check of a trust anchor's
 * own signature (asn.c, ConfirmSelfSignature): wolf_ecc_cb.c takes their public
 * key operations. */
#define WOLF_CRYPTO_CB_FIND
#define WOLF_CRYPTO_CB_ONLY_ECC
#define WOLF_CRYPTO_CB_ONLY_CURVE25519

/* public key algorithms */
/* Shortest keys taken from a certificate; the library's own are 1024 and 224. For
 * the RSA keys of a CA the library compares the DER length of the key, not the
 * modulus: the rule for RSA keys is enforced by wolf_ecc_cb.c. */
#define WOLFSSL_MIN_RSA_BITS 2048
#define WOLFSSL_MIN_ECC_BITS 256
#define HAVE_ECC
#define ECC_USER_CURVES /* P-256 and, with the next line, P-384 */
#define HAVE_ECC384
#define HAVE_ECC_DHE
#define HAVE_ECC_VERIFY
/* ECDSA signing is not needed: the client has no certificate. NO_ECC_SIGN is not
 * set all the same, because src/internal.c (EccSign) then calls a function that is
 * not declared, which clang and GCC 14 reject. With ECC in callbacks only, what
 * remains is a wrapper, and the device refuses to sign. */
#define HAVE_ECC_KEY_IMPORT
#define HAVE_ECC_KEY_EXPORT
#define ECC_TIMING_RESISTANT
#define TFM_TIMING_RESISTANT
#define HAVE_CURVE25519
#define SP_WORD_SIZE 32
#define WOLFSSL_SP_SMALL
#ifndef WOLF_GLUE_NO_RSA
  /* in software: the engine does not do RSA */
  #define WOLFSSL_SP_MATH_ALL
  #define WC_RSA_PSS
  #define WOLFSSL_RSA_PUBLIC_ONLY
  #define WC_RSA_BLINDING
  #define SP_INT_BITS 4096
#else
  #define NO_RSA
  #define WOLFSSL_SP_MATH
  #define SP_INT_BITS 384
#endif

#ifndef WOLF_GLUE_NO_PQ
  #define WOLFSSL_HAVE_MLKEM
  #define WOLFSSL_WC_MLKEM
  #define WOLFSSL_PQC_HYBRIDS
  #define WOLFSSL_NO_ML_KEM_512
  #define WOLFSSL_NO_ML_KEM_1024
  #define WOLFSSL_MLKEM_SMALL
  #define WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
  #define WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
#endif
#ifdef WOLF_GLUE_MLDSA
  #define WOLFSSL_HAVE_MLDSA
  #define WOLFSSL_MLDSA_VERIFY_ONLY
  #define WOLFSSL_MLDSA_VERIFY_SMALL_MEM
  #define WOLFSSL_MLDSA_SMALL
#endif
#if !defined(WOLF_GLUE_NO_PQ) || defined(WOLF_GLUE_MLDSA)
  #define WOLFSSL_SHA3
  #define WOLFSSL_SHAKE128
  #define WOLFSSL_SHAKE256
#endif

/* symmetric */
#define HAVE_HASHDRBG
#define HAVE_AESGCM
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_AEAD
#define WOLFSSL_AEAD_ONLY
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define USE_SLOW_SHA512
#define WOLFSSL_AES_SMALL_TABLES
#define WOLFSSL_AES_NO_UNROLL
#define NO_AES_192
#define NO_AES_CBC

/* A table looked up with a secret index takes a time that depends on the secret
 * behind a data cache. AES is therefore bitsliced: no S-box, no table. A word of
 * 16 bits does 16 blocks in one run and makes an Aes of about 8 KB, one for each
 * direction of a connection; the library's default of 32 makes it 31 KB, and 8
 * makes it 2.4 KB but long records a third more work. The library runs one batch
 * per block when it works in place, as TLS 1.3 does, so wolf_gcm.c does GCM for
 * the connections.
 *
 * GHASH uses no table either. GCM_INT_MUL multiplies (32x32 to 64 bits, mul and
 * mulhu on rv32), so it is constant time only if the multiplier of the CPU is:
 * choosing it asserts that for rvlite (multiply.vhd, one combinational
 * expression). Without a hardware multiplier (U2+L; WOLF_GLUE_NO_MUL, and by
 * itself when the compiler is told there is none) GCM_SMALL takes its place, with
 * neither tables nor multiplications, and several times slower.
 *
 * That is AES-GCM only. ChaCha20-Poly1305, which is offered first, is NOT
 * constant time without a hardware multiplier: Poly1305 multiplies, and the
 * software multiplication of libgcc takes a time that depends on the operands
 * (measured on rv32i; the class of CVE-2026-3579). To be decided before any
 * build for such a CPU is used.
 *
 * WOLF_GLUE_AES_FAST gives up both protections for table lookups. */
#ifndef WOLF_GLUE_AES_FAST
  #define WC_AES_BITSLICED
  #define HAVE_AES_ECB /* the bitsliced code needs it */
  #define WC_AES_BS_WORD_SIZE 16
  /* Whether another CPU's multiplier is constant time, or there at all, is not
   * something to assume */
  #if !defined(__riscv) && !defined(RUNS_ON_PC) && !defined(WOLF_GLUE_SERVER_SETTINGS_H) && \
      !defined(WOLF_GLUE_NO_MUL)
    #error "not rvlite: decide on the multiplier (WOLF_GLUE_NO_MUL for GCM_SMALL)"
  #endif
  #if defined(WOLF_GLUE_NO_MUL) || (defined(__riscv) && !defined(__riscv_mul))
    #define GCM_SMALL
  #else
    #define GCM_INT_MUL
    #define GCM_IM_32W /* also in the 64 bit host tests: the code of the device */
  #endif
#else
  /* the line of the rvlite D-cache is 32 bytes (line_dcache.vhd) */
  #define WC_CACHE_LINE_SZ 32
  #define WOLFSSL_AES_NO_TOUCH_LINES
  #define GCM_TABLE_4BIT
#endif

/* not used */
#define NO_OLD_RNGNAME
#define NO_MD4
#define NO_MD5
#define NO_SHA
#define NO_DES3
#define NO_RC4
#define NO_DSA
#define NO_DH
#define NO_PWDBASED
#define NO_CHECK_PRIVATE_KEY
#define WOLFSSL_NO_PEM

#endif
