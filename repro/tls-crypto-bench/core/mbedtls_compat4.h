/* Mbed TLS 4.x compatibility for core/ops_classic.c (used with
 * -DBENCH_MBEDTLS_4X, for example by the ESP-IDF port).
 *
 * What changed against 3.6 and what this header does about it:
 *  - The classic APIs the kit calls (ecp, ecdsa, rsa, bignum, gcm, chachapoly,
 *    sha256) are still present but live in <mbedtls/private/...>. The
 *    calls in ops_classic.c are not changed; only the includes are.
 *  - <mbedtls/ecdh.h> is gone. mbedtls_ecdh_compute_shared() is provided here
 *    with the 3.6 body: check the peer point, multiply, reject the point at
 *    infinity, return the X coordinate. The one addition: it runs
 *    mbedtls_ecp_check_pubkey() on the peer point. Mbed TLS 3.6's own
 *    mbedtls_ecdh_compute_shared() does not, because its callers (the ECDH
 *    context) check the point earlier, so this row includes one public-key
 *    check (a few field operations; on P-256 it is small next to the scalar
 *    multiplication) that the host rows do not.
 *  - mbedtls_rsa_import_raw()/mbedtls_rsa_complete() are gone: public-key-only
 *    stand-ins below.
 *  - The legacy hash and AEAD calls bypass the hardware drivers: SHA-256,
 *    SHA-384, AES-GCM and ChaCha20-Poly1305 go through PSA (see below).
 * Vectors, expected values and checks are untouched.
 */
#ifndef BENCH_MBEDTLS_COMPAT4_H
#define BENCH_MBEDTLS_COMPAT4_H

#include "mbedtls/build_info.h"
#include "mbedtls/private/aes.h"
#include "mbedtls/private/bignum.h"
#include "mbedtls/private/chachapoly.h"
#include "mbedtls/private/ecdsa.h"
#include "mbedtls/private/ecp.h"
#include "mbedtls/private/gcm.h"
#include "mbedtls/private/rsa.h"
#include "mbedtls/private/sha256.h"
#include "mbedtls/md.h"
#include "psa/crypto.h"

static inline int mbedtls_ecdh_compute_shared(mbedtls_ecp_group *grp, mbedtls_mpi *z,
                                              const mbedtls_ecp_point *Q, const mbedtls_mpi *d,
                                              int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    int rc;
    mbedtls_ecp_point P;
    mbedtls_ecp_point_init(&P);
    rc = mbedtls_ecp_check_pubkey(grp, Q);
    if (rc == 0) rc = mbedtls_ecp_mul(grp, &P, d, Q, f_rng, p_rng);
    if (rc == 0 && mbedtls_ecp_is_zero(&P)) rc = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    if (rc == 0) rc = mbedtls_mpi_copy(z, &P.MBEDTLS_PRIVATE(X));
    mbedtls_ecp_point_free(&P);
    return rc;
}

/* mbedtls_rsa_import_raw() and mbedtls_rsa_complete() are gone in 4.x (keys
 * come in through PSA). The kit only imports a public key (N, e), so these two
 * stand-ins do exactly that: store N and e, set the length, check the public
 * key. The cached R^2 mod N is still computed on first use in each run, as
 * before. They are not general replacements. */
static inline int mbedtls_rsa_import_raw(mbedtls_rsa_context *ctx,
                                         const unsigned char *N, size_t N_len,
                                         const unsigned char *P, size_t P_len,
                                         const unsigned char *Q, size_t Q_len,
                                         const unsigned char *D, size_t D_len,
                                         const unsigned char *E, size_t E_len)
{
    int rc;
    (void)P; (void)Q; (void)D;
    if (P_len || Q_len || D_len) return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    rc = mbedtls_mpi_read_binary(&ctx->MBEDTLS_PRIVATE(N), N, N_len);
    if (rc == 0) rc = mbedtls_mpi_read_binary(&ctx->MBEDTLS_PRIVATE(E), E, E_len);
    if (rc == 0) ctx->MBEDTLS_PRIVATE(len) = mbedtls_mpi_size(&ctx->MBEDTLS_PRIVATE(N));
    return rc;
}
static inline int mbedtls_rsa_complete(mbedtls_rsa_context *ctx)
{
    return mbedtls_rsa_check_pubkey(ctx);
}

/* Hashes and AEAD go through PSA, the path the product firmware's TLS takes.
 * With Mbed TLS 4.x the legacy mbedtls_sha256()/mbedtls_gcm_*() calls link the
 * builtin software code and bypass the ESP-IDF hardware drivers (SHA engine,
 * AES), so a row measured through them would not show what the firmware gets.
 * The one-shot hash calls of ops_classic.c are therefore mapped to
 * psa_hash_compute(), and BENCH_PSA_AEAD makes ops_classic.c use
 * psa_aead_encrypt() for AES-GCM and ChaCha20-Poly1305. The caller must have
 * run psa_crypto_init(). Which driver a PSA call ends in depends on the
 * build; the port reports it in the result header. */
#define BENCH_PSA_AEAD 1
#define mbedtls_sha512 bench_sha512_oneshot
#define mbedtls_sha256 bench_sha256_oneshot
static inline int bench_sha256_oneshot(const unsigned char *input, size_t ilen,
                                       unsigned char *output, int is224)
{
    size_t olen = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, input, ilen, output, 32, &olen);
    return (!is224 && st == PSA_SUCCESS && olen == 32u) ? 0 : -1;
}
static inline int bench_sha512_oneshot(const unsigned char *input, size_t ilen,
                                       unsigned char *output, int is384)
{
    size_t olen = 0;
    psa_status_t st = psa_hash_compute(is384 ? PSA_ALG_SHA_384 : PSA_ALG_SHA_512, input, ilen,
                                       output, is384 ? 48 : 64, &olen);
    return (st == PSA_SUCCESS && olen == (is384 ? 48u : 64u)) ? 0 : -1;
}

#endif
