/* Operations built on Mbed TLS: ECDSA/ECDH/X25519/RSA and the bulk
 * primitives. Test vectors are in vectors.h (see tools/gen_vectors.py). */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "bench.h"
#include "vectors.h"

#ifdef BENCH_MBEDTLS_4X
/* Mbed TLS 4.x (TF-PSA-Crypto), as bundled with ESP-IDF 6.x: the legacy
 * APIs moved to mbedtls/private/ and ecdh.h is gone. See that header. */
#include "mbedtls_compat4.h"
#else
#include "mbedtls/aes.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#endif

#include <string.h>

/* BENCH_CORRUPT_VECTORS=1 flips one bit of the expected result of every
 * operation, to show that a wrong vector is reported. See README. */
#ifndef BENCH_CORRUPT_VECTORS
#define BENCH_CORRUPT_VECTORS 0
#endif
static uint8_t flip(uint8_t b) { return (uint8_t)(b ^ (BENCH_CORRUPT_VECTORS ? 1 : 0)); }

/* ---- ECDSA verify --------------------------------------------------- */
/* run(): load the group, load the public key point, parse the DER signature
 * and verify. That is the work of verifying one certificate or one
 * CertificateVerify signature once the key bytes are known. */

static int ecdsa_run(mbedtls_ecp_group_id gid, const uint8_t *pub, size_t publen,
                     const uint8_t *dig, size_t diglen, const uint8_t *sig, size_t siglen)
{
    mbedtls_ecdsa_context c;
    int rc;
    mbedtls_ecdsa_init(&c);
    rc = mbedtls_ecp_group_load(&c.grp, gid);
    if (rc == 0) rc = mbedtls_ecp_point_read_binary(&c.grp, &c.Q, pub, publen);
    if (rc == 0) rc = mbedtls_ecdsa_read_signature(&c, dig, diglen, sig, siglen);
    mbedtls_ecdsa_free(&c);
    return rc;
}

static int setup_ok(void) { return 0; }
static int check_rc0(int rc) { return rc; }

static int p256_run(void)
{
    uint8_t d[32];
    memcpy(d, V_ECDSA_P256_DIGEST, 32);
    d[0] = flip(d[0]);
    return ecdsa_run(MBEDTLS_ECP_DP_SECP256R1, V_ECDSA_P256_PUB, sizeof V_ECDSA_P256_PUB,
                     d, 32, V_ECDSA_P256_SIG, sizeof V_ECDSA_P256_SIG);
}
static int p384_run(void)
{
    uint8_t d[48];
    memcpy(d, V_ECDSA_P384_DIGEST, 48);
    d[0] = flip(d[0]);
    return ecdsa_run(MBEDTLS_ECP_DP_SECP384R1, V_ECDSA_P384_PUB, sizeof V_ECDSA_P384_PUB,
                     d, 48, V_ECDSA_P384_SIG, sizeof V_ECDSA_P384_SIG);
}
const bench_op bench_op_ecdsa_verify_p256 = {"ecdsa_verify_p256", setup_ok, NULL, p256_run, check_rc0, NULL};
const bench_op bench_op_ecdsa_verify_p384 = {"ecdsa_verify_p384", setup_ok, NULL, p384_run, check_rc0, NULL};

/* ---- ECDH / X25519 -------------------------------------------------- */

static uint8_t g_shared[32];
static uint8_t g_pub[65];

static int ecdh_p256_run(void)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point Q;
    mbedtls_mpi d, z;
    int rc;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1);
    if (rc == 0) rc = mbedtls_ecp_point_read_binary(&g, &Q, V_ECDH_P256_PEER, sizeof V_ECDH_P256_PEER);
    if (rc == 0) rc = mbedtls_mpi_read_binary(&d, V_ECDH_P256_PRIV, 32);
    if (rc == 0) rc = mbedtls_ecdh_compute_shared(&g, &z, &Q, &d, bench_rng, NULL);
    if (rc == 0) rc = mbedtls_mpi_write_binary(&z, g_shared, 32);
    mbedtls_ecp_group_free(&g);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&z);
    return rc;
}
static int ecdh_p256_check(int rc)
{
    return rc || memcmp(g_shared, V_ECDH_P256_SHARED, 32) || (BENCH_CORRUPT_VECTORS != 0);
}
const bench_op bench_op_ecdh_p256 = {"ecdh_p256", setup_ok, NULL, ecdh_p256_run, ecdh_p256_check, NULL};

/* Key generation: public = d * G with the generator's comb table. The private
 * scalar is fixed by the vector instead of drawn from an RNG. */
static int ecdh_p256_keygen_run(void)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;
    size_t olen = 0;
    int rc;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1);
    if (rc == 0) rc = mbedtls_mpi_read_binary(&d, V_ECDH_P256_PRIV, 32);
    if (rc == 0) rc = mbedtls_ecp_mul(&g, &Q, &d, &g.G, bench_rng, NULL);
    if (rc == 0) rc = mbedtls_ecp_point_write_binary(&g, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, g_pub, sizeof g_pub);
    mbedtls_ecp_group_free(&g);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    return rc ? rc : (olen == 65 ? 0 : -1);
}
static int ecdh_p256_keygen_check(int rc)
{
    return rc || memcmp(g_pub, V_ECDH_P256_PUB, 65) || (BENCH_CORRUPT_VECTORS != 0);
}
const bench_op bench_op_ecdh_p256_keygen = {"ecdh_p256_keygen", setup_ok, NULL, ecdh_p256_keygen_run, ecdh_p256_keygen_check, NULL};

/* X25519. Private keys are clamped as in RFC 7748 (what the TLS stack's key
 * generation does) and read little endian. */
static void clamp(uint8_t k[32]) { k[0] &= 248; k[31] &= 127; k[31] |= 64; }

static int x25519_run(void)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point Q;
    mbedtls_mpi d, z;
    uint8_t k[32];
    int rc;
    memcpy(k, V_X25519_PRIV, 32);
    clamp(k);
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0) rc = mbedtls_ecp_point_read_binary(&g, &Q, V_X25519_PEER, 32);
    if (rc == 0) rc = mbedtls_mpi_read_binary_le(&d, k, 32);
    if (rc == 0) rc = mbedtls_ecdh_compute_shared(&g, &z, &Q, &d, bench_rng, NULL);
    if (rc == 0) rc = mbedtls_mpi_write_binary_le(&z, g_shared, 32);
    mbedtls_ecp_group_free(&g);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&z);
    return rc;
}
static int x25519_check(int rc)
{
    return rc || memcmp(g_shared, V_X25519_SHARED, 32) || (BENCH_CORRUPT_VECTORS != 0);
}
const bench_op bench_op_x25519 = {"x25519", setup_ok, NULL, x25519_run, x25519_check, NULL};

static int x25519_keygen_run(void)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;
    uint8_t k[32];
    size_t olen = 0;
    int rc;
    memcpy(k, V_X25519_KG_PRIV, 32);
    clamp(k);
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0) rc = mbedtls_mpi_read_binary_le(&d, k, 32);
    if (rc == 0) rc = mbedtls_ecp_mul(&g, &Q, &d, &g.G, bench_rng, NULL);
    if (rc == 0) rc = mbedtls_ecp_point_write_binary(&g, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, g_pub, sizeof g_pub);
    mbedtls_ecp_group_free(&g);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    return rc ? rc : (olen == 32 ? 0 : -1);
}
static int x25519_keygen_check(int rc)
{
    return rc || memcmp(g_pub, V_X25519_KG_PUB, 32) || (BENCH_CORRUPT_VECTORS != 0);
}
const bench_op bench_op_x25519_keygen = {"x25519_keygen", setup_ok, NULL, x25519_keygen_run, x25519_keygen_check, NULL};

/* ---- RSA-3072 verify, PKCS#1 v1.5, SHA-256, e = 65537 ---------------- */
/* run() builds the key from N and e, completes it and verifies, so the
 * Montgomery constants are computed in every run, as for a freshly parsed
 * certificate key. */
static int rsa_run(void)
{
    static const uint8_t e[3] = {0x01, 0x00, 0x01};
    uint8_t d[32];
    mbedtls_rsa_context r;
    int rc;
    memcpy(d, V_RSA3072_DIGEST, 32);
    d[0] = flip(d[0]);
    mbedtls_rsa_init(&r);
    rc = mbedtls_rsa_import_raw(&r, V_RSA3072_N, sizeof V_RSA3072_N, NULL, 0, NULL, 0, NULL, 0, e, 3);
    if (rc == 0) rc = mbedtls_rsa_complete(&r);
    if (rc == 0) rc = mbedtls_rsa_pkcs1_verify(&r, MBEDTLS_MD_SHA256, 32, d, V_RSA3072_SIG);
    mbedtls_rsa_free(&r);
    return rc;
}
const bench_op bench_op_rsa3072_verify = {"rsa3072_verify", setup_ok, NULL, rsa_run, check_rc0, NULL};

/* ---- hashes and AEAD over 1 KiB / 16 KiB ----------------------------- */

#define REC 16384
static uint8_t g_in[REC], g_out[REC], g_dig[64];

static int sha256_setup(void) { bench_pattern(g_in, 1024, 1); return 0; }
static int sha256_run(void) { return mbedtls_sha256(g_in, 1024, g_dig, 0); }
static int sha256_check(int rc) { return rc || memcmp(g_dig, V_SHA256_1K, 32) || (BENCH_CORRUPT_VECTORS != 0); }
const bench_op bench_op_sha256_1k = {"sha256_1k", sha256_setup, NULL, sha256_run, sha256_check, NULL};

static int sha384_setup(void) { bench_pattern(g_in, 1024, 2); return 0; }
static int sha384_run(void) { return mbedtls_sha512(g_in, 1024, g_dig, 1); }
static int sha384_check(int rc) { return rc || memcmp(g_dig, V_SHA384_1K, 48) || (BENCH_CORRUPT_VECTORS != 0); }
const bench_op bench_op_sha384_1k = {"sha384_1k", sha384_setup, NULL, sha384_run, sha384_check, NULL};

/* One 16 KiB record. The key schedule is done in setup(): a TLS connection
 * sets the key once and then protects many records. */
static mbedtls_gcm_context g_gcm;
static uint8_t g_tag[16], g_iv[12], g_aad[13];

static int gcm_setup(void)
{
    uint8_t key[16];
    bench_pattern(key, 16, 3);
    bench_pattern(g_iv, 12, 4);
    bench_pattern(g_aad, 13, 5);
    bench_pattern(g_in, REC, 6);
    mbedtls_gcm_init(&g_gcm);
    return mbedtls_gcm_setkey(&g_gcm, MBEDTLS_CIPHER_ID_AES, key, 128);
}
static int gcm_run(void)
{
    return mbedtls_gcm_crypt_and_tag(&g_gcm, MBEDTLS_GCM_ENCRYPT, REC, g_iv, 12, g_aad, 13, g_in, g_out, 16, g_tag);
}
static int aead_check(int rc, const uint8_t *tag, const uint8_t *ctsha)
{
    uint8_t h[32];
    if (rc) return rc;
    if (mbedtls_sha256(g_out, REC, h, 0)) return 1;
    return memcmp(g_tag, tag, 16) || memcmp(h, ctsha, 32) || (BENCH_CORRUPT_VECTORS != 0);
}
static int gcm_check(int rc) { return aead_check(rc, V_AESGCM_TAG, V_AESGCM_CT_SHA256); }
static void gcm_teardown(void) { mbedtls_gcm_free(&g_gcm); }
const bench_op bench_op_aes128gcm_16k = {"aes128gcm_16k", gcm_setup, NULL, gcm_run, gcm_check, gcm_teardown};

static mbedtls_chachapoly_context g_cp;
static uint8_t g_nonce[12];

static int cp_setup(void)
{
    uint8_t key[32];
    bench_pattern(key, 32, 7);
    bench_pattern(g_nonce, 12, 8);
    bench_pattern(g_aad, 13, 10);
    bench_pattern(g_in, REC, 11);
    mbedtls_chachapoly_init(&g_cp);
    return mbedtls_chachapoly_setkey(&g_cp, key);
}
static int cp_run(void)
{
    return mbedtls_chachapoly_encrypt_and_tag(&g_cp, REC, g_nonce, g_aad, 13, g_in, g_out, g_tag);
}
static int cp_check(int rc) { return aead_check(rc, V_CHACHA_TAG, V_CHACHA_CT_SHA256); }
static void cp_teardown(void) { mbedtls_chachapoly_free(&g_cp); }
const bench_op bench_op_chacha20poly1305_16k = {"chacha20poly1305_16k", cp_setup, NULL, cp_run, cp_check, cp_teardown};
