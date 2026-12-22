/* ML-KEM-768 (mlkem-native, portable C) and the Keccak primitives of the
 * same library. */
#include "bench.h"
#include "vectors.h"
#include "mlkem_native.h"

#include <string.h>

/* Internal symbols of mlkem-native. They are global in the default build
 * configuration (no MLK_CONFIG_INTERNAL_API_QUALIFIER), which is what the kit
 * uses. */
extern void mlkem768_keccakf1600_permute(uint64_t *state);
extern void mlkem768_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

static int setup_ok(void) { return 0; }

/* ---- Keccak-f[1600] and SHAKE256 ------------------------------------ */
static uint64_t g_state[25];
static uint8_t g_in[1024], g_out[32];

static void keccak_prep(void) { memset(g_state, 0, sizeof g_state); }  /* the state is input and output */
static int keccak_run(void) { mlkem768_keccakf1600_permute(g_state); return 0; }
static int keccak_check(int rc)
{
    uint8_t b[200];
    for (int i = 0; i < 25; i++)
        for (int j = 0; j < 8; j++) b[8 * i + j] = (uint8_t)(g_state[i] >> (8 * j));
    return rc || bench_cmp(b, V_KECCAK_ZERO_OUT, 200);
}
const bench_op bench_op_keccak_f1600 = {"keccak_f1600", setup_ok, keccak_prep, keccak_run, keccak_check, NULL, NULL};

/* ---- Keccak-f[1600], compact (rolled) -------------------------------- *
 * An extra op next to keccak_f1600: the same permutation written as a rolled
 * loop (24 rounds; theta, rho+pi, chi, iota as short inner loops over a
 * rotation table and a lane table), so the whole permutation is far smaller
 * than the unrolled mlkem-native one. It is NOT used by ML-KEM, ML-DSA or
 * SHAKE. Written for this kit from the public Keccak specification; no
 * third-party code. Indexing needs no division. */
static const uint64_t kc_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const uint8_t kc_rot[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t kc_pi[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
static const uint8_t kc_nx[5] = {1, 2, 3, 4, 0};   /* (i + 1) mod 5 without a division */

#define KC_ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

#if defined(__GNUC__)
__attribute__((noinline, optimize("no-unroll-loops", "no-peel-loops")))
#endif
void bench_keccak_f1600_compact(uint64_t *st)
{
    uint64_t bc[5], t;
    unsigned r, i, j;
    for (r = 0; r < 24; r++) {
        for (i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (i = 0; i < 5; i++) {
            unsigned a = kc_nx[kc_nx[kc_nx[kc_nx[i]]]];   /* (i + 4) mod 5 */
            t = bc[a] ^ KC_ROL(bc[kc_nx[i]], 1);
            for (j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            uint64_t b0;
            j = kc_pi[i];
            b0 = st[j];
            st[j] = KC_ROL(t, kc_rot[i]);
            t = b0;
        }
        for (j = 0; j < 25; j += 5) {
            uint64_t a0 = st[j], a1 = st[j + 1], a2 = st[j + 2], a3 = st[j + 3], a4 = st[j + 4];
            st[j] = a0 ^ (~a1 & a2);
            st[j + 1] = a1 ^ (~a2 & a3);
            st[j + 2] = a2 ^ (~a3 & a4);
            st[j + 3] = a3 ^ (~a4 & a0);
            st[j + 4] = a4 ^ (~a0 & a1);
        }
        st[0] ^= kc_rc[r];
    }
}

static uint64_t g_kc_state[25];
static void kc_prep(void) { memset(g_kc_state, 0, sizeof g_kc_state); }
static int kc_run(void) { bench_keccak_f1600_compact(g_kc_state); return 0; }
static int kc_check(int rc)
{
    /* Untimed: the zero state against the published vector, and a second,
     * non-zero state against the mlkem-native permutation. */
    uint8_t b[200];
    uint64_t a[25], c[25];
    int bad = 0;
    for (int i = 0; i < 25; i++)
        for (int j = 0; j < 8; j++) b[8 * i + j] = (uint8_t)(g_kc_state[i] >> (8 * j));
    bad |= bench_cmp(b, V_KECCAK_ZERO_OUT, 200);
    for (int i = 0; i < 25; i++) a[i] = c[i] = (0x9E3779B97F4A7C15ULL * (uint64_t)(i + 1)) ^ ((uint64_t)i << 40);
    bench_keccak_f1600_compact(a);
    mlkem768_keccakf1600_permute(c);
    for (int i = 0; i < 25; i++) bad |= (a[i] != c[i]);
    return rc || bad;
}
const bench_op bench_op_keccak_f1600_compact = {"keccak_f1600_compact", setup_ok, kc_prep, kc_run, kc_check, NULL, NULL};

static int shake_setup(void) { bench_pattern(g_in, 1024, 12); return 0; }
static void shake_prep(void) { memset(g_out, 0xA5, sizeof g_out); }
static int shake_run(void) { mlkem768_shake256(g_out, 32, g_in, 1024); return 0; }
static int shake_check(int rc) { return rc || bench_cmp(g_out, V_SHAKE256_1K, 32); }
const bench_op bench_op_shake256_1k = {"shake256_1k", shake_setup, shake_prep, shake_run, shake_check, NULL, NULL};

/* ---- ML-KEM-768 ------------------------------------------------------ */
static uint8_t g_pk[MLKEM_PUBLICKEYBYTES(768)], g_sk[MLKEM_SECRETKEYBYTES(768)];
static uint8_t g_ct[MLKEM_CIPHERTEXTBYTES(768)], g_ss[MLKEM_BYTES];

static void kg_prep(void) { memset(g_pk, 0xA5, sizeof g_pk); memset(g_sk, 0xA5, sizeof g_sk); }
static void enc_prep(void) { memset(g_ct, 0xA5, sizeof g_ct); memset(g_ss, 0xA5, sizeof g_ss); }
static void dec_prep(void) { memset(g_ss, 0xA5, sizeof g_ss); }
static int kg_run(void) { return mlkem768_keypair_derand(g_pk, g_sk, V_MLKEM768_KG_SEED); }
static int kg_check(int rc)
{
    return rc || bench_cmp(g_pk, V_MLKEM768_KG_EK, sizeof g_pk) || bench_cmp(g_sk, V_MLKEM768_KG_DK, sizeof g_sk);
}
const bench_op bench_op_mlkem768_keygen = {"mlkem768_keygen", setup_ok, kg_prep, kg_run, kg_check, NULL, NULL};

static int enc_run(void) { return mlkem768_enc_derand(g_ct, g_ss, V_MLKEM768_EK, V_MLKEM768_M); }
static int enc_check(int rc)
{
    return rc || bench_cmp(g_ct, V_MLKEM768_CT, sizeof g_ct) || bench_cmp(g_ss, V_MLKEM768_SS, 32);
}
const bench_op bench_op_mlkem768_encaps = {"mlkem768_encaps", setup_ok, enc_prep, enc_run, enc_check, NULL, NULL};

static int dec_run(void) { return mlkem768_dec(g_ss, V_MLKEM768_CT, V_MLKEM768_DK); }
static int dec_check(int rc) { return rc || bench_cmp(g_ss, V_MLKEM768_SS, 32); }
const bench_op bench_op_mlkem768_decaps = {"mlkem768_decaps", setup_ok, dec_prep, dec_run, dec_check, NULL, NULL};
