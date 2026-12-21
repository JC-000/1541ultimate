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
