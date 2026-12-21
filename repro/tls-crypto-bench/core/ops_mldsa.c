/* ML-DSA verify (mldsa-native, portable C). Compiled once per parameter set:
 * -DBENCH_MLDSA_SET=65 or 87, with the matching MLD_CONFIG_* defines that the
 * Makefile passes. */
#include "bench.h"
#include "vectors.h"
#include "mldsa_native.h"

#include <string.h>

#if BENCH_MLDSA_SET == 65
#define VERIFY mldsa65_verify_extmu
#define V_PK V_MLDSA65_PK
#define V_MU V_MLDSA65_MU
#define V_SIG V_MLDSA65_SIG
#define OPNAME "mldsa65_verify"
#define OPVAR bench_op_mldsa65_verify
#elif BENCH_MLDSA_SET == 87
#define VERIFY mldsa87_verify_extmu
#define V_PK V_MLDSA87_PK
#define V_MU V_MLDSA87_MU
#define V_SIG V_MLDSA87_SIG
#define OPNAME "mldsa87_verify"
#define OPVAR bench_op_mldsa87_verify
#else
#error "define BENCH_MLDSA_SET to 65 or 87"
#endif

static int setup_ok(void) { return 0; }

/* The verifier gets mu, the 64-byte message representative, instead of a
 * message (ACVP "external mu" interface), the same input size for both
 * parameter sets. Not timed: tr = SHAKE256(pk) and the hashing of tr, context and
 * message into mu (see README, "Test vectors"). prep() restores
 * the valid mu; negprep() flips one bit of it. */
static uint8_t g_mu[sizeof V_MU];

static void load(int bad)
{
    memcpy(g_mu, V_MU, sizeof g_mu);
    if (bad) g_mu[0] ^= 1u;
}
static void prep(void) { load(BENCH_CORRUPT_VECTORS); }
static void neg(void) { load(1); }
static int run(void) { return VERIFY(V_SIG, g_mu, V_PK); }
static int check(int rc) { return rc; }

const bench_op OPVAR = {OPNAME, setup_ok, prep, run, check, NULL, neg};
