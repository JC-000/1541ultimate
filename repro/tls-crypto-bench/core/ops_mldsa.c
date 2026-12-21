/* ML-DSA verify (mldsa-native, portable C). Compiled once per parameter set:
 * -DBENCH_MLDSA_SET=65 or 87, with the matching MLD_CONFIG_* defines that the
 * Makefile passes. */
#include "bench.h"
#include "vectors.h"
#include "mldsa_native.h"

#include <string.h>

#ifndef BENCH_CORRUPT_VECTORS
#define BENCH_CORRUPT_VECTORS 0
#endif

#if BENCH_MLDSA_SET == 65
#define VERIFY mldsa65_verify
#define V_PK V_MLDSA65_PK
#define V_MSG V_MLDSA65_MSG
#define V_CTX V_MLDSA65_CTX
#define V_CTX_LEN V_MLDSA65_CTX_LEN
#define V_SIG V_MLDSA65_SIG
#define OPNAME "mldsa65_verify"
#define OPVAR bench_op_mldsa65_verify
#elif BENCH_MLDSA_SET == 87
#define VERIFY mldsa87_verify
#define V_PK V_MLDSA87_PK
#define V_MSG V_MLDSA87_MSG
#define V_CTX V_MLDSA87_CTX
#define V_CTX_LEN V_MLDSA87_CTX_LEN
#define V_SIG V_MLDSA87_SIG
#define OPNAME "mldsa87_verify"
#define OPVAR bench_op_mldsa87_verify
#else
#error "define BENCH_MLDSA_SET to 65 or 87"
#endif

static int setup_ok(void) { return 0; }

static int run(void)
{
#if BENCH_CORRUPT_VECTORS
    {
        static uint8_t sig[sizeof V_SIG];
        memcpy(sig, V_SIG, sizeof sig);
        sig[0] ^= 1;
        return VERIFY(sig, V_MSG, sizeof V_MSG, V_CTX, V_CTX_LEN, V_PK);
    }
#else
    return VERIFY(V_SIG, V_MSG, sizeof V_MSG, V_CTX, V_CTX_LEN, V_PK);
#endif
}
static int check(int rc) { return rc; }

const bench_op OPVAR = {OPNAME, setup_ok, NULL, run, check, NULL};
