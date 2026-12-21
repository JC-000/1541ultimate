/* Library version and configuration lines for the output header. */
#include "bench.h"
#include "mbedtls/build_info.h"
#include "mbedtls/version.h"

#define STR2(x) #x
#define STR(x) STR2(x)

#ifndef BENCH_MBEDTLS_TAG
#define BENCH_MBEDTLS_TAG "unknown"
#endif
#ifndef BENCH_MLKEM_TAG
#define BENCH_MLKEM_TAG "unknown"
#endif
#ifndef BENCH_MLDSA_TAG
#define BENCH_MLDSA_TAG "unknown"
#endif

const char *bench_lib_info(void)
{
    return "mbedtls: " BENCH_MBEDTLS_TAG " (version.h " MBEDTLS_VERSION_STRING ")\n"
           "mbedtls_ecp: ECP_WINDOW_SIZE=" STR(MBEDTLS_ECP_WINDOW_SIZE)
           " ECP_FIXED_POINT_OPTIM=" STR(MBEDTLS_ECP_FIXED_POINT_OPTIM)
#ifdef MBEDTLS_ECP_NIST_OPTIM
           " ECP_NIST_OPTIM=1"
#else
           " ECP_NIST_OPTIM=0"
#endif
#ifdef MBEDTLS_HAVE_ASM
           " HAVE_ASM=1\n"
#else
           " HAVE_ASM=0\n"
#endif
           "mlkem-native: " BENCH_MLKEM_TAG "\n"
           "mldsa-native: " BENCH_MLDSA_TAG "\n";
}
