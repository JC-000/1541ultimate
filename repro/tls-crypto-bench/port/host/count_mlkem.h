/* Host-only Keccak-f[1600] permutation counter, ML-KEM side. Built only with
 * `make COUNT_KECCAK=1` (see port/host/port.mk). It uses mlkem-native's own
 * FIPS-202 backend hook (MLK_USE_NATIVE_FIPS202_X1): the hook counts the call
 * and returns "fall back", so the library's portable C permutation runs
 * unchanged. No vendored file is edited. */
#ifndef BENCH_COUNT_MLKEM_H
#define BENCH_COUNT_MLKEM_H
#include <stdint.h>
#include "fips202/native/api.h"
#define MLK_USE_NATIVE_FIPS202_X1
extern uint64_t bench_keccak_perms;
static MLK_INLINE int mlk_keccak_f1600_x1_native(uint64_t *state)
{
    (void)state;
    bench_keccak_perms++;
    return MLK_NATIVE_FUNC_FALLBACK; /* : the library runs its C permutation */
}
#endif
