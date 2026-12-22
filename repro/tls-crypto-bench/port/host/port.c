/* Host port: Linux and macOS. Unit = nanoseconds (CLOCK_MONOTONIC). */
#include "bench.h"

#include <stdio.h>
#include <time.h>

uint64_t bench_now(void)
{
#ifdef __APPLE__
    /* CLOCK_MONOTONIC ticks in 1 us steps on macOS; this one in about 41 ns. */
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}
const char *bench_unit(void) { return "ns"; }
const char *bench_port_name(void) { return "host"; }
const char *bench_port_info(void) { return "mem: C library memcpy/memset of this system\n"; }
void bench_puts(const char *s) { fputs(s, stdout); }

#ifdef BENCH_COUNT_KECCAK
uint64_t bench_keccak_perms;   /* incremented by port/host/count_*.h */
#endif

int main(int argc, char **argv) { return bench_main(argc, argv); }
