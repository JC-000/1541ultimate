/* Cycle to nanosecond conversion without a hardware divide. */
#ifndef U64_TIMER_UTIL_H
#define U64_TIMER_UTIL_H
#include <stdint.h>

/* q = floor(1e6 * 2^32 / cpm): nanoseconds per clock in Q32, by shift and subtract
 * (the RISC-V soft core has no divide instruction). */
static inline uint64_t u64_ns_per_cycle_q32(uint32_t cpm)
{
    uint64_t num = 1000000ull << 32, q = 0, rem = 0;
    if (!cpm) return 0;
    for (int i = 63; i >= 0; i--) {
        rem = (rem << 1) | ((num >> i) & 1u);
        if (rem >= cpm) { rem -= cpm; q |= 1ull << i; }
    }
    return q;
}

/* a / b by shift and subtract (no divide instruction on the RISC-V soft core) */
static inline uint64_t u64_udiv(uint64_t a, uint32_t b)
{
    uint64_t q = 0, rem = 0;
    if (!b) return 0;
    for (int i = 63; i >= 0; i--) {
        rem = (rem << 1) | ((a >> i) & 1u);
        if (rem >= b) { rem -= b; q |= 1ull << i; }
    }
    return q;
}

/* ns = cycles * q / 2^32, for cycles up to 2^48 without overflowing 64 bits. */
static inline uint64_t u64_cycles_to_ns(uint64_t cycles, uint64_t q)
{
    uint64_t hi = cycles >> 24, lo = cycles & 0xFFFFFFull;
    return ((hi * q) >> 8) + ((lo * q) >> 32);
}
#endif
