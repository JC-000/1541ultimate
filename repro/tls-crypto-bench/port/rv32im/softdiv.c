/* Software division for a CPU without the M-extension divide (the firmware
 * builds with -mno-div and gets these from its libgcc build). The Debian
 * libgcc for rv32im uses the hardware divide instruction, so the kit provides
 * its own and the build fails if a div/rem instruction is found in the image.
 * Plain shift-and-subtract; compiled with -mno-div, so the operators below
 * must not use / or % themselves. */
#include <stdint.h>

static uint32_t udivmod32(uint32_t n, uint32_t d, uint32_t *rem)
{
    uint32_t q = 0, r = 0;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; q |= 1u << i; }
    }
    *rem = r;
    return q;
}
static uint64_t udivmod64(uint64_t n, uint64_t d, uint64_t *rem)
{
    uint64_t q = 0, r = 0;
    if ((n >> 32) == 0 && (d >> 32) == 0) {
        uint32_t r32;
        q = udivmod32((uint32_t)n, (uint32_t)d, &r32);
        *rem = r32;
        return q;
    }
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; q |= (uint64_t)1 << i; }
    }
    *rem = r;
    return q;
}

uint32_t __udivsi3(uint32_t n, uint32_t d) { uint32_t r; return udivmod32(n, d, &r); }
uint32_t __umodsi3(uint32_t n, uint32_t d) { uint32_t r; udivmod32(n, d, &r); return r; }
int32_t __divsi3(int32_t n, int32_t d)
{
    uint32_t r, un = n < 0 ? 0u - (uint32_t)n : (uint32_t)n, ud = d < 0 ? 0u - (uint32_t)d : (uint32_t)d;
    uint32_t q = udivmod32(un, ud, &r);
    return ((n < 0) != (d < 0)) ? -(int32_t)q : (int32_t)q;
}
int32_t __modsi3(int32_t n, int32_t d)
{
    uint32_t r, un = n < 0 ? 0u - (uint32_t)n : (uint32_t)n, ud = d < 0 ? 0u - (uint32_t)d : (uint32_t)d;
    udivmod32(un, ud, &r);
    return n < 0 ? -(int32_t)r : (int32_t)r;
}
uint64_t __udivdi3(uint64_t n, uint64_t d) { uint64_t r; return udivmod64(n, d, &r); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r; udivmod64(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d)
{
    uint64_t r, un = n < 0 ? 0 - (uint64_t)n : (uint64_t)n, ud = d < 0 ? 0 - (uint64_t)d : (uint64_t)d;
    uint64_t q = udivmod64(un, ud, &r);
    return ((n < 0) != (d < 0)) ? -(int64_t)q : (int64_t)q;
}
int64_t __moddi3(int64_t n, int64_t d)
{
    uint64_t r, un = n < 0 ? 0 - (uint64_t)n : (uint64_t)n, ud = d < 0 ? 0 - (uint64_t)d : (uint64_t)d;
    udivmod64(un, ud, &r);
    return n < 0 ? -(int64_t)r : (int64_t)r;
}
