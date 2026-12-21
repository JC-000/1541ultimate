/* Optional: word-wise memcpy/memset, linked with MEM=word.
 *
 * picolibc built for -Os uses byte loops for memcpy and memset (about 6
 * instructions per byte). Other C libraries (newlib, the Ultimate firmware's)
 * copy a word at a time when both pointers are aligned, which lowers the
 * instruction counts of bignum-heavy code. To see how much of a count
 * depends on the C library, build with this file added:
 *   docker/run.sh PORT=rv32im CONFIG=small MEM=word run
 * The build directory gets the suffix -wordmem and the result header carries
 * "# mem: word-wise memcpy/memset"; compare only results with the same
 * `# mem` line. */
#include <stddef.h>
#include <stdint.h>

void *memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    if ((((uintptr_t)d | (uintptr_t)s) & 3u) == 0) {
        while (n >= 4) {
            *(uint32_t *)(void *)d = *(const uint32_t *)(const void *)s;
            d += 4; s += 4; n -= 4;
        }
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    unsigned char *d = dst;
    uint32_t w = (uint32_t)(unsigned char)c * 0x01010101u;
    if (((uintptr_t)d & 3u) == 0) {
        while (n >= 4) {
            *(uint32_t *)(void *)d = w;
            d += 4; n -= 4;
        }
    }
    while (n--) *d++ = (unsigned char)c;
    return dst;
}
