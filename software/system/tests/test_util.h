/*
 * test_util.h
 *
 * Small helpers shared by the host tests of the field engine and the curve code.
 */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int test_failures;
static unsigned long test_checks;

#define CHECK(condition, ...) \
    do { \
        test_checks++; \
        if (!(condition)) { \
            if (test_failures++ < 20) { \
                printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                printf(__VA_ARGS__); \
                printf("\n"); \
            } \
        } \
    } while (0)

static inline int test_report(const char *name)
{
    printf("%s: %lu checks, %d failures\n", name, test_checks, test_failures);
    return test_failures ? 1 : 0;
}

// Keys per rate of the repeated command tests; REPEAT_KEYS=<n> for a longer run
static inline int repeat_keys(int normal)
{
    const char *n = getenv("REPEAT_KEYS");
    return n ? atoi(n) : normal;
}

// Big-endian hexadecimal text to bytes, right aligned; "-" is all zero
static inline void hex_to_bytes(const char *hex, uint8_t *out, size_t length)
{
    size_t digits = strcmp(hex, "-") ? strlen(hex) : 0;
    memset(out, 0, length);
    if (digits > 2 * length) {
        printf("number too long: %s\n", hex);
        exit(2);
    }
    for (size_t i = 0; i < digits; i++) {
        char c = hex[digits - 1 - i];
        int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
        if (v < 0) {
            printf("bad hexadecimal text: %s\n", hex);
            exit(2);
        }
        out[length - 1 - i / 2] |= (uint8_t)(v << (4 * (i & 1)));
    }
}

static inline FILE *open_vectors(const char *name)
{
    FILE *f = fopen(name, "r");
    if (!f) {
        printf("cannot open %s\n", name);
        exit(2);
    }
    return f;
}

#endif
