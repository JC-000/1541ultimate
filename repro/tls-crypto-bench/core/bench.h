/* TLS crypto benchmark kit: portable core interface.
 *
 * The core measures a fixed list of cryptographic operations. Everything that
 * depends on the platform lives in a port (port/<name>/): a counter, a way to
 * print text and a main() that calls bench_main().
 */
#ifndef BENCH_H
#define BENCH_H

#include <stddef.h>
#include <stdint.h>

/* One operation. All functions are optional except name, setup, run, check. */
typedef struct bench_op {
    const char *name;
    /* Untimed, once per operation: load vectors, build contexts that a TLS
     * stack would also keep across calls. Return 0 on success. */
    int (*setup)(void);
    /* Untimed, before every timed run: put the valid input in place and fill
     * every output buffer with a marker byte, so a run() that does nothing, or
     * works only on its first call, fails check(). May be NULL only if run()
     * has no inputs it changes and no outputs. */
    void (*prep)(void);
    /* Timed. Does the work of exactly one operation and leaves its result in
     * static storage. The return value is passed on to check(). */
    int (*run)(void);
    /* Untimed, after every run. Compares the result with the expected value
     * built into the kit. Returns 0 when the result is right. */
    int (*check)(int run_rc);
    /* Untimed, once after the last run. May be NULL. */
    void (*teardown)(void);
    /* Verify operations only, otherwise NULL. Untimed, once after the last
     * timed run: put a wrong input in place (one bit of the digest or message
     * flipped). The runner then calls run() once more, which must return
     * non-zero; if it returns 0 the operation fails its check. prep() puts
     * the valid input back before the next timed run. */
    void (*negprep)(void);
} bench_op;

/* BENCH_CORRUPT_VECTORS=1 (build option, see README): every check compares
 * against an expected value with one bit flipped (bench_cmp), and verify
 * operations are given an input with one bit flipped, so every check must
 * FAIL. The failure comes from the comparison or from the verification. */
#ifndef BENCH_CORRUPT_VECTORS
#define BENCH_CORRUPT_VECTORS 0
#endif

/* Compare n bytes of a result with the expected value. Returns 0 when equal.
 * With BENCH_CORRUPT_VECTORS=1 bit 0 of expected[0] is flipped first. */
static inline int bench_cmp(const void *got, const void *expected, size_t n)
{
    const uint8_t *g = (const uint8_t *)got, *e = (const uint8_t *)expected;
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t x = e[i];
        if (BENCH_CORRUPT_VECTORS && i == 0) x ^= 1u;
        d |= (uint8_t)(g[i] ^ x);
    }
    return d != 0;
}

/* ---- provided by the port -------------------------------------------- */

/* Monotonic counter. The unit is fixed per port and returned by
 * bench_unit(): "ns", "cycles" or "instr". */
uint64_t bench_now(void);
const char *bench_unit(void);
/* Optional. Called right after the second bench_now() of every timed run: 0 means the timer saw something
 * that invalidates this sample, and the run is repeated (at most BENCH_SAMPLE_RETRIES times, then the
 * operation is reported with check=FAIL why=timer). The default (a weak definition in bench_main.c) is 1:
 * ports that cannot tell never discard anything. */
int bench_sample_ok(void);
#define BENCH_SAMPLE_RETRIES 4
/* Short port name for the output header, for example "host". */
const char *bench_port_name(void);
/* Extra header lines, "key: value\n" each, or NULL. */
const char *bench_port_info(void);
/* Write a NUL-terminated string to the result channel. */
void bench_puts(const char *s);

/* ---- provided by the core -------------------------------------------- */

/* Parses the options below, runs the selected operations and prints the
 * result. Returns 0 only if every selected operation passed its check.
 *   --json        JSON instead of text lines
 *   --n N         runs per operation (default BENCH_DEFAULT_N)
 *   --op A,B,...  only these operations
 *   --list        print the operation names and exit
 * Ports without a command line pass the options through BENCH_ARGS. */
int bench_main(int argc, char **argv);

/* Fill buf with the deterministic pattern byte(i) = (i * 251 + seed) & 0xFF.
 * tools/gen_vectors.py uses the same formula. */
void bench_pattern(uint8_t *buf, size_t n, uint8_t seed);

/* Deterministic, NOT secure random source for the Mbed TLS functions that
 * want an RNG for blinding. Matches mbedtls_f_rng_t. */
int bench_rng(void *ctx, unsigned char *out, size_t len);

/* Version and configuration text of the crypto libraries, one "key: value\n"
 * per line (defined in bench_info.c). */
const char *bench_lib_info(void);

/* Operation table (bench_table.c). */
extern const bench_op *const bench_ops[];
extern const size_t bench_ops_count;

#ifndef BENCH_DEFAULT_N
#define BENCH_DEFAULT_N 11
#endif
#define BENCH_MAX_N 64

#endif
