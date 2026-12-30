/*
 * trng_mbedtls.h
 *
 * The entropy callback of Mbed TLS 4 (TF-PSA-Crypto) for the rvlite CPU; see
 * trng_mbedtls.c. This header needs no Mbed TLS headers, so that trngtest
 * builds without the library.
 *
 * A second generator can be registered (the one of the WiFi module). Its bytes
 * are XORed over those of the TRNG, so that a flaw in one of the two that nobody
 * has found does not decide what the output is. It is never needed: the entropy
 * estimate counts the TRNG only, and without it the callback does the same.
 *
 * The XOR is safe because the two are independent: the module is sent a length,
 * never a byte of TRNG output. A source that returned the TRNG's own bytes would
 * cancel them, so none may be registered that can see them.
 */
#ifndef TRNG_MBEDTLS_H
#define TRNG_MBEDTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// TRNG words that are XORed into one word of output. The library accepts an answer
// only when 8 bits of entropy per byte are claimed for it, and no figure is
// published for the words of this TRNG. So the claim made to the library rests on
// a margin of 4 words that has not been measured.
// What sets the number: the entropy per random word that
// software/application/trng_test/analyze_raw.py reports from raw samples
// (g_trng_raw, doc/trng_test.md). It models the jitter of the rings, and its result
// is an upper limit. NIST SP 800-90B on the same samples is a cross-check only: it
// can take the regular pattern of a ring without jitter for noise.
// 4 words take 512 bytes of TRNG output for the 128 bytes that the library asks
// for, about 10 ms at 100 MHz and 21 ms at 50 MHz, polling.
#ifndef TRNG_WORDS_PER_OUTPUT_WORD
#define TRNG_WORDS_PER_OUTPUT_WORD 4
#endif

// The values of the PSA_ERROR_ codes of the same name
#define TRNG_ENTROPY_NOT_SUPPORTED (-134)
#define TRNG_ENTROPY_INSUFFICIENT  (-148)

// The longest that fetch() of a second source may take. For the module: 4 ticks
// (20 ms) for a transmit buffer and 200 ms for the answer.
// A callback calls fetch() once at most. The first seed of the library's generator
// is two callbacks (the seed and a nonce), so with a module that does not answer it
// waits up to 440 ms, plus about 21 ms (100 MHz) or 42 ms (50 MHz) of polling the
// TRNG. A reseed is one callback.
#define TRNG_SECOND_SOURCE_MAX_WAIT_MS 220
// The most that one fetch() is asked for, which is what the library asks of one
// callback
#define TRNG_SECOND_SOURCE_MAX_BYTES 128

typedef struct {
    // Whether the source exists and can be asked. Does not wait.
    int (*ready)(void);
    // Whether the calling task may be held up for TRNG_SECOND_SOURCE_MAX_WAIT_MS.
    // The rule: fetch() is called only when this says yes. So it names the tasks
    // that may wait, and everything else, the UCI Server task first of all, is
    // refused without being listed.
    int (*may_wait)(void);
    // Writes len random bytes and returns len. Any other result (busy, timeout,
    // an error, fewer bytes) means that the buffer is not used. Returns within
    // TRNG_SECOND_SOURCE_MAX_WAIT_MS.
    int (*fetch)(uint8_t *buf, size_t len);
} trng_second_source_t;

// Counts of callbacks by what became of the second source, for diagnostics. Neither
// they nor the other state of this file is locked. With MBEDTLS_THREADING_C the
// library calls the callback under a mutex of its own; without it, only one task may
// use the library.
//
// The UCI Server task must never call a PSA random function or psa_crypto_init().
// The callback would not ask the second source on it, but with a threading layer it
// could wait for the generator's mutex while another task waits for that source.
typedef struct {
    uint32_t mixed;   // its bytes went into the output
    uint32_t absent;  // none registered, or not ready
    uint32_t no_wait; // not asked, because the task must not wait
    uint32_t failed;  // busy, timeout or error
    uint32_t short_read;
    uint32_t empty;   // claimed success, but every byte was zero
} trng_second_stats_t;

// 'source' has to stay valid; NULL removes it. Returns -1, and registers nothing,
// when one of the three functions is missing.
int trng_mbedtls_set_second_source(const trng_second_source_t *source);
const trng_second_stats_t *trng_mbedtls_second_stats(void);

// Callbacks refused because the TRNG gave no words, since start-up. A caller that
// sees it move knows that a failed library call failed for lack of entropy.
uint32_t trng_mbedtls_failures(void);

// Before a draw from the library's generator (tls_drbg_check.c): reads one word of the
// TRNG. 0, or TRNG_ENTROPY_INSUFFICIENT when it gives none, which counts as a failure
// above. A seeded generator would go on answering without the TRNG.
int trng_mbedtls_health(void);
// How often it was asked, for diagnostics: one for each draw
uint32_t trng_mbedtls_health_checks(void);

// The first seed may have been made before the source was there: at start-up, before
// the module answered, or on a task that must not wait. The library seeds again only
// after many requests. So the code that sets the library up calls this after
// psa_crypto_init(), and again before later use, on a task that may wait; 'reseed'
// is psa_random_reseed(NULL, 0). It calls 'reseed' and returns 1 when the generator
// holds no byte of the source yet and the source can be asked now, else returns 0.
// A failed reseed leaves the generator usable.
int trng_mbedtls_make_up_second_source(void (*reseed)(void));

// Health tests of the words used for seeding and for the draw check (trng_mbedtls.c). A failure stays until the next
// start of the machine; every callback and draw check then fails.
int trng_mbedtls_health_failed(void);
void trng_mbedtls_health_reset(void); // for the host tests

// The library's generator is gone (a failed psa_crypto_init() frees it, and so does
// mbedtls_psa_crypto_free()): the next one holds no byte of the source, so the
// make-up is owed again.
void trng_mbedtls_generator_dropped(void);

// While held, the callback and the make-up leave the second source alone, so that
// nothing waits for it: for the start-up, which already holds the worker.
void trng_mbedtls_hold_second_source(int hold);

// Same declaration as in mbedtls/platform.h, where the type of 'flags' is a
// uint32_t under the name psa_driver_get_entropy_flags_t
int mbedtls_platform_get_entropy(uint32_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size);

#ifdef __cplusplus
}
#endif

#endif
