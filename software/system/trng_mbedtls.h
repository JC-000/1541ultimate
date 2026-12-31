/*
 * trng_mbedtls.h
 *
 * The entropy callback of Mbed TLS 4 (TF-PSA-Crypto) for the rvlite CPU; see
 * trng_mbedtls.c. This header needs no Mbed TLS headers, so that trngtest
 * builds without the library.
 *
 * A second generator can be registered (the one of the WiFi module). Its bytes
 * are hashed into the output behind the TRNG's words, so that a flaw in one of the
 * two that nobody has found does not decide what the output is. It is never needed:
 * the entropy estimate counts the TRNG only, and without it the callback does the
 * same.
 *
 * UCI GET_RANDOM makes its bytes from the same source and hash
 * (trng_mbedtls_conditioned), and needs no library either.
 */
#ifndef TRNG_MBEDTLS_H
#define TRNG_MBEDTLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// TRNG words (16 bits each, as the CSR gives them) that are hashed into the output of the
// callback (trng_mbedtls.c). The sizes assume at least 0.1 bit of entropy per word for the
// first seed of a generator, which is therefore large: 3,200 words hold 256 bits there.
// That figure is an assumption. Measured on one C64 Ultimate (2026-12-30, 12.6 million
// words) is only a black-box figure on the conditioned words, 12.9 bit per word at the
// lowest estimate, which a CRC gives to a weak source as well. A real SP 800-90B
// assessment needs an FPGA build that gives the raw samples (g_trng_raw). That is
// about 131 ms at 100 MHz (262 ms at 50 MHz), polling, once. The library asks twice for it,
// for the seed and for the nonce.
#ifndef TRNG_START_WORDS
#define TRNG_START_WORDS 3200
#endif
#define TRNG_START_CALL_WORDS (TRNG_START_WORDS / 2)
// Words of every later callback: the reseed before each handshake, which adds to the
// state the first seed built. About 10 ms at 100 MHz. At 0.1 bit per word such a batch
// adds 25 bits; it need not carry the whole strength.
#ifndef TRNG_RESEED_WORDS
#define TRNG_RESEED_WORDS 256
#endif

// TRNG words of its own that one block of 64 bytes of trng_mbedtls_conditioned() hashes: what a reseed hashes into
// each of the two blocks of the 128 bytes the library asks for. Alone they would not be enough, as a reseed's are not:
// the block also hashes a pool of TRNG_START_WORDS words
#define TRNG_BLOCK_OUTPUT 64 // bytes of one SHA-512
#define TRNG_BLOCK_WORDS (TRNG_RESEED_WORDS / (TRNG_SECOND_SOURCE_MAX_BYTES / TRNG_BLOCK_OUTPUT))

// The values of the PSA_ERROR_ codes of the same name
#define TRNG_ENTROPY_NOT_SUPPORTED (-134)
#define TRNG_ENTROPY_INSUFFICIENT  (-148)

// The longest that fetch() of a second source may take. For the module: 4 ticks
// (20 ms) for a transmit buffer and 200 ms for the answer.
// A callback calls fetch() once at most. The first seed of the library's generator
// is two callbacks (the seed and a nonce), so with a module that does not answer it
// waits up to 440 ms, plus the polling of the TRNG above. A reseed is one callback.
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

// How the library's generator was last seeded or reseeded, for diagnostics ($23 $FF)
typedef struct {
    uint32_t health_refusals; // callbacks and draw checks refused since start-up because a health test failed
    uint16_t words;           // TRNG words hashed; the first seed of a generator counts its two callbacks together
    uint8_t second_bytes;     // bytes of the second source among them, up to 255
    uint8_t holds_second;     // the generator holds bytes of the second source, from this or an earlier seed
} trng_seed_status_t;

void trng_mbedtls_seed_status(trng_seed_status_t *status);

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

// A generator is about to be set up that has had no words yet: its first seed gets the large batches, although another
// generator (of another library) may have had them already.
void trng_mbedtls_new_generator(void);

// The library's generator is gone (a failed psa_crypto_init() frees it, and so does
// mbedtls_psa_crypto_free()): the next one holds no byte of the source, so the
// make-up is owed again.
void trng_mbedtls_generator_dropped(void);

// While held, the callback and the make-up leave the second source alone, so that
// nothing waits for it: for the start-up, which already holds the worker.
void trng_mbedtls_hold_second_source(int hold);

// 'size' bytes of conditioned output for a caller of its own (UCI GET_RANDOM): every block of 64 bytes is the SHA-512
// of a label, a 32-bit block number (it wraps after 2^32 blocks), the pool and TRNG_BLOCK_WORDS words. The words are tested as
// the callback's are. The pool is the SHA-512 of another label and TRNG_START_WORDS words, made by the first call and
// kept until the firmware restarts (a call that cannot make it fails; the next one tries again, unless a health test
// failed: that stays latched until the firmware restarts). When fetch(fetched, size) returns 0, each block also
// hashes, behind its words, the fetched bytes of its own place in the output, so that every byte of it depends on
// both; the callback needs that for the first block only, as all of a seed goes into one generator. fetch is called
// once, when the TRNG has delivered for one block; 'fetched' holds 'size' bytes and is cleared. 0, or
// TRNG_ENTROPY_INSUFFICIENT with 'output' cleared.
// The blocks of the callback have no label or number, so one hashes such an input only if its words spell them. Nothing of the generator's
// state changes. The health tests do see the words, and a failure of theirs stays for the
// callback too. They are not locked: the caller is the task that makes the seeds.
int trng_mbedtls_conditioned(uint8_t *output, uint16_t size, int (*fetch)(uint8_t *buf, uint16_t len),
                             uint8_t *fetched);
// Its calls refused since start-up because a health test had failed. They are not among the health_refusals of
// trng_seed_status_t, which tells about the generator.
uint32_t trng_mbedtls_conditioned_refusals(void);

// Same declaration as in mbedtls/platform.h, where the type of 'flags' is a
// uint32_t under the name psa_driver_get_entropy_flags_t
int mbedtls_platform_get_entropy(uint32_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size);

#ifdef __cplusplus
}
#endif

#endif
