/*
 * wolf_seed.c
 *
 * CUSTOM_RAND_GENERATE_SEED of wolfSSL: the seed of its Hash-DRBG from the TRNG,
 * through the conditioned and health tested entropy callback of trng_mbedtls.c
 * (the name is from the library it was written for, the code needs none). A TRNG
 * that does not answer is a failure, and the second source does not stand in for
 * it.
 *
 * wolfSSL makes one generator per connection (wolfSSL_new) and drops it with the
 * connection, so a generator seeded from the callback directly would hold one
 * handshake's batch of words and no more. So there is one generator here that
 * stays, a Hash-DRBG of the library: it is seeded once with the callback's large
 * first batches (TRNG_START_WORDS), every request reseeds it with one more batch
 * (TRNG_RESEED_WORDS), which adds to its state, and gives the seed out of it. The
 * same as Mbed TLS's one generator under tls_startup_mbedtls.c. A failure drops
 * it, and the next one starts with the large batches again.
 *
 * All calls are made by one task (wolf_ecc_cb.h).
 */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/random.h>
#include "trng_mbedtls.h"
#include "wolf_seed.h"

static WC_RNG generator;
static char started;
static char instantiating; // the request under way is the generator's own

// 'size' bytes of the entropy callback's output. 0, or WC_HW_E with output cleared
static int from_callback(unsigned char *output, unsigned int size)
{
    unsigned int done = 0;

    while (done < size) {
        // In pieces the second source covers completely
        unsigned int n = size - done;
        if (n > TRNG_SECOND_SOURCE_MAX_BYTES) {
            n = TRNG_SECOND_SOURCE_MAX_BYTES;
        }
        size_t bits = 0;
        if (mbedtls_platform_get_entropy(0, &bits, output + done, n) != 0 || bits < 8 * (size_t)n) {
            wc_ForceZero(output, size);
            return WC_HW_E;
        }
        done += n;
    }
    return 0;
}

void wolf_seed_stop(void)
{
    if (started) {
        started = 0;
        (void)wc_FreeRng(&generator);
        trng_mbedtls_generator_dropped();
    }
}

// Adds one batch of the callback to the generator
static int add_batch(void)
{
    unsigned char batch[TRNG_SECOND_SOURCE_MAX_BYTES];
    int ret = from_callback(batch, sizeof(batch));

    if (ret == 0) {
        ret = wc_RNG_DRBG_Reseed(&generator, batch, sizeof(batch));
    }
    wc_ForceZero(batch, sizeof(batch));
    return ret;
}

int wolf_seed_start(void)
{
    if (started) {
        return 0;
    }
    // This generator has had nothing yet, whatever another one has been given
    trng_mbedtls_new_generator();
    instantiating = 1;
    int ret = wc_InitRng(&generator); // asks wolf_glue_seed() for the first large batch
    instantiating = 0;
    if (ret != 0) {
        trng_mbedtls_generator_dropped();
        return ret;
    }
    started = 1;
    ret = add_batch(); // the second large batch
    if (ret != 0) {
        wolf_seed_stop();
    }
    return ret;
}

int wolf_glue_seed(unsigned char *output, unsigned int size)
{
    if (instantiating) {
        return from_callback(output, size);
    }
    int ret = wolf_seed_start();
    if (ret == 0) {
        ret = add_batch();
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&generator, output, size);
    }
    if (ret != 0) {
        // Whatever failed, no memory included: the library may have marked the generator as broken for good
        wolf_seed_stop();
        wc_ForceZero(output, size);
    }
    return ret;
}
