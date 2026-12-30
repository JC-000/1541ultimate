/*
 * tls_drbg_check.c
 *
 * Every random draw of Mbed TLS asks the TRNG first. The library seeds its
 * generator and then draws from it for thousands of requests, so a TRNG that has
 * stopped would go unnoticed. Reseeding before every draw would cost a full seed
 * each time (trng_mbedtls.h); this costs one word.
 *
 * The one place all draws pass is psa_random_internal_generate(), which calls
 * mbedtls_ctr_drbg_random() in another file of the library. So that file,
 * psa_crypto_random.c, and no other, is compiled with
 *     -Dmbedtls_ctr_drbg_random=u1541_ctr_drbg_random
 * (tls_soft_lib.sh, test/tls_engine/run_port.sh; both check the object). No file of
 * the library is changed.
 */
#include "mbedtls/private/ctr_drbg.h"
#include "trng_mbedtls.h"

int u1541_ctr_drbg_random(void *context, unsigned char *output, size_t length);

int u1541_ctr_drbg_random(void *context, unsigned char *output, size_t length)
{
    if (trng_mbedtls_health() != 0) {
        return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
    }
    return mbedtls_ctr_drbg_random(context, output, length);
}
