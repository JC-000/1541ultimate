/* tls_port.c: the clock and the entropy source of the engine outside ESP-IDF. Everything here runs on the TLS task. */
#include <time.h>
#include "mbedtls/platform_time.h"
#include "mbedtls/build_info.h"
#include "psa/crypto.h"
#include "tls_port.h"
#include "sntp.h"
#include "wifi_modem.h"
#include "tls_rng_gate.h"
#include "trng.h"
#include "trng_mbedtls.h"

time_t tls_port_now(void)
{
    // u1541_tls_time() (platform_time.cc), which the library's certificate date checks read too
    return MBEDTLS_PLATFORM_STD_TIME(NULL);
}

int sntp_has_time(void)
{
    return tls_port_now() != 0;
}

// Answers 87 at OPEN. A second source cannot stand in for the TRNG (trng_mbedtls.c).
int entropy_source(void)
{
    uint8_t probe[2];
    if (!trng_present() || (trng_read(probe, sizeof(probe)) != TRNG_OK)) {
        return ENTROPY_NONE;
    }
    return ENTROPY_TRNG;
}

// The library seeds its generator once and asks for entropy again only after very many requests, so a TRNG that
// stops later would go unnoticed. With prediction resistance every draw reseeds, and fails without the TRNG: the
// step that needed it ends with "no entropy". The price is one reseed per draw (trng_mbedtls.h: about 10 ms at
// 100 MHz)
int tls_port_psa_ready(void)
{
    return psa_random_set_prediction_resistance(1) == PSA_SUCCESS;
}

// The module's gate keeps the radio's source on for a draw. The TRNG needs none; what the engine learns from it is
// whether a failed step failed for lack of entropy: the entropy callback has refused since the last call.
void tls_rng_gate_bind_task(void)
{
}

int tls_rng_gate_take_refusal(void)
{
    static uint32_t seen;
    uint32_t now = trng_mbedtls_failures();
    int refused = now != seen;
    seen = now;
    return refused;
}
