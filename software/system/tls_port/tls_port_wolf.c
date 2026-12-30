/* tls_port_wolf.c: tls_port.c for tls_engine_wolf.c: the clock and the entropy source. Link one of the two, never both.
 * Everything here runs on the TLS task. */
#include <time.h>
#include "tls_port.h"
#include "sntp.h"
#include "wifi_modem.h"
#include "tls_rng_gate.h"
#include "trng.h"
#include "trng_mbedtls.h"

// wolfSSL's XTIME (wolfssl/user_settings.h), which certificate dates are checked with: sntp_utc_now() (tls_time.cc)
time_t wolf_glue_time(time_t *t);

time_t tls_port_now(void)
{
    return wolf_glue_time(NULL);
}

int sntp_has_time(void)
{
    return tls_port_now() != 0;
}

// Answers 87 at OPEN. A second source cannot stand in for the TRNG (trng_mbedtls.c).
int entropy_source(void)
{
    uint8_t probe[2];
    if (!trng_present() || (trng_read(probe, sizeof(probe)) != TRNG_OK) || trng_mbedtls_health_failed()) {
        return ENTROPY_NONE;
    }
    return ENTROPY_TRNG;
}

// As in tls_port.c: whether the entropy callback has refused since the last call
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
