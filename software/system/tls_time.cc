// tls_time.cc: the time of day of the TLS libraries in software, for certificate
// dates: UTC seconds from SNTP, and 0 while there has been none, never -1. The
// firmware's time() must not be used (it writes through its argument unchecked).

#include <time.h>
#include <stddef.h>
#include "sntp_time.h"

static time_t tls_time(time_t *timer)
{
    time_t now = (time_t)sntp_utc_now();
    if (timer) {
        *timer = now;
    }
    return now;
}

#ifdef TLS_SOFT_MBEDTLS
// MBEDTLS_PLATFORM_STD_TIME (u1541_mbedtls_config.h)
extern "C" time_t u1541_tls_time(time_t *timer)
{
    return tls_time(timer);
}
#endif

#ifdef TLS_SOFT_WOLFSSL
// XTIME (wolfssl/user_settings.h)
extern "C" time_t wolf_glue_time(time_t *timer)
{
    return tls_time(timer);
}
#endif
