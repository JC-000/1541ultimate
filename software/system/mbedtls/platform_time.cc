/*
 * platform_time.cc
 *
 * The clock of Mbed TLS (MBEDTLS_PLATFORM_STD_TIME, u1541_crypto_config.h): UTC
 * from SNTP, 0 until the first answer. Neither time() nor the RTC is read. A C++
 * file because sntp_utc_now() is declared without extern "C".
 */
#include <time.h>
#include "sntp_time.h"

extern "C" time_t u1541_tls_time(time_t *timer)
{
    time_t now = (time_t)sntp_utc_now();
    if (timer) {
        *timer = now;
    }
    return now;
}
