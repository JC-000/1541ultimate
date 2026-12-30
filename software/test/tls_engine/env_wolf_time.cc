/* wolf_glue_time() for the host table, from sntp_utc_now() of env_clock.cc: what the firmware's tls_time.cc does. */
#include <time.h>
#include "sntp_time.h"

extern "C" time_t wolf_glue_time(time_t *t)
{
    time_t now = (time_t)sntp_utc_now();
    if (t) {
        *t = now;
    }
    return now;
}
