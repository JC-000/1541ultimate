/* sntp_utc_now() for the host table: what env_set_clock() last said. */
#include "sntp_time.h"
#include "table_env.h"

static uint32_t clock_now;

uint32_t sntp_utc_now(void)
{
    return clock_now;
}

extern "C" void env_set_clock(uint32_t unix_time)
{
    clock_now = unix_time;
}
