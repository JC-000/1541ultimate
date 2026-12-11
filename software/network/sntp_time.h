#ifndef SNTP_TIME_H
#define SNTP_TIME_H

#include <stdint.h>

void start_sntp();

// Applies the configured time zone (TZ) without starting SNTP; start_sntp() does it too.
void apply_timezone(void);

// UTC seconds, counted on from the last time SNTP gave; 0 when it has not.
uint32_t sntp_utc_now(void);

#endif
