// Host test of the zone the clock is set in when SNTP is off: the real sntp_time.cc (start_sntp) and rtc_dummy.cc over
// fake config and lwIP. With "SNTP Enable" off the zone still has to be applied, or Rtc::set_time (local wall-clock
// fields, mktime) stores local time as UTC, and the time sent to the TLS module is wrong by the zone offset.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "task.h"
#include "rtc_dummy.h"
#include "sntp_time.h"
#include "network_config.h"

uint32_t fake_rtc_seconds;
static int ntp_enable, failures, checks, sntp_started;
static const char *posix_zone;
static StubCfg stub_cfg;
NetworkConfig networkConfig = { &stub_cfg };
int StubCfg::get_value(int) { return ntp_enable; }
const char *StubCfg::get_string(int) { return "pool.example"; }
const char *NetworkConfig::get_posix_timezone(void) { return posix_zone; }
extern "C" {
void sntp_stop(void) {}
void sntp_init(void) { sntp_started++; }
void sntp_setservername(unsigned char, const char *) {}
}
TickType_t xTaskGetTickCount(void) { return 0; }

static void check(bool ok, const char *what, ...)
{
    char line[200];
    va_list ap;
    va_start(ap, what);
    vsnprintf(line, sizeof(line), what, ap);
    va_end(ap);
    checks++;
    if (!ok) {
        failures++;
    }
    printf("  %s  %s\n", ok ? "ok  " : "FAIL", line);
}

__attribute__((noinline)) static void poison_stack(void)
{
    volatile unsigned char junk[4096];
    for (size_t i = 0; i < sizeof(junk); i++) {
        junk[i] = 0x7F;
    }
}

int main(void)
{
    // 2026-01-15 12:00 UTC is 06:00 in Chicago (CST); 2026-07-15 12:00 UTC is 07:00 (CDT)
    const uint32_t january = 1768478400u, july = 1784116800u;
    posix_zone = "CST6CDT,M3.2.0,M11.1.0";
    for (int enabled = 0; enabled <= 1; enabled++) {
        ntp_enable = enabled;
        unsetenv("TZ"); // the zone has not been applied yet
        tzset();
        sntp_started = 0;
        printf("SNTP Enable %s, zone %s\n", enabled ? "on" : "off", posix_zone);
        start_sntp();
        check((sntp_started != 0) == (enabled != 0), "SNTP %s", enabled ? "started" : "not started");
        Rtc clock;
        poison_stack();
        clock.set_time(2026 - 1980, 1, 15, 4, 6, 0, 0);
        check(clock.get_time_utc() == january, "set by hand 15 January 06:00: UTC is 12:00 (got %u)", clock.get_time_utc());
        poison_stack();
        clock.set_time(2026 - 1980, 7, 15, 3, 7, 0, 0);
        check(clock.get_time_utc() == july, "set by hand 15 July 07:00: UTC is 12:00 (got %u)", clock.get_time_utc());
        int y, M, D, wd, h, m, s;
        clock.get_time(y, M, D, wd, h, m, s);
        check(h == 7, "the clock display shows what was set (%d)", h);
    }
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
