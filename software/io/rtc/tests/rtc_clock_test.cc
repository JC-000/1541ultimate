// Host test of the clock the TLS sockets send to the module: the real rtc_dummy.cc (the Elite II / C64 Ultimate clock
// driver) over a fake seconds counter. get_time_utc() has to be UTC whatever the zone and the season: a clock set by
// SNTP (set_time_utc) and read back, and the wall-clock fields the display shows.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <time.h>
#include "rtc_dummy.h"

uint32_t fake_rtc_seconds;
static int failures, checks;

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

static uint32_t utc(int y, int M, int D, int h, int m, int s)
{
    struct tm t;
    memset(&t, 0, sizeof(t));
    t.tm_year = y - 1900; t.tm_mon = M - 1; t.tm_mday = D; t.tm_hour = h; t.tm_min = m; t.tm_sec = s;
    char *tz = getenv("TZ");
    std::string keep = tz ? tz : "";
    setenv("TZ", "UTC0", 1);
    tzset();
    uint32_t r = (uint32_t)mktime(&t);
    if (tz) { setenv("TZ", keep.c_str(), 1); } else { unsetenv("TZ"); }
    tzset();
    return r;
}

// Dirties the stack below the caller, so that a struct tm that set_time leaves uninitialised holds garbage
__attribute__((noinline)) static void poison_stack(void)
{
    volatile unsigned char junk[4096];
    for (size_t i = 0; i < sizeof(junk); i++) {
        junk[i] = 0x7F;
    }
}

// The user sets the date by hand: local wall-clock fields in, UTC out
static void by_hand(Rtc &clock, int year, int M, int D, int wd, int h, uint32_t want_utc, const char *what)
{
    poison_stack();
    clock.set_time(year - 1980, M, D, wd, h, 0, 0);
    check(clock.get_time_utc() == want_utc, "set by hand, %s: get_time_utc is the UTC of that wall-clock time", what);
}

static void zone(const char *posix, const char *name, int winter_hour, int summer_hour)
{
    printf("%s (%s)\n", name, posix);
    setenv("TZ", posix, 1);
    tzset();
    Rtc clock;
    int y, M, D, wd, h, m, s;
    uint32_t january = utc(2026, 1, 15, 12, 0, 0), july = utc(2026, 7, 15, 12, 0, 0);
    clock.set_time_utc(january);
    check(clock.get_time_utc() == january, "15 January: get_time_utc is the UTC the clock was set to");
    clock.get_time(y, M, D, wd, h, m, s);
    check(h == winter_hour, "15 January: the wall clock shows %d:00 (got %d)", winter_hour, h);
    clock.set_time_utc(july);
    check(clock.get_time_utc() == july, "15 July: get_time_utc is the UTC the clock was set to");
    clock.get_time(y, M, D, wd, h, m, s);
    check(h == summer_hour, "15 July: the wall clock shows %d:00 (got %d)", summer_hour, h);
    // The date set by hand through UCI DOS SET_TIME (wall clock fields in the zone), a Thursday in January and a Wednesday in July
    by_hand(clock, 2026, 1, 15, 4, winter_hour, january, "15 January");
    by_hand(clock, 2026, 7, 15, 3, summer_hour, july, "15 July");
    fake_rtc_seconds = 0;
    check(clock.get_time_utc() == 0, "never set: 0");
}

int main(void)
{
    zone("UTC0", "no zone", 12, 12);
    zone("CST6CDT,M3.2.0,M11.1.0", "US Central, DST", 6, 7);
    zone("CET-1CEST,M3.5.0,M10.5.0/3", "Central Europe, DST", 13, 14);
    zone("AEST-10AEDT,M10.1.0,M4.1.0/3", "Sydney, DST in the other season: January is summer", 23, 22);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
