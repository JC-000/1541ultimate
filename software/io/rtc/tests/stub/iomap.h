#include <stdint.h>
extern uint32_t fake_rtc_seconds;
#define RTC_TIMER_BASE ((uintptr_t)&fake_rtc_seconds)
