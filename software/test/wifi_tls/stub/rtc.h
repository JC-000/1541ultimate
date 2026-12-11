// Host stand-in for software/io/rtc/rtc.h: the clock the TLS commands send to the module, faked in net_world.cc.
#ifndef RTC_H_STUB
#define RTC_H_STUB
#include <stdint.h>
class Rtc {
public:
    uint32_t get_time_utc(void); // world_clock
};
extern Rtc rtc;
#endif
