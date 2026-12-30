#include "sntp_time.h"
extern "C" { uint32_t stub_sntp_now; }
uint32_t sntp_utc_now(void) { return stub_sntp_now; }
