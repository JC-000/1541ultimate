#ifndef STUB_MBEDTLS_PLATFORM_TIME_H
#define STUB_MBEDTLS_PLATFORM_TIME_H
#include <stdint.h>
typedef int64_t mbedtls_ms_time_t;
mbedtls_ms_time_t mbedtls_ms_time(void);
#endif
