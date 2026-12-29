/* The two types of MBEDTLS_THREADING_ALT: FreeRTOS in the firmware, pthread in
 * the host tests. */
#ifndef THREADING_ALT_H
#define THREADING_ALT_H

#if defined(RUNS_ON_PC)
#include <pthread.h>
typedef struct { pthread_mutex_t handle; } mbedtls_platform_mutex_t;
typedef struct { char unused; } mbedtls_platform_condition_variable_t;
#else
#include "FreeRTOS.h"
#include "semphr.h"
typedef struct { SemaphoreHandle_t handle; } mbedtls_platform_mutex_t;
typedef struct { char unused; } mbedtls_platform_condition_variable_t;
#endif

#endif
