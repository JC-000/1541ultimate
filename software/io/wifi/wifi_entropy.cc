// wifi_entropy.cc: the WiFi module as second entropy source of Mbed TLS (trng_mbedtls.h).
// Its own file, so that only the programs whose Makefile lists it (with
// WIFI_ENTROPY_SOURCE) need trng_mbedtls.c: wifi_get_random.cc is in others too.
//
// The library asks while it seeds or reseeds, on the task that asked for random data.
// Whether the module can answer is asked every time, so nothing has to be done when the
// module reports ready, or after it restarted. With its radio off the module draws from
// its bootloader entropy source, which is as good an answer here.

#include "wifi_cmd.h"
#include "wifi_random.h"
#include "trng_mbedtls.h"

static_assert(TRNG_SECOND_SOURCE_MAX_BYTES <= WIFI_RANDOM_MAX_BYTES, "one request per fetch");

// The tasks that may wait for the module. An allow list, so that the UCI Server task is
// refused without being named. Handles are not taken out again.
#define ENTROPY_TASKS 4
static TaskHandle_t entropy_tasks[ENTROPY_TASKS];

static int entropy_ready(void)
{
    return wifi_module_ready();
}

static int entropy_may_wait(void)
{
    TaskHandle_t task = xTaskGetCurrentTaskHandle();
    for (int i = 0; i < ENTROPY_TASKS; i++) {
        if (task && (entropy_tasks[i] == task)) {
            return 1;
        }
    }
    return 0;
}

// wifi_get_random waits 4 ticks for a buffer and 200 ms for the answer: within
// TRNG_SECOND_SOURCE_MAX_WAIT_MS
static int entropy_fetch(uint8_t *buf, size_t len)
{
    return (wifi_get_random(buf, len) == 0) ? (int)len : -1;
}

void wifi_entropy_allow_this_task(void)
{
    static const trng_second_source_t source = { entropy_ready, entropy_may_wait, entropy_fetch };
    TaskHandle_t task = xTaskGetCurrentTaskHandle();

    ENTER_SAFE_SECTION;
    for (int i = 0; i < ENTROPY_TASKS; i++) {
        if (!entropy_tasks[i] || (entropy_tasks[i] == task)) {
            entropy_tasks[i] = task;
            break;
        }
    }
    LEAVE_SAFE_SECTION;
    trng_mbedtls_set_second_source(&source);
}
