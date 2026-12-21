/* ESP-IDF port of the benchmark kit: time in nanoseconds from the CPU cycle
 * counter, results on the console UART.
 *
 * The app never starts WiFi or Bluetooth (no esp_wifi, esp_netif, nvs or bt
 * component is linked), touches no GPIO, runs the benchmark in the main task
 * (pinned to core 0 by sdkconfig), prints once after boot and then waits for
 * a key press on the console to run again.
 */
#include "bench.h"
#include "sdkconfig.h"
#include "esp_cpu.h"
#include "driver/uart.h"
#include "psa/crypto.h"

#include <stdio.h>

uint64_t bench_now(void)
{
    /* ccount is 32 bits and wraps after 2^32 cycles (17 s at 240 MHz).
     * Every operation is shorter than that and bench_now() is called around
     * each, so the extension below is exact. */
    static uint32_t last;
    static uint64_t acc;
    uint32_t c = esp_cpu_get_cycle_count();
    acc += (uint32_t)(c - last);
    last = c;
    return acc * 1000u / (uint64_t)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ;
}

const char *bench_unit(void) { return "ns"; }

void bench_puts(const char *s)
{
    fputs(s, stdout);
}

void app_main(void)
{
    static char *argv[] = {(char *)"bench", NULL};
    psa_crypto_init(); /* needed by the PSA hash call that maps sha384_1k */
    uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0);
    setvbuf(stdout, NULL, _IOFBF, 512);
    for (;;) {
        int rc = bench_main(1, argv);
        printf("# exit: %d\n# idle: press a key to run again\n", rc);
        fflush(stdout);
        uint8_t c;
        while (uart_read_bytes(UART_NUM_0, &c, 1, portMAX_DELAY) != 1) {}
    }
}
