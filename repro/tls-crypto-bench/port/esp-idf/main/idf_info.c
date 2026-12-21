/* Header lines of the ESP-IDF port. Everything about the variant is read
 * from the sdkconfig macros of this build, not from the build script. */
#include "bench.h"
#include "sdkconfig.h"
#include "esp_idf_version.h"
#include "esp_chip_info.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "mbedtls/build_info.h"
#include "esp_cpu.h"

#include <stdio.h>
#include <string.h>

#define STR2(x) #x
#define STR(x) STR2(x)

#ifndef BENCH_MLKEM_TAG
#define BENCH_MLKEM_TAG "unknown"
#endif
#ifndef BENCH_MLDSA_TAG
#define BENCH_MLDSA_TAG "unknown"
#endif

const char *bench_lib_info(void)
{
    static char b[640];
    snprintf(b, sizeof b,
             "esp_idf: " IDF_VER "\n"
             "mbedtls: bundled with ESP-IDF, version.h " MBEDTLS_VERSION_STRING " (not the kit's pinned release)\n"
             "mbedtls_ecp: ECP_FIXED_POINT_OPTIM=%d ECP_NIST_OPTIM=%d HAVE_ASM=%d\n"
             "mlkem-native: " BENCH_MLKEM_TAG "\n"
             "mldsa-native: " BENCH_MLDSA_TAG "\n",
#ifdef MBEDTLS_ECP_FIXED_POINT_OPTIM
             1,
#else
             0,
#endif
#ifdef MBEDTLS_ECP_NIST_OPTIM
             1,
#else
             0,
#endif
#ifdef MBEDTLS_HAVE_ASM
             1
#else
             0
#endif
    );
    return b;
}

const char *bench_port_name(void) { return "esp-idf-" CONFIG_IDF_TARGET; }

const char *bench_port_info(void)
{
    static char b[1024];
    esp_chip_info_t ci;
    esp_chip_info(&ci);

    /* Independent check of the cycle counter against the 1 MHz esp_timer. */
    int64_t t0 = esp_timer_get_time();
    uint32_t c0 = esp_cpu_get_cycle_count();
    while (esp_timer_get_time() - t0 < 100000) {}
    uint32_t c1 = esp_cpu_get_cycle_count();
    int64_t t1 = esp_timer_get_time();
    uint32_t mhz_measured = (uint32_t)(((uint64_t)(c1 - c0) * 10 + (uint64_t)(t1 - t0) / 2) / (uint64_t)(t1 - t0) / 10);

    snprintf(b, sizeof b,
             "variant: cpu=" STR(CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ) "MHz mpi="
#ifdef CONFIG_MBEDTLS_HARDWARE_MPI
             "on"
#else
             "off"
#endif
             " opt="
#if defined(CONFIG_COMPILER_OPTIMIZATION_SIZE)
             "-Os"
#elif defined(CONFIG_COMPILER_OPTIMIZATION_PERF)
             "-O2"
#else
             "other"
#endif
             "\n"
             "mbedtls_opt: "
#if defined(CONFIG_MBEDTLS_COMPILER_OPTIMIZATION_SIZE)
             "-Os"
#elif defined(CONFIG_MBEDTLS_COMPILER_OPTIMIZATION_PERF)
             "-O2"
#else
             "other"
#endif
             "\n"
             "hw_accel: mpi="
#ifdef CONFIG_MBEDTLS_HARDWARE_MPI
             "on"
#else
             "off"
#endif
             " sha="
#ifdef CONFIG_MBEDTLS_HARDWARE_SHA
             "on"
#else
             "off"
#endif
             " aes="
#ifdef CONFIG_MBEDTLS_HARDWARE_AES
             "on"
#else
             "off"
#endif
             "\n"
             "target: " CONFIG_IDF_TARGET " rev=%d.%d cores=%d\n"
             "cpu_mhz_rom_runtime: %u\n"
             "cpu_mhz_measured_vs_esp_timer: %u\n"
             "timer: cpu cycle counter, converted to ns with the configured clock\n"
             "code_data: code and constants execute from flash through the cache\n",
             ci.revision / 100, ci.revision % 100, ci.cores, (unsigned)esp_rom_get_cpu_ticks_per_us(),
             (unsigned)mhz_measured);
    return b;
}
