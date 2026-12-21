/* core/bench_main.c with the compiler and optimisation lines of this build. */
#include "sdkconfig.h"
#define STR2(x) #x
#define STR(x) STR2(x)
#define BENCH_CC_NAME "xtensa/riscv gcc of the IDF toolchain " __VERSION__
#if defined(CONFIG_COMPILER_OPTIMIZATION_SIZE)
#define OPT "Os"
#define BENCH_CC_FLAGS "ESP-IDF project flags with CONFIG_COMPILER_OPTIMIZATION_SIZE (-Os)"
#elif defined(CONFIG_COMPILER_OPTIMIZATION_PERF)
#define OPT "O2"
#define BENCH_CC_FLAGS "ESP-IDF project flags with CONFIG_COMPILER_OPTIMIZATION_PERF (-O2)"
#else
#define OPT "other"
#define BENCH_CC_FLAGS "ESP-IDF project flags, optimisation level neither -Os nor -O2"
#endif
#ifdef CONFIG_MBEDTLS_HARDWARE_MPI
#define MPI "mpi"
#else
#define MPI "nompi"
#endif
/* The variant, read from the build's sdkconfig macros, is the config name. */
#define BENCH_CONFIG_NAME STR(CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ) "mhz-" MPI "-" OPT
#include "../../../core/bench_main.c"
