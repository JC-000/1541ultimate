/* On-device port for the Ultimate 64 Elite (Nios II) and the C64 Ultimate
 * (RISC-V): the interface between this port and the firmware that hosts it.
 *
 * The port itself (port.c, timer_itu.c) is plain C with no
 * firmware header. Everything that touches hardware or the RTOS is a hook that
 * the host application supplies (the Ultimate firmware does so in
 * software/bench/cryptokit/crypto_bench.cc of the bench branches).
 */
#ifndef U64_PORT_H
#define U64_PORT_H

#include <stddef.h>
#include <stdint.h>

/* ---- hooks supplied by the host application --------------------------- */

/* The ITU's 1 ms counter, 16 bit, already read twice until stable (getMsTimer). */
uint16_t u64_hw_ms16(void);
/* RTOS tick count (xTaskGetTickCount) (U64_TICK_MS = length of one tick, milliseconds). */
uint32_t u64_hw_tick_count(void);
#ifndef U64_TICK_MS
#define U64_TICK_MS 5u
#endif
/* Both CPUs (timer_itu.c): low 16 bits of the ITU interrupt timer's down counter,
 * which counts every system clock and reloads after U64_ITU_PERIOD clocks
 * (the FreeRTOS tick source). */
uint16_t u64_hw_irq_cnt16(void);
/* Interrupts off / on (taskENTER_CRITICAL / taskEXIT_CRITICAL; nestable). The timer holds them around its register
 * reads, so that nothing can get between two of them: up to about 1 ms for each begin and end of a sample (a wait for
 * the next 1 ms edge), up to about 2 ms for each of the 64 calibration windows at start (a wait for an edge, then
 * one whole millisecond). The effect of these windows on other services (Ethernet, USB, the C64 side) was not
 * measured: the hooks are for the bench, not for production firmware. */
void u64_hw_critical_enter(void);
void u64_hw_critical_exit(void);
/* ---- compile-time constants (-D from the host build) ------------------ */
/* U64_ITU_PERIOD = clocks per reload of the ITU interrupt timer, ((reload value + 1) * 256), which
 *                  the firmware programs as the RTOS tick source: ((CLOCK_FREQ >> 8) / 200) << 8.
 * U64_CPU_NIOS   = defined for the Nios II build (only the port name in the header differs). */

/* ---- services of the port --------------------------------------------- */

/* Calibrate the timer (about 0.1 s) and reset the output. Call once on the
 * bench task before u64_port_run. Returns 0 when the timer works. */
int u64_port_init(void);
/* Header lines "key: value\n" from the host (cpu, clock, hash, flags, ...);
 * copied, at most 1500 bytes. */
void u64_port_set_info(const char *key_value_lines);
/* Run the whole benchmark: three groups of operations with their own run counts
 * (slow ECC/RSA operations, middle, fast), or only the operations named in
 * `only` (comma separated, NULL = all). Output goes to the RAM buffer. Returns
 * 0 when every operation passed its check. */
int u64_port_run(int n_slow, int n_mid, int n_fast, const char *only);
/* The output so far (not NUL terminated; length in *len). */
const char *u64_port_output(size_t *len);
/* Progress: operations finished so far and the total of the selected ones. */
void u64_port_progress(int *done, int *total);
/* Timer facts for the header and the status. */
typedef struct {
    uint32_t cycles_per_ms;      /* measured */
    uint32_t errors;             /* readings that failed a plausibility check */
    uint32_t discarded;          /* timed runs thrown away and repeated because of such a failure */
    uint32_t poll_period_clocks; /* clocks between two polls of the counters (mean) */
    uint32_t resolution_ns;      /* one poll period in ns: the error of one interval is within +- this */
    const char *method;
} u64_timer_info;
void u64_timer_get_info(u64_timer_info *i);

/* Timer implementation (timer_itu.c), used by bench_now() (port.c). begin and end are called
 * strictly alternately by the core. They return nanoseconds. */
int u64_timer_init(void);
uint64_t u64_timer_begin(void);
uint64_t u64_timer_end(void);
const char *u64_timer_describe(void); /* "key: value\n" lines */
/* 0 if the sample just timed had a failed reading (counted as discarded; the core repeats the run), else 1. */
int u64_timer_sample_ok(void);

/* Number of run groups and their operations (port.c). */
#define U64_NS_MAX_OUT (28 * 1024)

#endif
