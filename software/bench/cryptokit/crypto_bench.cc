// Bench only (CRYPTOKIT=1, the default here; see target/common/cryptokit.mk): runs the TLS crypto benchmark kit
// (repro/tls-crypto-bench, port/u64) on the real soft CPU, in its own RTOS task, on request.
//
//   PUT /v1/machine:crypto_bench[?n_slow=3&n_mid=7&n_fast=31&op=a,b,...]   starts one run (busy while one runs)
//   GET /v1/machine:crypto_bench[?offset=N]   state (idle|running|complete), error, rc, ops_done, ops_total,
//                                             elapsed_ms, text_len, stack figures, and a chunk of the result text
//                                             starting at offset (default 0, 1500 bytes at most per call)
//
// The result text is the kit's own output (header lines, then one "op=... min= median= max=" line per operation,
// times in nanoseconds), kept in RAM; the runner fetches it in chunks. Nothing starts at boot.
#include "routes.h"

#include "FreeRTOS.h"
#include "task.h"
#include "gitinfo.h"
#include "itu.h"
#include "u64.h"          // the firmware's (C64_CORE_VERSION)
#include "cryptokit_flags.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if CRYPTOKIT
// The firmware's snprintf (software/system/small_printf.cc) has no length modifiers (l, z, h ...); check_printf.sh enforces it.

extern "C" {
#include "u64_port.h"     // the kit's (port/u64)
void bench_puts(const char *s);
}

// ---------------------------------------------------------------- hooks for the kit's port
extern "C" {
uint16_t u64_hw_ms16(void) { return getMsTimer(); }
uint32_t u64_hw_tick_count(void) { return (uint32_t)xTaskGetTickCount(); }
// The ITU interrupt timer is the RTOS tick source on both CPUs (software/portable/{nios,riscv}/*_main.c): it reloads every
// ((CLOCK_FREQ >> 8) / 200) << 8 system clocks.
static_assert(U64_ITU_PERIOD == (((CLOCK_FREQ >> 8) / 200) << 8), "the ITU reload period of the RTOS tick");
// Interrupts off around the timer's register reads (at most about 1 ms at a time; the tick interrupt then runs late, never lost).
void u64_hw_critical_enter(void) { taskENTER_CRITICAL(); }
void u64_hw_critical_exit(void) { taskEXIT_CRITICAL(); }
uint16_t u64_hw_irq_cnt16(void)
{
    uint8_t h, l, h2;
    do {
        h = ioRead8(ITU_IRQ_TIMER_HI);
        l = ioRead8(ITU_IRQ_TIMER_LO);
        h2 = ioRead8(ITU_IRQ_TIMER_HI);
    } while (h != h2);
    return (uint16_t)((h << 8) | l);
}
}

// ---------------------------------------------------------------- the task
// Stack of the bench task. ML-DSA-87 verify is the deepest operation; the ESP32-S3 port runs it in 128 KiB. 192 KiB
// leaves headroom, and the depth reached by the real run is measured by painting and reported ("stack_used_max_bytes"): check it.
enum { STACK_BYTES = 192 * 1024, DEFAULT_N_SLOW = 3, DEFAULT_N_MID = 7, DEFAULT_N_FAST = 31, CHUNK = 1500 };
// Priority: PRIO_HW_SERVICE (1), the level of the network services and the earlier bench tasks. The tcpip thread (3) and the
// C64 service (2) preempt it, the HTTP server shares its level, so the REST polls are served; the user interface (0) only
// runs when the bench waits. Each preemption is time added to an operation, and the timer counts it: see README.
#define BENCH_PRIO PRIO_HW_SERVICE

static volatile int bench_state;   // 0 idle, 1 running, 2 complete
static int bench_rc, bench_init_rc;
static uint32_t bench_ticks0, bench_elapsed_ms, stack_used_max_bytes;
static int stack_exhausted;
static int run_n_slow, run_n_mid, run_n_fast;
static char run_only[200];
static char info[1400];

static void build_info(void)
{
    char fpga[8];
    snprintf(fpga, sizeof(fpga), "1%02x", getFpgaVersion());
    snprintf(info, sizeof(info),
#if U64 == 2
        "product: C64 Ultimate (U64 II), RISC-V RV32IM soft core (rvlite), no hardware divide\n"
        "cpu: rvlite, -march=rv32im -mno-div, 32-bit hardware multiply\n"
#else
        "product: Ultimate 64 Elite, Nios II soft core, no hardware multiply or divide\n"
        "cpu: Nios II (soft), -mno-hw-mul -mno-hw-mulx -mno-hw-div\n"
#endif
        "cpu_clock_hz_nominal: %u\n"
        "core_version: 1.%02x\n"
        "firmware_git_hash: %s\nfirmware_build_branch: %s\nfpga_version: %s\n"
        "kit_objects_cc: %s\nkit_objects_cflags: %s\nkit_config: %s\nkit_commit_synced: %s\n"
        "task_stack_bytes: %u\ntick_hz: %u\nheap_total_bytes: %u\nheap_free_bytes_at_start: %u\nheap_min_free_bytes_ever_at_start: %u\n",
        (unsigned)CLOCK_FREQ, (unsigned)C64_CORE_VERSION, APP_VERSION_HASH, APP_VERSION_BRANCH, fpga,
        __VERSION__, CRYPTOKIT_CFLAGS_STR, CRYPTOKIT_CONFIG_STR, CRYPTOKIT_KIT_COMMIT_STR,
        (unsigned)STACK_BYTES, (unsigned)configTICK_RATE_HZ, (unsigned)configTOTAL_HEAP_SIZE,
        (unsigned)xPortGetFreeHeapSize(), (unsigned)xPortGetMinimumEverFreeHeapSize());
}

static const uint32_t PAINT = 0xA5C3A5C3u;

static void bench_task(void *)
{
    // The firmware is built without uxTaskGetStackHighWaterMark (INCLUDE_ is 0), so the stack is painted here:
    // the unused part of this task's stack, below this frame, from 1 KiB under it down to 8 KiB above the
    // bottom of the allocation, and read back after the run.
    volatile uint32_t marker = 0;
    uint32_t *paint_hi = (uint32_t *)(((uintptr_t)&marker - 1024) & ~3u);
    uint32_t *paint_lo = (uint32_t *)(((uintptr_t)&marker - (STACK_BYTES - 8192)) & ~3u);
    for (uint32_t *q = paint_lo; q < paint_hi; q++) {
        *q = PAINT;
    }
    build_info();
    u64_port_set_info(info);
    bench_ticks0 = xTaskGetTickCount();
    bench_init_rc = u64_port_init();
    bench_rc = bench_init_rc ? 3 : u64_port_run(run_n_slow, run_n_mid, run_n_fast, run_only[0] ? run_only : NULL);
    uint32_t *q = paint_lo;
    while (q < paint_hi && *q == PAINT) {
        q++;
    }
    stack_used_max_bytes = (uint32_t)((uintptr_t)&marker - (uintptr_t)q);   // measured from this frame; includes it
    stack_exhausted = (q == paint_lo);                                     // the whole painted area was used
    char line[120];
    snprintf(line, sizeof(line), "# stack_used_max_bytes: %u of %u%s\n", (unsigned)stack_used_max_bytes, (unsigned)STACK_BYTES,
             stack_exhausted ? " (painted area exhausted: raise the stack)" : "");
    bench_puts(line);
    bench_elapsed_ms = (xTaskGetTickCount() - bench_ticks0) * (1000u / configTICK_RATE_HZ);
    bench_state = 2;
    vTaskDelete(NULL);
}

static bool parse_n(const char *text, int fallback, int *out)
{
    if (!text) { *out = fallback; return true; }
    char *end;
    long v = strtol(text, &end, 10);
    if (*end || v < 1 || v > 64) return false;
    *out = (int)v;
    return true;
}

API_CALL(PUT, machine, crypto_bench, NULL, ARRAY( { {"n_slow", P_OPTIONAL}, {"n_mid", P_OPTIONAL}, {"n_fast", P_OPTIONAL}, {"op", P_OPTIONAL} }))
{
    int ns, nm, nf;
    const char *only = args["op"];
    if (!parse_n(args["n_slow"], DEFAULT_N_SLOW, &ns) || !parse_n(args["n_mid"], DEFAULT_N_MID, &nm) || !parse_n(args["n_fast"], DEFAULT_N_FAST, &nf) ||
        (only && strlen(only) >= sizeof(run_only))) {
        resp->error("n_slow, n_mid, n_fast must be 1..64; op at most 199 characters");
        resp->json_response(HTTP_BAD_REQUEST);
        return;
    }
    taskENTER_CRITICAL();
    bool busy = bench_state == 1;
    if (!busy) {
        bench_state = 1;
        run_n_slow = ns; run_n_mid = nm; run_n_fast = nf;
        strcpy(run_only, only ? only : "");
    }
    taskEXIT_CRITICAL();
    if (!busy && xTaskCreate(bench_task, "Crypto Bench", STACK_BYTES / sizeof(StackType_t), NULL, BENCH_PRIO, NULL) != pdPASS) {
        bench_state = 0;
        resp->json->add("state", "task_create_failed");
    } else {
        resp->json->add("state", busy ? "busy" : "running");
    }
    resp->json_response(HTTP_OK);
}

API_CALL(GET, machine, crypto_bench, NULL, ARRAY( { {"offset", P_OPTIONAL} }))
{
    int state = bench_state;
    size_t len;
    const char *text = u64_port_output(&len);
    int done, total;
    u64_port_progress(&done, &total);
    u64_timer_info ti;
    u64_timer_get_info(&ti);
    resp->json->add("state", state == 2 ? "complete" : state == 1 ? "running" : "idle");
    resp->json->add("git_hash", APP_VERSION_HASH);
    resp->json->add("error", (state == 2) ? bench_rc : 0);
    resp->json->add("init_rc", bench_init_rc);
    resp->json->add("ops_done", done);
    resp->json->add("ops_total", total);
    resp->json->add("elapsed_ms", state == 2 ? (int)bench_elapsed_ms : (int)((xTaskGetTickCount() - bench_ticks0) * (1000u / configTICK_RATE_HZ)));
    resp->json->add("timer_glitches", (int)ti.errors);   // readings that failed a plausibility check (key kept for the runners)
    resp->json->add("timer_discarded_samples", (int)ti.discarded);
    resp->json->add("timer_resolution_ns", (int)ti.resolution_ns);
    resp->json->add("timer_clocks_per_ms", (int)ti.cycles_per_ms);
    resp->json->add("heap_free_bytes", (int)xPortGetFreeHeapSize());
    resp->json->add("heap_min_free_bytes_ever", (int)xPortGetMinimumEverFreeHeapSize());
    resp->json->add("stack_used_max_bytes", (int)stack_used_max_bytes);
    resp->json->add("stack_painted_area_exhausted", stack_exhausted);
    resp->json->add("text_len", (int)len);
    if (state == 2 || state == 1) {
        long offset = args["offset"] ? strtol(args["offset"], NULL, 10) : 0;
        if (offset < 0 || (size_t)offset > len) offset = len;
        size_t n = len - offset > CHUNK ? CHUNK : len - offset;
        char *chunk = (char *)malloc(n + 1);
        if (chunk) {
            memcpy(chunk, text + offset, n);
            chunk[n] = 0;
            for (size_t i = 0; i < n; i++) { // the reply is ASCII whatever the text holds
                if (chunk[i] != '\n' && ((unsigned char)chunk[i] < 0x20 || (unsigned char)chunk[i] > 0x7e)) chunk[i] = '?';
            }
            resp->json->add("offset", (int)offset);
            resp->json->add("text", chunk);
            free(chunk);
        }
    }
    resp->json_response(HTTP_OK);
}
#endif
