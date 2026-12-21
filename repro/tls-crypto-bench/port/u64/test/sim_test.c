/* Host test of the on-device timer against a model of the ITU registers.
 *   cc -DSIM_CPM=100000 -DU64_ITU_PERIOD=499968 -I.. sim_test.c ../timer_itu.c -o sim && ./sim [noise]   (C64 Ultimate)
 *   cc -DSIM_CPM=66667  -DU64_ITU_PERIOD=333312 -I.. sim_test.c ../timer_itu.c -o sim && ./sim [noise]   (Ultimate 64 Elite)
 * The model: a clock in system clocks; every hook call costs some clocks, random "interrupts" delay a reading by up
 * to 3000 clocks (noise = 1 in N calls). Intervals of random length are measured with the begin/end pair and
 * compared with the truth. */
#include "u64_port.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CPM SIM_CPM
#define P U64_ITU_PERIOD

static uint64_t now;            /* system clocks */
static uint64_t c0 = 123457;    /* phase of the tick timer against the clock origin */
static uint64_t ms0 = 41111;    /* phase of the ms counter */
static uint64_t serviced;       /* ticks counted by the "ISR" */
static unsigned noise;

static void cost(unsigned c)
{
    now += c;
    if (noise && (rand() % noise) == 0) now += (unsigned)(rand() % 3000);   /* an interrupt or a task switch */
    serviced = (now + c0) / P;
}
uint16_t u64_hw_ms16(void) { cost(100); return (uint16_t)((now + ms0) / CPM); }
uint32_t u64_hw_tick_count(void) { cost(10); return (uint32_t)serviced; }
uint16_t u64_hw_irq_cnt16(void) { cost(60); uint64_t d = (now + c0) % P; return (uint16_t)(P - 1 - d); }

int main(int argc, char **argv)
{
    noise = argc > 1 ? (unsigned)atoi(argv[1]) : 0;
    now = 1000000;
    if (u64_timer_init()) { puts("init failed"); return 1; }
    u64_timer_info ti; u64_timer_get_info(&ti);
    printf("cpm measured %u (true %u), noise 1/%u\n", ti.cycles_per_ms, (unsigned)CPM, noise);
    double worst = 0, sum = 0; int bad = 0, N = 3000;
    for (int i = 0; i < N; i++) {
        uint64_t a = u64_timer_begin();
        uint64_t s = now;
        uint64_t dur = (i % 4 == 0) ? (uint64_t)(rand() % 3000) : (i % 4 == 1) ? (uint64_t)(rand() % 300000) : (i % 4 == 2) ? (uint64_t)(rand() % 40000000) : (uint64_t)(rand() % 2000);
        now += dur; serviced = (now + c0) / P;
        uint64_t e = u64_timer_end();
        (void)s; double truth_ns = (double)dur * 1.0e6 / CPM;
        double got = (e >= a) ? (double)(e - a) : -(double)(a - e);
        double err = got - truth_ns;
        if (err < 0) err = -err;
        if (got < 0 || (got > 1e15)) { static int shown; if (shown++ < 4) printf("BAD a=%llu e=%llu dur=%llu\n", (unsigned long long)a, (unsigned long long)e, (unsigned long long)dur); }
        sum += err;
        if (err > worst) worst = err;
        if (err > 3000) bad++;
    }
    u64_timer_get_info(&ti);
    printf("intervals %d: mean error %.0f ns, worst %.0f ns, >3 us: %d, glitches %u, retries %u\n", N, sum / N, worst, bad, ti.glitches, ti.sync_retries);
    return 0;
}
