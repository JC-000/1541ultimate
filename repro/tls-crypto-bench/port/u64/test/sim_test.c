/* Host test of the on-device timer against a model of the ITU registers, with preemption injected between register reads.
 *
 *   sh run_sim.sh                    builds and runs both CPUs' configurations against the current timer_itu.c and the
 *                                    first version (timer_itu_v1.c); prints one table each
 *   cc -DSIM_CPM=99200 -DU64_ITU_PERIOD=499968 -DSIM_COST_MS=130 -DSIM_COST_IRQ=225 -I.. sim_test.c ../timer_itu.c -o sim && ./sim
 *
 * The model (all in system clocks): the ms counter (16 bit, +1 every SIM_CPM clocks: the TRUE figure, which need not be the
 * nominal one the firmware derives U64_ITU_PERIOD from), the interrupt timer (24 bit down counter reloading every
 * U64_ITU_PERIOD clocks, only the low 16 bits readable), the RTOS tick count (kept by an "ISR" that cannot run while
 * interrupts are off, and catches up afterwards). A register read costs SIM_COST_MS / SIM_COST_IRQ clocks. SIM_OUTLIER=N:
 * every Nth low counter read is three times faster (an outlier of the kind that made the first timer's gap
 * threshold fail on the C64U).
 *
 * Profiles (preemption is only possible while interrupts are on, as on the target):
 *   quiet      none
 *   noise      1 call in 100 is delayed by up to 3000 clocks
 *   heavy      1 call in 30 is delayed: 70 % short, 10 % just over one counter window (65536), 10 % 1.5 ticks, 10 % 3-4 ticks
 *   edge       the call after the first sight of a new ms value is delayed by 70000..150000 clocks (more than a counter
 *              window and about an ms), the others 1 in 50 by up to 200000
 *   deadms     after calibration the ms counter stops (a broken timer): nothing may be accepted, nothing absolute returned
 *
 * Per profile: calibration (clocks per ms against the true figure), the overhead as the core measures it (minimum of 16
 * begin/end pairs, signed), and 1200 intervals of random length (from 0 to 4 s) measured the way the core does it (a sample the
 * timer flags is repeated up to BENCH_SAMPLE_RETRIES times). The truth is the number of clocks between the return of
 * begin() and the low counter reading that stamps end(), converted with the true ms length. An interval is "bad" when
 * its error exceeds three poll periods; "abs" counts results that are off by more than 10 s (an absolute counter value used as a duration).
 * (In "edge" every begin/end pair is preempted between the two calls by construction, so the overhead there is only checked for sign.)
 * Exit status: number of failing profiles. */
#include "u64_port.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SIM_CPM
#define SIM_CPM 66200
#endif
#ifndef SIM_COST_MS
#define SIM_COST_MS 50
#endif
#ifndef SIM_COST_IRQ
#define SIM_COST_IRQ 78
#endif
#define CPM SIM_CPM
#define P ((uint64_t)U64_ITU_PERIOD)
#define TP_TRUE (SIM_COST_MS + SIM_COST_IRQ)

static uint64_t now;
static uint64_t c0 = 123457, ms0 = 41111;
static uint64_t serviced;
static int depth, profile, ms_dead;
static uint16_t ms_frozen;
static uint32_t rng = 2463534242u;
static unsigned long irq_reads;
static int last_ms_changed;
static uint16_t last_ms;
static uint64_t t_irq_first;
static int want_first;

static uint32_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

static void inject(void)
{
    if (depth) return;
    switch (profile) {
    case 1: if (rnd() % 100 == 0) now += rnd() % 3000; break;
    case 2:
        if (rnd() % 30 == 0) {
            unsigned k = rnd() % 10;
            now += k < 7 ? rnd() % 3000 : k == 7 ? 65536 + rnd() % 5000 : k == 8 ? P * 3 / 2 : P * 3 + rnd() % P;
        }
        break;
    case 3:
        if (last_ms_changed) { now += 70000 + rnd() % 80000; last_ms_changed = 0; }
        else if (rnd() % 50 == 0) now += rnd() % 200000;
        break;
    default: break;
    }
}
static void cost(unsigned c)
{
    inject();
    now += c;
    if (!depth) serviced = (now + c0) / P;
}
uint16_t u64_hw_ms16(void)
{
    cost(SIM_COST_MS);
    uint16_t v = ms_dead ? ms_frozen : (uint16_t)((now + ms0) / CPM);
    last_ms_changed = v != last_ms;
    last_ms = v;
    return v;
}
uint32_t u64_hw_tick_count(void) { cost(10); return (uint32_t)serviced; }
uint16_t u64_hw_irq_cnt16(void)
{
    unsigned c = SIM_COST_IRQ;
#ifdef SIM_OUTLIER
    if (++irq_reads % SIM_OUTLIER == 0) c /= 3;
#endif
    cost(c);
    if (want_first) { t_irq_first = now; want_first = 0; }
    return (uint16_t)(P - 1 - (now + c0) % P);
}
void u64_hw_critical_enter(void) { inject(); if (!depth) serviced = (now + c0) / P; depth++; }   /* the ISR has run up to here */
void u64_hw_critical_exit(void) { if (--depth == 0) serviced = (now + c0) / P; }

static const char *const PROF[] = { "quiet", "noise", "heavy", "edge", "deadms" };

static int run_profile(int prof)
{
    profile = prof; ms_dead = 0; depth = 0; last_ms = 0; last_ms_changed = 0;
    now = 1000000 + rnd() % 100000;
    c0 = rnd() % P; ms0 = rnd() % CPM + 65536ull * 3 * CPM;       /* phases: free, and the 16 bit ms counter somewhere in its third lap */
    int rc = u64_timer_init();
    u64_timer_info ti;
    u64_timer_get_info(&ti);
    double cpm_err = rc ? 1e9 : ((double)ti.cycles_per_ms - CPM) * 100.0 / CPM;
    double ns_per_clk = 1e6 / CPM, bound = 3.0 * TP_TRUE * ns_per_clk;
    if (prof == 4) { ms_dead = 1; ms_frozen = (uint16_t)((now + ms0) / CPM); }
    long min_ov = 0; int ov_set = 0;
    for (int i = 0; i < 16 && !rc; i++) {
        uint64_t a = u64_timer_begin(), b = u64_timer_end();
        long d = (long)(int64_t)(b - a);
        if (!ov_set || d < min_ov) { min_ov = d; ov_set = 1; }
    }
    double worst = 0, sum = 0; int bad = 0, abs_fail = 0, unusable = 0, N = 1200, used = 0;
    unsigned disc0 = ti.discarded;
    for (int i = 0; i < N && !rc; i++) {
        uint64_t dur;
        switch (i % 6) {
        case 0: dur = rnd() % 3000; break;
        case 1: dur = rnd() % 300000; break;
        case 2: dur = rnd() % 40000000; break;
        case 3: dur = rnd() % 2000; break;
        case 4: dur = 60000000ull + (uint64_t)rnd() % 300000000ull; break;     /* about 1 to 5 s */
        default: dur = P * (1 + rnd() % 3) + rnd() % 200; break;               /* around one to three tick periods */
        }
        int ok = 0; uint64_t a = 0, e = 0, tb = 0, te = 0;
        for (int attempt = 0; attempt <= 4 && !ok; attempt++) {
            a = u64_timer_begin();
            tb = now;
            now += dur;
            want_first = 1;
            e = u64_timer_end();
            te = t_irq_first;
            ok = u64_timer_sample_ok();
        }
        if (!ok) { unusable++; continue; }
        used++;
        double truth = (double)(te - tb) * ns_per_clk;
        double got = (double)(int64_t)(e - a);
        if (got - truth > 1e10 || got - truth < -1e10) abs_fail++;
        double err = got - truth; if (err < 0) err = -err;
        sum += err; if (err > worst) worst = err;
        if (err > bound) bad++;
    }
    u64_timer_get_info(&ti);
    int ok = prof == 4 ? (rc == 0 && bad == 0 && abs_fail == 0 && unusable > 0)
                       : (!rc && cpm_err < 0.2 && cpm_err > -0.2 && min_ov >= 0 && (prof == 3 || min_ov < bound) && bad == 0 && abs_fail == 0 && unusable == 0);
    printf("%-7s cpm %6u (true %u) %+7.3f%%  overhead %7ld ns  mean|err| %6.0f  worst %8.0f ns (bound %.0f)  bad %3d  abs %3d  discarded %4u  unusable %3d  %s\n",
           PROF[prof], rc ? 0 : ti.cycles_per_ms, (unsigned)CPM, rc ? 0.0 : cpm_err, min_ov, used ? sum / used : 0.0, worst, bound, bad, abs_fail,
           ti.discarded - disc0, unusable, ok ? "PASS" : (rc ? "FAIL(init)" : "FAIL"));
    return !ok;
}

int main(void)
{
    printf("P=%u clocks, true clocks/ms %u, poll about %d clocks, resolution about %.0f ns\n", (unsigned)P, (unsigned)CPM, TP_TRUE, TP_TRUE * 1e6 / CPM);
    int fails = 0;
    for (int p = 0; p < 5; p++) fails += run_profile(p);
    printf("%d failing profile(s)\n", fails);
    return fails;
}
