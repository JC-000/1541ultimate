/* FIXTURE: the first on-device timer (kit commit 7342464bc), kept verbatim so that sim_test.c can show what it got
 * wrong. Only u64_timer_get_info() and the two functions the newer interface adds are adapted. Not built into any firmware. */
/* Timer of the C64 Ultimate (RISC-V soft core "rvlite").
 *
 * The core has no cycle counter (its CSR block has no mcycle/time). The ITU
 * (fpga/io/itu) has a 16 bit counter of milliseconds and the RTOS tick source,
 * a down counter that runs on the system clock and reloads every
 * U64_ITU_PERIOD clocks, of which only the low 16 bits can be read. Neither alone
 * measures microseconds, so the port combines them:
 *
 *  begin: spin until the millisecond counter changes. That instant is known
 *         exactly (ms * 1 ms). The spin polls both counters back to back; if the
 *         gap between the last poll before the change and the poll that saw it is
 *         more than SYNC_GAP clocks (an interrupt or another task got in the
 *         way) the edge is discarded and the next one is used.
 *  end:   read the millisecond counter and the low counter, then keep polling the
 *         low counter, adding up the clocks that pass (a reload is recognised: of
 *         the two candidates for each step, the smaller one is the real one),
 *         until the millisecond counter changes. The end instant is that edge
 *         minus the clocks added up. The spin happens after the timestamp, so it is
 *         not part of the measured time.
 *
 * Resolution: one system clock (10 ns at 100 MHz). The uncertainty of one
 * reading is the time between two polls (about 0.5 us). The measured clocks per
 * millisecond (calibration at start) turn clocks into nanoseconds.
 */
#include "u64_port.h"
#include "timer_util.h"

#ifndef U64_ITU_PERIOD
#error "U64_ITU_PERIOD must be defined (clocks per reload of the ITU interrupt timer)"
#endif
/* An edge is trusted if the two polls around it were at most this many clocks apart: 1.5 times
 * the shortest poll interval seen during calibration (set in u64_timer_init). */
#define U64_SYNC_GAP g_sync_gap
#define SPIN_LIMIT 4000000u

static uint32_t g_cpm;          /* clocks per millisecond, measured */
static uint64_t g_q32;
static uint32_t g_glitches, g_retries, g_sync_gap = 400, g_min_gap;
static uint64_t g_ms_base;      /* extended ms at calibration */
static uint32_t g_tick_base;

/* clocks between two reads of the low counter (smaller one of the two candidates) */
static inline uint32_t step(uint16_t prev, uint16_t cur)
{
    uint32_t e1 = (uint16_t)(prev - cur);
    uint32_t e2 = (uint16_t)(prev - cur + (uint16_t)U64_ITU_PERIOD);
    return e1 < e2 ? e1 : e2;
}

/* extend the 16 bit millisecond counter with the RTOS tick count */
static uint64_t ms_extend(uint16_t m16)
{
    uint64_t elapsed_ms = (uint64_t)(uint32_t)(u64_hw_tick_count() - g_tick_base) * U64_TICK_MS;
    int64_t est = (int64_t)(g_ms_base + elapsed_ms) - (int64_t)m16;
    int64_t laps = (est + 32768) >> 16;
    if (laps < 0) laps = 0;
    return (uint64_t)m16 + ((uint64_t)laps << 16);
}

/* Spin to the next millisecond edge. Returns the extended ms count of the
 * new millisecond, or ~0 if the counter does not move. */
static uint64_t sync_edge(uint32_t *clk_since_prev)
{
    for (uint32_t tries = 0; tries < 8; tries++) {
        uint16_t m0 = u64_hw_ms16();
        uint16_t l0 = u64_hw_irq_cnt16();
        for (uint32_t n = 0; n < SPIN_LIMIT; n++) {
            uint16_t m = u64_hw_ms16();
            uint16_t l = u64_hw_irq_cnt16();
            uint32_t gap = step(l0, l);
            if (m != m0) {
                if (gap <= U64_SYNC_GAP) {
                    if (clk_since_prev) *clk_since_prev = gap;
                    return ms_extend(m);
                }
                g_retries++;
                break;
            }
            l0 = l;
        }
    }
    return ~0ull;
}

int u64_timer_init(void)
{
    g_ms_base = u64_hw_ms16();
    g_tick_base = u64_hw_tick_count();
    /* clocks per ms: add up the clocks of 20 whole milliseconds */
    uint32_t total = 0;
    uint64_t e0 = sync_edge(0);
    if (e0 == ~0ull) return -1;
    uint16_t prev = u64_hw_irq_cnt16();
    uint16_t m0 = u64_hw_ms16();
    int edges = 0;
    uint32_t n = 0;
    g_min_gap = 0;
    while (edges < 20 && n++ < 100u * SPIN_LIMIT) {
        uint16_t m = u64_hw_ms16();
        uint16_t l = u64_hw_irq_cnt16();
        uint32_t d = step(prev, l);
        total += d;
        if (d && (!g_min_gap || d < g_min_gap)) g_min_gap = d;
        prev = l;
        if (m != m0) { edges++; m0 = m; }
    }
    if (edges < 20) return -2;
    g_cpm = (uint32_t)u64_udiv((uint64_t)total + 10, 20);
    g_q32 = u64_ns_per_cycle_q32(g_cpm);
    g_sync_gap = g_min_gap + g_min_gap / 2 + 10;
    if (g_sync_gap > 2000) g_sync_gap = 2000;
    g_ms_base = ms_extend(u64_hw_ms16());
    g_tick_base = u64_hw_tick_count();
    g_glitches = g_retries = 0;
    return 0;
}

uint64_t u64_timer_begin(void)
{
    uint64_t ms = sync_edge(0);
    if (ms == ~0ull) { g_glitches++; return 0; }
    return ms * 1000000ull;
}

uint64_t u64_timer_end(void)
{
    /* the stamp: the instant of the read of the low counter, with the ms counter equal before and after it */
    uint16_t m0, prev;
    do {
        m0 = u64_hw_ms16();
        prev = u64_hw_irq_cnt16();
    } while (u64_hw_ms16() != m0);
    uint64_t acc = 0;
    uint16_t m = m0;
    for (uint32_t n = 0; n < SPIN_LIMIT; n++) {
        m = u64_hw_ms16();
        uint16_t l = u64_hw_irq_cnt16();
        uint32_t d = step(prev, l);
        acc += d;
        prev = l;
        if (d > 20000u) g_glitches++;      /* more than a fifth of the counter window between two polls */
        if (m != m0) {
            if (d <= U64_SYNC_GAP) break;  /* a tight edge: it fell within d clocks before this read */
            m0 = m;                        /* a loose one (something got in the way): wait for the next */
            g_retries++;
        }
    }
    if (acc > (uint64_t)g_cpm * 3u) g_glitches++;
    uint64_t edge_ns = ms_extend(m) * 1000000ull;
    uint64_t sub = u64_cycles_to_ns(acc, g_q32);
    return sub > edge_ns ? 0 : edge_ns - sub;
}

void u64_timer_get_info(u64_timer_info *i)
{
    i->cycles_per_ms = g_cpm;
    i->errors = g_glitches;
    i->discarded = g_retries;
    i->poll_period_clocks = g_min_gap;
    i->resolution_ns = 0;
    i->method = "v1";
}
int u64_timer_sample_ok(void) { return 1; }
const char *u64_timer_describe(void)
{
    return "timer: ITU 1 ms counter edge + 16 bit down counter of the RTOS tick source (system clock)\n";
}
