/* Timer of the C64 Ultimate (RISC-V soft core "rvlite") and the Ultimate 64 Elite (Nios II).
 *
 * Neither core has a cycle counter. The ITU (fpga/io/itu/vhdl_source/itu.vhd) offers two free-running
 * counters on the system clock, and the port combines them:
 *
 *  - ms_timer: 16 bit, +1 on tick_1ms. Exact, but only whole milliseconds.
 *  - the interrupt timer (the RTOS tick source): a 24 bit down counter on the system clock that reloads every
 *    U64_ITU_PERIOD clocks. Only its low 16 bits can be read, so a reading alone is ambiguous modulo 65536
 *    clocks; but two readings less than STEP_MAX clocks apart give the exact number of clocks between them
 *    (a reload in between is recognised: of the two candidates only one is that small).
 *
 * Time stamps are anchored on millisecond edges. Everything that touches the counters runs inside a critical
 * section (interrupts off, so neither a tick interrupt nor another task can get between two register reads),
 * for at most about one millisecond per begin or end (the calibration windows at start: about two):
 *
 *  begin: poll to the next ms edge and return that edge (ms * 1 ms).
 *  end:   stamp (ms, L) with the ms counter equal before and after the L reading, then keep polling and add up
 *         the clocks until the ms counter changes. The stamp is that edge minus the clocks added up, scaled by
 *         the measured clocks per ms. Only the sub-millisecond part depends on that scale.
 *
 * begin and end use the same polling loop, so the delay between an edge and the poll that sees it (0..one poll
 * period) has the same distribution on both sides and cancels on average; the error of one interval is
 * therefore within +-one poll period (the resolution, printed in the header).
 *
 * Clocks per ms are measured at start as the mean number of clocks between two successive ms edges over 64
 * windows, each inside its own critical section. Nothing in that depends on the nominal clock frequency.
 * The 16 bit ms counter is extended with the RTOS tick count (which cannot wrap in a run and counts 5 ms per
 * tick, to a few per cent).
 *
 * Failure handling: anything implausible (an edge that does not come, a step between two polls that is
 * not believable, ms count not advancing by one, a time that disagrees with the tick count) flags the
 * current sample (u64_timer_sample_ok() returns 0 and the core repeats the run). begin and end then return
 * the begin time as it was, so a failed sample can never come out as an absolute counter value.
 */
#include "u64_port.h"
#include "timer_util.h"

#ifndef U64_ITU_PERIOD
#error "U64_ITU_PERIOD must be defined (clocks per reload of the ITU interrupt timer)"
#endif

#define STEP_MAX 4096u          /* most clocks believable between two polls (a poll takes 100..400) */
#define BAD 0xFFFFFFFFu
#define CAL_WINDOWS 64
#define CAL_TRIES (CAL_WINDOWS * 3)

static uint32_t g_cpm;          /* clocks per millisecond, measured */
static uint64_t g_q32;          /* ns per clock, Q32 */
static uint32_t g_tp;           /* clocks per poll, mean */
static uint32_t g_acc_limit;    /* longest believable wait for an ms edge, clocks */
static uint32_t g_errors, g_discarded, g_sample_err;
static uint64_t g_ms_last;      /* extended ms of the last time stamp */
static uint32_t g_tick_last;    /* RTOS tick count at that stamp */
static uint64_t g_begin_ns;
static uint32_t g_begin_tick;

/* clocks between two readings of the low counter, BAD if neither candidate is believable */
static inline uint32_t step(uint16_t prev, uint16_t cur)
{
    uint32_t e1 = (uint16_t)(prev - cur);                          /* no reload in between */
    uint32_t e2 = (uint16_t)(prev - cur + (uint16_t)U64_ITU_PERIOD); /* one reload in between */
    int ok1 = e1 <= STEP_MAX, ok2 = e2 <= STEP_MAX;
    if (ok1 == ok2) return BAD;
    return ok1 ? e1 : e2;
}

static void flag(void) { g_errors++; g_sample_err = 1; }

/* The 16 bit ms count of one reading as a 64 bit count of ms: the lap is the one that puts it nearest to the
 * time that the RTOS tick count says has passed since the last stamp (right while consecutive stamps are
 * less than about 30 s of tick-count error apart, i.e. always). */
static uint64_t ms_extend(uint16_t m16, uint32_t tick)
{
    uint64_t est = g_ms_last + (uint64_t)(uint32_t)(tick - g_tick_last) * U64_TICK_MS;
    int64_t laps = ((int64_t)est - (int64_t)m16 + 32768) >> 16;
    if (laps < 0) laps = 0;
    uint64_t ext = (uint64_t)m16 + ((uint64_t)laps << 16);
    if (ext >= g_ms_last) { g_ms_last = ext; g_tick_last = tick; }
    return ext;
}

/* Inside a critical section: poll (ms, low counter) until the ms count differs from m0. *prev is the last
 * low counter reading (in: the stamp; out: the reading of the poll that saw the edge); the clocks between are
 * added to *acc and the polls counted in *polls. 0 on success. */
static int spin_edge(uint16_t m0, uint16_t *prev, uint32_t *acc, uint16_t *m_out, uint32_t *polls)
{
    uint32_t a = *acc, n = 0;
    uint16_t p = *prev;
    for (;;) {
        uint16_t m = u64_hw_ms16();
        uint16_t l = u64_hw_irq_cnt16();
        uint32_t d = step(p, l);
        n++;
        if (d == BAD) { *polls += n; return -1; }
        a += d;
        p = l;
        if (m != m0) { *m_out = m; break; }
        if (a > g_acc_limit) { *polls += n; return -1; }
    }
    *acc = a; *prev = p; *polls += n;
    return 0;
}

int u64_timer_init(void)
{
    g_errors = g_discarded = g_sample_err = 0;
    g_ms_last = u64_hw_ms16();
    g_tick_last = u64_hw_tick_count();
    g_begin_ns = 0;
    g_acc_limit = 2u * (uint32_t)u64_udiv(U64_ITU_PERIOD, U64_TICK_MS);   /* two nominal ms */
    uint64_t total = 0, polls_total = 0;
    uint32_t good = 0;
    for (uint32_t w = 0; w < CAL_TRIES && good < CAL_WINDOWS; w++) {
        /* dither the phase of the polls against the ms edge, so that the poll period cannot alias */
        for (uint32_t i = 0; i < (w & 3u); i++) (void)u64_hw_ms16();
        for (uint32_t i = 0; i < ((w >> 2) & 3u); i++) (void)u64_hw_irq_cnt16();
        u64_hw_critical_enter();
        uint16_t m0 = u64_hw_ms16(), m1 = 0, m2 = 0;
        uint16_t prev = u64_hw_irq_cnt16();
        uint32_t acc = 0, n = 0, skip = 0;
        int rc = spin_edge(m0, &prev, &acc, &m1, &skip);       /* the first edge */
        if (!rc) { acc = 0; rc = spin_edge(m1, &prev, &acc, &m2, &n); }   /* one whole millisecond */
        u64_hw_critical_exit();
        if (rc || m2 != (uint16_t)(m1 + 1u)) continue;
        total += acc; polls_total += n; good++;
    }
    if (good < CAL_WINDOWS / 2) return -1;
    g_cpm = (uint32_t)u64_udiv(total + good / 2, good);
    g_tp = (uint32_t)u64_udiv(total + polls_total / 2, polls_total);
    uint32_t nom = (uint32_t)u64_udiv(U64_ITU_PERIOD, U64_TICK_MS);
    if (g_cpm < nom / 2 || g_cpm > nom + nom / 2) return -2;   /* not the clock the RTOS tick says */
    g_q32 = u64_ns_per_cycle_q32(g_cpm);
    g_acc_limit = g_cpm + g_cpm / 2;
    g_ms_last = u64_hw_ms16();
    g_tick_last = u64_hw_tick_count();
    g_errors = g_discarded = g_sample_err = 0;
    return 0;
}

uint64_t u64_timer_begin(void)
{
    g_sample_err = 0;
    u64_hw_critical_enter();
    uint16_t m0 = u64_hw_ms16(), m1 = m0;
    uint16_t prev = u64_hw_irq_cnt16();
    uint32_t acc = 0, n = 0;
    int rc = spin_edge(m0, &prev, &acc, &m1, &n);
    uint32_t tick = u64_hw_tick_count();    /* inside: nothing may delay the return after the edge */
    u64_hw_critical_exit();
    if (rc || m1 != (uint16_t)(m0 + 1u)) flag();
    g_begin_tick = tick;
    g_begin_ns = ms_extend(m1, tick) * 1000000ull;
    return g_begin_ns;
}

uint64_t u64_timer_end(void)
{
    uint16_t m0 = 0, m1 = 0, prev = 0;
    uint32_t acc = 0, n = 0;
    int rc = -1;
    u64_hw_critical_enter();
    for (int tries = 0; tries < 4 && rc; tries++) {            /* the stamp: ms equal before and after the low reading */
        m0 = u64_hw_ms16();
        prev = u64_hw_irq_cnt16();
        if (u64_hw_ms16() == m0) rc = 0;
    }
    if (!rc) rc = spin_edge(m0, &prev, &acc, &m1, &n);
    uint32_t tick = u64_hw_tick_count();
    u64_hw_critical_exit();
    if (rc || m1 != (uint16_t)(m0 + 1u)) { flag(); return g_begin_ns; }
    uint64_t edge_ns = ms_extend(m1, tick) * 1000000ull;
    uint64_t sub = u64_cycles_to_ns(acc, g_q32);
    uint64_t t = edge_ns > sub ? edge_ns - sub : 0;
    if (t < g_begin_ns) t = g_begin_ns;                        /* readings are monotonic: below the resolution is zero */
    /* the RTOS tick count is an independent clock: a gross disagreement (a miscounted lap) invalidates the sample */
    uint64_t dms = u64_udiv(t - g_begin_ns, 1000000u);
    uint64_t tms = (uint64_t)(uint32_t)(tick - g_begin_tick) * U64_TICK_MS;
    uint64_t diff = dms > tms ? dms - tms : tms - dms;
    if (diff > 12u + (dms >> 5)) flag();
    return t;
}

int u64_timer_sample_ok(void)
{
    if (!g_sample_err) return 1;
    g_sample_err = 0;
    g_discarded++;
    return 0;
}

void u64_timer_get_info(u64_timer_info *i)
{
    i->cycles_per_ms = g_cpm;
    i->errors = g_errors;
    i->discarded = g_discarded;
    i->poll_period_clocks = g_tp;
    i->resolution_ns = (uint32_t)u64_cycles_to_ns(g_tp, g_q32);
    i->method = "itu-ms-edge+irq-counter";
}
const char *u64_timer_describe(void)
{
    return "timer: ITU 1 ms counter edges + 16 bit down counter of the RTOS tick source (system clock), polled in a critical section\n";
}
