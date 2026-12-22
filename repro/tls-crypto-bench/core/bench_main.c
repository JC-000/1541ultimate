/* Runner: executes the selected operations N times each and prints the
 * result as greppable text lines or as JSON. No libc formatting is used, so
 * the same code runs on bare metal. */
#include "bench.h"
#ifdef BENCH_COUNT_KECCAK
extern uint64_t bench_keccak_perms;
#endif

#include <string.h>

#ifndef BENCH_KIT_COMMIT
#define BENCH_KIT_COMMIT "unknown"
#endif
#ifndef BENCH_CONFIG_NAME
#define BENCH_CONFIG_NAME "unknown"
#endif
#ifndef BENCH_CC_FLAGS
#define BENCH_CC_FLAGS "unknown"
#endif
#ifndef BENCH_CC_NAME
#define BENCH_CC_NAME "unknown"
#endif

static int g_json;

static void ps(const char *s) { bench_puts(s); }

static void pu(uint64_t v)
{
    char b[24];
    int i = 23;
    b[i] = 0;
    do {
        b[--i] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    } while (v);
    ps(b + i);
}

/* Print a string as a JSON string (the inputs are ASCII). */
static void pjs(const char *s)
{
    char c[2] = {0, 0};
    ps("\"");
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') ps("\\");
        if (*s == '\n') { ps("\\n"); continue; }
        c[0] = *s;
        ps(c);
    }
    ps("\"");
}

int bench_rng(void *ctx, unsigned char *out, size_t len)
{
    /* xorshift32; fixed seed per call chain so runs are repeatable. */
    static uint32_t x = 2463534242u;
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out[i] = (unsigned char)(x >> 8);
    }
    return 0;
}

void bench_pattern(uint8_t *buf, size_t n, uint8_t seed)
{
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)((i * 251u + seed) & 0xFFu);
}

static void sort_u64(uint64_t *a, int n)
{
    for (int i = 1; i < n; i++) {
        uint64_t v = a[i];
        int j = i - 1;
        while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; }
        a[j + 1] = v;
    }
}

static int selected(const char *list, const char *name)
{
    size_t nl = strlen(name);
    if (!list) return 1;
    while (*list) {
        const char *e = list;
        while (*e && *e != ',') e++;
        if ((size_t)(e - list) == nl && memcmp(list, name, nl) == 0) return 1;
        list = *e ? e + 1 : e;
    }
    return 0;
}

__attribute__((weak)) int bench_sample_ok(void) { return 1; }

static uint64_t timer_overhead(void)
{
    uint64_t best = ~(uint64_t)0;
    for (int i = 0; i < 16; i++) {
        uint64_t a = bench_now();
        uint64_t b = bench_now();
        if (b - a < best) best = b - a;
    }
    return best;
}

static void header_line(const char *key, const char *val)
{
    if (g_json) {
        ps("    ");
        pjs(key);
        ps(": ");
        pjs(val);
        ps(",\n");
    } else {
        ps("# ");
        ps(key);
        ps(": ");
        ps(val);
        ps("\n");
    }
}

static void header_lines(const char *kv)
{
    /* "key: value\n" lines */
    char key[48], val[512];
    while (kv && *kv) {
        const char *colon = strchr(kv, ':');
        const char *nl = strchr(kv, '\n');
        if (!colon || !nl || colon > nl) break;
        size_t kl = (size_t)(colon - kv), vl = (size_t)(nl - colon - 2);
        if (kl >= sizeof key || vl >= sizeof val) break;
        memcpy(key, kv, kl);
        key[kl] = 0;
        memcpy(val, colon + 2, vl);
        val[vl] = 0;
        header_line(key, val);
        kv = nl + 1;
    }
}

int bench_main(int argc, char **argv)
{
    int n = BENCH_DEFAULT_N;
    const char *only = NULL;
    int list = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--json")) g_json = 1;
        else if (!strcmp(argv[i], "--list")) list = 1;
        else if (!strcmp(argv[i], "--n") && i + 1 < argc) {
            n = 0;
            for (const char *p = argv[++i]; *p >= '0' && *p <= '9'; p++) n = n * 10 + (*p - '0');
        } else if (!strcmp(argv[i], "--op") && i + 1 < argc) only = argv[++i];
        else {
            ps("usage: bench [--json] [--n N] [--op a,b,...] [--list]\n");
            return 2;
        }
    }
    if (n < 1) n = 1;
    if (n > BENCH_MAX_N) n = BENCH_MAX_N;

    if (list) {
        for (size_t i = 0; i < bench_ops_count; i++) {
            ps(bench_ops[i]->name);
            ps("\n");
        }
        return 0;
    }

    if (g_json) ps("{\n  \"header\": {\n");
    else ps("# tls-crypto-bench\n");
    header_line("kit", BENCH_KIT_COMMIT);
    header_lines(bench_lib_info());
    header_line("config", BENCH_CONFIG_NAME);
    header_line("cc", BENCH_CC_NAME);
    header_line("cflags", BENCH_CC_FLAGS);
    header_line("port", bench_port_name());
    header_lines(bench_port_info());
    {
        char b[24];
        uint64_t v = timer_overhead();
        int i = 23;
        b[i] = 0;
        do { b[--i] = (char)('0' + (int)(v % 10u)); v /= 10u; } while (v);
        header_line("timer_overhead", b + i);
    }
    header_line("unit", bench_unit());
    if (g_json) ps("    \"runs\": "), pu((uint64_t)n), ps("\n  },\n  \"ops\": [\n");
    else {
        ps("# runs: ");
        pu((uint64_t)n);
        ps("\n");
    }

    int failed = 0, first = 1;
    for (size_t i = 0; i < bench_ops_count; i++) {
        const bench_op *op = bench_ops[i];
        uint64_t dt[BENCH_MAX_N];
        const char *why = NULL;
        int done = 0;
#ifdef BENCH_COUNT_KECCAK
        uint64_t kc0 = 0, kc_last = 0;
#endif

        if (!selected(only, op->name)) continue;

        if (op->setup() != 0) why = "setup";
        for (int r = 0; !why && r < n; r++) {
            uint64_t t0, t1;
            int rc;
            for (int attempt = 0;; attempt++) {
                if (op->prep) op->prep();
                t0 = bench_now();
#ifdef BENCH_COUNT_KECCAK
                kc0 = bench_keccak_perms;
#endif
                rc = op->run();
                t1 = bench_now();
#ifdef BENCH_COUNT_KECCAK
                kc_last = bench_keccak_perms - kc0;
#endif
                if (bench_sample_ok()) break;       /* the timer invalidated this sample: run it again */
                if (attempt >= BENCH_SAMPLE_RETRIES) { why = "timer"; break; }
            }
            if (why) break;
            dt[r] = t1 - t0;
            done++;
            if (op->check(rc) != 0) why = "result";
        }
        if (!why && op->negprep) {
            /* Must-fail check of a verify operation: a wrong input must be
             * rejected by the same run() that was timed. */
            op->negprep();
            if (op->run() == 0) why = "accepted-bad-input";
        }
        if (op->teardown) op->teardown();
        if (why) failed++;

        uint64_t mn = 0, med = 0, mx = 0;
        if (done) {
            sort_u64(dt, done);
            mn = dt[0];
            med = dt[done / 2];
            mx = dt[done - 1];
        }
        if (g_json) {
            if (!first) ps(",\n");
            ps("    {\"op\": ");
            pjs(op->name);
            ps(", \"n\": "); pu((uint64_t)done);
            ps(", \"unit\": "); pjs(bench_unit());
            ps(", \"min\": "); pu(mn);
            ps(", \"median\": "); pu(med);
            ps(", \"max\": "); pu(mx);
            ps(", \"check\": "); pjs(why ? "FAIL" : "ok");
            if (why) { ps(", \"why\": "); pjs(why); }
            ps("}");
        } else {
            ps("op="); ps(op->name);
            ps(" n="); pu((uint64_t)done);
            ps(" unit="); ps(bench_unit());
            ps(" min="); pu(mn);
            ps(" median="); pu(med);
            ps(" max="); pu(mx);
            ps(why ? " check=FAIL why=" : " check=ok");
            if (why) ps(why);
            ps("\n");
        }
        first = 0;
#ifdef BENCH_COUNT_KECCAK
        /* host COUNT_KECCAK=1 builds only: permutations per timed iteration */
        if (!g_json) { ps("# keccak_perms op="); ps(op->name); ps(" per_iter="); pu(kc_last); ps("\n"); }
#endif
    }
    if (g_json) ps("\n  ]\n}\n");
    else ps(failed ? "# result: FAIL\n" : "# result: ok\n");
    return failed ? 1 : 0;
}
