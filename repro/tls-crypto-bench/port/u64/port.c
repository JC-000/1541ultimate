/* On-device port for the Ultimate 64 Elite (Nios II) and the C64 Ultimate (RISC-V).
 * The benchmark runs inside the Ultimate firmware, in its own RTOS task; the
 * result text is kept in RAM and fetched through the firmware's REST API. See
 * u64_port.h for what the host application supplies and README.md ("On-device port"). */
#include "bench.h"
#include "u64_port.h"

#include <string.h>

/* ---- result buffer ------------------------------------------------------ */
static char g_out[U64_NS_MAX_OUT];
static size_t g_len;
static int g_truncated, g_line_start = 1, g_done, g_total;

void bench_puts(const char *s)
{
    size_t n = strlen(s);
    if (!n) return;
    if (g_line_start && n >= 3 && s[0] == 'o' && s[1] == 'p' && s[2] == '=') g_done++;
    g_line_start = s[n - 1] == '\n';
    if (g_len + n >= sizeof g_out) { g_truncated = 1; n = sizeof g_out - 1 - g_len; }
    memcpy(g_out + g_len, s, n);
    g_len += n;
    g_out[g_len] = 0;
}

const char *u64_port_output(size_t *len) { *len = g_len; return g_out; }
void u64_port_progress(int *done, int *total) { *done = g_done; *total = g_total; }

/* ---- timer --------------------------------------------------------------- */
/* The core calls bench_now() strictly in pairs (before and after run()). */
static int g_phase;
uint64_t bench_now(void)
{
    g_phase ^= 1;
    return g_phase ? u64_timer_begin() : u64_timer_end();
}
const char *bench_unit(void) { return "ns"; }
int bench_sample_ok(void) { return u64_timer_sample_ok(); }
#ifdef U64_CPU_NIOS
const char *bench_port_name(void) { return "ultimate-nios2"; }
#else
const char *bench_port_name(void) { return "ultimate-riscv"; }
#endif

/* ---- header ---------------------------------------------------------------- */
static char g_host_info[1536];
static char g_info[2560];
static int g_cfg_slow, g_cfg_mid, g_cfg_fast;

void u64_port_set_info(const char *kv)
{
    size_t n = strlen(kv);
    if (n >= sizeof g_host_info) n = sizeof g_host_info - 1;
    memcpy(g_host_info, kv, n);
    g_host_info[n] = 0;
}

static size_t cat(size_t at, const char *s)
{
    size_t n = strlen(s);
    if (at + n >= sizeof g_info) n = sizeof g_info - 1 - at;
    memcpy(g_info + at, s, n);
    g_info[at + n] = 0;
    return at + n;
}
static size_t cat_num(size_t at, const char *key, uint32_t v)
{
    char b[16];
    int i = 15;
    b[i] = 0;
    do { b[--i] = (char)('0' + v % 10u); v /= 10u; } while (v);
    at = cat(at, key);
    at = cat(at, ": ");
    at = cat(at, b + i);
    return cat(at, "\n");
}

const char *bench_port_info(void)
{
    u64_timer_info ti;
    u64_timer_get_info(&ti);
    size_t at = cat(0, g_host_info);
    at = cat(at, u64_timer_describe());
    at = cat_num(at, "timer_clocks_per_ms", ti.cycles_per_ms);
    at = cat_num(at, "timer_poll_period_clocks", ti.poll_period_clocks);
    at = cat_num(at, "timer_resolution_ns", ti.resolution_ns);
    at = cat_num(at, "timer_errors_so_far", ti.errors);
    at = cat_num(at, "timer_discarded_samples_so_far", ti.discarded);
    at = cat_num(at, "runs_slow_group", (uint32_t)g_cfg_slow);
    at = cat_num(at, "runs_mid_group", (uint32_t)g_cfg_mid);
    at = cat_num(at, "runs_fast_group", (uint32_t)g_cfg_fast);
    return g_info;
}

void u64_timer_get_info(u64_timer_info *i);

/* ---- run ------------------------------------------------------------------- */
static const char *const SLOW = "ecdsa_verify_p256,ecdsa_verify_p384,ecdh_p256,ecdh_p256_keygen,x25519,x25519_keygen,rsa3072_verify";
static const char *const MID = "aes128gcm_16k,chacha20poly1305_16k,mlkem768_keygen,mlkem768_encaps,mlkem768_decaps,mldsa65_verify,mldsa87_verify";
static const char *const FAST = "sha256_1k,sha384_1k,keccak_f1600,keccak_f1600_compact,shake256_1k";

/* the names of `group` that are also in `only` (NULL = all), comma separated, into out */
static int pick(const char *group, const char *only, char *out, size_t cap)
{
    int count = 0;
    size_t at = 0;
    out[0] = 0;
    while (*group) {
        const char *e = group;
        while (*e && *e != ',') e++;
        size_t nl = (size_t)(e - group);
        int want = !only;
        for (const char *o = only; o && *o;) {
            const char *oe = o;
            while (*oe && *oe != ',') oe++;
            if ((size_t)(oe - o) == nl && !memcmp(o, group, nl)) want = 1;
            o = *oe ? oe + 1 : oe;
        }
        if (want && at + nl + 2 < cap) {
            if (at) out[at++] = ',';
            memcpy(out + at, group, nl);
            at += nl;
            out[at] = 0;
            count++;
        }
        group = *e ? e + 1 : e;
    }
    return count;
}

int u64_port_init(void)
{
    g_len = 0; g_out[0] = 0; g_truncated = 0; g_line_start = 1; g_done = g_total = 0; g_phase = 0;
    return u64_timer_init();
}

int u64_port_run(int n_slow, int n_mid, int n_fast, const char *only)
{
    char list[512], nbuf[8];
    char *argv[6];
    int rc = 0;
    const char *groups[3] = { SLOW, MID, FAST };
    int ns[3] = { n_slow, n_mid, n_fast };
    g_cfg_slow = n_slow; g_cfg_mid = n_mid; g_cfg_fast = n_fast;
    g_total = 0;
    for (int g = 0; g < 3; g++) g_total += pick(groups[g], only, list, sizeof list);
    for (int g = 0; g < 3; g++) {
        if (!pick(groups[g], only, list, sizeof list)) continue;
        int v = ns[g] < 1 ? 1 : ns[g] > BENCH_MAX_N ? BENCH_MAX_N : ns[g];
        int i = 7;
        nbuf[i] = 0;
        do { nbuf[--i] = (char)('0' + v % 10); v /= 10; } while (v);
        argv[0] = (char *)"bench"; argv[1] = (char *)"--n"; argv[2] = nbuf + i;
        argv[3] = (char *)"--op"; argv[4] = list; argv[5] = 0;
        g_phase = 0;
        if (bench_main(5, argv)) rc = 1;
    }
    if (g_truncated) { bench_puts("# output truncated\n"); rc = 1; }
    return rc;
}
