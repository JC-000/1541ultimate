/* Host tests for the TLS back end seam: the TLS commands of the real network_target.cc over two fake back ends and
 * the module's, chosen by the real policy of tls_backend.cc. Run: make -C target/pc/linux/wifitls test */
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <string>
#include "net_world.h"
#include "fake_backends.h"
#include "network_config.h"
#include "tls_soft_gate.h"
#define class struct // execute() and close_sockets_after_reset() are private
#include "network_target.h"
#undef class

extern NetworkTarget net;

static int checks, failures;

static void check(bool condition, const char *what, ...)
{
    char line[300];
    va_list ap;
    va_start(ap, what);
    vsnprintf(line, sizeof(line), what, ap);
    va_end(ap);
    checks++;
    failures += !condition;
    printf("  %s  %s\n", condition ? "ok  " : "FAIL", line);
}

// --- the fakes ------------------------------------------------------------------

enum { OP_OPEN, OP_STEP, OP_CLOSE, OP_CLOSE_SEND, OP_STATS, OP_CLOSE_ALL, OP_SET_CA, OPS };
static const char *const op_names[OPS] = { "open", "step", "close", "close_send", "stats", "close_all", "set_ca" };

struct Fake {
    int count[OPS];
    bool available;
    uint32_t generation;
    bool stats_busy;
    int last_slot; // of the last OPEN
    uint32_t close_all_ms;
    int close_all_unsent; // so many CLOSE_ALLs do not get out
    bool soft;     // as a back end on this processor: the start-up is asked first
    int sum(void) const
    {
        int n = 0;
        for (int i = 0; i < OPS; i++) {
            n += count[i];
        }
        return n;
    }
};
static Fake fake[2];

// The start-up of TLS in software, as these fakes see it
static tls_soft_result_t startup_result;
static int startup_calls;
static bool startup_abortable; // the start-up was given a predicate
tls_soft_result_t tls_soft_prepare(tls_soft_lib_t lib, bool (*cancelled)(void *context), void *context)
{
    (void)lib;
    (void)context;
    startup_abortable = (cancelled != NULL);
    startup_calls++;
    return startup_result;
}
int fake_default_id = TLS_BACKEND_ID_MODULE;

template <int N> static bool f_available(void) { return fake[N].available; }
template <int N> static void f_version(uint16_t *major, uint16_t *minor) { *major = 10 + N; *minor = 20 + N; }
template <int N> static uint32_t f_generation(void) { return fake[N].generation; }

template <int N>
static int f_open(const wifi_tls_open_t *open, uint32_t ms, const wifi_tls_cancel_t *c, int *err, uint8_t *reason)
{
    fake[N].count[OP_OPEN]++;
    fake[N].last_slot = open->slot;
    if (fake[N].soft) {
        int refused = tls_soft_open_gate(TLS_SOFT_LIB_MBEDTLS, c, err, reason);
        if (refused) {
            return refused;
        }
    }
    return wifi_tls_open(open, ms, c, err, reason);
}

template <int N>
static int f_step(uint8_t slot, uint16_t tag, wifi_tls_step_t *st, uint32_t ms, const wifi_tls_cancel_t *c)
{
    fake[N].count[OP_STEP]++;
    return wifi_tls_step(slot, tag, st, ms, c);
}

template <int N>
static int f_close(uint8_t slot, uint16_t tag, uint8_t *out, uint16_t room, uint16_t *len, int *err, uint32_t ms,
                   const wifi_tls_cancel_t *c)
{
    fake[N].count[OP_CLOSE]++;
    return wifi_tls_close(slot, tag, out, room, len, err, ms, c);
}

template <int N> static int f_close_send(uint8_t slot, uint16_t tag)
{
    fake[N].count[OP_CLOSE_SEND]++;
    return wifi_tls_close_send(slot, tag);
}

template <int N>
static int f_stats(uint8_t slot, uint16_t tag, wifi_tls_stats_t *stats, int *err, uint32_t ms,
                   const wifi_tls_cancel_t *c)
{
    fake[N].count[OP_STATS]++;
    if (fake[N].stats_busy) {
        return WIFI_TLS_BUSY;
    }
    return wifi_tls_stats(slot, tag, stats, err, ms, c);
}

template <int N> static int f_close_all(int *err, uint32_t ms)
{
    fake[N].count[OP_CLOSE_ALL]++;
    fake[N].close_all_ms = ms;
    if (fake[N].close_all_unsent) {
        fake[N].close_all_unsent--;
        return WIFI_TLS_UNSENT;
    }
    return wifi_tls_close_all(err, ms);
}

template <int N>
static int f_set_ca(const uint8_t *der, uint16_t len, uint16_t tag, int *err, uint8_t *reject, uint32_t ms,
                    const wifi_tls_cancel_t *c)
{
    fake[N].count[OP_SET_CA]++;
    if (fake[N].soft) {
        int refused = tls_soft_ca_gate(TLS_SOFT_LIB_MBEDTLS, c, err, reject);
        if (refused) {
            return refused;
        }
    }
    return wifi_tls_set_ca(der, len, tag, err, reject, ms, c);
}

#define FAKE_TABLE(id, name, N) { id, name, f_available<N>, f_version<N>, f_generation<N>, f_open<N>, f_step<N>, \
    f_close<N>, f_close_send<N>, f_stats<N>, f_close_all<N>, f_set_ca<N>, NULL }
const tls_backend_t fake_backend_a = FAKE_TABLE(FAKE_A_ID, "fake a", 0);
const tls_backend_t fake_backend_b = FAKE_TABLE(FAKE_B_ID, "fake b", 1);

static FakeConfigStore store;
FakeNetworkConfig networkConfig = { &store };

static void want(int id) { store.tls_backend = id + 1; }

// --- the commands -----------------------------------------------------------------

struct Res {
    bytes data;
    std::string status;
};

static Res run(const bytes &command)
{
    static uint8_t buf[1024];
    static NetJob job;
    memcpy(buf, command.data(), command.size());
    Message m = { (int)command.size(), true, buf };
    Message *reply, *status;
    memset(&job, 0, sizeof(job));
    job.in_use = true;
    job.opened = -1;
    net.close_sockets_after_reset();
    net.job = &job;
    net.cancel = &job.cancel;
    net.opened_socket = -1;
    net.execute(&m, &reply, &status);
    net.cancel = NULL;
    net.job = NULL;
    Res r;
    r.data.assign(reply->message, reply->message + reply->length);
    r.status.assign((const char *)status->message, status->length);
    return r;
}

static Res open_tls(uint8_t trust = 0, const char *host = "example.com")
{
    bytes c = { 0x03, 0x21, 0xBB, 0x01, trust, 0 };
    c.insert(c.end(), host, host + strlen(host));
    return run(c);
}

static int handle(const Res &r) { return ((r.status == "00,OK") && (r.data.size() == 8)) ? r.data[0] : -1; }
static Res start_tls(int h)
{
    bytes c = { 0x03, 0x24, (uint8_t)h, 0, 0 };
    const char *host = "example.com";
    c.insert(c.end(), host, host + strlen(host));
    return run(c);
}
static Res info(int h) { return run({ 0x03, 0x23, (uint8_t)h }); }
static int info_byte(int h, size_t i)
{
    Res r = info(h);
    return (i < r.data.size()) ? r.data[i] : -1;
}
static Res read_cmd(int h) { return run({ 0x03, 0x10, (uint8_t)h, 100, 0 }); }
static Res write_cmd(int h) { return run({ 0x03, 0x11, (uint8_t)h, 'h', 'i' }); }
static Res close_cmd(int h) { return run({ 0x03, 0x09, (uint8_t)h }); }
static Res upload_ca(void) { return run({ 0x03, 0x22, 0, 0, 4, 0, 1, 2, 3, 4 }); }

static void fresh(void)
{
    world_reset();
    world_module.set_ca_result = 0;
    store.tls_backend = 0;
    fake_default_id = TLS_BACKEND_ID_MODULE;
    for (int i = 0; i < 2; i++) {
        fake[i] = Fake();
        fake[i].available = true;
        fake[i].generation = 100 + i;
    }
    // Back to an empty table on the default back end, whatever the last case left
    net.c64_reset();
    net.close_sockets_after_reset();
    info(0xFF);
    world_module.calls.clear();
    for (int i = 0; i < 2; i++) {
        memset(fake[i].count, 0, sizeof(fake[i].count));
    }
}

static void expect_only(int n, const char *what)
{
    check((fake[n].sum() == (int)world_module.calls.size()) && (fake[1 - n].sum() == 0),
          "%s: every module call went through fake %c (a %d, b %d, module saw %d)", what, 'a' + n, fake[0].sum(),
          fake[1].sum(), (int)world_module.calls.size());
}

// --- the cases ----------------------------------------------------------------------

static void test_default(void)
{
    printf("No override: the module's back end\n");
    fresh();
    int h = handle(open_tls());
    check(h >= 0 && !fake[0].sum() && !fake[1].sum(), "default: an OPEN, and no fake is called");
    check(info_byte(0xFF, 15) == 0, "default: $23 $FF byte 15 is 0");
    check(info_byte(h, 44) == 0, "default: $23 h byte 44 is 0");
    close_cmd(h);

    fresh();
    fake_default_id = FAKE_A_ID;
    h = handle(open_tls());
    check(h >= 0 && fake[0].count[OP_OPEN] == 1, "build default: fake a serves the OPEN");
    close_cmd(h);

    fresh();
    store.tls_backend = 99;
    h = handle(open_tls());
    check(h >= 0 && !fake[0].sum() && !fake[1].sum(), "a setting that names no linked back end: the default");
    close_cmd(h);
}

static void test_routing(int n)
{
    printf("Every operation on fake %c\n", 'a' + n);
    fresh();
    want(n ? FAKE_B_ID : FAKE_A_ID);
    check(upload_ca().status == "00,OK", "route: $22 loads a CA");
    int h = handle(open_tls(1));
    check(h >= 0, "route: OPEN CUSTOM");
    check(write_cmd(h).status == "00,OK", "route: WRITE");
    read_cmd(h);
    check(close_cmd(h).status == "00,OK", "route: CLOSE");
    world_dns.push_back({ "no.example", DNS_ERR_VAL, 0, 0 });
    check(open_tls(0, "no.example").status != "00,OK", "route: an OPEN that fails after the session was made");
    Res r = info(0xFF);
    check(r.data.size() == 16 && r.data[6] == 10 + n && r.data[7] == 20 + n && r.data[15] == (n ? 2 : 1),
          "route: $23 $FF has this back end's version and id");
    h = handle(open_tls());
    check(info_byte(h, 44) == (n ? 2 : 1), "route: $23 h byte 44 is its id");
    net.c64_reset();
    net.close_sockets_after_reset();
    for (int op = 0; op < OPS; op++) {
        check(fake[n].count[op] > 0, "route: %s reached fake %c", op_names[op], 'a' + n);
    }
    // The CLOSE_ALL of the switch away from the module is the one call that is not the fake's
    check((int)world_module.calls.size() == fake[n].sum() + 1 && !fake[1 - n].sum(),
          "route: no other call reached the module, none the other fake (%d calls, %d through the fake)",
          (int)world_module.calls.size(), fake[n].sum());

    fresh();
    want(n ? FAKE_B_ID : FAKE_A_ID);
    info(0xFF);
    world_module.calls.clear();
    fake[n] = Fake();
    fake[n].available = true;
    int t = -1;
    Res o = run({ 0x03, 0x07, 0x50, 0x00, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm' });
    if (o.status == "00,OK" && !o.data.empty()) {
        t = o.data[0];
    }
    check(t >= 0 && start_tls(t).status == "00,OK", "route: START_TLS");
    close_cmd(t);
    expect_only(n, "route: START_TLS");
}

static void test_in_use(void)
{
    printf("A change waits for an empty table\n");
    fresh();
    want(FAKE_A_ID);
    int h = handle(open_tls());
    want(FAKE_B_ID);
    int h2 = handle(open_tls());
    check(h >= 0 && h2 >= 0 && fake[0].count[OP_OPEN] == 2 && !fake[1].sum(),
          "in use: a second OPEN stays on fake a");
    check(info_byte(0xFF, 15) == FAKE_A_ID && info_byte(h, 44) == FAKE_A_ID, "in use: the id stays a's");
    check(upload_ca().status == "00,OK" && fake[0].count[OP_SET_CA] == 1 && !fake[1].sum(),
          "in use: a CA upload stays on fake a");
    check(open_tls().status == "91,TLS SESSIONS IN USE" && !fake[1].sum(), "in use: a full table -> 91");
    check(write_cmd(h).status == "00,OK", "in use: the old session still writes");
    close_cmd(h);
    open_tls();
    check(!fake[1].sum(), "in use: one entry left, still no switch");
    run({ 0x03, 0x25 }); // releases the unclaimed one, if any
    close_cmd(h2);
    for (int i = 0; i < NET_MAX_TLS; i++) {
        if (net.tls[i].used) {
            close_cmd(net.tls[i].socketnr);
        }
    }
    int a_all = fake[0].count[OP_CLOSE_ALL];
    h = handle(open_tls());
    check(h >= 0 && fake[1].count[OP_OPEN] == 1, "empty: the next OPEN goes to fake b");
    check(fake[0].count[OP_CLOSE_ALL] == a_all + 1, "empty: fake a got one CLOSE_ALL at the change");
    check(fake[0].close_all_ms == 500, "empty: which holds the worker for 500 ms at most (%u)",
          (unsigned)fake[0].close_all_ms);
    check(info_byte(0xFF, 15) == FAKE_B_ID && info_byte(h, 44) == FAKE_B_ID, "empty: the id is b's");
    close_cmd(h);
}

// L1: the CLOSE_ALL of a change is the old back end's last: a later C64 reset goes to the new one
static void test_close_all_unsent(void)
{
    printf("A CLOSE_ALL of a change that does not get out\n");
    fresh();
    want(FAKE_A_ID);
    info(0xFF);
    fake[0].close_all_unsent = 3;
    int before = fake[0].count[OP_CLOSE_ALL];
    want(FAKE_B_ID);
    info(0xFF);
    check(fake[0].count[OP_CLOSE_ALL] == before + 4, "unsent: sent again until it gets out (%d)",
          fake[0].count[OP_CLOSE_ALL] - before);
    fresh();
    want(FAKE_A_ID);
    info(0xFF);
    fake[0].close_all_unsent = 1000;
    before = fake[0].count[OP_CLOSE_ALL];
    want(FAKE_B_ID);
    check(info_byte(0xFF, 15) == FAKE_B_ID && fake[0].count[OP_CLOSE_ALL] == before + 11,
          "unsent: 10 retries, then the change goes on (%d)", fake[0].count[OP_CLOSE_ALL] - before);
}

static void test_state_of_the_old_one(void)
{
    printf("What a change drops\n");
    fresh();
    want(FAKE_A_ID);
    check(upload_ca().status == "00,OK", "ca: loaded into fake a");
    want(FAKE_B_ID);
    check(open_tls(1).status == "97,NO CUSTOM CA" && !fake[1].count[OP_OPEN], "ca: it does not follow to fake b");

    fresh();
    want(FAKE_A_ID);
    check(upload_ca().status == "00,OK" && fake[0].count[OP_SET_CA] == 1, "trust: $22 itself selects");

    fresh();
    info(0xFF);
    want(FAKE_A_ID);
    fake[0].stats_busy = true;
    fake[0].generation = world_module.generation; // equal numbers must not let the cache through
    Res r = info(0xFF);
    check(r.data.size() == 16 && r.data[15] == FAKE_A_ID, "info: $23 $FF itself selects");
    check(r.data.size() == 16 && !(r.data[4] & 0x01) && r.data[12] == 0,
          "info: the module's cached STATS is not given out for fake a");

    fresh();
    int h = handle(open_tls());
    int h2 = handle(open_tls());
    world_module.close_result = WIFI_TLS_BUSY;
    close_cmd(h);
    close_cmd(h2); // both slots stay unconfirmed on the module
    world_module.close_result = -1;
    want(FAKE_A_ID);
    h = handle(open_tls()); // the slot was reserved before the change; the OPEN confirms that one
    close_cmd(h);
    h = handle(open_tls());
    check(h >= 0 && fake[0].last_slot == 0, "unconfirmed: the module's other mark does not steer fake a's slot");
    close_cmd(h);

    fresh();
    info(0xFF); // the module's generation is known
    want(FAKE_A_ID);
    h = handle(open_tls());
    world_module.generation++;
    check(write_cmd(h).status == "00,OK", "generation: a module restart does not touch fake a's session");
    fake[0].generation++;
    check(read_cmd(h).status == "17,TLS MODULE NOT RESPONDING", "generation: fake a's own restart does");
    close_cmd(h);

    fresh();
    want(FAKE_A_ID);
    h = handle(open_tls()); // the change happens inside this command
    fake[0].generation++;   // ... and the restart before the next one
    check(write_cmd(h).status == "17,TLS MODULE NOT RESPONDING",
          "generation: a restart right after the OPEN that changed the back end is seen");
    close_cmd(h);

    fresh();
    want(FAKE_A_ID);
    fake[0].available = false;
    check(open_tls().status == "90,TLS NOT AVAILABLE" && !world_module.calls.empty() && !fake[0].count[OP_OPEN],
          "unavailable: 90 from fake a, though the module is there");
    want(FAKE_B_ID);
    h = handle(open_tls());
    check(h >= 0 && !fake[0].count[OP_CLOSE_ALL], "unavailable: left without a CLOSE_ALL");
    close_cmd(h);
}

static int tcp_open(void)
{
    Res o = run({ 0x03, 0x07, 0x50, 0x00, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm' });
    return (o.status == "00,OK" && !o.data.empty()) ? o.data[0] : -1;
}

// M1: what a program sees when the start-up refuses, against the module's answers in the same cases
static void test_startup_refusals(void)
{
    static const struct {
        tls_soft_result_t result;
        const char *name, *open, *ca;
        bool tcp_kept;
    } rows[] = {
        { TLS_SOFT_NO_ENTROPY, "no entropy", "87,NO ENTROPY SOURCE", "17,TLS MODULE NOT RESPONDING", true },
        { TLS_SOFT_NOT_AVAILABLE, "no engine", "90,TLS NOT AVAILABLE", "90,TLS NOT AVAILABLE", true },
        { TLS_SOFT_FAILED, "failed", "17,TLS MODULE NOT RESPONDING", "17,TLS MODULE NOT RESPONDING", false },
        // as an aborted open of the module; the status is not read after an abort
        { TLS_SOFT_CANCELLED, "aborted", "17,TLS MODULE NOT RESPONDING", "17,TLS MODULE NOT RESPONDING", false },
    };
    printf("The start-up of a back end in software refuses\n");
    for (const auto &row : rows) {
        fresh();
        want(FAKE_A_ID);
        fake[0].soft = true;
        startup_result = row.result;
        startup_abortable = false;
        Res r = open_tls();
        check(startup_abortable, "%s: $21 hands the start-up its cancel predicate", row.name);
        check(r.status == row.open && r.data.empty(), "%s: $21 answers %s (got %s)", row.name, row.open,
              r.status.c_str());
        int t = tcp_open();
        r = start_tls(t);
        check(t >= 0 && r.status == row.open, "%s: $24 answers %s (got %s)", row.name, row.open, r.status.c_str());
        // an empty WRITE: bytes on the plain socket would stay in the pretend server for the next TLS socket
        check((run({ 0x03, 0x11, (uint8_t)t }).status == "00,OK") == row.tcp_kept, "%s: the TCP handle is %s", row.name,
              row.tcp_kept ? "kept" : "gone");
        if (row.tcp_kept) {
            close_cmd(t);
        }
        r = upload_ca();
        check(r.status == row.ca, "%s: $22 answers %s (got %s)", row.name, row.ca, r.status.c_str());
        check(open_tls(1).status == "97,NO CUSTOM CA", "%s: and no CA is loaded", row.name);
        startup_result = TLS_SOFT_OK;
        r = open_tls();
        check(handle(r) >= 0, "%s: the next open goes through (%s, %d)", row.name, r.status.c_str(), (int)r.data.size());
    }
}

// H2: the commands that can come before the first open. Only the CA upload does work in the library.
static void test_before_the_first_open(void)
{
    printf("Commands before the first open\n");
    fresh();
    want(FAKE_A_ID);
    fake[0].soft = true;
    startup_result = TLS_SOFT_OK;
    startup_calls = 0;
    check(info(0xFF).status == "00,OK", "before: $23 $FF");
    check(info(5).status == "81,INVALID PARAMS", "before: $23 h has no entry");
    check(run({ 0x03, 0x25 }).status == "00,OK", "before: $25");
    net.c64_reset();
    net.close_sockets_after_reset();
    check(!startup_calls, "before: none of these, nor a C64 reset, starts TLS (%d)", startup_calls);
    check(upload_ca().status == "00,OK" && startup_calls == 1, "before: $22 starts it (%d)", startup_calls);
}

// Built as with TLS in software (tls_soft.mk): the worker runs the handshakes on 16 KB
static void test_worker_stack(void)
{
    printf("The worker's stack with TLS in software\n");
    TaskHandle_t worker = net.worker;
    net.worker = NULL;
    world_task_stack = 0;
    QueueHandle_t queue = net.queue;
    net.queue = NULL;
    world_queue_ok = true;
    net.start_worker();
    world_queue_ok = false;
    net.queue = queue;
    check(world_task_stack * sizeof(StackType_t) == 16384, "stack: %u bytes",
          (unsigned)(world_task_stack * sizeof(StackType_t)));
    net.worker = worker;
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    world_reset_hook = [] { net.c64_reset(); };
    world_abort_hook = [] { net.abort(0); };
    net.worker = (TaskHandle_t)&world_wake_task;
    test_worker_stack();
    test_default();
    test_routing(0);
    test_routing(1);
    test_in_use();
    test_state_of_the_old_one();
    test_close_all_unsent();
    test_startup_refusals();
    test_before_the_first_open();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
