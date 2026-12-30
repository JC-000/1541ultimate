/* The UCI TLS commands over the soft back end, end to end on the host: the real network_target(_tls).cc, the real
 * tls_local.cc, session engine, start-up, driver and library (Mbed TLS, wolfSSL, or both in one program as
 * TLS_SOFT=both links them), with net_world's lwIP sockets leading to an OpenSSL
 * server (test/tls_engine/table_server.c). Where a row also runs over the offload (net_world's pretend module told to
 * answer the same case), both must answer the same status, byte for byte. Run: run_soft.sh */
#include <execinfo.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <algorithm>
#include <string>
#include <vector>
#include "net_world.h"
#include "network_config.h"
#include "wifi_call.h"
#define class struct // execute() and close_sockets_after_reset() are private
#include "network_target.h"
#undef class

extern "C" {
#include "table_server.h"
#include "field_engine_model.h"
#ifdef TEST_SOFT_MBEDTLS
#include "psa/crypto.h"
#endif
#include "root_table.h"
#include "tls_backend.h"
#ifdef TEST_SOFT_MBEDTLS
#include "tls_verify_guard.h"
#endif
#ifdef TEST_SOFT_WOLFSSL
#include <wolfssl/wolfcrypt/memory.h>
#include "wolf_ecc_cb.h"
#endif
#ifndef TEST_SOFT_MBEDTLS // the same limits, by wolfSSL's names
#define TLS_VERIFY_MAX_COST_MS WOLF_ECC_VERIFY_MAX_COST_MS
#define TLS_CHAIN_MAX_CERTS    WOLF_ECC_CHAIN_MAX_CERTS
#define TLS_CHAIN_MAX_BYTES    WOLF_ECC_CHAIN_MAX_BYTES
#endif
#include "trng.h"
#include "trng_hash.h"
#include "trng_mbedtls.h"
int tls_sessions_open(void);
#if defined(TEST_SOFT_MBEDTLS) && defined(TEST_SOFT_WOLFSSL)
int wolf_tls_sessions_open(void);
#endif
}

extern NetworkTarget net;

// The setting "TLS Back End (bench)" of the library under test: its id (tls_backend.h) plus 1
#ifdef TEST_SOFT_MBEDTLS
static int SOFT = TLS_BACKEND_ID_MBEDTLS + 1;
#else
static int SOFT = TLS_BACKEND_ID_WOLFSSL + 1;
#endif
#ifdef TEST_SOFT_WOLFSSL
static bool wolf(void) { return SOFT == TLS_BACKEND_ID_WOLFSSL + 1; }
#else
static bool wolf(void) { return false; }
#endif
#define LIB_ID (SOFT - 1)

// Sessions of every engine in the program
static int sessions_open(void)
{
#if defined(TEST_SOFT_MBEDTLS) && defined(TEST_SOFT_WOLFSSL)
    return tls_sessions_open() + wolf_tls_sessions_open();
#else
    return tls_sessions_open();
#endif
}

// The worker's priority, as tls_local.cc leaves it
static UBaseType_t priority = PRIO_NETSERVICE, highest_verifying, highest_locking;
extern "C" UBaseType_t uxTaskPriorityGet(TaskHandle_t) { return priority; }
extern "C" void vTaskPrioritySet(TaskHandle_t, UBaseType_t next) { priority = next; }

static struct { int total, rsa4096, p521, other; uint32_t cost; } verified;

#ifdef TEST_SOFT_MBEDTLS
// The double on the PSA verify entry: run_soft.sh compiles tls_verify_guard.c with psa_verify_hash renamed to this, so it
// sees exactly the verifications that are computed
extern "C" psa_status_t test_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                             size_t hash_length, const uint8_t *signature, size_t signature_length)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_get_key_attributes(key, &a);
    size_t bits = psa_get_key_bits(&a);
    bool ecc = PSA_KEY_TYPE_IS_ECC(psa_get_key_type(&a));
    verified.total++;
    highest_verifying = priority > highest_verifying ? priority : highest_verifying;
    verified.p521 += ecc && bits == 521;
    verified.rsa4096 += !ecc && bits == 4096;
    verified.cost += ecc ? (bits == 256 ? 50 : bits == 384 ? 100 : 11000)
                         : (bits <= 2048 ? 220 : bits <= 3072 ? 480 : 850);
    return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}
#endif

#ifdef TEST_SOFT_WOLFSSL
// wolfSSL's engine hands the budget of a handshake to the glue around each call: run_soft.sh compiles
// tls_engine_wolf.c with wolf_ecc_set_budget renamed to this. There is no secp521r1 to count
extern "C" void test_set_budget(wolf_ecc_budget_t *budget)
{
    static wolf_ecc_budget_t *bound;
    static uint16_t count, cost;
    if (budget) {
        count = budget->verifications;
        cost = budget->cost_ms;
    } else if (bound) {
        verified.total += bound->verifications - count;
        verified.cost += bound->cost_ms - cost;
        highest_verifying = priority > highest_verifying ? priority : highest_verifying;
    }
    bound = budget;
    wolf_ecc_set_budget(budget);
}
#endif

static int checks, failures;

static void check(bool condition, const char *what, ...)
{
    char line[400];
    va_list ap;
    va_start(ap, what);
    vsnprintf(line, sizeof(line), what, ap);
    va_end(ap);
    checks++;
    failures += !condition;
    printf("  %s  %s\n", condition ? "ok  " : "FAIL", line);
}

// --- one allocation that fails ----------------------------------------------------------

// The firmware's and the library's calloc: the program's own definition. The server (OpenSSL, table_server.c) is left out.
static long alloc_count, alloc_fails_at; // 0: never
static int alloc_off;
// Whether the allocation that failed was made to seed a generator: by the names on the stack
static bool failed_while_seeding;
static void note_where(void)
{
    static const char *const seeding[] = { "wolf_seed", "wolf_glue_seed", "InitRng", "DRBG_Reseed", "psa_random_reseed",
                                           "psa_crypto_init", "get_entropy", "ctr_drbg", "Hash_DRBG" };
    void *frames[32];
    int n = backtrace(frames, 32);
    char **names = backtrace_symbols(frames, n); // malloc's, so not counted
    for (int i = 0; names && i < n; i++) {
        for (const char *s : seeding) {
            failed_while_seeding |= strstr(names[i], s) != NULL;
        }
        // (the start-up of the library does more than seed: these two are its other parts)
        if (strstr(names[i], "check_wiring") || strstr(names[i], "wolf_ecc_register")) {
            failed_while_seeding = false;
            break;
        }
    }
    free(names);
}
static void *(*volatile zero)(void *, int, size_t) = memset; // or the compiler makes a calloc() of the two calls

extern "C" void *calloc(size_t n, size_t size)
{
    if (alloc_fails_at && !alloc_off && ++alloc_count == alloc_fails_at) {
        note_where();
        return NULL;
    }
    void *p = malloc(n * size);
    if (p) {
        zero(p, 0, n * size);
    }
    return p;
}

#ifdef TEST_SOFT_WOLFSSL
// wolfSSL takes its memory with malloc and realloc
static bool alloc_fails(void)
{
    bool fails = alloc_fails_at && !alloc_off && ++alloc_count == alloc_fails_at;
    if (fails) {
        note_where();
    }
    return fails;
}
static void *counting_malloc(size_t n) { return alloc_fails() ? NULL : malloc(n); }
static void *counting_realloc(void *p, size_t n) { return alloc_fails() ? NULL : realloc(p, n); }
#endif

// --- what the firmware's side of the start-up needs ----------------------------------

static FakeConfigStore store;
FakeNetworkConfig networkConfig = { &store };

static int dead_trng;
static int no_trng;          // a CPU without one: the CSR reads zero
static int stuck_trng;       // the CSR gives one word for ever
static long trng_dies_at;    // one DEAD answer at this read from now; 0: never
static long trng_sticks_at;  // from this read from now on the CSR gives one word; 0: never
static long trng_words;      // words the CSR has been asked for
static int locks_held, locks_made;
static void (*in_engine_hook)(void); // runs once, when the engine's lock is next taken: inside a library call

extern "C" {
uint32_t trng_read_seed(void)
{
    static uint32_t prng = 0x2545F491;
    trng_words++;
    if (trng_sticks_at && !--trng_sticks_at) {
        stuck_trng = 1;
    }
    if (no_trng) {
        return 0;
    }
    if (stuck_trng) {
        return ((uint32_t)TRNG_ES16 << 30) | 0xA5C3;
    }
    if (dead_trng || (trng_dies_at && --trng_dies_at == 0)) {
        return (uint32_t)TRNG_DEAD << 30;
    }
    prng ^= prng << 13;
    prng ^= prng >> 17;
    prng ^= prng << 5;
    return ((uint32_t)TRNG_ES16 << 30) | (uint16_t)prng;
}

void *xSemaphoreCreateMutex(void)
{
    locks_made++;
    return calloc(1, sizeof(int));
}
long xSemaphoreTake(void *mutex, uint32_t)
{
    (*(int *)mutex)++;
    locks_held++;
    highest_locking = priority > highest_locking ? priority : highest_locking;
    if (in_engine_hook) {
        void (*hook)(void) = in_engine_hook;
        in_engine_hook = NULL;
        hook();
    }
    return 1;
}
long xSemaphoreGive(void *mutex)
{
    if (*(int *)mutex <= 0) {
        check(false, "a mutex given that was not held");
    }
    (*(int *)mutex)--;
    locks_held--;
    return 1;
}
void vSemaphoreDelete(void *mutex) { free(mutex); }
uint32_t soft_tick_count(void) { return world_tick; }
void soft_delay(uint32_t ticks) { world_advance(ticks); }
void *xTaskGetCurrentTaskHandle(void) { return &locks_made; }
void vTaskGetInfo(void *, void *status, long, int) { *(unsigned *)status = 1000; }
int64_t tls_port_time_us(void) { return (int64_t)world_tick * 5000; }
} // extern "C"

size_t xPortGetFreeHeapSize(void) { return 1u << 20; }
int wifi_call(const wifi_call_t *) { return WIFI_CALL_UNSENT; } // never reached: the module calls are net_world's
bool wifi_module_ready(void) { return false; }

// --- the trust roots of BUNDLE: the test's own -----------------------------------------

static uint8_t root_der[2048];
static root_entry_t root_entry[1];
static root_table_t roots = { root_der, root_entry, 0 };
extern "C" const root_table_t *tls_port_roots(void) { return &roots; }

static void set_root(const cert_t *c)
{
    int n = cert_der(c, root_der, sizeof(root_der));
    // the subject: walk the TBSCertificate to its sixth field (version, serial, algorithm, issuer, validity, subject)
    const uint8_t *p = root_der;
    auto length = [](const uint8_t *&q) {
        size_t len = q[1];
        int extra = 0;
        if (len & 0x80) {
            extra = len & 0x7F;
            len = 0;
            for (int i = 0; i < extra; i++) {
                len = (len << 8) | q[2 + i];
            }
        }
        q += 2 + extra;
        return len;
    };
    length(p); // Certificate
    length(p); // TBSCertificate
    for (int field = 0; field < 5; field++) {
        size_t len = length(p);
        p += len;
    }
    const uint8_t *start = p;
    size_t len = length(p);
    root_entry[0].der = 0;
    root_entry[0].der_len = (uint16_t)n;
    root_entry[0].subject = (uint16_t)(start - root_der);
    root_entry[0].subject_len = (uint16_t)(p + len - start);
    roots.count = 1;
}

// --- the server behind the sockets -----------------------------------------------------

enum { SRV_TLS, SRV_NOTHING, SRV_HALF, SRV_RESET, SRV_CLOSE, SRV_GARBAGE };
enum { THEN_ECHO, THEN_NOTIFY, THEN_FIN, THEN_RST, THEN_GARBAGE, THEN_BLOB };

struct Script {
    server_cfg_t cfg;
    int mode;
    size_t chunk;        // bytes in one delivery
    uint32_t gap_ms;     // between deliveries
    int then;            // once established
    void (*on_hello)(void);
};
static Script script;

struct Peer {
    server_t *srv;
    bool sent_after;
    uint32_t at_ms;      // after_ms of the next delivery
    std::string got;
};
static Peer peers[16];
static std::string blob; // what THEN_BLOB sends once the client has said something

static void flush(int s)
{
    Peer &p = peers[s];
    uint8_t buf[1460];
    int n;
    size_t chunk = script.chunk < sizeof(buf) ? script.chunk : sizeof(buf);
    while ((n = server_get(p.srv, buf, (int)chunk)) > 0) {
        p.at_ms += script.gap_ms;
        server_push(s, EV_DATA, bytes(buf, buf + n), 0, p.at_ms);
    }
}

static int peer_socket; // of the last delivery

static void serve(int s, const uint8_t *data, size_t size);

static void peer(int s, const uint8_t *data, size_t size)
{
    alloc_off++;
    serve(s, data, size);
    alloc_off--;
}

static void serve(int s, const uint8_t *data, size_t size)
{
    peer_socket = s;
    Peer &p = peers[s];
    bool first = (world_socks[s].tx.size() == size); // a new connection on this number
    if (first) {
        if (p.srv) {
            server_free(p.srv);
        }
        p = Peer();
        p.srv = server_new(&script.cfg);
    }
    p.at_ms = 10;
    server_put(p.srv, data, (int)size);
    if (first && script.on_hello) {
        script.on_hello();
    }
    switch (script.mode) {
    case SRV_NOTHING:
        return;
    case SRV_RESET:
        server_push(s, EV_ERR, bytes(), ECONNRESET, 10);
        return;
    case SRV_CLOSE:
        server_push(s, EV_FIN, bytes(), 0, 10);
        return;
    case SRV_GARBAGE: {
        static const char junk[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
        server_push(s, EV_DATA, bytes(junk, junk + sizeof(junk) - 1), 0, 10);
        return;
    }
    }
    static uint8_t plain[1 << 16];
    int n = server_run(p.srv, plain, sizeof(plain));
    if (n > 0) {
        p.got.append((const char *)plain, n);
    }
    if (script.mode == SRV_HALF) {
        // once the server has its flight: a long ClientHello (wolfSSL's, with ML-KEM) comes in two pieces
        if (!p.sent_after) {
            uint8_t half[600];
            int m = server_get(p.srv, half, sizeof(half));
            if (m > 0) {
                p.sent_after = true;
                server_push(s, EV_DATA, bytes(half, half + m), 0, 10);
            }
        }
        return;
    }
    if (n > 0 && script.then == THEN_ECHO) {
        server_write(p.srv, plain, n);
    }
    if (n > 0 && script.then == THEN_BLOB && !p.sent_after) {
        p.sent_after = true;
        for (size_t off = 0; off < blob.size(); off += 16384) {
            size_t m = blob.size() - off < 16384 ? blob.size() - off : 16384;
            server_write(p.srv, (const uint8_t *)blob.data() + off, (int)m);
        }
        server_close_notify(p.srv);
    }
    flush(s);
    if (server_established(p.srv) && !p.sent_after && script.then != THEN_ECHO && script.then != THEN_BLOB) {
        p.sent_after = true;
        p.at_ms += 50;
        if (script.then != THEN_GARBAGE) {
            server_write(p.srv, (const uint8_t *)"bye", 3);
            flush(s);
        }
        if (script.then == THEN_NOTIFY) {
            server_close_notify(p.srv);
            flush(s);
            server_push(s, EV_FIN, bytes(), 0, p.at_ms + 10);
        } else if (script.then == THEN_FIN) {
            server_push(s, EV_FIN, bytes(), 0, p.at_ms + 10);
        } else if (script.then == THEN_RST) {
            server_push(s, EV_ERR, bytes(), ECONNRESET, p.at_ms + 10);
        } else if (script.then == THEN_GARBAGE) {
            static const uint8_t record[] = { 23, 3, 3, 0, 32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                              17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
            server_push(s, EV_DATA, bytes(record, record + sizeof(record)), 0, p.at_ms + 10);
        }
    }
}

// --- the C64 --------------------------------------------------------------------------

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
    net.close_sockets_after_reset();
    Res r;
    r.data.assign(reply->message, reply->message + reply->length);
    r.status.assign((const char *)status->message, status->length);
    int guard = 0;
    while (!reply->last_part && (guard++ < 10)) {
        net.get_more_data(&reply, &status);
        r.data.insert(r.data.end(), reply->message, reply->message + reply->length);
    }
    return r;
}

static bytes cmd(std::initializer_list<int> v, const std::string &tail = "")
{
    bytes c;
    for (int x : v) {
        c.push_back((uint8_t)x);
    }
    c.insert(c.end(), tail.begin(), tail.end());
    return c;
}

static Res open_tls(int trust = 0, const std::string &host = "example.com", int flags = 0, const bytes &pin = bytes())
{
    bytes c = cmd({ 3, 0x21, 0xBB, 0x01, trust, flags });
    c.insert(c.end(), pin.begin(), pin.end());
    c.insert(c.end(), host.begin(), host.end());
    return run(c);
}
static int handle(const Res &r) { return ((r.status == "00,OK") && (r.data.size() == 8)) ? r.data[0] : -1; }
static Res info(int h) { return run(cmd({ 3, 0x23, h })); }
static Res read_cmd(int h, int max = 1472) { return run(cmd({ 3, 0x10, h, max & 0xFF, max >> 8 })); }
static Res write_cmd(int h, const std::string &d) { return run(cmd({ 3, 0x11, h }, d)); }
static Res close_cmd(int h) { return run(cmd({ 3, 0x09, h })); }
static int open_tcp(void)
{
    Res r = run(cmd({ 3, 0x07, 0xBB, 0x01 }, "example.com"));
    return (r.status == "00,OK" && !r.data.empty()) ? r.data[0] : -1;
}
static Res start_tls(int h) { return run(cmd({ 3, 0x24, h, 0, 0 }, "example.com")); }

static Res upload(const bytes &der)
{
    Res r;
    for (size_t off = 0; off < der.size(); off += 800) {
        size_t n = der.size() - off < 800 ? der.size() - off : 800;
        bytes c = cmd({ 3, 0x22, (int)(off & 0xFF), (int)(off >> 8), (int)(der.size() & 0xFF), (int)(der.size() >> 8) });
        c.insert(c.end(), der.begin() + off, der.begin() + off + n);
        r = run(c);
    }
    return r;
}
static bytes der_of(const cert_t *c)
{
    uint8_t buf[2048];
    int n = cert_der(c, buf, sizeof(buf));
    return bytes(buf, buf + n);
}

// READs until the handle's stream ends or nothing comes for a while
static std::string read_all(int h, std::string *last, size_t want = ~(size_t)0)
{
    std::string all;
    int quiet = 0;
    for (int i = 0; i < 4000 && all.size() < want; i++) {
        Res r = read_cmd(h);
        *last = r.status;
        int head = (r.data.size() >= 2) ? (r.data[0] | (r.data[1] << 8)) : -1;
        if (head == 0xFFFF && r.status.compare(0, 3, "02,") == 0) {
            if (++quiet > 50) {
                break;
            }
            world_advance(2);
            continue;
        }
        if (head <= 0 || head == 0xFFFF) {
            break;
        }
        quiet = 0;
        all.append((const char *)r.data.data() + 2, r.data.size() - 2);
    }
    return all;
}

// --- certificates and the state of a case ----------------------------------------------

static cert_t *ca, *other_ca, *leaf, *leaf_name, *leaf_old, *leaf_early, *ca_rsa_short, *ca_rsa4096, *inter4096,
    *leaf4096, *ca521, *inter521, *leaf521;

static void make_certs(void)
{
    ca = cert_make("soft test root", KEY_P256, NULL, NULL, 1, -DAY, 30 * DAY, "SHA256");
    other_ca = cert_make("other root", KEY_P384, NULL, NULL, 1, -DAY, 30 * DAY, "SHA384");
    leaf = cert_make("example.com", KEY_P256, ca, "example.com", 0, -DAY, 10 * DAY, "SHA256");
    leaf_name = cert_make("elsewhere.example", KEY_P256, ca, "elsewhere.example", 0, -DAY, 10 * DAY, "SHA256");
    leaf_old = cert_make("example.com", KEY_P256, ca, "example.com", 0, -20 * DAY, -DAY, "SHA256");
    leaf_early = cert_make("example.com", KEY_P256, ca, "example.com", 0, 5 * DAY, 10 * DAY, "SHA256");
    ca_rsa_short = cert_make("short root", KEY_RSA1024, NULL, NULL, 1, -DAY, 30 * DAY, "SHA256");
    ca_rsa4096 = cert_make("rsa root", KEY_RSA4096, NULL, NULL, 1, -DAY, 30 * DAY, "SHA384");
    inter4096 = cert_make("rsa inter", KEY_RSA4096, ca_rsa4096, NULL, 1, -DAY, 30 * DAY, "SHA384");
    leaf4096 = cert_make("example.com", KEY_RSA4096, inter4096, "example.com", 0, -DAY, 10 * DAY, "SHA384");
    ca521 = cert_make("p521 root", KEY_P521, NULL, NULL, 1, -DAY, 30 * DAY, "SHA512");
    inter521 = cert_make("p521 inter", KEY_P521, ca521, NULL, 1, -DAY, 30 * DAY, "SHA512");
    leaf521 = cert_make("example.com", KEY_P521, inter521, "example.com", 0, -DAY, 10 * DAY, "SHA512");
}

static void script_default(void)
{
    script = Script();
    script.cfg.version_min = 0x0303;
    script.cfg.version_max = 0x0304;
    script.cfg.leaf = leaf;
    script.mode = SRV_TLS;
    script.chunk = 1460;
    script.then = THEN_ECHO;
}

static void reset_c64(void)
{
    net.c64_reset();
    net.close_sockets_after_reset();
}

// A fresh world on one back end: 1 the module's (pretend), SOFT the library under test on this processor
static void fresh(int backend)
{
    reset_c64();
    world_reset();
    world_reset_hook = NULL;
    world_abort_hook = NULL;
    in_engine_hook = NULL;
    dead_trng = 0;
    stuck_trng = 0;
    trng_dies_at = 0;
    trng_sticks_at = 0;
    trng_mbedtls_health_reset();
    world_sntp = (uint32_t)time(NULL);
    store.tls_backend = backend;
    world_peer = (backend != 1) ? peer : NULL;
    set_root(ca);
    script_default();
    info(0xFF); // selects
    world_module.calls.clear();
}

static void nothing_left(const char *what)
{
    check(sessions_open() == 0 && world_open_sockets() == 0 && locks_held == 0,
          "%s: nothing left (%d sessions, %d sockets, %d locks)", what, sessions_open(), world_open_sockets(),
          locks_held);
}

// --- one row on both back ends ---------------------------------------------------------

typedef void (*setup_t)(void);
typedef Res (*act_t)(void);

static Res act_bundle(void) { return open_tls(); }
static Res act_pin(void) { return open_tls(2, "example.com", 0, bytes(32, 0x5A)); }
static Res act_tls13(void) { return open_tls(0, "example.com", 1); }
static Res act_custom_no_ca(void) { return open_tls(1); }

// The offload answers 'want' when its module reports the case, the soft back end when the case happens. With prefix,
// 'want' is the start of the status and the two may differ after it (an Mbed TLS code of the pretend module's choosing).
static void row(const char *name, const char *want, setup_t module, setup_t server, act_t act, bool prefix = false)
{
    std::string got[2];
    size_t n = strlen(want);
    for (int i = 0; i < 2; i++) {
        int backend = i ? SOFT : 1;
        fresh(backend);
        if (backend == 1 && module) {
            module();
        }
        if (backend == SOFT && server) {
            server();
        }
        Res r = act();
        got[i] = r.status;
        if (handle(r) >= 0) {
            close_cmd(handle(r));
        }
        if (backend == SOFT) {
            nothing_left(name);
        }
    }
    bool same = prefix ? (got[0].compare(0, n, want) == 0 && got[1].compare(0, n, want) == 0)
                       : (got[0] == want && got[1] == want);
    check(same, "row %s: %s (offload %s, soft %s)", name, want, got[0].c_str(), got[1].c_str());
}

#define FAILS(reason, flags, alert, err) \
    []() { world_module.hs_fail = true; world_module.hs_fail_reason = reason; world_module.hs_verify_flags = flags; \
           world_module.hs_alert_in = alert; world_module.hs_fail_err = err; world_module.hs_alert_out = true; }

static void test_rows(void)
{
    printf("Both back ends, row by row\n");
    row("BUNDLE, good chain", "00,OK", NULL, NULL, act_bundle);
    row("untrusted root", "93,CERTIFICATE NOT TRUSTED: 0x00000008", FAILS(4, 0x08, 0xFF, -0x2700),
        []() { set_root(other_ca); }, act_bundle);
    row("wrong name", "94,CERTIFICATE NAME MISMATCH: 0x00000004", FAILS(4, 0x04, 0xFF, -0x2700),
        []() { script.cfg.leaf = leaf_name; }, act_bundle);
    row("untrusted and wrong name", "94,CERTIFICATE NAME MISMATCH: 0x0000000C", FAILS(4, 0x0C, 0xFF, -0x2700),
        []() { set_root(other_ca); script.cfg.leaf = leaf_name; }, act_bundle);
    row("expired", "95,CERTIFICATE EXPIRED: 0x00000001", FAILS(4, 0x01, 0xFF, -0x2700),
        []() { script.cfg.leaf = leaf_old; }, act_bundle);
    row("not yet valid", "95,CERTIFICATE EXPIRED: 0x00000200", FAILS(4, 0x200, 0xFF, -0x2700),
        []() { script.cfg.leaf = leaf_early; }, act_bundle);
    row("pinned key differs", "96,PINNED KEY MISMATCH", FAILS(5, 0x08, 0xFF, -0x2700), NULL, act_pin);
    row("no common suite", "14,TLS ALERT RECEIVED: 40", FAILS(0, 0, 40, -0x7780),
        []() { script.cfg.version_max = 0x0303; script.cfg.ciphers12 = "ECDHE-ECDSA-AES128-SHA"; }, act_bundle);
    row("TLS 1.3 required, 1.2 server", "14,TLS ALERT RECEIVED: 70", FAILS(0, 0, 70, -0x7780),
        []() { script.cfg.version_max = 0x0303; }, act_tls13);
    row("not TLS at all", "13,TLS HANDSHAKE FAILED: -0x", FAILS(0, 0, 0xFF, -0x7200),
        []() { script.mode = SRV_GARBAGE; }, act_bundle, true);
    row("reset after the hello", "13,TLS HANDSHAKE FAILED: PEER RESET: ",
        []() { world_socks[0].srv.on_hello = SRV_RST; }, []() { script.mode = SRV_RESET; }, act_bundle, true);
    row("closed after the hello", "13,TLS HANDSHAKE FAILED: PEER CLOSED",
        []() { world_socks[0].srv.on_hello = SRV_FIN; }, []() { script.mode = SRV_CLOSE; }, act_bundle);
    row("stalls after the hello", "15,TLS HANDSHAKE TIMEOUT",
        []() { world_socks[0].srv.on_hello = SRV_STALL; }, []() { script.mode = SRV_NOTHING; }, act_bundle);
    row("stalls mid flight", "15,TLS HANDSHAKE TIMEOUT",
        []() { world_socks[0].srv.on_hello = SRV_STALL; }, []() { script.mode = SRV_HALF; }, act_bundle);
    row("entropy gone at the open", "87,NO ENTROPY SOURCE",
        []() { world_module.entropy = false; }, []() { dead_trng = 1; }, act_bundle);
    row("entropy gone mid handshake", "13,TLS HANDSHAKE FAILED: NO ENTROPY", FAILS(7, 0, 0xFF, -0x0103),
        []() { script.cfg.version_max = 0x0303; script.on_hello = []() { dead_trng = 1; }; }, act_bundle);
    row("no time", "92,NO TRUSTED TIME", []() { world_sntp = 0; world_module.module_time = false; },
        []() { world_sntp = 0; }, act_bundle);
    row("CUSTOM without a CA", "97,NO CUSTOM CA", NULL, NULL, act_custom_no_ca);
    row("name lookup fails", "84,", []() { world_dns.push_back({ "example.com", DNS_ASYNC_NO, 0, 0 }); },
        []() { world_dns.push_back({ "example.com", DNS_ASYNC_NO, 0, 0 }); }, act_bundle, true);
}

// TLS 1.3 draws nothing after its ClientHello, so a TRNG that stops then is not needed and the handshake finishes
// (engine_table.c says the same). The module draws there for its own ECDH and may answer NO ENTROPY instead.
static void test_late_entropy_13(void)
{
    fresh(SOFT);
    script.on_hello = []() { dead_trng = 1; };
    Res r = open_tls();
    check(handle(r) >= 0, "TRNG gone after a TLS 1.3 ClientHello: the handshake needs none (%s)", r.status.c_str());
    close_cmd(handle(r));
    nothing_left("late entropy, 1.3");
}

// One engine call cannot be cut short. When it ends past the 15 s of the handshake the answer is 15, as for a module
// that is too slow, even when the call completed the handshake.
static void test_slow_engine(void)
{
    fresh(SOFT);
    script.on_hello = []() { in_engine_hook = []() { world_advance(4000); }; }; // 20 s, in the server's flight
    Res r = open_tls();
    check(r.status == "15,TLS HANDSHAKE TIMEOUT", "an engine call of 20 s: 15 (%s)", r.status.c_str());
    nothing_left("slow engine call");
    // TLS 1.2 in one delivery: the call that ends past the deadline is the one that establishes
    fresh(SOFT);
    script.cfg.version_max = 0x0303;
    script.on_hello = []() { in_engine_hook = []() { world_advance(4000); }; };
    r = open_tls();
    check(r.status == "15,TLS HANDSHAKE TIMEOUT", "an engine call of 20 s, TLS 1.2: 15 (%s)", r.status.c_str());
    nothing_left("slow engine call, 1.2");
}

// the library's start-up verifies once itself (the wiring check): out of the way before anything is counted
static void warm_up(void)
{
    fresh(SOFT);
    close_cmd(handle(open_tls()));
}

// --- handshakes that succeed: what the C64 is told -------------------------------------

static void test_open(void)
{
    printf("OPEN and START_TLS: the reply, TLS_INFO, the trust modes\n");
    fresh(SOFT);
    Res r = info(0xFF);
    check(r.status == "00,OK" && r.data.size() == 19 && (r.data[4] & 0x07) == 0x07 && r.data[5] == 3 && r.data[15] == LIB_ID,
          "info $FF: ready, entropy and time bits, back end of the library (got %02x, %d)", r.data.size() == 19 ? r.data[4] : 0,
          r.data.size() == 19 ? r.data[15] : -1);
    check(r.data.size() == 19 && r.data[6] == 0 && r.data[7] == 1 && r.data[8] == 0,
          "info $FF: bytes 6-8 are a version, 0.1, on the soft back end");
    fresh(1);
    r = info(0xFF);
    check(r.status == "00,OK" && r.data.size() == 16 && r.data[15] == 0,
          "info $FF on the offload: 16 bytes, nothing appended (%zu)", r.data.size());
    fresh(SOFT);

    struct { const char *name; int version; uint8_t ems_bit; int no_ems; } cases[] = {
        { "TLS 1.3", 0x0304, 0, 0 }, { "TLS 1.2", 0x0303, 1, 0 }, { "TLS 1.2 without EMS", 0x0303, 0, 1 } };
    for (auto &c : cases) {
        fresh(SOFT);
        script.cfg.version_min = script.cfg.version_max = c.version;
        script.cfg.no_ems = c.no_ems;
        r = open_tls();
        // wolfSSL offers the hybrid X25519MLKEM768 (4588) first, and it is taken in TLS 1.3
        int group = (wolf() && c.version == 0x0304) ? 4588 : 29;
        check(r.status == "00,OK" && r.data.size() == 8 && (r.data[1] | (r.data[2] << 8)) == c.version &&
              (r.data[5] | (r.data[6] << 8)) == group && (r.data[7] & 1) == c.ems_bit,
              "%s: 00,OK, version, group %d, EMS bit (%s)", c.name, group, r.status.c_str());
        int h = handle(r);
        uint8_t spki[32];
        cert_spki_sha256(leaf, spki);
        Res i = info(h);
        check(i.data.size() == 48 && memcmp(&i.data[8], spki, 32) == 0 && i.data[44] == LIB_ID && i.data[6] == 0,
              "%s: info on the handle: the leaf key's hash, back end %d", c.name, LIB_ID);
        check(write_cmd(h, "hello").status == "00,OK", "%s: WRITE", c.name);
        std::string last;
        check(read_all(h, &last, 5) == "hello", "%s: the echo comes back", c.name);
        check(close_cmd(h).status == "00,OK", "%s: CLOSE", c.name);
        check(peers[h].srv && server_got_close_notify(peers[h].srv), "%s: the server got our close_notify", c.name);
        nothing_left(c.name);
    }

    fresh(SOFT);
    r = upload(der_of(ca));
    check(r.status == "00,OK", "CUSTOM: $22 takes the root (%s)", r.status.c_str());
    set_root(other_ca); // BUNDLE's table must not matter
    r = open_tls(1);
    check(handle(r) >= 0, "CUSTOM: 00,OK (%s)", r.status.c_str());
    close_cmd(handle(r));
    nothing_left("CUSTOM");

    fresh(SOFT);
    uint8_t spki[32];
    cert_spki_sha256(leaf, spki);
    set_root(other_ca);
    r = open_tls(2, "example.com", 0, bytes(spki, spki + 32));
    check(handle(r) >= 0, "PIN: 00,OK without a trusted chain (%s)", r.status.c_str());
    close_cmd(handle(r));
    nothing_left("PIN");

    fresh(SOFT);
    int t = open_tcp();
    r = start_tls(t);
    check(handle(r) == t, "START_TLS on an open socket: 00,OK (%s)", r.status.c_str());
    check(write_cmd(t, "after start").status == "00,OK", "START_TLS: WRITE");
    std::string last;
    check(read_all(t, &last, 11) == "after start", "START_TLS: the echo");
    close_cmd(t);
    nothing_left("START_TLS");

    fresh(SOFT);
    t = open_tcp();
    dead_trng = 1;
    r = start_tls(t);
    check(r.status == "87,NO ENTROPY SOURCE", "START_TLS without entropy: 87 (%s)", r.status.c_str());
    check(write_cmd(t, "plain").status == "00,OK", "START_TLS without entropy: the TCP handle is kept");
    close_cmd(t);
    nothing_left("START_TLS kept");

    struct { const char *name; const cert_t *c; const char *want; } bad[] = {
        { "RSA 1024", ca_rsa_short, "97,CUSTOM CA REJECTED: RSA KEY < 2048" },
        { "a leaf", leaf, "97,CUSTOM CA REJECTED: NOT A CA" } };
    for (auto &b : bad) {
        fresh(SOFT);
        r = upload(der_of(b.c));
        check(r.status == b.want, "$22 %s: %s (%s)", b.name, b.want, r.status.c_str());
        check(open_tls(1).status == "97,NO CUSTOM CA", "$22 %s: none held", b.name);
    }
    fresh(SOFT);
    r = upload(bytes(100, 7));
    check(r.status.compare(0, 27, "97,CUSTOM CA INVALID: -0x21") == 0 ||
          r.status.compare(0, 25, "97,CUSTOM CA INVALID: -0x") == 0, "$22 no certificate: 97 INVALID (%s)",
          r.status.c_str());
}

// --- transfer ---------------------------------------------------------------------------

static std::string pattern(size_t n, uint32_t seed)
{
    std::string s(n, 0);
    for (size_t i = 0; i < n; i++) {
        s[i] = (char)payload_byte(seed, (uint32_t)i);
    }
    return s;
}

static void test_streams(void)
{
    printf("READ, WRITE, the ends of a stream\n");
    struct { int then; const char *name, *data, *end; bool prefix; } ends[] = {
        { THEN_NOTIFY, "close_notify", "bye", "01,", true },
        { THEN_FIN, "FIN without notify", "bye", "05,TLS CLOSED WITHOUT NOTIFY", false },
        { THEN_RST, "reset", "bye", "12,RECEIVE ERROR: ", true },
        { THEN_GARBAGE, "a bad record", "", "16,TLS SESSION FAILED: -0x", true } };
    for (auto &e : ends) {
        fresh(SOFT);
        script.then = e.then;
        int h = handle(open_tls());
        std::string last;
        world_advance(100);
        std::string got = read_all(h, &last);
        check(h >= 0 && got == e.data && (e.prefix ? last.compare(0, strlen(e.end), e.end) == 0 : last == e.end),
              "%s: \"%s\" then %s (got \"%s\", %s)", e.name, e.data, e.end, got.c_str(), last.c_str());
        close_cmd(h);
        nothing_left(e.name);
    }

    fresh(SOFT);
    int h = handle(open_tls());
    Res r = read_cmd(h);
    check(r.status.compare(0, 3, "02,") == 0, "no data: 02 (%s)", r.status.c_str());

    // 256 KiB up
    std::string up = pattern(256 * 1024, 5);
    script.then = -1; // the server only listens
    bool ok = true;
    for (size_t off = 0; off < up.size() && ok; off += 890) {
        ok = write_cmd(h, up.substr(off, 890)).status == "00,OK";
    }
    // the server reads what it was sent when the client next sends
    check(ok && peers[h].got == up, "256 KiB up: every WRITE 00,OK and the server has every byte (%zu)",
          peers[h].got.size());
    close_cmd(h);
    nothing_left("upload");

    // 256 KiB down
    fresh(SOFT);
    script.then = THEN_BLOB;
    blob = pattern(256 * 1024, 9);
    h = handle(open_tls());
    check(write_cmd(h, "GET").status == "00,OK", "256 KiB down: the request");
    std::string last;
    std::string got = read_all(h, &last);
    check(got == blob && last.compare(0, 3, "01,") == 0, "256 KiB down: every byte, then 01 (%zu, %s)", got.size(),
          last.c_str());
    close_cmd(h);
    nothing_left("download");

    // a server that dribbles
    fresh(SOFT);
    script.chunk = 13;
    script.gap_ms = 5;
    h = handle(open_tls());
    check(h >= 0, "dribbled handshake: 00,OK");
    check(write_cmd(h, "drip drip").status == "00,OK", "dribbled: WRITE");
    check(read_all(h, &last, 9) == "drip drip", "dribbled: the echo");
    close_cmd(h);
    nothing_left("dribble");
}

static void test_sessions(void)
{
    printf("Two sessions at once, selection\n");
    fresh(SOFT);
    int a = handle(open_tls());
    int b = handle(open_tls(0, "example.com", 1));
    check(a >= 0 && b >= 0 && a != b && sessions_open() == 2, "two sessions open");
    check(open_tls().status == "91,TLS SESSIONS IN USE", "a third: 91");
    std::string last;
    for (int i = 0; i < 8; i++) {
        std::string x = pattern(700, 11 + i), y = pattern(500, 31 + i);
        bool ok = write_cmd(a, x).status == "00,OK" && write_cmd(b, y).status == "00,OK";
        ok = ok && read_all(b, &last, y.size()) == y && read_all(a, &last, x.size()) == x;
        if (!ok) {
            check(false, "two sessions: round %d", i);
        }
    }
    check(info(0xFF).data[2] == 2, "info counts two");
    // selection (WP2): a change waits until no entry is in use
    store.tls_backend = 1;
    check(info(0xFF).data[15] == LIB_ID && sessions_open() == 2, "in use: the soft back end stays");
    close_cmd(a);
    close_cmd(b);
    nothing_left("two sessions");
    world_peer = NULL;
    Res r = open_tls();
    check(handle(r) >= 0 && info(0xFF).data[15] == 0 && world_count(0x30) == 1 && sessions_open() == 0,
          "then the module takes over");
    close_cmd(handle(r));
    store.tls_backend = 0; // the build's default is the soft one: Mbed TLS where both are linked
    world_peer = peer;
#ifdef TEST_SOFT_MBEDTLS
    check(info(0xFF).data[15] == TLS_BACKEND_ID_MBEDTLS, "Default is Mbed TLS in this build");
#else
    check(info(0xFF).data[15] == TLS_BACKEND_ID_WOLFSSL, "Default is wolfSSL in this build");
#endif
}

// --- aborts and C64 resets --------------------------------------------------------------

static void abort_hook(void)
{
    if (net.cancel) {
        *net.cancel = true;
    }
}
static void reset_hook(void)
{
    net.c64_reset();
}

static void after_stop(const char *what)
{
    reset_c64(); // for the reset rows this is the worker's cleanup; harmless after an abort
    nothing_left(what);
    script_default();
    world_abort_at = world_reset_at = 0xFFFFFFFF;
    Res r = open_tls();
    check(handle(r) >= 0, "%s: the next OPEN works (%s)", what, r.status.c_str());
    close_cmd(handle(r));
}

static void test_abort_reset(void)
{
    printf("Abort and C64 reset: no session, socket or lock left\n");
    struct { const char *name; void (*hook)(void); bool is_reset; } kinds[] = {
        { "abort", abort_hook, false }, { "C64 reset", reset_hook, true } };
    for (auto &k : kinds) {
        char what[96];
        struct { const char *when; int mode; } waits[] = { { "waiting for the server", SRV_NOTHING },
                                                           { "mid flight", SRV_HALF } };
        for (auto &w : waits) {
            fresh(SOFT);
            script.mode = w.mode;
            (k.is_reset ? world_reset_hook : world_abort_hook) = k.hook;
            (k.is_reset ? world_reset_at : world_abort_at) = world_tick + 400;
            uint32_t at = world_tick + 400;
            open_tls();
            snprintf(what, sizeof(what), "%s during OPEN, %s", k.name, w.when);
            check((world_tick - at) * 5 <= 110, "%s: ends within a slice (%u ms)", what, (world_tick - at) * 5);
            if (!k.is_reset) {
                check(sessions_open() == 0, "%s: the session is closed before any reset", what);
            }
            after_stop(what);
        }
        // noted while an engine call runs: the call finishes, then everything is given back
        for (int lock = 0; lock < 2; lock++) {
            fresh(SOFT);
            static void (*chosen)(void);
            chosen = k.hook;
            if (lock == 0) {
                in_engine_hook = chosen; // the key share of the ClientHello
            } else {
                script.on_hello = []() { in_engine_hook = chosen; }; // the server's flight: ECDH, the chain
            }
            Res r = open_tls();
            snprintf(what, sizeof(what), "%s inside an engine call of the %s step", k.name, lock ? "second" : "first");
            check(in_engine_hook == NULL && handle(r) < 0, "%s: no session for the C64 (%s)", what, r.status.c_str());
            after_stop(what);
        }
        // during a transfer
        fresh(SOFT);
        script.then = -1;
        int h = handle(open_tls());
        (k.is_reset ? world_reset_hook : world_abort_hook) = k.hook;
        (k.is_reset ? world_reset_at : world_abort_at) = world_tick + 100;
        world_socks[h].send_blocked = true;
        write_cmd(h, pattern(890, 1));
        world_socks[h].send_blocked = false;
        snprintf(what, sizeof(what), "%s during a WRITE", k.name);
        check(sessions_open() == (k.is_reset ? 0 : 1), "%s: %d sessions", what, sessions_open());
        if (!k.is_reset) {
            world_abort_at = 0xFFFFFFFF;
            check(write_cmd(h, "x").status.compare(0, 3, "17,") == 0, "%s: the handle answers 17 until CLOSE", what);
            close_cmd(h);
        }
        after_stop(what);
    }
}

// --- the figures ------------------------------------------------------------------------

static void counts(uint32_t *reseeds, uint32_t *draws)
{
    const trng_second_stats_t *s = trng_mbedtls_second_stats();
    *reseeds = s->absent + s->no_wait + s->mixed + s->failed + s->short_read + s->empty;
    *draws = trng_mbedtls_health_checks();
}

static void test_entropy_counts(void)
{
    printf("Reseeds and draws per handshake\n");
    struct { const char *name; int version; const cert_t *l, *i, *root; } cases[] = {
        { "TLS 1.3, P-256", 0x0304, leaf, NULL, ca }, { "TLS 1.2, P-256", 0x0303, leaf, NULL, ca },
        { "TLS 1.3, RSA-4096 path", 0x0304, leaf4096, inter4096, ca_rsa4096 },
        { "TLS 1.2, RSA-4096 path", 0x0303, leaf4096, inter4096, ca_rsa4096 } };
    for (auto &c : cases) {
        fresh(SOFT);
        script.cfg.version_min = script.cfg.version_max = c.version;
        script.cfg.leaf = c.l;
        script.cfg.inter = c.i;
        set_root(c.root);
        uint32_t r0, d0, r1, d1;
        counts(&r0, &d0);
        Res r = open_tls();
        counts(&r1, &d1);
        // with wolfSSL the callback gives the seed of the connection's generator and, at the first draw after the
        // open, of its reseed; its draws ask the TRNG, not this counter
        check(handle(r) >= 0 && (wolf() ? r1 - r0 == 2 && d1 - d0 >= 1 : r1 - r0 == 1 && d1 - d0 >= 2),
              "%s: %u reseed, %u draws (%s)", c.name, r1 - r0, d1 - d0,
              r.status.c_str());
        std::string last;
        counts(&r0, &d0);
        write_cmd(handle(r), "x");
        read_all(handle(r), &last, 1);
        counts(&r1, &d1);
        check(r1 == r0 && d1 == d0, "%s: a connection that is up draws nothing", c.name);
        close_cmd(handle(r));
        nothing_left(c.name);
    }

    // the longest engine call is what $23 $FF bytes 12-13 say: here one is made 2 s long
    fresh(SOFT);
    script.on_hello = []() { in_engine_hook = []() { world_advance(400); }; };
    int h = handle(open_tls());
    Res r = info(0xFF);
    check(r.data.size() == 19 && (r.data[12] | (r.data[13] << 8)) >= 2000, "info $FF: block_max is the engine call (%d ms)",
          r.data.size() == 19 ? r.data[12] | (r.data[13] << 8) : -1);
    close_cmd(h);
}

// --- seeding: what each connection takes from the TRNG, and every way it can fail ----------

static bool no_entropy(const Res &r)
{
    return r.status == "87,NO ENTROPY SOURCE" || r.status == "13,TLS HANDSHAKE FAILED: NO ENTROPY";
}

// One connection from the OPEN to the close, and the words the TRNG was asked for
static long words_of_one(Res *out)
{
    long before = trng_words;
    Res r = open_tls();
    long words = trng_words - before;
    if (handle(r) >= 0) {
        close_cmd(handle(r));
    }
    if (out) {
        *out = r;
    }
    return words;
}

// In a process of its own: the first connection is the first since power-on
static int seeding_words(void)
{
    fresh(SOFT);
    long words[11];
    Res r;
    for (int i = 1; i <= 10; i++) {
        words[i] = words_of_one(&r);
        check(r.status == "00,OK", "connection %d: 00,OK (%s)", i, r.status.c_str());
    }
    printf("  note  TRNG words of connection 1, 2, 3, 10: %ld, %ld, %ld, %ld\n", words[1], words[2], words[3],
           words[10]);
    // the large first batches (3,200) and the handshake's batch (256 at least), then one batch for every connection
    check(words[1] >= 3200 + 256 && words[1] < 3200 + 1024, "the first connection: %ld words", words[1]);
    for (int i = 2; i <= 10; i++) {
        check(words[i] >= 256 && words[i] < 1024, "connection %d: %ld words", i, words[i]);
    }
    check(words[2] == words[3] && words[3] == words[10], "the same for every later connection");
    return failures != 0;
}

// A source that fails or sticks at any word of the third connection's batch: NO ENTROPY, never a connection
static void seeding_fails(void)
{
    fresh(SOFT);
    words_of_one(NULL);
    words_of_one(NULL);
    Res r;
    long batch = words_of_one(&r);
    for (int sticks = 0; sticks < 2; sticks++) {
        int bad = 0, rows = 0;
        // (a word repeated fewer than 11 times at the very end passes the repetition count)
        for (long at = 1; at <= batch - 24; at += 13, rows++) {
            fresh(SOFT);
            words_of_one(NULL);
            if (sticks) {
                trng_sticks_at = at;
            } else {
                dead_trng = 0;
                trng_dies_at = at;
            }
            words_of_one(&r);
            if (!no_entropy(r) && ++bad <= 3) {
                printf("  note  %s at word %ld of %ld: %s\n", sticks ? "stuck" : "dead", at, batch, r.status.c_str());
            }
        }
        check(rows > 15 && !bad, "the TRNG %s at any of %d places of a connection's words: NO ENTROPY (%d others)",
              sticks ? "stuck" : "dead once", rows, bad);
    }
    fresh(SOFT);
    words_of_one(NULL);
    words_of_one(NULL);
    dead_trng = 1;
    words_of_one(&r);
    check(r.status == "87,NO ENTROPY SOURCE", "a dead TRNG at the third connection: 87 (%s)", r.status.c_str());
    fresh(SOFT);
    words_of_one(NULL);
    words_of_one(NULL);
    stuck_trng = 1;
    words_of_one(&r);
    check(r.status == "87,NO ENTROPY SOURCE", "a stuck TRNG at the third connection: 87 (%s)", r.status.c_str());
    check(words_of_one(&r) >= 0 && r.status == "87,NO ENTROPY SOURCE", "... and it stays (%s)", r.status.c_str());
    fresh(SOFT);
}

static void test_seeding(void)
{
    printf("Seeding: the words of each connection, and a TRNG that fails in any of them\n");
    seeding_fails();
}

// --- an allocation that fails, anywhere in an OPEN ---------------------------------------

// One OPEN with the nth allocation failing, then one without a failure, which has to succeed. Returns 0 when the first
// OPEN made fewer than n allocations, 1 when all is well, 2 when something is not
static int oom_at(long n, int version)
{
    fresh(SOFT);
    script.cfg.version_min = script.cfg.version_max = version;
    alloc_count = 0;
    alloc_fails_at = n;
    failed_while_seeding = false;
    Res r = open_tls();
    bool reached = alloc_count >= n;
    alloc_fails_at = 0;
    if (handle(r) >= 0) {
        close_cmd(handle(r));
    }
    reset_c64();
    bool left = sessions_open() || world_open_sockets() || locks_held;
    script_default();
    script.cfg.version_min = script.cfg.version_max = version;
    Res again = open_tls();
    bool works = handle(again) >= 0;
    if (works) {
        close_cmd(handle(again));
    }
    reset_c64();
    // memory is not entropy: 87 would name the wrong cause (and the module answers 17)
    bool blamed = no_entropy(r);
    // without memory to seed a generator nothing comes up
    bool seeding = reached && failed_while_seeding;
    if (seeding) {
        printf("  note  allocation %ld, %04x, in the seeding: \"%s\"\n", n, version, r.status.c_str());
    }
    if (left || !works || blamed || (seeding && r.status == "00,OK")) {
        printf("  FAIL  allocation %ld, %04x: \"%s\", then \"%s\"%s\n", n, version, r.status.c_str(),
               again.status.c_str(), left ? ", something left" : "");
        return 2;
    }
    return reached ? (seeding ? 3 : 1) : 0;
}

// The first OPEN since power-on: every allocation of the start-up and of the handshake behind it, each in a process of
// its own, since the library starts once. Runs before anything else has opened a session.
static void test_oom_start(void)
{
    printf("An allocation that fails at the first OPEN\n");
    int bad = 0, seeding = 0;
    long n = 1;
    for (; n < 4000; n++) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            _exit(oom_at(n, 0x0304));
        }
        int status = 0;
        waitpid(child, &status, 0);
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : 3;
        if (code == 0) {
            break;
        }
        seeding += (code == 3);
        if (code != 1 && code != 3 && ++bad <= 5) {
            printf("  note  allocation %ld of the first OPEN: exit %d, status 0x%x\n", n, code, status);
        }
    }
    check(!bad && n > 20 && n < 4000, "%ld allocations of the first OPEN: %d leave the interface broken", n - 1, bad);
    printf("  note  %d of them in the seeding\n", seeding);
    check(!wolf() || seeding > 0, "the sweep reaches the allocations of the seeding");
}

static void test_oom(void)
{
    printf("An allocation that fails in an OPEN, the library up\n");
    warm_up();
    for (int version = 0x0303; version <= 0x0304; version++) {
        int bad = 0, seeding = 0;
        long n = 1;
        for (; n < 4000; n++) {
            int got = oom_at(n, version);
            seeding += (got == 3);
            if (got == 0) {
                break;
            }
            if (got == 2 && ++bad >= 3) {
                break;
            }
        }
        check(!bad && n > 20 && n < 4000, "%04x: %ld allocations of an OPEN, each failing once: %d bad", version, n - 1,
              bad);
        printf("  note  %04x: %d of them in the seeding\n", version, seeding);
        check(!wolf() || seeding > 0, "%04x: the sweep reaches the allocations of the seeding", version);
    }
}

// --- the first command since power-on, in a process of its own ---------------------------

static void in_child(const char *what, int (*run_case)(void))
{
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        failures = 0;
        run_case();
        _exit(failures ? 1 : 0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "%s", what);
}

// --- the second entropy source ------------------------------------------------------------

static int module_mode; // 0: not ready; 1, 2: its bytes; 3: it fails
static int module_ready(void) { return module_mode != 0; }
static int module_may_wait(void) { return 1; }
static int module_fetch(uint8_t *bytes_out, size_t n)
{
    if (module_mode == 3) {
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        bytes_out[i] = (uint8_t)(i * 7 + module_mode);
    }
    return (int)n;
}
static const trng_second_source_t module_source = { module_ready, module_may_wait, module_fetch };

// $23 $FF with a back end here: bytes 6-8 are a version as on the module (0.1), and bytes 16-18, which only such a
// back end appends, say how the generator was last seeded (doc/uci_tls.md)
static void seeded_as(const char *what, int held, int words, int module_bytes)
{
    Res r = info(0xFF);
    bool long_enough = r.data.size() == 19;
    check(r.status == "00,OK" && long_enough && r.data[6] == 0 && r.data[7] == 1 && r.data[8] == 0,
          "$23 $FF %s: 19 bytes, version 0.1 (%zu bytes, %d, %d, %d)", what, r.data.size(),
          long_enough ? r.data[6] : -1, long_enough ? r.data[7] : -1, long_enough ? r.data[8] : -1);
    check(long_enough && (r.data[16] >> 7) == held && (r.data[16] & 0x7F) == 0 && r.data[17] == words / 32 &&
          r.data[18] == module_bytes, "$23 $FF %s: holds %d, %d words, %d module bytes (%02x %02x %02x)", what, held,
          words, module_bytes, long_enough ? r.data[16] : 0, long_enough ? r.data[17] : 0,
          long_enough ? r.data[18] : 0);
}

static void open_and_close(const char *what)
{
    Res r = open_tls();
    check(r.status == "00,OK", "%s: 00,OK (%s)", what, r.status.c_str());
    close_cmd(handle(r));
}

static int status_start(void)
{
    fresh(SOFT);
    seeded_as("before the first seed", 0, 0, 0);
    upload(der_of(ca)); // the start-up, and no handshake
    seeded_as("after the start-up", 0, 3200, 0);
    return 0;
}

static int status_no_module(void)
{
    fresh(SOFT);
    open_and_close("no second source");
    seeded_as("with no second source", 0, 256, 0);
    return 0;
}

static int status_module(void)
{
    fresh(SOFT);
    module_mode = 1;
    trng_mbedtls_set_second_source(&module_source);
    open_and_close("a second source");
    seeded_as("with a second source", 1, 256, 128);
    module_mode = 3; // fails from now on
    open_and_close("a second source that stopped answering");
    seeded_as("when it stops answering", 1, 256, 0);
    return 0;
}

static int status_module_fails(void)
{
    fresh(SOFT);
    module_mode = 3;
    trng_mbedtls_set_second_source(&module_source);
    open_and_close("a failing second source");
    seeded_as("with a failing second source", 0, 256, 0);
    return 0;
}

// $22 before any $21: it has to start the library itself
static int first_ca(void)
{
    fresh(SOFT);
    Res r = upload(der_of(ca));
    check(r.status == "00,OK", "$22 first after power-on: an EC root is taken (%s)", r.status.c_str());
    r = open_tls(1);
    check(handle(r) >= 0, "then CUSTOM connects (%s)", r.status.c_str());
    close_cmd(handle(r));
    nothing_left("first $22");
    return 0;
}

// No TRNG, so (ENGINE_DETECT=1) no engine: no TLS in software at all
static int no_engine(void)
{
    no_trng = 1;
    fresh(SOFT);
    Res r = info(0xFF);
    check(r.data.size() == 19 && (r.data[4] & 0x01) == 0, "no engine: $23 $FF does not say ready (%02x)",
          r.data.size() == 19 ? r.data[4] : 0);
    r = open_tls();
    check(r.status == "90,TLS NOT AVAILABLE", "no engine: $21 answers 90 (%s)", r.status.c_str());
    check(upload(der_of(ca)).status == "90,TLS NOT AVAILABLE", "no engine: $22 answers 90");
    nothing_left("no engine");
    return 0;
}

// A TRNG stuck on one word from power-on never seeds the generator
static int stuck_at_start(void)
{
    stuck_trng = 1;
    reset_c64();
    world_reset();
    world_sntp = (uint32_t)time(NULL);
    store.tls_backend = SOFT;
    world_peer = peer;
    set_root(ca);
    script_default();
    Res r = open_tls();
    check(r.status == "87,NO ENTROPY SOURCE", "one repeated word at the first OPEN: 87 (%s)", r.status.c_str());
    stuck_trng = 0; // the failure stays until the next start
    check(open_tls().status == "87,NO ENTROPY SOURCE", "... and stays");
    r = info(0xFF);
    check(r.data.size() == 19 && (r.data[4] & 0x02) == 0, "... and $23 $FF has no entropy bit (%02x)",
          r.data.size() == 19 ? r.data[4] : 0);
    check(r.data.size() == 19 && (r.data[16] & 0x7F) >= 1, "... and counts the health test's refusals (%02x)",
          r.data.size() == 19 ? r.data[16] : 0);
    nothing_left("stuck TRNG");
    return 0;
}

// the engine's test at the first OPEN is one of the calls $23 $FF times
static int slow_first_open(void)
{
    reset_c64();
    world_reset();
    world_sntp = (uint32_t)time(NULL);
    store.tls_backend = SOFT;
    world_peer = peer;
    set_root(ca);
    script_default();
    in_engine_hook = []() { world_advance(400); }; // 2 s, in the engine's test
    close_cmd(handle(open_tls()));
    Res r = info(0xFF);
    check(r.data.size() == 19 && (r.data[12] | (r.data[13] << 8)) >= 2000,
          "$23 $FF: the longest call includes the start-up at the first OPEN (%d ms)",
          r.data.size() == 19 ? r.data[12] | (r.data[13] << 8) : -1);
    return 0;
}

static void test_first_commands(void)
{
    printf("The first command since power-on\n");
    in_child("$22 as the first command", first_ca);
    in_child("how the generator was seeded: the start-up", status_start);
    in_child("... with no second source", status_no_module);
    in_child("... with a second source", status_module);
    in_child("... with a failing one", status_module_fails);
    in_child("a CPU without an engine", no_engine);
    in_child("a TRNG stuck on one word", stuck_at_start);
    in_child("a slow start-up is timed", slow_first_open);
}

// --- what a command cannot show, asked of the back end itself ----------------------------

static const tls_backend_t &soft_backend(void)
{
#ifdef TEST_SOFT_WOLFSSL
    if (wolf()) {
        return tls_backend_wolfssl;
    }
#endif
#ifdef TEST_SOFT_MBEDTLS
    return tls_backend_mbedtls;
#else
    return tls_backend_wolfssl;
#endif
}

static int asks, cancel_from; // the predicate says yes from this ask on
static bool cancel_at(void *) { return ++asks >= cancel_from; }

static uint32_t reseeds(void)
{
    const trng_second_stats_t *s = trng_mbedtls_second_stats();
    return s->absent + s->no_wait + s->mixed + s->failed + s->short_read + s->empty;
}

static void test_backend_calls(void)
{
    printf("The back end's own answers\n");
    warm_up();
    fresh(SOFT);
    const tls_backend_t &be = soft_backend();
    wifi_tls_open_t open = {};
    open.trust = 0;
    open.slot = 0;
    open.tag = 77;
    open.time_source = WIFI_TLS_TIME_NIOS;
    open.unix_time = (uint32_t)time(NULL);
    open.sni = "example.com";
    open.sni_len = 11;
    wifi_tls_cancel_t cancel = { cancel_at, NULL, false, 0 };
    int esp_err;
    uint8_t reason;
    for (int from = 1; from <= 3; from++) {
        asks = 0;
        cancel_from = from;
        uint32_t before = reseeds();
        int result = be.open(&open, 1000, &cancel, &esp_err, &reason);
        // asked after the start-up, again before the reseed, and after it
        check(result == WIFI_TLS_BUSY && sessions_open() == 0 && reseeds() - before == (from == 3 && !wolf() ? 1u : 0u), // wolfSSL seeds inside the open
              "open, aborted from ask %d: BUSY, no session, %u reseeds (%d)", from, reseeds() - before, result);
    }
    wifi_tls_open_t longer = open;
    longer.sni_len = WIFI_TLS_MAX_SNI + 1;
    check(be.open(&longer, 1000, NULL, &esp_err, &reason) == WIFI_TLS_TOO_LONG, "open: a name over %d bytes",
          WIFI_TLS_MAX_SNI);

    check(be.open(&open, 1000, NULL, &esp_err, &reason) == 0 && sessions_open() == 1, "open");
    static uint8_t out[4096];
    wifi_tls_step_t step = {};
    step.ct_out = out;
    step.ct_out_room = sizeof(out);
    step.pt_out = out;
    step.pt_out_room = sizeof(out);
    asks = 0;
    cancel_from = 1;
    check(be.step(0, 77, &step, 1000, &cancel) == WIFI_TLS_UNSENT, "step, aborted before the engine: UNSENT");
    cancel.use_deadline = true;
    cancel.deadline = world_tick - 1;
    check(be.step(0, 77, &step, 1000, &cancel) == WIFI_TLS_BUSY, "step, past the deadline: BUSY");
    cancel.deadline = world_tick + 1000;
    check(be.step(0, 77, &step, 1000, &cancel) == WIFI_TLS_UNSENT, "step, aborted within the deadline: UNSENT");
    cancel.use_deadline = false;
    check(be.close_send(0, 77) == 0 && sessions_open() == 0, "close_send closes and answers 0");

    bytes der = der_of(ca);
    uint8_t reject;
    for (int from = 1; from <= 2; from++) {
        be.close_all(&esp_err, 1000);
        asks = 0;
        cancel_from = from;
        int result = be.set_ca(der.data(), (uint16_t)der.size(), 5, &esp_err, &reject, 1000, &cancel);
        open.trust = WIFI_TLS_TRUST_CUSTOM;
        open.ca_tag = 5;
        check(result == WIFI_TLS_BUSY && be.open(&open, 1000, NULL, &esp_err, &reason) != 0,
              "set_ca, aborted from ask %d: BUSY and no CA held (%d)", from, result);
    }
    nothing_left("back end calls");

    // $23 $FF: what it says without a TRNG and without a clock
    fresh(SOFT);
    dead_trng = 1;
    Res r = info(0xFF);
    check(r.data.size() == 19 && (r.data[4] & 0x02) == 0, "$23 $FF: no entropy bit with a dead TRNG (%02x)",
          r.data.size() == 19 ? r.data[4] : 0);
    fresh(SOFT);
    world_sntp = 0;
    r = info(0xFF);
    check(r.data.size() == 19 && (r.data[4] & 0x04) == 0, "$23 $FF: no time bit without a clock (%02x)",
          r.data.size() == 19 ? r.data[4] : 0);

    // the reseed fails although the TRNG read before it worked: 87, not 17, and no connection
    int words = 0;
    for (long at = 1; at < 40; at++) {
        fresh(SOFT);
        trng_dies_at = at;
        uint32_t before = reseeds();
        r = open_tls();
        if (handle(r) >= 0) {
            close_cmd(handle(r));
        }
        words += r.status != "87,NO ENTROPY SOURCE" && r.status != "13,TLS HANDSHAKE FAILED: NO ENTROPY";
        if (r.status != "87,NO ENTROPY SOURCE" && r.status != "13,TLS HANDSHAKE FAILED: NO ENTROPY") {
            printf("  note  TRNG dead for read %ld: %s (%u reseeds)\n", at, r.status.c_str(), reseeds() - before);
        }
        nothing_left("a TRNG that fails once");
    }
    check(words == 0, "a TRNG that answers DEAD once, at any of the first reads of an OPEN: 87 or NO ENTROPY (%d others)",
          words);
    // ... and inside the reseed itself
    fresh(SOFT);
    trng_dies_at = 20;
    r = open_tls();
    check(r.status == "87,NO ENTROPY SOURCE", "a TRNG that fails inside the reseed: 87 (%s)", r.status.c_str());

    // an abort noted before the engine ran takes nothing from the stream
    fresh(SOFT);
    int h = handle(open_tls());
    write_cmd(h, "abcdef");
    world_advance(10);
    {
        static uint8_t b[8] = { 3, 0x10, (uint8_t)h, 100, 0 };
        static NetJob j;
        b[2] = (uint8_t)h;
        memset(&j, 0, sizeof(j));
        j.in_use = true;
        j.cancel = true;
        j.opened = -1;
        Message m = { 5, true, b }, *reply, *status;
        net.job = &j;
        net.cancel = &j.cancel;
        net.execute(&m, &reply, &status);
        net.cancel = NULL;
        net.job = NULL;
    }
    std::string last;
    std::string got = read_all(h, &last, 6);
    check(got == "abcdef", "an aborted READ before the engine ran loses nothing (%s, %s)", got.c_str(), last.c_str());
    close_cmd(h);
    nothing_left("aborted READ");

    // one call of over 65 s is reported as 65535 ms (last: the longest call is kept until reset)
    fresh(SOFT);
    script.on_hello = []() { in_engine_hook = []() { world_advance(14000); }; };
    open_tls();
    r = info(0xFF);
    check(r.data.size() == 19 && r.data[12] == 0xFF && r.data[13] == 0xFF, "$23 $FF: a call of 70 s reads 65535 (%d)",
          r.data.size() == 19 ? r.data[12] | (r.data[13] << 8) : -1);
}

#ifdef TEST_SOFT_MBEDTLS
// --- the guard's two limits, asked directly: no list within 6 certificates reaches 17 cheap verifications ---

extern "C" psa_status_t u1541_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                              size_t hash_length, const uint8_t *signature, size_t signature_length);

static void test_budget(void)
{
    warm_up();
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&a, 256);
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&a, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    mbedtls_svc_key_id_t key;
    check(psa_generate_key(&a, &key) == PSA_SUCCESS, "a P-256 key");
    static const uint8_t hash[32] = { 1 }, signature[64] = { 2 };
    tls_verify_budget_t budget = {};
    memset(&verified, 0, sizeof(verified));
    tls_verify_bind(&budget);
    for (int i = 0; i < 20; i++) {
        u1541_psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32, signature, 64);
    }
    tls_verify_bind(NULL);
    check(verified.total == TLS_VERIFY_MAX_COUNT && budget.refused == 4, "20 cheap verifications: 16 computed (%d)",
          verified.total);
    psa_destroy_key(key);
}
#endif

// --- what a server can make one handshake cost ------------------------------------------

static std::vector<const cert_t *> extra_certs;
static bytes client_hello;

static void add_extra(void)
{
    for (auto &p : peers) {
        if (p.srv && !p.sent_after && p.got.empty()) {
            for (auto c : extra_certs) {
                server_chain_add(p.srv, c);
            }
            extra_certs.clear();
            return;
        }
    }
}

struct Hostile {
    Res r;
    int computed, p521;
    uint32_t cost;
};

// One OPEN against a server that sends leaf and then list
static Hostile hostile(const cert_t *l, const std::vector<const cert_t *> &list, const cert_t *root, int version,
                       int trust = 0)
{
    fresh(SOFT);
    for (auto &p : peers) {
        if (p.srv) {
            server_free(p.srv);
        }
        p = Peer();
    }
    script.cfg.version_min = script.cfg.version_max = version;
    script.cfg.leaf = l;
    extra_certs = list;
    script.on_hello = add_extra;
    set_root(root);
    memset(&verified, 0, sizeof(verified));
    Hostile h;
    h.r = open_tls(trust, "example.com", 0, trust == 2 ? bytes(32, 0x5A) : bytes());
    h.computed = verified.total;
    h.p521 = verified.p521;
    h.cost = verified.cost;
    if (handle(h.r) >= 0) {
        close_cmd(handle(h.r));
    }
    return h;
}

static void refused(const char *what, const Hostile &h, const char *want, int max_computed)
{
    check(h.r.status.compare(0, strlen(want), want) == 0 && h.p521 == 0 && h.computed <= max_computed &&
          h.cost <= TLS_VERIFY_MAX_COST_MS, "%s: %s; %d computed (at most %d), %u ms on the device, %d P-521 (%s)", what,
          want, h.computed, max_computed, h.cost, h.p521, h.r.status.c_str());
    nothing_left(what);
}

#define NOT_TRUSTED "93,CERTIFICATE NOT TRUSTED: 0x00000008"
#define LIST_TOO_LONG "93,CERTIFICATE NOT TRUSTED: 0x00000100"

static void test_verify_bounds(void)
{
    printf("What one Certificate message can cost\n");
    warm_up();
    cert_t *x521 = cert_make("bomb521", KEY_P521, NULL, NULL, 1, -20 * DAY, -DAY, "SHA512");
    cert_t *under_x = cert_make("example.com", KEY_P256, x521, "example.com", 0, -DAY, 10 * DAY, "SHA512");
    cert_t *under521 = cert_make("example.com", KEY_P256, ca521, "example.com", 0, -DAY, 10 * DAY, "SHA512");
    cert_t *under_i521 = cert_make("example.com", KEY_P256, inter521, "example.com", 0, -DAY, 10 * DAY, "SHA512");
    cert_t *unneeded = cert_make("unneeded521", KEY_P521, ca521, NULL, 1, -DAY, 30 * DAY, "SHA512");
    for (int version = 0x0303; version <= 0x0304; version++) {
        for (int trust = 0; trust <= 2; trust += 2) {
            std::vector<const cert_t *> many(32, x521);
            refused("32 expired same-name P-521 CAs", hostile(under_x, many, ca, version, trust), LIST_TOO_LONG, 0);
        }
        std::vector<const cert_t *> five(5, x521);
        refused("5 expired same-name P-521 CAs", hostile(under_x, five, ca, version), "9", 0);
        refused("a P-521 root needed", hostile(under521, {}, ca521, version), NOT_TRUSTED, 0);
        refused("a P-521 intermediate needed", hostile(under_i521, { inter521 }, ca521, version), NOT_TRUSTED, 0);
        // wolfSSL in TLS 1.3: a chain it cannot check, not an alert
        refused("a P-521 leaf", hostile(leaf521, { inter521 }, ca521, version),
                (wolf() && version == 0x0304) ? NOT_TRUSTED : "14,TLS ALERT RECEIVED: 40", 0);
        // the bug P-521 was compiled in for: a certificate nobody needs must not end the handshake
        Hostile h = hostile(leaf, { unneeded }, ca, version);
        check(h.r.status == "00,OK" && h.p521 == 0, "an unneeded P-521 certificate in the list, %04x: 00,OK (%s)", version,
              h.r.status.c_str());
    }
    check(upload(der_of(ca521)).status == "97,CUSTOM CA REJECTED: CURVE", "$22 refuses a P-521 CA");

    // The worst lists within the limits: every candidate carries the issuer's name, none ends the search
    struct { const char *name; key_type_t key; const char *md; int max; } kinds[] = {
        { "RSA-4096", KEY_RSA4096, "SHA384", 5 }, { "P-384", KEY_P384, "SHA384", 16 }, { "P-256", KEY_P256, "SHA256", 16 } };
    for (auto &k : kinds) {
        cert_t *old = cert_make("loop", k.key, NULL, NULL, 1, -20 * DAY, -DAY, k.md);
        cert_t *a = cert_make("loop a", k.key, old, NULL, 1, -20 * DAY, -DAY, k.md);
        cert_t *b = cert_make("loop", k.key, a, NULL, 1, -20 * DAY, -DAY, k.md);
        cert_t *under = cert_make("example.com", KEY_P256, old, "example.com", 0, -DAY, 10 * DAY, k.md);
        for (int version = 0x0303; version <= 0x0304; version++) {
            char what[64];
            snprintf(what, sizeof(what), "%s, 5 expired same-name CAs, %04x", k.name, version);
            refused(what, hostile(under, std::vector<const cert_t *>(5, old), other_ca, version), "9", k.max);
            snprintf(what, sizeof(what), "%s, a loop with duplicates, %04x", k.name, version);
            refused(what, hostile(under, { b, a, b, a, b }, other_ca, version), "9", k.max);
        }
    }

    // RSA-3072 reaches the time limit, not the count: with the parsing of the list on top, one call stays under 5 s
    cert_t *old3 = cert_make("loop", KEY_RSA3072, NULL, NULL, 1, -20 * DAY, -DAY, "SHA256");
    cert_t *under3 = cert_make("example.com", KEY_P256, old3, "example.com", 0, -DAY, 10 * DAY, "SHA256");
    Hostile h3 = hostile(under3, std::vector<const cert_t *>(5, old3), other_ca, 0x0304);
    // wolfSSL leaves expired issuers out of the way up, and then there is none: nothing to verify
    int want3 = wolf() ? 0 : 9;
    check(h3.cost <= 4500 && h3.computed == want3, "RSA-3072, 5 expired same-name CAs: %d computed, at most 4.5 s (%d, %u)",
          want3, h3.computed, h3.cost);

    cert_t *long_e = cert_make("long exponent", KEY_RSA2048_E65539, NULL, NULL, 1, -DAY, 30 * DAY, "SHA256");
    cert_t *under_e = cert_make("example.com", KEY_P256, long_e, "example.com", 0, -DAY, 10 * DAY, "SHA256");
    refused("an RSA key with a long public exponent", hostile(under_e, {}, long_e, 0x0304), NOT_TRUSTED, 0);

    // the edges of the list: 6 certificates pass, 7 do not; nor do 12 KiB
    cert_t *pad = cert_make("pad", KEY_P256, ca, NULL, 1, -DAY, 30 * DAY, "SHA256");
    Hostile six = hostile(leaf, std::vector<const cert_t *>(5, pad), ca, 0x0304);
    check(six.r.status == "00,OK" && six.computed == 2, "a list of 6: 00,OK, 2 verifications (%d, %s)", six.computed,
          six.r.status.c_str());
    refused("a list of 7", hostile(leaf, std::vector<const cert_t *>(6, pad), ca, 0x0304), LIST_TOO_LONG, 0);
    static std::string usage = "serverAuth";
    for (int i = 0; i < 260; i++) {
        usage += ",1.3.6.1.4.1.99999.1." + std::to_string(i);
    }
    cert_shape_t big = {};
    big.ext_key_usage = usage.c_str();
    cert_next_shape(&big);
    cert_t *fat = cert_make("fat", KEY_P256, ca, NULL, 1, -DAY, 30 * DAY, "SHA256");
    refused("a list of over 12 KiB", hostile(leaf, std::vector<const cert_t *>(4, fat), ca, 0x0304), LIST_TOO_LONG, 0);

    // the limits come before the first certificate is parsed (review D2, N1): a list over them whose first extra
    // certificate does not parse is "too long", not "bad certificate"
    cert_t *broken = cert_unparseable(), *point = cert_compressed_p521();
    for (int version = 0x0303; version <= 0x0304; version++) {
        std::vector<const cert_t *> seven(6, pad);
        seven[0] = broken;
        refused("7 certificates, the second unparseable", hostile(leaf, seven, ca, version), LIST_TOO_LONG, 0);
        refused("over 12 KiB, the second unparseable", hostile(leaf, { broken, fat, fat, fat, fat }, ca, version),
                LIST_TOO_LONG, 0);
        refused("80 compressed P-521 certificates", hostile(leaf, std::vector<const cert_t *>(80, point), ca, version),
                LIST_TOO_LONG, 0);
        // a compressed point is not decompressed: MBEDTLS_PK_PARSE_EC_COMPRESSED is off
        Hostile h = hostile(leaf, { point }, ca, version);
        // a certificate the chain does not need is left out, on either library
        check(h.r.status == "00,OK", "an unneeded certificate with a compressed point, %04x: left out (%s)", version,
              h.r.status.c_str());
        nothing_left("compressed point");
    }

    Hostile honest = hostile(leaf4096, { inter4096 }, ca_rsa4096, 0x0304);
    check(honest.r.status == "00,OK" && honest.computed == 3, "the honest RSA-4096 path: 3 verifications (%d, %s)",
          honest.computed, honest.r.status.c_str());
}

static int cert_list_too_long(const uint8_t *body, size_t len, int tls13)
{
#ifdef TEST_SOFT_WOLFSSL
    if (wolf()) {
        return wolf_ecc_cert_list_too_long(body, len, tls13);
    }
#endif
#ifdef TEST_SOFT_MBEDTLS
    return tls_cert_list_too_long(body, len, tls13);
#else
    return 0;
#endif
}

// The walk over a Certificate message that decides before anything is parsed (tls_verify_guard.h). Each buffer is
// exactly as long as the message, so that a read past it is a sanitizer finding.
static int list_over(const bytes &m, int tls13)
{
    uint8_t *exact = (uint8_t *)malloc(m.size() ? m.size() : 1);
    if (!m.empty()) {
        memcpy(exact, m.data(), m.size());
    }
    int over = cert_list_too_long(exact, m.size(), tls13);
    free(exact);
    return over;
}

static void put_length(bytes &b, size_t n, int width)
{
    while (width--) {
        b.push_back((uint8_t)(n >> (8 * width)));
    }
}

static bytes cert_message(const std::vector<size_t> &sizes, int tls13, size_t extensions, int context = 0)
{
    bytes list, m;
    for (size_t n : sizes) {
        put_length(list, n, 3);
        list.insert(list.end(), n, 0x30);
        if (tls13) {
            put_length(list, extensions, 2);
            list.insert(list.end(), extensions, 0);
        }
    }
    if (tls13) {
        m.push_back((uint8_t)context);
        m.insert(m.end(), context, 0);
    }
    put_length(m, list.size(), 3);
    m.insert(m.end(), list.begin(), list.end());
    return m;
}

static void test_cert_list(void)
{
    uint32_t x = 0x1541;
    auto next = [&x](uint32_t n) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        return n ? x % n : x;
    };
    int wrong = 0, over = 0;
    for (int i = 0; i < 20000; i++) {
        int tls13 = next(2);
        std::vector<size_t> sizes(next(12));
        size_t total = 0;
        for (auto &n : sizes) {
            n = next(4) ? next(300) : next(4000);
            total += n;
        }
        bytes m = cert_message(sizes, tls13, next(3) ? 0 : next(40), next(8) ? 0 : next(5));
        int want = sizes.size() > TLS_CHAIN_MAX_CERTS || total > TLS_CHAIN_MAX_BYTES;
        wrong += list_over(m, tls13) != want;
        over += want;
        // cut short, and with bytes changed: any answer, and nothing read past the end
        bytes cut(m.begin(), m.begin() + next((uint32_t)m.size() + 1));
        list_over(cut, tls13);
        for (int k = next(6); k >= 0 && !m.empty(); k--) {
            m[next((uint32_t)m.size())] = next(3) ? (uint8_t)next(256) : 0xFF;
        }
        list_over(m, tls13);
        bytes noise(next(64));
        for (auto &b : noise) {
            b = next(3) ? (uint8_t)next(4) : (uint8_t)next(256);
        }
        list_over(noise, tls13);
    }
    check(wrong == 0 && over > 5000 && over < 15000, "20,000 lists: counted as built (%d wrong, %d over)", wrong, over);
    for (int tls13 = 0; tls13 <= 1; tls13++) {
        std::vector<size_t> six(TLS_CHAIN_MAX_CERTS, 2048);
        check(!list_over(cert_message(six, tls13, 0), tls13), "6 certificates of 12 KiB: within (%d)", tls13);
        six[0]++;
        check(list_over(cert_message(six, tls13, 0), tls13), "one byte more: over (%d)", tls13);
        check(!list_over(cert_message(std::vector<size_t>(6, 0), tls13, 0), tls13), "6 empty entries (%d)", tls13);
        check(list_over(cert_message(std::vector<size_t>(7, 0), tls13, 0), tls13), "7 empty entries (%d)", tls13);
    }
    // TLS 1.3: what stands behind the list's own length is not part of it
    bytes m = cert_message(std::vector<size_t>(6, 200), 1, 0);
    bytes behind = cert_message({ 200 }, 1, 0);
    m.insert(m.end(), behind.begin() + 4, behind.end());
    check(!list_over(m, 1), "bytes behind the TLS 1.3 list are not counted");
}

// One process number for all: the library reseeds after a fork with the number mixed in (psa_crypto_random.c), which
// would make every copy below differ whatever the module sends
extern "C" pid_t getpid(void) { return 1541; }

// The ClientHello random of an OPEN in a copy of this process, so that the generator and the TRNG's words are the same
// each time and only the module's bytes differ
static bytes client_random(int mode)
{
    int fd[2];
    bytes random(32);
    if (pipe(fd) != 0) {
        return bytes();
    }
    pid_t child = fork();
    if (child == 0) {
        fresh(SOFT);
        module_mode = mode;
        trng_mbedtls_set_second_source(&module_source);
        script.on_hello = []() { client_hello = world_socks[peer_socket].tx; };
        open_tls();
        ssize_t n = (client_hello.size() >= 43) ? write(fd[1], client_hello.data() + 11, 32) : 0;
        _exit(n == 32 ? 0 : 1);
    }
    close(fd[1]);
    int status = 1;
    if (read(fd[0], random.data(), 32) != 32) {
        random.clear();
    }
    waitpid(child, &status, 0);
    close(fd[0]);
    return random;
}

static void test_second_source(void)
{
    printf("The second entropy source\n");
    // the library's SHA-512, which conditions the words ("abc", FIPS 180-4)
    uint8_t digest[64];
    trng_hash_t h;
    trng_hash_start(&h);
    trng_hash_update(&h, (const uint8_t *)"abc", 3);
    check(trng_hash_finish(&h, digest) == 0 && digest[0] == 0xdd && digest[1] == 0xaf && digest[62] == 0xa4 &&
          digest[63] == 0x9f, "the entropy callback's SHA-512");
    warm_up();
    bytes one = client_random(1), two = client_random(2), again = client_random(1), none = client_random(0);
    check(one.size() == 32 && one == again, "the same words and module bytes give the same ClientHello random");
    check(two.size() == 32 && one != two, "other module bytes give another one");
    check(none.size() == 32 && one != none, "and so does a module that is not there");
}

// Whatever the engine computes, it does at the priority of the menu, so that the menu goes on (review D, M1); the UCI
// Server task is above both and is not touched
static void test_priority(void)
{
    warm_up();
    fresh(SOFT);
    highest_verifying = highest_locking = tskIDLE_PRIORITY;
    int h = handle(open_tls());
    check(h >= 0 && highest_verifying == tskIDLE_PRIORITY && highest_locking == tskIDLE_PRIORITY,
          "OPEN computes at the idle priority (verify at %lu, engine at %lu)", highest_verifying, highest_locking);
    check(priority == PRIO_NETSERVICE, "... and leaves the worker's priority as it was (%lu)", priority);
    write_cmd(h, "x");
    check(priority == PRIO_NETSERVICE, "after a WRITE too");
    close_cmd(h);
    fresh(SOFT);
    highest_verifying = highest_locking = tskIDLE_PRIORITY;
    check(upload(der_of(ca)).status == "00,OK" && highest_locking == tskIDLE_PRIORITY && priority == PRIO_NETSERVICE,
          "$22 the same (%lu, %lu)", highest_locking, priority);
}

// Mbed TLS: ecdsa_secp521r1_sha512 (0603) is not offered. wolfSSL has its own list (env_wolf.c): it offers ECDSA with
// SHA-512 (0603) for the curves it has
static void test_signature_algorithms(void)
{
    fresh(SOFT);
    client_hello.clear();
    script.on_hello = []() { client_hello = world_socks[peer_socket].tx; };
    Res r = open_tls();
    close_cmd(handle(r));
    static const uint8_t list[] = { 0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x05, 0x03, 0x08, 0x06, 0x08, 0x05,
                                    0x08, 0x04, 0x06, 0x01, 0x05, 0x01, 0x04, 0x01 };
    static const uint8_t wolf_list[] = { 0x00, 0x0d, 0x00, 0x1a, 0x00, 0x18, 0x06, 0x03, 0x05, 0x03, 0x04, 0x03,
        0x08, 0x06, 0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, 0x06, 0x01, 0x05, 0x01, 0x04, 0x01 };
    const uint8_t *want = wolf() ? wolf_list : list;
    size_t n = wolf() ? sizeof(wolf_list) : sizeof(list);
    check(std::search(client_hello.begin(), client_hello.end(), want, want + n) != client_hello.end(),
          "the ClientHello offers the library's list of signature algorithms and nothing else");
}

#if defined(TEST_SOFT_MBEDTLS) && defined(TEST_SOFT_WOLFSSL)
// --- one program, three back ends (TLS_SOFT=both) ----------------------------------------

static void test_selection(void)
{
    printf("Selection between the module, Mbed TLS and wolfSSL\n");
    warm_up();
    static const int order[] = { 1, 2, 3, 1, 3, 2 };
    for (int choice : order) {
        fresh(choice);
        Res i = info(0xFF);
        Res r = open_tls();
        bool module = choice == 1;
        check(i.data.size() == (module ? 16u : 19u) && i.data[15] == choice - 1 && handle(r) >= 0,
              "setting %d: back end %d, %zu bytes, %s", choice, i.data.size() > 15 ? i.data[15] : -1, i.data.size(),
              r.status.c_str());
        check(tls_sessions_open() == (choice == 2) && wolf_tls_sessions_open() == (choice == 3),
              "setting %d: the session is in that engine and no other (%d, %d)", choice, tls_sessions_open(),
              wolf_tls_sessions_open());
        close_cmd(handle(r));
        nothing_left("selection");
    }
    // a change waits until no entry is in use, and then the CA of the old one is gone
    fresh(2);
    check(upload(der_of(ca)).status == "00,OK", "$22 to Mbed TLS");
    int h = handle(open_tls(1));
    store.tls_backend = 3;
    check(info(0xFF).data[15] == TLS_BACKEND_ID_MBEDTLS && tls_sessions_open() == 1, "in use: Mbed TLS stays");
    close_cmd(h);
    Res r = open_tls(1);
    check(r.status == "97,NO CUSTOM CA" && info(0xFF).data[15] == TLS_BACKEND_ID_WOLFSSL,
          "then wolfSSL, which holds no CA (%s)", r.status.c_str());
    check(upload(der_of(ca)).status == "00,OK", "$22 to wolfSSL");
    h = handle(open_tls(1));
    check(h >= 0, "CUSTOM on wolfSSL");
    close_cmd(h);
    nothing_left("selection, CA");
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1) { // of a program with both: the library the rows run on
        SOFT = (strcmp(argv[1], "wolfssl") ? TLS_BACKEND_ID_MBEDTLS : TLS_BACKEND_ID_WOLFSSL) + 1;
    }
    printf("netsoft on %s\n", wolf() ? "wolfSSL" : "Mbed TLS");
#ifdef TEST_SOFT_WOLFSSL
    wolfSSL_SetAllocators(counting_malloc, free, counting_realloc);
#endif
    fem_init(32, 4);
    make_certs();
    net.worker = (TaskHandle_t)&world_wake_task;
#if defined(TEST_SOFT_MBEDTLS) && defined(TEST_SOFT_WOLFSSL)
    in_child("selection", []() -> int { test_selection(); return failures != 0; });
#endif
    in_child("the words of each connection", seeding_words);
    test_first_commands();
    test_oom_start();
    test_oom();
    test_rows();
    test_late_entropy_13();
    test_slow_engine();
    test_open();
    test_streams();
    test_sessions();
    test_abort_reset();
    test_entropy_counts();
    test_seeding();
    test_verify_bounds();
#ifdef TEST_SOFT_MBEDTLS
    if (!wolf()) {
        test_budget(); // wolfSSL's budget: test/wolf_glue
    }
#endif
    test_cert_list();
    test_second_source();
    test_signature_algorithms();
    test_priority();
    test_backend_calls();
    printf("netsoft: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
