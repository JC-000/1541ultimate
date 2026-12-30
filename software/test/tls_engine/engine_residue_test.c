/*
 * engine_residue_test.c: what the wolfSSL build of the engine gives back to the heap. Every block wolfSSL and the engine
 * free (wolfSSL_SetAllocators; the engine allocates with XMALLOC) is searched for the plaintext of the session, in both
 * directions, and the engine's session block, with its ciphertext buffers, has to come back all zero. The server is
 * OpenSSL (table_server.c), which has its own allocator. Stack residue is the glue's residue_test.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_err.h"
#include "tls_engine.h"
#include "table_env.h"
#include "table_server.h"
#include "wolf_ecc_cb.h"
#include <wolfssl/wolfcrypt/memory.h>

static int checks, failures;
static const char *row = "";

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL [%s] line %d: ", row, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

// 16 bytes each, repeated through the plaintext
static const char mark_up[] = "uP#7q!cLiEnT-s3c";
static const char mark_down[] = "dN%2w?sErVeR-s3c";
#define MARK 16

typedef struct {
    size_t size;
    size_t pad;
} head_t;

static long frees, dirty_up, dirty_down;
static void *session_block; // the first block of an open: the engine's session
static size_t session_size;
static int watch_first;
static long session_frees, session_dirty;

static int holds(const unsigned char *p, size_t n, const char *mark)
{
    for (size_t i = 0; n >= MARK && i <= n - MARK; i++) {
        if (!memcmp(p + i, mark, MARK)) {
            return 1;
        }
    }
    return 0;
}

static void given_back(void *p, size_t n)
{
    frees++;
    dirty_up += holds(p, n, mark_up);
    dirty_down += holds(p, n, mark_down);
    if (p == session_block) {
        const unsigned char *b = p;
        session_frees++;
        for (size_t i = 0; i < n; i++) {
            if (b[i]) {
                session_dirty++;
                break;
            }
        }
        session_block = NULL;
    }
}

static void *take(size_t n)
{
    head_t *h = malloc(sizeof(head_t) + n);
    if (!h) {
        return NULL;
    }
    h->size = n;
    memset(h + 1, 0x5a, n);
    if (watch_first) {
        watch_first = 0;
        session_block = h + 1;
        session_size = n;
    }
    return h + 1;
}

static void give(void *p)
{
    if (p) {
        head_t *h = (head_t *)p - 1;
        given_back(p, h->size);
        free(h);
    }
}

static void *again(void *p, size_t n)
{
    if (!p) {
        return take(n);
    }
    head_t *h = (head_t *)p - 1;
    void *q = take(n);
    if (q) {
        memcpy(q, p, (n < h->size) ? n : h->size);
        give(p); // what realloc() leaves behind counts as given back
    }
    return q;
}

static void fill(uint8_t *out, int n, const char *mark)
{
    for (int i = 0; i < n; i++) {
        out[i] = (uint8_t)mark[i % MARK];
    }
}

static server_t *srv;
static uint8_t to_client[1 << 16];
static int to_client_len;
static int got_down, got_up;
static tls_step_result_t last;

static void step(uint8_t slot, uint16_t tag, const uint8_t *pt, int pt_len)
{
    uint8_t out[TLS_STEP_OUT_MAX];
    static uint8_t plain[1 << 16];
    uint16_t ct = 0, down = 0;
    int n = (to_client_len < TLS_STEP_IN_MAX - pt_len) ? to_client_len : TLS_STEP_IN_MAX - pt_len;
    int ret = tls_step(slot, tag, 0, to_client, n, pt, pt_len, out, &ct, &down, &last);
    if (ret != ESP_ERR_NO_MEM) {
        memmove(to_client, to_client + n, (size_t)(to_client_len - n));
        to_client_len -= n;
    }
    server_put(srv, out, ct);
    if (down && holds(out + ct, down, mark_down)) {
        got_down += down;
    }
    int r = server_run(srv, plain, sizeof(plain));
    if (r > 0 && holds(plain, (size_t)r, mark_up)) {
        got_up += r;
    }
    int g = server_get(srv, to_client + to_client_len, (int)sizeof(to_client) - to_client_len);
    to_client_len += g;
}

enum { END_CLOSE, END_PENDING, END_CLOSE_ALL, END_REOPEN, END_PEER_CLOSE, END_BAD_RECORD, ENDS };

int main(void)
{
    static const char *ends[] = { "tls_close", "tls_close with plaintext unread", "tls_close_all", "an OPEN over it",
                                  "the server's close_notify", "a record that does not decrypt" };
    CHECK(wolfSSL_SetAllocators(take, give, again) == 0, "allocators");
    env_init();
    uint32_t now = (uint32_t)time(NULL);
    env_set_clock(now);

    row = "the search sees a mark";
    unsigned char *p = XMALLOC(64, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    fill(p, 64, mark_up);
    XFREE(p, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    CHECK(dirty_up == 1 && dirty_down == 0, "up %ld down %ld", dirty_up, dirty_down);
    dirty_up = 0;

    cert_t *root = cert_make("root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *leaf = cert_make("leaf", KEY_P256, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    uint8_t der[2048], reject;
    int der_len = cert_der(root, der, sizeof(der));
    CHECK(tls_set_ca(der, der_len, 7, &reject) == ESP_OK, "set_ca");

    static const struct { int version; const char *suite13, *cipher12; } kind[] = {
        { 0x0304, "TLS_AES_128_GCM_SHA256", NULL }, { 0x0304, "TLS_CHACHA20_POLY1305_SHA256", NULL },
        { 0x0303, NULL, "ECDHE-ECDSA-AES128-GCM-SHA256" }, { 0x0303, NULL, "ECDHE-ECDSA-CHACHA20-POLY1305" },
    };
    static uint8_t up[1200], down[16000];
    fill(up, sizeof(up), mark_up);
    fill(down, sizeof(down), mark_down);
    uint16_t tag = 0;
    for (unsigned k = 0; k < sizeof(kind) / sizeof(kind[0]); k++) {
        for (int end = 0; end < ENDS; end++) {
            char name[128];
            snprintf(name, sizeof(name), "%s, ended by %s", kind[k].suite13 ? kind[k].suite13 : kind[k].cipher12,
                     ends[end]);
            row = name;
            server_cfg_t cfg = { .version_min = kind[k].version, .version_max = kind[k].version, .leaf = leaf,
                                 .suites13 = kind[k].suite13, .ciphers12 = kind[k].cipher12 };
            srv = server_new(&cfg);
            to_client_len = got_down = got_up = 0;
            frees = dirty_up = dirty_down = session_frees = session_dirty = 0;
            tls_open_params_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test", .sni_len = 9 };
            uint8_t reason = 0;
            watch_first = 1;
            CHECK(tls_open(0, ++tag, &o, &reason) == ESP_OK, "open");
            CHECK(session_size >= 2 * TLS_STEP_IN_MAX + 2048, "the block watched has %zu bytes", session_size);
            for (int i = 0; i < 30 && (i < 2 || last.state == TLS_STATE_HANDSHAKING); i++) {
                step(0, tag, NULL, 0);
            }
            CHECK(last.state == TLS_STATE_ESTABLISHED, "state %u reason %u", last.state, last.fail_reason);
            step(0, tag, up, sizeof(up));
            step(0, tag, NULL, 0);
            CHECK(got_up >= (int)sizeof(up), "the server got %d", got_up);
            CHECK(server_write(srv, down, sizeof(down)) == (int)sizeof(down), "server write");
            to_client_len += server_get(srv, to_client + to_client_len, (int)sizeof(to_client) - to_client_len);
            // END_PENDING: the record is in, most of its plaintext still in the library
            int want = (end == END_PENDING) ? 2000 : (int)sizeof(down);
            for (int i = 0; i < 60 && got_down < want; i++) {
                step(0, tag, NULL, 0);
            }
            CHECK(got_down >= want && (end != END_PENDING || got_down < (int)sizeof(down)), "the client got %d",
                  got_down);
            uint8_t out[TLS_STEP_OUT_MAX];
            uint16_t len;
            switch (end) {
            case END_CLOSE:
            case END_PENDING:
                CHECK(tls_close(0, tag, out, &len) == ESP_OK, "close");
                break;
            case END_CLOSE_ALL:
                tls_close_all();
                CHECK(tls_set_ca(der, der_len, 7, &reject) == ESP_OK, "set_ca");
                break;
            case END_REOPEN:
                CHECK(tls_open(0, ++tag, &o, &reason) == ESP_OK, "open");
                CHECK(session_frees == 1, "not freed by the OPEN");
                tls_close(0, tag, out, &len);
                break;
            case END_PEER_CLOSE:
                server_close_notify(srv);
                to_client_len += server_get(srv, to_client + to_client_len, (int)sizeof(to_client) - to_client_len);
                for (int i = 0; i < 10 && last.state == TLS_STATE_ESTABLISHED; i++) {
                    step(0, tag, NULL, 0);
                }
                CHECK(last.state == TLS_STATE_CLOSED, "state %u", last.state);
                break;
            case END_BAD_RECORD:
                CHECK(server_write(srv, down, 3000) == 3000, "server write");
                to_client_len += server_get(srv, to_client + to_client_len, (int)sizeof(to_client) - to_client_len);
                to_client[to_client_len - 1] ^= 1;
                for (int i = 0; i < 10 && last.state == TLS_STATE_ESTABLISHED; i++) {
                    step(0, tag, NULL, 0);
                }
                CHECK(last.state == TLS_STATE_FAILED, "state %u", last.state);
                break;
            }
            CHECK(!tls_sessions_open(), "session still open");
            CHECK(frees > 10, "%ld blocks seen", frees);
            CHECK(!dirty_up, "%ld blocks given back with plaintext to the server", dirty_up);
            CHECK(!dirty_down, "%ld blocks given back with plaintext from the server", dirty_down);
            CHECK(session_frees == 1 && !session_dirty, "session block: freed %ld, not zero %ld", session_frees,
                  session_dirty);
            server_free(srv);
        }
    }
    tls_close_all();
    printf("engine_residue_test: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
