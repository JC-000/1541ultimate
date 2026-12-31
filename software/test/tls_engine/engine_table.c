/*
 * engine_table.c: the behaviour of the engine API (software/wifi/tls/tls_engine.h) as one table of rows, for every
 * implementation of it. It calls that API only; the build under test gives table_env.h, and the peer is the OpenSSL
 * server of table_server.c. Error codes of a library are never compared: a failure is its sign, fail reason, alerts and
 * the mbedTLS-style verify bits, which the Ultimate side decodes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_err.h"
#include "tls_engine.h"
#include "table_env.h"
#include "table_server.h"

#define VERIFY_EXPIRED     0x01u
#define VERIFY_NAME        0x04u
#define VERIFY_NOT_TRUSTED 0x08u
#define VERIFY_FUTURE      0x200u
#define VERIFY_OTHER       0x100u
#define VERIFY_BAD_MD      0x4000u
#define VERIFY_BAD_KEY       0x10000u
#define VERIFY_KEY_USAGE     0x0800u
#define VERIFY_EXT_KEY_USAGE 0x1000u

#define LIST_WORK_MAX_PARSES 40 // of six certificates
#define V12 0x0303
#define V13 0x0304

static int checks, failures;
static char row[200];

#define ROW(...) snprintf(row, sizeof(row), __VA_ARGS__)
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL [%s] %s:%d: ", row, __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

static cert_t *root256, *root384, *root_rsa, *root_rsa4096, *other_root, *inter256;
static cert_t *leaf256, *leaf384, *leaf384_512, *leaf_rsa, *leaf_rsa512, *leaf_rsa4096;
static cert_t *leaf_expired, *leaf_future, *leaf_wrong_name, *leaf_other;
static uint32_t now;

static void make_pki(void)
{
    root256 = cert_make("root256", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    root384 = cert_make("root384", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    root_rsa = cert_make("rootrsa", KEY_RSA2048, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    root_rsa4096 = cert_make("rootrsa4096", KEY_RSA4096, NULL, NULL, 1, -DAY, 2 * DAY, "SHA512");
    other_root = cert_make("other root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    inter256 = cert_make("inter256", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    leaf256 = cert_make("leaf256", KEY_P256, inter256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    leaf384 = cert_make("leaf384", KEY_P384, root384, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    leaf384_512 = cert_make("leaf384s512", KEY_P384, root384, "leaf.test", 0, -DAY, 2 * DAY, "SHA512");
    leaf_rsa = cert_make("leafrsa", KEY_RSA2048, root_rsa, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    leaf_rsa512 = cert_make("leafrsa512", KEY_RSA2048, root_rsa, "leaf.test", 0, -DAY, 2 * DAY, "SHA512");
    leaf_rsa4096 = cert_make("leafrsa4096", KEY_RSA4096, root_rsa4096, "leaf.test", 0, -DAY, 2 * DAY, "SHA512");
    leaf_expired = cert_make("expired", KEY_P256, root256, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    leaf_future = cert_make("future", KEY_P256, root256, "leaf.test", 0, 365 * DAY, 730 * DAY, "SHA256");
    leaf_wrong_name = cert_make("wrongname", KEY_P256, root256, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    leaf_other = cert_make("untrusted", KEY_P256, other_root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
}

// ---- one connection ----

enum { PEER_NORMAL, PEER_DOWNGRADE, PEER_VERSION_0302, PEER_VERSION_0304, PEER_CLOSE_NOTIFY, PEER_ALERT,
       PEER_EMPTY_CERT, PEER_NO_CERT,
       PEER_RESIGN }; // signs the key exchange (1.2) or CertificateVerify (1.3) again, with resign_hash

typedef struct {
    uint8_t slot;
    uint16_t tag;
    server_t *srv;
    int peer; // PEER_*
    uint8_t to_client[1 << 16];
    int to_client_len;
    uint8_t got[1 << 16]; // plaintext the engine gave
    int got_len;
    uint8_t srv_got[1 << 16]; // plaintext the server got
    int srv_got_len;
    uint8_t hello[2048]; // the first ciphertext the engine sent
    int hello_len;
    int hello_done;       // the first ClientHello record is whole
    uint8_t hello2[2048]; // a second ClientHello, the answer to a HelloRetryRequest
    int hello2_len;
    int hrr;              // the server's first message was a HelloRetryRequest
    const cert_t *resign_leaf;
    const char *resign_hash;
    int resigned;
    int key_exchange_out; // TLS 1.2: the engine sent its ClientKeyExchange, so it accepted the server's
    int alerts_out;       // alert records the engine sent in the clear (TLS 1.2 shows the type of an encrypted one)
    uint32_t ct_in, ct_out; // bytes the engine took and gave
    tls_step_result_t r;
    int ret;
    int server_bytes_seen;
} conn_t;

static conn_t conns[2];

// Renames the supported_versions extension of a ClientHello, so that the server takes it for a TLS 1.2 one
static void hide_supported_versions(uint8_t *h, int len)
{
    int p = 5 + 4 + 2 + 32;
    p += 1 + h[p];
    p += 2 + ((h[p] << 8) | h[p + 1]);
    p += 1 + h[p];
    p += 2;
    while (p + 4 <= len) {
        int type = (h[p] << 8) | h[p + 1], n = (h[p + 2] << 8) | h[p + 3];
        if (type == 43) {
            h[p] = 0x0a;
            h[p + 1] = 0x0a;
            return;
        }
        p += 4 + n;
    }
}

// Looks at the record headers of what the engine sent: a later ClientHello, and alert records
static void note_records(conn_t *c, const uint8_t *out, int len, int first)
{
    for (int p = 0; p + 5 <= len;) {
        int n = (out[p + 3] << 8) | out[p + 4];
        const uint8_t *b = out + p + 5;
        if (p + 5 + n > len) {
            break;
        }
        if (out[p] == 22 && n && b[0] == 16) {
            c->key_exchange_out = 1;
        }
        if (out[p] == 21) {
            c->alerts_out++;
        } else if (!first && out[p] == 22 && n > 40 && b[0] == 1 && ((b[1] << 16) | (b[2] << 8) | b[3]) == n - 4 &&
                   5 + n <= (int)sizeof(c->hello2)) {
            memcpy(c->hello2, out + p, (size_t)(5 + n));
            c->hello2_len = 5 + n;
        }
        p += 5 + n;
    }
}

// Rewrites the server's TLS 1.2 flight, which is in the clear, as one record with its Certificate message emptied
// (PEER_EMPTY_CERT) or left out (PEER_NO_CERT)
static int without_certificate(uint8_t *flight, int len, int leave_out)
{
    static uint8_t hs[1 << 16];
    int n = 0, out = 0, found = 0;
    for (int p = 0; p + 5 <= len; p += 5 + ((flight[p + 3] << 8) | flight[p + 4])) {
        CHECK(flight[p] == 22, "not a handshake record: %u", flight[p]);
        memcpy(hs + n, flight + p + 5, (size_t)((flight[p + 3] << 8) | flight[p + 4]));
        n += (flight[p + 3] << 8) | flight[p + 4];
    }
    uint8_t *body = flight + 5;
    for (int p = 0; p + 4 <= n;) {
        int m = 4 + ((hs[p + 1] << 16) | (hs[p + 2] << 8) | hs[p + 3]);
        if (hs[p] == 11) {
            found++;
            static const uint8_t empty[] = { 11, 0, 0, 3, 0, 0, 0 };
            if (!leave_out) {
                memcpy(body + out, empty, sizeof(empty));
                out += sizeof(empty);
            }
        } else {
            memcpy(body + out, hs + p, (size_t)m);
            out += m;
        }
        p += m;
    }
    CHECK(found == 1 && out < 16384, "%d Certificate messages, %d bytes", found, out);
    flight[3] = (uint8_t)(out >> 8);
    flight[4] = (uint8_t)out;
    return 5 + out;
}

static void from_server(conn_t *c)
{
    static const uint8_t close_notify[] = { 21, 3, 3, 0, 2, 1, 0 }, alert[] = { 21, 3, 3, 0, 2, 2, 40 };
    uint8_t *to = c->to_client + c->to_client_len;
    int room = (int)sizeof(c->to_client) - c->to_client_len;
    int n = server_get(c->srv, to, room);
    if (n && !c->server_bytes_seen) {
        c->server_bytes_seen = 1;
        static const uint8_t retry[32] = { // the random that makes a ServerHello a HelloRetryRequest (RFC 8446 4.1.3)
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
            0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
        c->hrr = (n >= 43) && (to[0] == 22) && (to[5] == 2) && !memcmp(to + 11, retry, 32);
        if ((c->peer == PEER_VERSION_0302) || (c->peer == PEER_VERSION_0304)) {
            to[10] = (c->peer == PEER_VERSION_0302) ? 2 : 4; // legacy_version of the ServerHello
        } else if ((c->peer == PEER_EMPTY_CERT) || (c->peer == PEER_NO_CERT)) {
            n = without_certificate(to, n, c->peer == PEER_NO_CERT);
        } else if ((c->peer == PEER_CLOSE_NOTIFY) || (c->peer == PEER_ALERT)) {
            n = sizeof(alert);
            memcpy(to, (c->peer == PEER_ALERT) ? alert : close_notify, n);
        }
    } else if ((c->peer == PEER_CLOSE_NOTIFY) || (c->peer == PEER_ALERT)) {
        n = 0;
    }
    if (n && c->peer == PEER_RESIGN && !c->resigned) { // the whole first flight is in this read
        int version = (to[0] == 22 && n > 11) ? 0x0303 : 0;
        for (int p = 0; version && p + 6 <= n; p += 5 + ((to[p + 3] << 8) | to[p + 4])) {
            if (to[p] == 23) {
                version = 0x0304;
            }
        }
        c->resigned = (version == 0x0304)
            ? server_resign_certificate_verify(c->srv, c->resign_leaf, c->resign_hash, c->hello, c->hello_len, to, &n, room)
            : server_resign_key_exchange(c->resign_leaf, c->resign_hash, c->hello, to, &n, room);
    }
    c->to_client_len += n;
}

// One tls_step(): as much of the server's bytes as fit beside pt, and what comes back goes to the server
static int step(conn_t *c, const uint8_t *pt, int pt_len, uint8_t flags)
{
    uint8_t out[TLS_STEP_OUT_MAX];
    uint16_t ct_len = 0, out_pt = 0;
    int n = (c->to_client_len < TLS_STEP_IN_MAX - pt_len) ? c->to_client_len : TLS_STEP_IN_MAX - pt_len;
    c->ret = tls_step(c->slot, c->tag, flags, c->to_client, n, pt, pt_len, out, &ct_len, &out_pt, &c->r);
    if (c->ret != ESP_ERR_NO_MEM) {
        memmove(c->to_client, c->to_client + n, c->to_client_len - n);
        c->to_client_len -= n;
        c->ct_in += n;
    }
    c->ct_out += ct_len;
    if (ct_len && !c->hello_done) {
        // The server gets the first ClientHello when it is whole, which may take more than one step
        int fits = c->hello_len + ct_len <= (int)sizeof(c->hello);
        CHECK(fits, "a first flight of more than %d bytes", c->hello_len + ct_len);
        if (fits) {
            memcpy(c->hello + c->hello_len, out, ct_len);
            c->hello_len += ct_len;
        }
        if (!fits || (c->hello_len >= 5 && c->hello_len >= 5 + ((c->hello[3] << 8) | c->hello[4]))) {
            c->hello_done = 1;
            note_records(c, c->hello, c->hello_len, 1);
            uint8_t first[sizeof(c->hello)];
            memcpy(first, c->hello, (size_t)c->hello_len);
            if (c->peer == PEER_DOWNGRADE) {
                hide_supported_versions(first, c->hello_len);
            }
            server_put(c->srv, first, c->hello_len);
        }
    } else if (ct_len) {
        note_records(c, out, ct_len, 0);
        server_put(c->srv, out, ct_len);
    }
    if (out_pt) {
        memcpy(c->got + c->got_len, out + ct_len, out_pt);
        c->got_len += out_pt;
    }
    int got = server_run(c->srv, c->srv_got + c->srv_got_len, (int)sizeof(c->srv_got) - c->srv_got_len);
    if (got > 0) {
        c->srv_got_len += got;
    }
    from_server(c);
    return ct_len + out_pt;
}

// Steps until the session is established, over, or nothing moves
static void pump(conn_t *c)
{
    for (int i = 0, idle = 0; i < 400; i++) {
        int before = c->to_client_len;
        int moved = step(c, NULL, 0, 0);
        if (c->r.state != TLS_STATE_HANDSHAKING) {
            return;
        }
        idle = (moved || before || c->to_client_len) ? 0 : idle + 1;
        if (idle > 3) {
            return;
        }
    }
}

typedef struct {
    int slot;
    uint8_t trust, opts, time_source;
    uint16_t ca_tag;
    uint32_t unix_time;
    const uint8_t *pin;
    const char *sni;
} open_t;

static int open_raw(int slot, uint16_t tag, const open_t *o, uint8_t *reason)
{
    static const uint8_t no_pin[TLS_PIN_LEN];
    tls_open_params_t p = { .trust = o->trust, .opts = o->opts, .time_source = o->time_source, .ca_tag = o->ca_tag,
                            .unix_time = o->unix_time, .pin = o->pin ? o->pin : no_pin,
                            .sni = o->sni ? o->sni : "", .sni_len = o->sni ? (int)strlen(o->sni) : 0 };
    return tls_open((uint8_t)slot, tag, &p, reason);
}

static uint16_t next_tag = 100;

static conn_t *start(const server_cfg_t *cfg, const open_t *o, int peer)
{
    conn_t *c = &conns[o->slot];
    server_free(c->srv);
    memset(c, 0, sizeof(*c));
    c->slot = (uint8_t)o->slot;
    c->tag = ++next_tag;
    c->peer = peer;
    c->srv = server_new(cfg);
    uint8_t reason = 0xAA;
    int ret = open_raw(c->slot, c->tag, o, &reason);
    CHECK(ret == ESP_OK, "open: %d, reason %u", ret, reason);
    return c;
}

static int set_ca(const cert_t *ca, uint16_t tag)
{
    uint8_t der[4096], reject = 0xAA;
    int n = cert_der(ca, der, sizeof(der));
    int ret = tls_set_ca(der, n, tag, &reject);
    CHECK((ret == ESP_OK) && (reject == TLS_CA_REJECT_NONE), "set_ca: %d reject %u (%d bytes)", ret, reject, n);
    return ret;
}

// A connection under CUSTOM with this root, pumped
static conn_t *custom(const server_cfg_t *cfg, const cert_t *ca, int peer, uint8_t opts)
{
    set_ca(ca, 7);
    open_t o = { .trust = TLS_TRUST_CUSTOM, .opts = opts, .ca_tag = 7, .sni = "leaf.test" };
    conn_t *c = start(cfg, &o, peer);
    pump(c);
    return c;
}

static server_cfg_t server_of(int version, const cert_t *leaf)
{
    server_cfg_t cfg = { .version_min = version, .version_max = version, .leaf = leaf };
    if (leaf == leaf256) {
        cfg.inter = inter256;
    }
    return cfg;
}

static void drop(conn_t *c)
{
    uint8_t out[TLS_STEP_OUT_MAX];
    uint16_t len = 0;
    tls_close(c->slot, c->tag, out, &len);
}

static tls_session_stats_t stats_of(conn_t *c, int *ret)
{
    tls_session_stats_t s;
    int r = tls_get_stats(c->slot, c->tag, &s);
    if (ret) {
        *ret = r;
    }
    return s;
}

static void expect_up(conn_t *c, int version, int suite, int group, int ems, const cert_t *leaf)
{
    int ret;
    tls_session_stats_t s = stats_of(c, &ret);
    CHECK(c->r.state == TLS_STATE_ESTABLISHED && c->ret == ESP_OK, "not established: state %u ret %d reason %u "
          "verify 0x%x alert in %u out %u", c->r.state, c->ret, c->r.fail_reason, c->r.verify_flags, c->r.alert_in,
          c->r.alert_out);
    if (c->r.state != TLS_STATE_ESTABLISHED) {
        return;
    }
    uint8_t spki[32];
    cert_spki_sha256(leaf, spki);
    CHECK(ret == ESP_OK && s.state == TLS_STATE_ESTABLISHED, "stats %d state %u", ret, s.state);
    CHECK(s.tls_version == version, "version 0x%04x", s.tls_version);
    CHECK(!suite || s.ciphersuite == suite, "suite 0x%04x, want 0x%04x", s.ciphersuite, suite);
    CHECK(!group || s.group == group, "group %u, want %d", s.group, group);
    CHECK(s.group != 0, "group 0");
    CHECK(s.ems == ems, "ems %u, want %d", s.ems, ems);
    CHECK(!memcmp(s.spki_sha256, spki, 32), "key hash");
    CHECK(s.handshake_us > 0, "handshake time 0");
    CHECK(s.ct_in_bytes == c->ct_in && s.ct_out_bytes == c->ct_out, "ciphertext counted %u/%u, moved %u/%u",
          s.ct_in_bytes, s.ct_out_bytes, c->ct_in, c->ct_out);
    CHECK(!strcmp(server_sni(c->srv), "leaf.test"), "SNI '%s'", server_sni(c->srv));
}

// Plaintext both ways, and both kinds of close
static void exchange(conn_t *c)
{
    static uint8_t data[6000];
    for (unsigned i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 7 + 3);
    }
    if (c->r.state != TLS_STATE_ESTABLISHED) {
        return;
    }
    step(c, data, 900, TLS_STEP_NO_READ);
    CHECK(c->ret == ESP_OK, "write step: %d", c->ret);
    for (int i = 0; i < 10 && c->srv_got_len < 900; i++) {
        step(c, NULL, 0, 0);
    }
    CHECK(c->srv_got_len == 900 && !memcmp(c->srv_got, data, 900), "server got %d bytes", c->srv_got_len);
    CHECK(server_write(c->srv, data, sizeof(data)) == (int)sizeof(data), "server write");
    for (int i = 0; i < 100 && c->got_len < (int)sizeof(data) && c->r.state == TLS_STATE_ESTABLISHED; i++) {
        step(c, NULL, 0, 0);
    }
    CHECK(c->got_len == (int)sizeof(data) && !memcmp(c->got, data, sizeof(data)), "client got %d bytes, ret %d",
          c->got_len, c->ret);
    tls_session_stats_t s = stats_of(c, NULL);
    CHECK(s.pt_in_bytes == 900 && s.pt_out_bytes == sizeof(data), "plaintext counted %u/%u", s.pt_in_bytes,
          s.pt_out_bytes);

    uint8_t out[TLS_STEP_OUT_MAX];
    uint16_t len = 0;
    int ret = tls_close(c->slot, c->tag, out, &len);
    CHECK(ret == ESP_OK && len > 0, "close: %d, %u bytes", ret, len);
    server_put(c->srv, out, len);
    server_run(c->srv, c->srv_got, sizeof(c->srv_got));
    CHECK(server_got_close_notify(c->srv), "no close_notify at the server");
    CHECK(tls_close(c->slot, c->tag, out, &len) == ESP_ERR_NOT_FOUND, "closed twice");
}

static void expect_failed(conn_t *c, int reason)
{
    CHECK(c->r.state == TLS_STATE_FAILED && c->ret < 0, "state %u ret %d, want a failure", c->r.state, c->ret);
    CHECK(c->r.fail_reason == reason, "reason %u, want %d (ret %d alert %u)", c->r.fail_reason, reason, c->ret,
          c->r.alert_in);
    CHECK(c->got_len == 0, "plaintext from a failed handshake");
    int ret;
    stats_of(c, &ret);
    CHECK(ret == ESP_ERR_NOT_FOUND && tls_sessions_open() == 0, "session still there");
    drop(c);
}

// ---- rows ----

static void rows_api(void)
{
    static char long_name[TLS_SNI_MAX_LEN + 2]; // one more than the longest
    memset(long_name, 'a', TLS_SNI_MAX_LEN + 1);
    const open_t good = { .trust = TLS_TRUST_PIN, .sni = "leaf.test" };
    struct { const char *name; int slot, tag; open_t o; } bad[] = {
        { "slot 2", 2, 1, good },
        { "tag 0", 0, 0, good },
        { "trust 3", 0, 1, { .trust = 3, .sni = "leaf.test" } },
        { "reserved option bit", 0, 1, { .trust = TLS_TRUST_PIN, .opts = 2, .sni = "leaf.test" } },
        { "time source 2", 0, 1, { .trust = TLS_TRUST_PIN, .time_source = 2, .sni = "leaf.test" } },
        { "name too long", 0, 1, { .trust = TLS_TRUST_PIN, .sni = long_name } },
        { "BUNDLE without a name", 0, 1, { .trust = TLS_TRUST_BUNDLE } },
        { "CUSTOM without a name", 0, 1, { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7 } },
    };
    set_ca(root256, 7);
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ROW("open refused: %s", bad[i].name);
        uint8_t reason = 0xAA;
        int ret = open_raw(bad[i].slot, (uint16_t)bad[i].tag, &bad[i].o, &reason);
        CHECK(ret == ESP_ERR_INVALID_ARG && reason == TLS_OPEN_REASON_NONE && !tls_sessions_open(),
              "ret %d reason %u", ret, reason);
    }

    ROW("no such session");
    uint8_t out[TLS_STEP_OUT_MAX];
    uint16_t a = 9, b = 9;
    tls_step_result_t r;
    tls_session_stats_t s;
    CHECK(tls_step(0, 5, 0, NULL, 0, NULL, 0, out, &a, &b, &r) == ESP_ERR_NOT_FOUND && r.state == TLS_STATE_CLOSED &&
          a == 0 && b == 0, "step");
    CHECK(tls_close(0, 5, out, &a) == ESP_ERR_NOT_FOUND, "close");
    CHECK(tls_get_stats(0, 5, &s) == ESP_ERR_NOT_FOUND && s.state == TLS_STATE_CLOSED, "stats");

    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
        ROW("dead entropy source at open, trust %d (status 87)", trust);
        open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
        uint8_t reason = 0;
        env_entropy(0);
        int ret = open_raw(0, 1, &o, &reason);
        env_entropy(1);
        CHECK(ret == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_ENTROPY, "ret %d reason %u", ret, reason);
    }

    // The clock: unset, and set to a time before this build, which cannot be right
    const uint32_t wrong[] = { 0, 1000000 };
    for (int w = 0; w < 2; w++) {
        for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
            ROW("clock %u, trust %d (status 92)", wrong[w], trust);
            env_set_clock(wrong[w]);
            // unix_time does not set a clock here: the one clock is the SNTP client's
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test", .time_source = TLS_TIME_NIOS,
                         .unix_time = now };
            uint8_t reason = 0;
            int ret = open_raw(0, 1, &o, &reason);
            CHECK(ret == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_TIME, "ret %d reason %u", ret, reason);
            CHECK(!tls_sessions_open(), "session made");
        }
        ROW("clock %u, global stats", wrong[w]);
        CHECK(tls_get_stats(TLS_SLOT_GLOBAL, 0, &s) == ESP_OK && s.time_source == TLS_TIME_NONE && s.esp_time == 0,
              "source %u time %u", s.time_source, s.esp_time);
    }
    ROW("clock unset, PIN connects to an expired certificate");
    env_set_clock(0);
    uint8_t pin[32];
    cert_spki_sha256(leaf_expired, pin);
    server_cfg_t cfg = server_of(V13, leaf_expired);
    open_t o = { .trust = TLS_TRUST_PIN, .pin = pin, .sni = "leaf.test" };
    conn_t *c = start(&cfg, &o, PEER_NORMAL);
    pump(c);
    expect_up(c, V13, 0, 0, 0, leaf_expired);
    CHECK(stats_of(c, NULL).time_source == TLS_TIME_NONE && stats_of(c, NULL).esp_time == 0, "a time from nowhere");
    drop(c);
    env_set_clock(now);

    ROW("clock set, global stats");
    CHECK(tls_get_stats(TLS_SLOT_GLOBAL, 0, &s) == ESP_OK && s.time_source == TLS_TIME_SNTP && s.esp_time == now,
          "source %u time %u", s.time_source, s.esp_time);

    ROW("CUSTOM with another tag, and with no CA");
    uint8_t reason = 0;
    open_t cu = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 8, .sni = "leaf.test" };
    int ret = open_raw(0, 1, &cu, &reason);
    CHECK(ret == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_CUSTOM_CA, "ret %d reason %u", ret, reason);
    tls_close_all();
    cu.ca_tag = 7;
    ret = open_raw(0, 1, &cu, &reason);
    CHECK(ret == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_CUSTOM_CA, "ret %d reason %u", ret, reason);

    ROW("BUNDLE with a clock");
    open_t bu = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
    ret = open_raw(0, 1, &bu, &reason);
    CHECK(env_has_bundle() ? ret == ESP_OK : ret == ESP_ERR_NOT_SUPPORTED, "ret %d", ret);
    tls_close_all();
}

static void rows_ca(void)
{
    uint8_t der[4096], reject;
    int n = cert_der(root256, der, sizeof(der));
    const open_t cu = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
    struct { const char *name; int len; uint16_t tag; } args[] = {
        { "no bytes", 0, 7 }, { "over the limit", TLS_CA_MAX_LEN + 1, 7 }, { "tag 0", n, 0 } };
    for (int i = 0; i < 3; i++) {
        ROW("SET_CA refused: %s", args[i].name);
        CHECK(tls_set_ca(der, args[i].len, args[i].tag, &reject) == ESP_ERR_INVALID_ARG &&
              reject == TLS_CA_REJECT_NONE, "reject %u", reject);
    }

    ROW("SET_CA refused: not a certificate, and the held one is dropped");
    set_ca(root256, 7);
    uint8_t junk[64];
    memset(junk, 0x5a, sizeof(junk));
    int ret = tls_set_ca(junk, sizeof(junk), 7, &reject);
    CHECK(ret < -1 && reject == TLS_CA_REJECT_NONE, "ret %d reject %u", ret, reject);
    uint8_t reason = 0;
    CHECK(open_raw(0, 1, &cu, &reason) == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_CUSTOM_CA, "held");

    cert_t *short_rsa = cert_make("short", KEY_RSA1024, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *p521 = cert_make("p521", KEY_P521, NULL, NULL, 1, -DAY, 2 * DAY, "SHA512");
    ROW("SET_CA refused: RSA 1024");
    n = cert_der(short_rsa, der, sizeof(der));
    CHECK(tls_set_ca(der, n, 7, &reject) == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_RSA_KEY_SHORT, "reject %u",
          reject);
    ROW("SET_CA refused: not a CA");
    n = cert_der(leaf_rsa, der, sizeof(der));
    CHECK(tls_set_ca(der, n, 7, &reject) == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_NOT_CA, "reject %u", reject);
    ROW("SET_CA refuses a secp521r1 CA");
    n = cert_der(p521, der, sizeof(der));
    ret = tls_set_ca(der, n, 7, &reject);
    CHECK(ret == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_CURVE, "ret %d reject %u", ret, reject);
    cert_t *bp = cert_make("brainpool", KEY_BP256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    ROW("SET_CA refused: a brainpoolP256r1 key");
    n = cert_der(bp, der, sizeof(der));
    ret = tls_set_ca(der, n, 7, &reject);
    CHECK(ret != ESP_OK, "accepted");
    CHECK(open_raw(0, 1, &cu, &reason) == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_CUSTOM_CA, "held");
    tls_close_all();

    ROW("a session keeps the CA it was opened with");
    set_ca(root256, 7);
    server_cfg_t cfg = server_of(V13, leaf256);
    conn_t *c = start(&cfg, &cu, PEER_NORMAL);
    set_ca(other_root, 8);
    pump(c);
    expect_up(c, V13, 0, 0, 0, leaf256);
    drop(c);
    tls_close_all();
}

static void rows_suites_groups(void)
{
    static const struct { int version, id; const char *name; int rsa; } suite[] = {
        { V13, 0x1303, "TLS_CHACHA20_POLY1305_SHA256", 0 }, { V13, 0x1302, "TLS_AES_256_GCM_SHA384", 0 },
        { V13, 0x1301, "TLS_AES_128_GCM_SHA256", 0 },
        { V12, 0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305", 1 }, { V12, 0xCCA9, "ECDHE-ECDSA-CHACHA20-POLY1305", 0 },
        { V12, 0xC02C, "ECDHE-ECDSA-AES256-GCM-SHA384", 0 }, { V12, 0xC030, "ECDHE-RSA-AES256-GCM-SHA384", 1 },
        { V12, 0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256", 0 }, { V12, 0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", 1 },
    };
    for (unsigned i = 0; i < sizeof(suite) / sizeof(suite[0]); i++) {
        ROW("suite %04X", suite[i].id);
        const cert_t *leaf = suite[i].rsa ? leaf_rsa : leaf256;
        server_cfg_t cfg = server_of(suite[i].version, leaf);
        if (suite[i].version == V13) {
            cfg.suites13 = suite[i].name;
        } else {
            cfg.ciphers12 = suite[i].name;
        }
        conn_t *c = custom(&cfg, suite[i].rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, suite[i].version, suite[i].id, env_group(suite[i].version), suite[i].version == V12, leaf);
        exchange(c);
    }
    static const struct { const char *name; int id; } group[] = { { "X25519", 29 }, { "P-256", 23 }, { "P-384", 24 } };
    for (int v = V12; v <= V13; v++) {
        for (int i = 0; i < 3; i++) {
            ROW("group %s, 0x%04x%s", group[i].name, v, (v == V13 && i) ? " after a HelloRetryRequest" : "");
            server_cfg_t cfg = server_of(v, leaf256);
            cfg.groups = group[i].name;
            // TLS 1.2 ties the certificate's curve to the offered groups, not to the server's list
            conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
            expect_up(c, v, 0, group[i].id, v == V12, leaf256);
            drop(c);
        }
    }
    ROW("a TLS 1.3 server with secp521r1 only");
    server_cfg_t cfg = server_of(V13, leaf256);
    cfg.groups = "P-521";
    conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
}

// A server may send records of 16 KiB whatever the client sends: they must arrive, in either version
static void rows_large_records(void)
{
    static uint8_t data[16384];
    for (unsigned i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 13 + 1);
    }
    for (int v = V12; v <= V13; v++) {
        ROW("a 16 KiB record from the server, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf256);
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        CHECK(server_write(c->srv, data, sizeof(data)) == (int)sizeof(data), "server write");
        from_server(c);
        for (int i = 0; i < 100 && c->got_len < (int)sizeof(data) && c->r.state == TLS_STATE_ESTABLISHED; i++) {
            step(c, NULL, 0, 0);
        }
        CHECK(c->got_len == (int)sizeof(data) && !memcmp(c->got, data, sizeof(data)), "got %d bytes, ret %d",
              c->got_len, c->ret);
        drop(c);
    }
}

static void rows_ems(void)
{
    for (int rsa = 0; rsa < 2; rsa++) {
        const cert_t *leaf = rsa ? leaf_rsa : leaf256;
        ROW("TLS 1.2 %s server with the extended master secret", rsa ? "RSA" : "ECDSA");
        server_cfg_t cfg = server_of(V12, leaf);
        conn_t *c = custom(&cfg, rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, V12, 0, env_group(V12), 1, leaf);
        drop(c);
        ROW("TLS 1.2 %s server without the extended master secret: accepted, ems 0", rsa ? "RSA" : "ECDSA");
        cfg.no_ems = 1;
        c = custom(&cfg, rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, V12, 0, env_group(V12), 0, leaf);
        exchange(c);
        drop(c);
    }
    ROW("without the extended master secret the certificate is still checked");
    server_cfg_t cfg = server_of(V12, leaf_other);
    cfg.no_ems = 1;
    conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_failed(c, TLS_FAIL_CERT_VERIFY);
}

static void rows_signatures(void)
{
    struct { int version; const cert_t *leaf, *ca; const char *sigalg; int sha512_ecdsa; } sig[] = {
        { V12, leaf384, root384, "ECDSA+SHA256", 0 }, { V12, leaf384, root384, "ECDSA+SHA384", 0 },
        { V12, leaf384, root384, "ECDSA+SHA512", 1 }, { V12, leaf256, root256, "ECDSA+SHA256", 0 },
        { V12, leaf_rsa, root_rsa, "RSA+SHA256", 0 }, { V12, leaf_rsa, root_rsa, "RSA+SHA384", 0 },
        { V12, leaf_rsa, root_rsa, "RSA+SHA512", 0 }, { V12, leaf_rsa, root_rsa, "rsa_pss_rsae_sha256", 0 },
        { V12, leaf_rsa, root_rsa, "rsa_pss_rsae_sha384", 0 }, { V12, leaf_rsa, root_rsa, "rsa_pss_rsae_sha512", 0 },
        { V13, leaf384, root384, "ECDSA+SHA384", 0 }, { V13, leaf_rsa, root_rsa, "rsa_pss_rsae_sha256", 0 },
        { V13, leaf_rsa, root_rsa, "rsa_pss_rsae_sha512", 0 },
        { V12, leaf_rsa4096, root_rsa4096, "RSA+SHA512", 0 }, { V13, leaf_rsa4096, root_rsa4096, NULL, 0 },
        // chain signatures
        { V13, leaf384_512, root384, NULL, 0 }, { V12, leaf384_512, root384, "ECDSA+SHA384", 0 },
        { V13, leaf_rsa512, root_rsa, NULL, 0 }, { V12, leaf_rsa512, root_rsa, "RSA+SHA512", 0 },
    };
    for (unsigned i = 0; i < sizeof(sig) / sizeof(sig[0]); i++) {
        ROW("row %u: 0x%04x, server signs with %s", i, sig[i].version, sig[i].sigalg ? sig[i].sigalg : "its default");
        server_cfg_t cfg = server_of(sig[i].version, sig[i].leaf);
        cfg.sigalgs = sig[i].sigalg;
        conn_t *c = custom(&cfg, sig[i].ca, PEER_NORMAL, 0);
        if (sig[i].sha512_ecdsa && !env_offers_ecdsa_sha512()) {
            // This build cannot offer it: the server finds nothing in common and says so
            expect_failed(c, TLS_FAIL_NONE);
            CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
        } else {
            expect_up(c, sig[i].version, 0, env_group(sig[i].version), sig[i].version == V12, sig[i].leaf);
            drop(c);
        }
    }
}

typedef struct {
    uint16_t suites[64], groups[16], shares[8], sigalgs[64];
    int n_suites, n_groups, n_shares, n_sigalgs;
    int share_len[8], n_key_share_ext;
    uint8_t random[32];
} hello_t;

static int u16(const uint8_t *p) { return (p[0] << 8) | p[1]; }

static void parse_hello(const uint8_t *h, int len, hello_t *o)
{
    memset(o, 0, sizeof(*o));
    CHECK(len > 50 && h[0] == 22 && h[5] == 1, "not a ClientHello");
    if (len <= 50) {
        return;
    }
    memcpy(o->random, h + 11, 32);
    CHECK(5 + u16(h + 3) == len, "more than the ClientHello in the first flight");
    int p = 5 + 4 + 2 + 32;
    p += 1 + h[p];
    for (int i = 0; i < u16(h + p) / 2 && i < 64; i++) {
        o->suites[o->n_suites++] = (uint16_t)u16(h + p + 2 + 2 * i);
    }
    p += 2 + u16(h + p);
    p += 1 + h[p];
    p += 2;
    while (p + 4 <= len) {
        int type = u16(h + p), n = u16(h + p + 2);
        const uint8_t *d = h + p + 4;
        if (type == 10) {
            for (int i = 0; i < u16(d) / 2 && i < 16; i++) {
                o->groups[o->n_groups++] = (uint16_t)u16(d + 2 + 2 * i);
            }
        } else if (type == 13) {
            for (int i = 0; i < u16(d) / 2 && i < 64; i++) {
                o->sigalgs[o->n_sigalgs++] = (uint16_t)u16(d + 2 + 2 * i);
            }
        } else if (type == 51) {
            o->n_key_share_ext++;
            CHECK(u16(d) == n - 2, "key_share list of %d bytes in an extension of %d", u16(d), n);
            for (int q = 2; q + 4 <= n && o->n_shares < 8; q += 4 + u16(d + q + 2)) {
                o->share_len[o->n_shares] = u16(d + q + 2);
                o->shares[o->n_shares++] = (uint16_t)u16(d + q);
            }
        }
        p += 4 + n;
    }
}

static int shares_are(const hello_t *h, const env_hello_t *want)
{
    if (h->n_shares != want->n_shares) {
        return 0;
    }
    for (int i = 0; i < want->n_shares; i++) {
        if (h->shares[i] != want->shares[i] || h->share_len[i] != want->share_len[i]) {
            return 0;
        }
    }
    return 1;
}

static void rows_client_hello(void)
{
    for (int only13 = 0; only13 < 2; only13++) {
        ROW("ClientHello%s", only13 ? " under REQUIRE_TLS13" : "");
        server_cfg_t cfg = server_of(V13, leaf256);
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, only13 ? TLS_OPT_REQUIRE_TLS13 : 0);
        hello_t h;
        parse_hello(c->hello, c->hello_len, &h);
        int n = h.n_suites;
        if (n && h.suites[n - 1] == 0x00FF) { // the renegotiation SCSV
            n--;
        }
        const env_hello_t *want = env_hello(only13);
        CHECK(n == want->n_suites && !memcmp(h.suites, want->suites, (size_t)want->n_suites * 2),
              "%d suites, first %04X %04X %04X", n, h.suites[0], h.suites[1], h.suites[2]);
        CHECK(h.n_groups == want->n_groups && !memcmp(h.groups, want->groups, (size_t)want->n_groups * 2),
              "%d groups, first %u", h.n_groups, h.groups[0]);
        CHECK(h.n_key_share_ext == 1 && shares_are(&h, want), "%d key_share extensions, %d shares, first %u of %d bytes",
              h.n_key_share_ext, h.n_shares, h.shares[0], h.share_len[0]);
        for (int i = 0; !env_has_hybrid() && i < h.n_groups; i++) {
            // SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 and the two Kyber drafts
            uint16_t g = h.groups[i];
            CHECK(g != 0x11EB && g != 0x11EC && g != 0x11ED && g != 0x6399 && g != 0x639A, "hybrid group %04X", g);
        }
        const uint16_t *want_sig;
        int n_sig = env_sigalgs(&want_sig);
        if (n_sig && !only13) {
            CHECK(h.n_sigalgs == n_sig && !memcmp(h.sigalgs, want_sig, (size_t)n_sig * 2), "%d signature algorithms",
                  h.n_sigalgs);
        }
        for (int i = 0; i < h.n_sigalgs; i++) {
            CHECK((h.sigalgs[i] >> 8) != 2 && (h.sigalgs[i] >> 8) != 1, "SHA-1 or MD5 offered: %04X", h.sigalgs[i]);
        }
        drop(c);
    }
}

static void rows_certificates(void)
{
    struct { const char *name; const cert_t *leaf; uint32_t bits, clock; int exact; } bad[] = {
        { "another root", leaf_other, VERIFY_NOT_TRUSTED, 0, 1 },
        { "another name", leaf_wrong_name, VERIFY_NAME, 0, 1 },
        { "expired", leaf_expired, VERIFY_EXPIRED, 0, 1 },
        { "not yet valid", leaf_future, VERIFY_FUTURE, 0, 1 },
        { "good, but the clock is two years on", leaf256, VERIFY_EXPIRED, 730, 0 },
    };
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ROW("certificate: %s, 0x%04x", bad[i].name, v);
            env_set_clock(now + bad[i].clock * DAY);
            server_cfg_t cfg = server_of(v, bad[i].leaf);
            conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(bad[i].exact ? c->r.verify_flags == bad[i].bits : (c->r.verify_flags & bad[i].bits) != 0,
                  "verify 0x%x, want 0x%x", c->r.verify_flags, bad[i].bits);
            CHECK(c->r.alert_in == TLS_ALERT_NONE, "alert in %u", c->r.alert_in);
            // TLS 1.2 refuses before there are keys, so the alert can be told. In 1.3 a library may encrypt it
            CHECK(v == V13 || c->r.alert_out != TLS_ALERT_NONE, "alert out %u", c->r.alert_out);
            env_set_clock(now);
        }
    }
}

// The uploaded CA's own dates, which SET_CA does not look at; and what is reported when two things are wrong
static void rows_ca_dates(void)
{
    cert_t *old = cert_make("expired ca", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *early = cert_make("future ca", KEY_P256, NULL, NULL, 1, 365 * DAY, 730 * DAY, "SHA256");
    cert_t *under_old = cert_make("under old ca", KEY_P256, old, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *under_early = cert_make("under early ca", KEY_P256, early, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    struct { const char *name; const cert_t *ca, *leaf; uint32_t bits; } t[] = {
        { "an expired CA", old, under_old, VERIFY_EXPIRED },
        { "a CA not yet valid", early, under_early, VERIFY_FUTURE },
        { "an expired CA that did not sign the leaf", old, leaf256, VERIFY_NOT_TRUSTED },
        { "a CA that did not sign the expired leaf", root384, leaf_expired, VERIFY_NOT_TRUSTED | VERIFY_EXPIRED },
        { "a CA that did not sign the leaf with the wrong name", root384, leaf_wrong_name,
          VERIFY_NOT_TRUSTED | VERIFY_NAME },
    };
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            ROW("CUSTOM with %s, 0x%04x", t[i].name, v);
            server_cfg_t cfg = server_of(v, t[i].leaf);
            conn_t *c = custom(&cfg, t[i].ca, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == t[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, t[i].bits);
        }
    }
}

// An intermediate with the root's own key, under its own name
static void rows_same_key_intermediate(void)
{
    cert_t *root = cert_make("shared key root", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *second = cert_make("shared key second", KEY_P384, root, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *leaf = cert_make("under shared key", KEY_P256, second, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("an intermediate with the key of the CA, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf);
        cfg.inter = second;
        conn_t *c = custom(&cfg, root, PEER_NORMAL, 0);
        if (env_takes_same_key_intermediate()) {
            expect_up(c, v, 0, env_group(v), v == V12, leaf);
            drop(c);
        } else {
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
        }
    }
}

// Name constraints (more of their forms: rows_name_constraint_forms)
static void rows_name_constraints(void)
{
    cert_next_name_constraints("permitted;DNS:example.org");
    cert_t *bound = cert_make("inter constrained", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *outside = cert_make("outside", KEY_P256, bound, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_name_constraints("critical,permitted;DNS:leaf.test");
    cert_t *strict = cert_make("inter constrained critical", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inside = cert_make("inside", KEY_P256, strict, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("a name outside the issuer's name constraints, 0x%04x", v);
        server_cfg_t cfg = server_of(v, outside);
        cfg.inter = bound;
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
        ROW("a name inside critical name constraints, 0x%04x", v);
        cfg = server_of(v, inside);
        cfg.inter = strict;
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, inside);
        drop(c);
    }
}

// What a certificate is good for and which names it covers. Each row says whether the engine of tls_engine.c takes it
static void rows_names_and_use(void)
{
    cert_t *wild = cert_make("wild", KEY_P256, root256, "*.sub.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *top = cert_make("top wild", KEY_P256, root256, "*.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *top_and = cert_make("top and", KEY_P256, root256, "DNS:*.test,DNS:leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *part = cert_make("part", KEY_P256, root256, "le*.sub.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *cn_only = cert_make("leaf.test", KEY_P256, root256, NULL, 0, -DAY, 2 * DAY, "SHA256");
    cert_next_eku("clientAuth");
    cert_t *client_only = cert_make("client only", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_eku("serverAuth");
    cert_t *server_use = cert_make("server use", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_key_usage("critical,cRLSign");
    cert_t *wrong_usage = cert_make("usage", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *not_ca = cert_make("inter not a ca", KEY_P256, root256, NULL, 0, -DAY, 2 * DAY, "SHA256");
    cert_t *under_not_ca = cert_make("under it", KEY_P256, not_ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    struct { const char *name; const cert_t *leaf, *inter; const char *sni; int up; uint32_t bits; } t[] = {
        { "a wildcard over the first label", wild, NULL, "leaf.sub.test", 1, 0 },
        { "a wildcard does not cover two labels", wild, NULL, "a.leaf.sub.test", 0, VERIFY_NAME },
        { "a wildcard inside a label", part, NULL, "leaf.sub.test", 0, VERIFY_NAME },
        { "a wildcard under a top level name", top, NULL, "leaf.test", 0, VERIFY_NAME },
        { "a wildcard under a top level name, the name itself beside it", top_and, NULL, "leaf.test", 1, 0 },
        { "the name in the common name only", cn_only, NULL, "leaf.test", 1, 0 },
        { "a certificate for client authentication only", client_only, NULL, "leaf.test", 0, VERIFY_EXT_KEY_USAGE },
        { "a certificate for server authentication", server_use, NULL, "leaf.test", 1, 0 },
        { "a key usage without signatures", wrong_usage, NULL, "leaf.test", 0, VERIFY_KEY_USAGE },
        { "an issuer that is not a CA", under_not_ca, not_ca, "leaf.test", 0, VERIFY_NOT_TRUSTED },
    };
    set_ca(root256, 7);
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            ROW("%s, 0x%04x", t[i].name, v);
            server_cfg_t cfg = server_of(v, t[i].leaf);
            cfg.inter = t[i].inter;
            open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = t[i].sni };
            conn_t *c = start(&cfg, &o, PEER_NORMAL);
            pump(c);
            if (t[i].up) {
                CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state,
                      c->ret, c->r.fail_reason, c->r.verify_flags);
                drop(c);
            } else if (v == V12 && t[i].bits == VERIFY_KEY_USAGE) {
                // In TLS 1.2 the OpenSSL server has no suite for such a key, and says so itself
                expect_failed(c, TLS_FAIL_NONE);
                CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
            } else {
                expect_failed(c, TLS_FAIL_CERT_VERIFY);
                CHECK(c->r.verify_flags == t[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, t[i].bits);
            }
        }
    }
}

static void rows_weak_and_forged(void)
{
    cert_t *namesake = cert_make("root256", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *forged = cert_make("forged", KEY_P256, namesake, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_t *weak = cert_make("weak", KEY_RSA1024, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *sha1 = cert_make("sha1 leaf", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA1");
    struct { const char *name; const cert_t *leaf; uint32_t bits; } t[] = {
        { "an expired leaf under a namesake of the CA", forged, VERIFY_NOT_TRUSTED | VERIFY_EXPIRED },
        { "a leaf with an RSA key of 1024 bits", weak, VERIFY_BAD_KEY },
        { "a leaf signed with SHA-1", sha1, VERIFY_BAD_MD },
    };
    // A server's own certificate uploaded as the CA
    cert_next_key_usage("critical,keyCertSign,digitalSignature");
    cert_t *own = cert_make("own", KEY_P256, NULL, "leaf.test", 1, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            ROW("%s, 0x%04x", t[i].name, v);
            server_cfg_t cfg = server_of(v, t[i].leaf);
            conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == t[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, t[i].bits);
        }
        ROW("the server's own certificate as the CA, 0x%04x", v);
        server_cfg_t cfg = server_of(v, own);
        conn_t *c = custom(&cfg, own, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, own);
        drop(c);
    }
}

// A server that asks for a client certificate gets an empty answer, never a certificate
static void rows_client_certificate(void)
{
    for (int v = V12; v <= V13; v++) {
        ROW("the server asks for a client certificate, optionally, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf256);
        cfg.client_cert = CLIENT_CERT_OPTIONAL;
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, leaf256);
        CHECK(!server_got_client_cert(c->srv), "a certificate was sent");
        exchange(c);

        ROW("the server demands a client certificate, 0x%04x", v);
        cfg.client_cert = CLIENT_CERT_MANDATORY;
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        // TLS 1.3 is established on the client's side before the server has seen the empty answer
        for (int i = 0; i < 10 && c->r.state == TLS_STATE_ESTABLISHED; i++) {
            step(c, NULL, 0, 0);
        }
        CHECK(c->r.state == TLS_STATE_FAILED && c->ret < 0 && c->r.fail_reason == TLS_FAIL_NONE &&
              c->r.alert_in == ((v == V12) ? 40 : 116), "state %u ret %d reason %u alert %u", c->r.state, c->ret,
              c->r.fail_reason, c->r.alert_in);
        CHECK(!server_established(c->srv) && !server_got_client_cert(c->srv), "the server went on");
        CHECK(tls_sessions_open() == 0, "session still there");
        drop(c);
    }
}

// ---- BUNDLE: the roots of a table, here one the test makes ----

static void roots(const cert_t *a, const cert_t *b, const cert_t *c)
{
    const cert_t *list[] = { a, b, c };
    static uint8_t der[3][4096];
    const uint8_t *p[3];
    int len[3], n = 0;
    for (int i = 0; i < 3; i++) {
        if (list[i]) {
            len[n] = cert_der(list[i], der[n], sizeof(der[n]));
            p[n] = der[n];
            n++;
        }
    }
    if (env_has_bundle()) {
        env_set_roots(p, len, n);
    }
}

// A BUNDLE connection that must come up (flags 0) or be refused with exactly these verify bits
static void bundle(const char *name, const server_cfg_t *cfg, uint32_t flags)
{
    for (int v = V12; v <= V13; v++) {
        ROW("BUNDLE: %s, 0x%04x", name, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        open_t o = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
        if (!env_has_bundle()) {
            uint8_t reason = 0xAA;
            int ret = open_raw(0, 1, &o, &reason);
            CHECK(ret == ESP_ERR_NOT_SUPPORTED && reason == TLS_OPEN_REASON_NONE && !tls_sessions_open(),
                  "ret %d reason %u", ret, reason);
            continue;
        }
        conn_t *c = start(&one, &o, PEER_NORMAL);
        pump(c);
        if (!flags) {
            expect_up(c, v, 0, env_group(v), v == V12, one.leaf);
            exchange(c);
        } else {
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == flags, "verify 0x%x, want 0x%x", c->r.verify_flags, flags);
        }
        drop(c);
    }
}

static void rows_bundle(void)
{
    server_cfg_t cfg = server_of(V13, leaf256);
    roots(other_root, root256, root_rsa);
    bundle("a P-256 chain to a root of the table", &cfg, 0);
    cfg = server_of(V13, leaf_rsa);
    bundle("an RSA chain to a root of the table", &cfg, 0);
    cfg = server_of(V13, leaf384);
    bundle("a P-384 chain, its root not in the table", &cfg, VERIFY_NOT_TRUSTED);
    roots(root384, NULL, NULL);
    bundle("a P-384 chain to a root of the table", &cfg, 0);
    cfg = server_of(V13, leaf256);
    bundle("a root that is not in the table", &cfg, VERIFY_NOT_TRUSTED);
    cfg.more[0] = root256;
    bundle("the server sends the root that is not in the table", &cfg, VERIFY_NOT_TRUSTED);
    cfg = server_of(V13, leaf_wrong_name);
    bundle("not in the table and the wrong name", &cfg, VERIFY_NOT_TRUSTED | VERIFY_NAME);
    roots(root256, NULL, NULL);
    bundle("in the table, the wrong name", &cfg, VERIFY_NAME);
    cfg = server_of(V13, leaf_expired);
    bundle("an expired leaf", &cfg, VERIFY_EXPIRED);
    roots(other_root, NULL, NULL);
    bundle("an expired leaf, its root not in the table", &cfg, VERIFY_NOT_TRUSTED | VERIFY_EXPIRED);
    roots(root256, NULL, NULL);
    cert_t *old_name = cert_make("expired name", KEY_P256, root256, "other.test", 0, -10 * DAY, -DAY, "SHA256");
    cfg = server_of(V13, old_name);
    bundle("an expired leaf with the wrong name", &cfg, VERIFY_EXPIRED | VERIFY_NAME);
    roots(NULL, NULL, NULL);
    cfg = server_of(V13, leaf256);
    bundle("an empty table", &cfg, VERIFY_NOT_TRUSTED);

    // Two roots of one name, told apart by the key identifiers that certificates of public CAs carry
    cert_next_key_ids(NULL);
    cert_t *named_a = cert_make("twins", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_key_ids(NULL);
    cert_t *named_b = cert_make("twins", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    for (int i = 0; i < 2; i++) {
        cert_next_key_ids(NULL);
        cfg = server_of(V13, cert_make("under twins", KEY_P256, i ? named_b : named_a, "leaf.test", 0, -DAY,
                                       2 * DAY, "SHA256"));
        roots(named_a, named_b, NULL);
        bundle(i ? "two roots with key identifiers, signed by the second" : "two roots with key identifiers, by the first",
               &cfg, 0);
    }

    // The way up ends at a root of the table: what the server sends beyond it, an expired cross certificate of that
    // root, says nothing about the dates of the chain
    cert_t *anchor = cert_make("anchor r", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *elder = cert_make("elder x", KEY_P384, NULL, NULL, 1, -10 * DAY, -DAY, "SHA384");
    cert_t *crossed = cert_make("anchor r", KEY_P256, elder, NULL, 1, -10 * DAY, -DAY, "SHA384");
    roots(anchor, NULL, NULL);
    cfg = server_of(V13, cert_make("wrong name under r", KEY_P256, anchor, "other.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.inter = crossed;
    cfg.more[0] = elder;
    bundle("an expired cross certificate beyond the root of the table, wrong name", &cfg, VERIFY_NAME);
    cert_t *stale_inter = cert_make("stale inter", KEY_P384, anchor, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cfg = server_of(V13, cert_make("wrong name under stale", KEY_P256, stale_inter, "other.test", 0, -DAY, 2 * DAY,
                                   "SHA384"));
    cfg.inter = stale_inter;
    cfg.more[0] = crossed;
    bundle("an expired intermediate below the root of the table, wrong name", &cfg, VERIFY_NAME | VERIFY_EXPIRED);

    // An expired root of the table is what is wrong only where it is the root of the chain's own path
    cert_t *gone = cert_make("gone root", KEY_P384, NULL, NULL, 1, -10 * DAY, -DAY, "SHA384");
    cert_t *nobodys = cert_make("nobody's ca", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    roots(gone, anchor, NULL);
    cfg = server_of(V13, cert_make("under nobody", KEY_P256, nobodys, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.inter = cert_make("beside the path", KEY_P256, gone, NULL, 1, -DAY, 2 * DAY, "SHA384");
    bundle("an expired root that signed a certificate beside the path", &cfg, VERIFY_NOT_TRUSTED);
    cert_t *mid = cert_make("mid inter", KEY_P256, gone, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_next_key_slot(11);
    cert_t *mid_other = cert_make("mid inter", KEY_P256, gone, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cfg = server_of(V13, cert_make("not mid's", KEY_P256, mid_other, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.inter = mid;
    bundle("a path to an expired root with a signature that does not hold below it", &cfg, VERIFY_NOT_TRUSTED);
    cfg = server_of(V13, cert_make("mid's", KEY_P256, mid, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.inter = mid;
    bundle("a path through an intermediate to an expired root", &cfg, VERIFY_EXPIRED);

    // CUSTOM's CA is nothing to BUNDLE
    roots(root256, NULL, NULL);
    set_ca(other_root, 7);
    cfg = server_of(V13, leaf_other);
    bundle("a chain to the uploaded CUSTOM CA only", &cfg, VERIFY_NOT_TRUSTED);
    tls_close_all();

    // Two roots that share a name: whichever comes first in the table, the one that signed is found
    cert_t *twin_a = cert_make("twin", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *twin_b = cert_make("twin", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *under_a = cert_make("under a", KEY_P256, twin_a, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *under_b = cert_make("under b", KEY_P256, twin_b, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    roots(twin_a, twin_b, NULL);
    cfg = server_of(V13, under_a);
    bundle("two roots of one name, signed by one", &cfg, 0);
    cfg = server_of(V13, under_b);
    bundle("two roots of one name, signed by the other", &cfg, 0);
    // Each of the two has signed a certificate of the server's list: the one on the way up from its certificate counts
    cert_t *beside_a = cert_make("beside a", KEY_P256, twin_a, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *beside_b = cert_make("beside b", KEY_P256, twin_b, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cfg = server_of(V13, under_a);
    cfg.inter = beside_b;
    bundle("two roots of one name, signed by one, the other beside the path", &cfg, 0);
    cfg = server_of(V13, under_b);
    cfg.inter = beside_a;
    bundle("two roots of one name, signed by the other, the one beside the path", &cfg, 0);
    roots(twin_a, NULL, NULL);
    cfg = server_of(V13, under_b);
    bundle("the name matches, the key does not", &cfg, VERIFY_NOT_TRUSTED);

    // A renewed root: the same name and key, one certificate of it over
    cert_t *renew_old = cert_make("renewed", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *renew_new = cert_make("renewed", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *under_renewed = cert_make("under renewed", KEY_P256, renew_new, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    roots(renew_old, renew_new, NULL);
    cfg = server_of(V13, under_renewed);
    bundle("an expired and a valid certificate of one root", &cfg, 0);

    // Dates of the root itself
    cert_t *old_root = cert_make("expired root", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *early_root = cert_make("future root", KEY_P256, NULL, NULL, 1, 365 * DAY, 730 * DAY, "SHA256");
    cert_t *under_old = cert_make("under old", KEY_P256, old_root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *under_early = cert_make("under early", KEY_P256, early_root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    roots(old_root, early_root, NULL);
    cfg = server_of(V13, under_old);
    bundle("an expired root of the table", &cfg, VERIFY_EXPIRED);
    cfg = server_of(V13, under_early);
    bundle("a root of the table that is not yet valid", &cfg, VERIFY_FUTURE);

    // An out-of-date root of the table does not stand in the way of another path, and is what is reported when there
    // is none. old_root and its cross certificate share name and key
    cert_t *by = cert_make("cross signer", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *old_cross = cert_make("expired root", KEY_P256, by, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *early_cross = cert_make("future root", KEY_P256, by, NULL, 1, -DAY, 2 * DAY, "SHA384");
    roots(old_root, by, NULL);
    cfg = server_of(V13, under_old);
    cfg.more[0] = old_cross;
    bundle("an expired root of the table, and a valid cross-signed path", &cfg, 0);
    cert_t *old_inter = cert_make("inter under expired", KEY_P256, old_root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("leaf two below", KEY_P256, old_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cfg.inter = old_inter;
    bundle("the same below an intermediate", &cfg, 0);
    cfg = server_of(V13, cert_make("wrongname, cross", KEY_P256, old_root, "other.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.more[0] = old_cross;
    bundle("an expired root of the table, a valid cross-signed path and the wrong name", &cfg, VERIFY_NAME);
    roots(early_root, by, NULL);
    cfg = server_of(V13, under_early);
    cfg.more[0] = early_cross;
    bundle("a not yet valid root of the table, and a valid cross-signed path", &cfg, 0);
    roots(old_root, NULL, NULL);
    cfg = server_of(V13, under_old);
    cfg.more[0] = old_cross;
    bundle("an expired root, a cross path whose signer is not in the table", &cfg, VERIFY_EXPIRED);
    cfg.more[0] = old_root;
    bundle("an expired root that the server sends too", &cfg, VERIFY_EXPIRED);
    cfg.more[0] = NULL;
    cfg.leaf = cert_make("wrongname under old", KEY_P256, old_root, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    bundle("an expired root and the wrong name", &cfg, VERIFY_EXPIRED | VERIFY_NAME);
    cert_t *old_other = cert_make("expired root", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cfg = server_of(V13, cert_make("another key", KEY_P384, old_other, "leaf.test", 0, -DAY, 2 * DAY, "SHA384"));
    bundle("an expired root of that name whose key did not sign", &cfg, VERIFY_NOT_TRUSTED);
    ROW("BUNDLE: clock unset is status 92, whatever the table holds");
    env_set_clock(0);
    open_t o = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
    uint8_t reason = 0;
    int ret = open_raw(0, 1, &o, &reason);
    CHECK(ret == ESP_ERR_INVALID_STATE && reason == TLS_OPEN_REASON_NO_TIME, "ret %d reason %u", ret, reason);
    env_set_clock(now);

    // Cross signing: the new root's key also certified by an old root, which signs itself with serial number 0 (as the
    // Go Daddy Class 2 root that archive.org sends does). The server sends intermediate, cross certificate, old root.
    cert_next_serial(0);
    cert_t *class2 = cert_make("serial zero", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *new_root = cert_make("new root", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *cross = cert_make("new root", KEY_P384, class2, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inter = cert_make("inter under new", KEY_P256, new_root, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *leaf = cert_make("leaf under new", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ .leaf = leaf, .inter = inter, .more = { cross, class2 } };
    roots(new_root, NULL, NULL);
    bundle("cross-signed, the table has the new root; the server also sends an old root with serial 0", &cfg, 0);
    roots(class2, NULL, NULL);
    bundle("cross-signed, the table has only the old root, serial 0", &cfg, 0);
    cert_t *cross_old = cert_make("new root", KEY_P384, class2, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cfg.more[0] = cross_old;
    roots(new_root, NULL, NULL);
    bundle("an expired cross certificate behind a root of the table", &cfg, 0);
    roots(class2, NULL, NULL);
    bundle("an expired cross certificate that the chain needs", &cfg, VERIFY_EXPIRED);
    roots(root256, NULL, NULL);
    cfg.more[0] = cross;
    bundle("cross-signed, neither root in the table", &cfg, VERIFY_NOT_TRUSTED);

    // What archive.org sends last is also signed with SHA-1. The library has SHA-1 only to read such a certificate:
    // without it, Mbed TLS 4.1.2 fails a TLS 1.3 handshake whose last certificate it cannot parse
    cert_next_serial(0);
    cert_t *class2_sha1 = cert_make("serial zero", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA1");
    cfg.more[1] = class2_sha1;
    roots(new_root, NULL, NULL);
    bundle("the server also sends an old root with serial 0, self-signed with SHA-1", &cfg, 0);
    roots(class2_sha1, NULL, NULL);
    cfg.more[0] = cert_make("new root", KEY_P384, class2_sha1, NULL, 1, -DAY, 2 * DAY, "SHA256");
    bundle("a root of the table that signed itself with SHA-1", &cfg, 0);

    // SHA-1 is there to read such a root, never to trust a signature made with it
    cert_t *leaf_sha1 = cert_make("leaf signed with sha1", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA1");
    cfg = server_of(V13, leaf_sha1);
    roots(root256, NULL, NULL);
    bundle("a leaf signed with SHA-1", &cfg, VERIFY_BAD_MD);
}

// ---- BUNDLE: what a server can send to get a chain accepted, or to lose one ----

// A certificate with the key slot and key identifiers of the caller's choice. skid: NULL for the hash of the key
static cert_t *keyed(const char *cn, key_type_t key, int slot, const char *skid, const cert_t *issuer, int is_ca,
                     const char *md)
{
    cert_next_key_slot(slot);
    cert_next_key_ids(skid);
    return cert_make(cn, key, issuer, is_ca ? NULL : "leaf.test", is_ca, -DAY, 2 * DAY, md);
}

static void rows_bundle_fake_root(void)
{
    static const char *skid = "00112233445566778899aabbccddeeff00112233";
    for (int ids = 0; ids < 2; ids++) {
        // The table's root, and one a server makes up under its name: of the same key type, and in the second round with
        // the same subject key identifier too
        cert_t *real, *fake;
        if (ids) {
            real = keyed("real root", KEY_P256, 3, skid, NULL, 1, "SHA256");
            fake = keyed("real root", KEY_P256, 4, skid, NULL, 1, "SHA256");
        } else {
            cert_next_key_slot(3);
            real = cert_make("real root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
            cert_next_key_slot(4);
            fake = cert_make("real root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        }
        const char *how = ids ? "with its key identifier" : "no key identifiers";
        cert_t *leaf = ids ? keyed("victim", KEY_P256, 5, NULL, fake, 0, "SHA256")
                           : cert_make("victim", KEY_P256, fake, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cert_t *inter = ids ? keyed("fake inter", KEY_P256, 6, NULL, fake, 1, "SHA256")
                            : cert_make("fake inter", KEY_P384, fake, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_t *under_inter = ids ? keyed("victim two", KEY_P256, 5, NULL, inter, 0, "SHA256")
                                  : cert_make("victim two", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
        cert_t *good = ids ? keyed("good", KEY_P256, 5, NULL, real, 0, "SHA256")
                           : cert_make("good", KEY_P256, real, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        // The made up name, certified by a root that nobody has
        cert_next_key_slot(7);
        cert_t *nobody = cert_make("nobody's root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_next_key_slot(4);
        cert_t *crossed = cert_make("real root", KEY_P256, nobody, NULL, 1, -DAY, 2 * DAY, "SHA256");
        roots(real, NULL, NULL);
        char name[120];
        server_cfg_t cfg = { .leaf = good, .more = { real } };
        snprintf(name, sizeof(name), "%s: the real chain, the server sends the root too", how);
        bundle(name, &cfg, 0);
        cfg = (server_cfg_t){ .leaf = leaf, .more = { fake } };
        snprintf(name, sizeof(name), "%s: a FAKE root of a table root's name, and a leaf it signed", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        cfg = (server_cfg_t){ .leaf = leaf };
        snprintf(name, sizeof(name), "%s: a leaf signed by the fake, the fake not sent", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        cfg = (server_cfg_t){ .leaf = under_inter, .inter = inter, .more = { fake } };
        snprintf(name, sizeof(name), "%s: fake root, intermediate and leaf", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        cfg = (server_cfg_t){ .leaf = leaf, .more = { fake, real } };
        snprintf(name, sizeof(name), "%s: the fake root and then the real one", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        cfg = (server_cfg_t){ .leaf = leaf, .more = { real, fake } };
        snprintf(name, sizeof(name), "%s: the real root and then the fake one", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        cfg = (server_cfg_t){ .leaf = leaf, .more = { crossed, nobody } };
        snprintf(name, sizeof(name), "%s: the fake name certified by an unknown root", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
        if (!ids) { // two certificates of the name, told apart by trying
            roots(real, nobody, NULL); // now the signer of that certificate is trusted: the path through it is good
            snprintf(name, sizeof(name), "%s: the same, that root in the table", how);
            bundle(name, &cfg, 0);
        }
        roots(NULL, NULL, NULL);
        cfg = (server_cfg_t){ .leaf = good, .more = { real } };
        snprintf(name, sizeof(name), "%s: an empty table, the server sends the root", how);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
    }
}

// A chain of n intermediates under root, each with a key of its own; the leaf comes back and cfg takes the rest
static void deep_chain(server_cfg_t *cfg, const cert_t *root, int n)
{
    static const char *names[] = { "level 1", "level 2", "level 3", "level 4", "level 5", "level 6", "level 7",
                                   "level 8", "level 9", "level 10" };
    const cert_t *chain[10], *top = root;
    for (int i = 0; i < n; i++) {
        cert_next_key_slot(5 + i);
        top = chain[i] = cert_make(names[i], KEY_P256, top, NULL, 1, -DAY, 2 * DAY, "SHA256");
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->leaf = cert_make("deep leaf", KEY_P256, top, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    for (int i = 0; i < n; i++) {
        cfg->more[i] = chain[n - 1 - i];
    }
}

// An untrusted server certificate message of any sort ends in no session
static void bundle_never_up(const char *name, const server_cfg_t *cfg)
{
    for (int v = V12; v <= V13 && env_has_bundle(); v++) {
        ROW("BUNDLE: %s, 0x%04x", name, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        open_t o = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
        conn_t *c = start(&one, &o, PEER_NORMAL);
        pump(c);
        CHECK(c->r.state == TLS_STATE_FAILED && c->ret < 0, "state %u ret %d", c->r.state, c->ret);
        drop(c);
    }
}

static void rows_bundle_chains(void)
{
    cert_next_key_slot(3);
    cert_t *root = cert_make("deep root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg;
    roots(root, NULL, NULL);
    deep_chain(&cfg, root, 5);
    bundle("five intermediates", &cfg, 0);
    deep_chain(&cfg, root, 6);
    bundle("six intermediates", &cfg, env_caps_chain() ? VERIFY_OTHER : 0);
    deep_chain(&cfg, root, 10);
    bundle_never_up("ten intermediates", &cfg);
    cfg.more[9] = NULL;
    cfg.more[8] = NULL;
    cfg.more[0] = NULL; // and the next one down: no path
    bundle_never_up("a chain with its top intermediate missing", &cfg);

    cfg = server_of(V13, leaf256);
    cfg.inter = NULL;
    roots(root256, NULL, NULL);
    bundle("a server that sends no intermediates", &cfg, VERIFY_NOT_TRUSTED);

    cfg = server_of(V13, leaf256);
    cfg.more[0] = cert_make("unrelated 521", KEY_P521, NULL, NULL, 1, -DAY, 2 * DAY, "SHA512");
    bundle("an unneeded secp521r1 certificate in the list", &cfg, 0);

    cert_t *sha1_inter = cert_make("inter signed with sha1", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA1");
    cfg = server_of(V13, cert_make("under sha1 inter", KEY_P256, sha1_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.inter = sha1_inter;
    bundle_never_up("an intermediate signed with SHA-1, under a table root", &cfg);

    // A root that signed itself with SHA-1, sent along by the server, is passed over; a certificate of its name with
    // another key is not trusted by that
    cert_next_key_slot(9);
    cert_t *old_sha1 = cert_make("sha1 root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA1");
    cert_next_key_slot(10);
    cert_t *fake_sha1 = cert_make("sha1 root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA1");
    cfg = server_of(V13, cert_make("under sha1 root", KEY_P256, old_sha1, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.more[0] = old_sha1;
    roots(old_sha1, NULL, NULL);
    bundle("a root that signed itself with SHA-1, sent by the server too", &cfg, 0);
    cfg = server_of(V13, cert_make("under fake sha1", KEY_P256, fake_sha1, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    cfg.more[0] = fake_sha1;
    bundle_never_up("a FAKE root signed with SHA-1, of a table root's name", &cfg);
    roots(root256, NULL, NULL);

    cert_next_serial(0);
    cfg = server_of(V13, cert_make("serial zero leaf", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    bundle("a leaf with serial number 0 under a table root", &cfg, 0);

    // The handshake messages in other records: the Certificate message in pieces, and all messages in one record
    cert_t *big_root = root_rsa4096;
    cert_next_key_slot(8);
    cert_t *big_inter = cert_make("big inter", KEY_RSA4096, big_root, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *big_leaf = cert_make("big leaf", KEY_RSA2048, big_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    static const int sizes[] = { 16384, 1500, 333, 61 };
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        char name[120];
        cfg = (server_cfg_t){ .leaf = big_leaf, .inter = big_inter, .more = { big_root, root256, root384 },
                              .repack = sizes[i] };
        roots(big_root, NULL, NULL);
        snprintf(name, sizeof(name), "handshake records of %d bytes", sizes[i]);
        bundle(name, &cfg, 0);
        roots(root256, NULL, NULL);
        snprintf(name, sizeof(name), "handshake records of %d bytes, root not in the table", sizes[i]);
        bundle(name, &cfg, VERIFY_NOT_TRUSTED);
    }
}

// One BUNDLE connection that ends the given way, with everything of it and of its server given back
static void bundle_and_end(const server_cfg_t *cfg, int steps, int all)
{
    open_t o = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
    conn_t *c = start(cfg, &o, PEER_NORMAL);
    if (steps < 0) {
        pump(c);
    }
    for (int i = 0; i < steps && c->r.state == TLS_STATE_HANDSHAKING; i++) {
        step(c, NULL, 0, 0);
    }
    if (all) {
        tls_close_all();
    } else {
        drop(c);
    }
    CHECK(tls_sessions_open() == 0, "sessions still open");
    server_free(c->srv);
    c->srv = NULL;
}

static void rows_bundle_memory(void)
{
    if (!env_has_bundle() || !server_heap_live()) {
        return;
    }
    roots(root256, root_rsa, NULL);
    server_cfg_t good = server_of(V13, leaf256), bad = server_of(V13, leaf384), pieces = server_of(V12, leaf_rsa);
    pieces.repack = 200;
    static const struct { const char *name; int which, steps, all; } way[] = {
        { "established then closed", 0, -1, 0 },  { "established then close_all", 0, -1, 1 },
        { "refused", 1, -1, 0 },                  { "closed after one step", 0, 1, 0 },
        { "closed after two steps", 0, 2, 0 },    { "close_all after two steps", 0, 2, 1 },
        { "closed after three steps", 0, 3, 0 },  { "records in pieces", 2, -1, 0 },
    };
    for (unsigned i = 0; i < sizeof(way) / sizeof(way[0]); i++) {
        const server_cfg_t *cfg = (way[i].which == 0) ? &good : (way[i].which == 1) ? &bad : &pieces;
        ROW("BUNDLE memory: %s", way[i].name);
        size_t base = 0;
        for (int n = 0; n < 12; n++) {
            if (n == 4) { // after what the libraries allocate once
                base = server_heap_live();
            }
            bundle_and_end(cfg, way[i].steps, way[i].all);
        }
        size_t live = server_heap_live();
        CHECK(live <= base, "%zu bytes more after eight connections", live - base);
    }
}

// PIN: the leaf's key is the identity. Chain, dates and name are not looked at; key usage and extended key usage are,
// and so is the handshake signature
static conn_t *pinned(const server_cfg_t *cfg, const cert_t *pin_of, int peer)
{
    static uint8_t pin[TLS_PIN_LEN];
    cert_spki_sha256(pin_of, pin);
    open_t o = { .trust = TLS_TRUST_PIN, .pin = pin, .sni = "leaf.test" };
    conn_t *c = start(cfg, &o, peer);
    pump(c);
    return c;
}

static void rows_pin(void)
{
    // The same key as leaf256 (P-256, the same slot of the key store) under other faults
    cert_t *self = cert_make("self signed", KEY_P256, NULL, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *old_inter = cert_make("inter expired", KEY_P256, root256, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *under_old = cert_make("under expired inter", KEY_P256, old_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *not_ca = cert_make("inter not a ca", KEY_P256, root256, NULL, 0, -DAY, 2 * DAY, "SHA256");
    cert_t *under_not_ca = cert_make("under it", KEY_P256, not_ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *namesake = cert_make("root256", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *forged = cert_make("forged", KEY_P256, namesake, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_next_constraints("critical,CA:TRUE,pathlen:0");
    cert_t *short_path = cert_make("inter pathlen", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inter_below = cert_make("inter below", KEY_P384, short_path, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *too_deep = cert_make("too deep", KEY_P256, inter_below, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    cert_next_name_constraints("permitted;DNS:example.org");
    cert_t *bound = cert_make("inter constrained", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *outside = cert_make("outside", KEY_P256, bound, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *sha1 = cert_make("sha1 leaf", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA1");
    // Under an intermediate that is sent, the library gets past "no signer" and reports what else it finds
    cert_t *old_leaf = cert_make("old under inter", KEY_P256, inter256, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_t *new_leaf = cert_make("new under inter", KEY_P256, inter256, "leaf.test", 0, 9 * DAY, 90 * DAY, "SHA256");
    cert_t *namesake_inter = cert_make("inter256", KEY_P384, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *bad_sig = cert_make("bad under inter", KEY_P256, namesake_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *sha1_under = cert_make("sha1 under inter", KEY_P256, inter256, "leaf.test", 0, -DAY, 2 * DAY, "SHA1");
    // Further odd things among the certificates sent along
    cert_t *old_not_ca = cert_make("inter old not a ca", KEY_P256, root256, NULL, 0, -10 * DAY, -DAY, "SHA256");
    cert_t *weak_inter = cert_make("inter weak", KEY_RSA1024, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *under_weak = cert_make("under weak inter", KEY_P256, weak_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *sha1_inter = cert_make("inter sha1", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA1");
    cert_t *under_sha1 = cert_make("under sha1 inter", KEY_P256, sha1_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *old_root = cert_make("old root sent", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_next_eku("clientAuth");
    cert_t *client_only = cert_make("client only", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_eku("serverAuth");
    cert_t *server_use = cert_make("server use", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_key_usage("critical,cRLSign");
    cert_t *wrong_usage = cert_make("usage", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *weak = cert_make("weak", KEY_RSA1024, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");

    struct { const char *name; const cert_t *leaf, *inter; long clock; const cert_t *inter2; } up[] = {
        { "wrong name, unknown root", leaf_wrong_name, NULL, 0, NULL },
        { "an expired certificate", leaf_expired, NULL, 0, NULL },
        { "a certificate not yet valid", leaf_future, NULL, 0, NULL },
        { "a good certificate, the clock two years on", leaf256, inter256, 730, NULL },
        { "a self-signed certificate", self, NULL, 0, NULL },
        { "no intermediate sent", leaf256, NULL, 0, NULL },
        { "an expired intermediate", under_old, old_inter, 0, NULL },
        { "an issuer that is not a CA", under_not_ca, not_ca, 0, NULL },
        { "a forged signature under a CA's name, expired", forged, NULL, 0, NULL },
        { "a certificate signed with SHA-1", sha1, NULL, 0, NULL },
        { "an expired leaf under its intermediate", old_leaf, inter256, 0, NULL },
        { "a leaf not yet valid under its intermediate", new_leaf, inter256, 0, NULL },
        { "a signature the intermediate sent does not verify", bad_sig, inter256, 0, NULL },
        { "a leaf signed with SHA-1 under its intermediate", sha1_under, inter256, 0, NULL },
        { "a chain longer than an issuer allows", too_deep, inter_below, 0, short_path },
        { "a name outside the issuer's name constraints", outside, bound, 0, NULL },
        { "a certificate for server authentication", server_use, NULL, 0, NULL },
        { "an RSA leaf", leaf_rsa, NULL, 0, NULL },
        { "an expired certificate that is no CA sent along", leaf256, old_not_ca, 0, NULL },
        { "an intermediate with an RSA key of 1024 bits", under_weak, weak_inter, 0, NULL },
        { "an intermediate signed with SHA-1", under_sha1, sha1_inter, 0, NULL },
        { "an unrelated expired root sent along", leaf256, inter256, 0, old_root },
        { "a P-384 leaf", leaf384, NULL, 0, NULL },
    };
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(up) / sizeof(up[0]); i++) {
            ROW("PIN: the right key, %s, 0x%04x", up[i].name, v);
            env_set_clock(now + (uint32_t)(up[i].clock * DAY));
            server_cfg_t cfg = server_of(v, up[i].leaf);
            cfg.inter = up[i].inter;
            cfg.more[0] = up[i].inter2;
            conn_t *c = pinned(&cfg, up[i].leaf, PEER_NORMAL);
            expect_up(c, v, 0, env_group(v), v == V12, up[i].leaf);
            CHECK(stats_of(c, NULL).time_source == TLS_TIME_SNTP, "time source %u", stats_of(c, NULL).time_source);
            exchange(c);
            env_set_clock(now);
        }

        // The pin is of another key than the leaf's
        cert_t *other = cert_make("other leaf", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        struct { const char *name; const cert_t *leaf, *inter, *pin_of; uint32_t bits; } no[] = {
            { "another key", leaf384, NULL, leaf_wrong_name, VERIFY_NOT_TRUSTED },
            { "another key, good chain and name", leaf256, inter256, other, VERIFY_NOT_TRUSTED },
            { "the key of the intermediate sent", leaf256, inter256, inter256, VERIFY_NOT_TRUSTED },
            { "another key and an expired certificate", leaf_expired, NULL, leaf_rsa, VERIFY_NOT_TRUSTED },
            { "another key and a certificate for client authentication", client_only, NULL, other,
              VERIFY_NOT_TRUSTED | VERIFY_EXT_KEY_USAGE },
        };
        for (unsigned i = 0; i < sizeof(no) / sizeof(no[0]); i++) {
            ROW("PIN: %s, 0x%04x", no[i].name, v);
            server_cfg_t cfg = server_of(v, no[i].leaf);
            cfg.inter = no[i].inter;
            conn_t *c = pinned(&cfg, no[i].pin_of, PEER_NORMAL);
            expect_failed(c, TLS_FAIL_PIN_MISMATCH);
            CHECK(c->r.verify_flags == no[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, no[i].bits);
        }

        ROW("PIN: the right key, a certificate for client authentication only, 0x%04x", v);
        server_cfg_t cfg = server_of(v, client_only);
        conn_t *c = pinned(&cfg, client_only, PEER_NORMAL);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_EXT_KEY_USAGE, "verify 0x%x", c->r.verify_flags);

        ROW("PIN: the right key, a key usage without signatures, 0x%04x", v);
        cfg = server_of(v, wrong_usage);
        c = pinned(&cfg, wrong_usage, PEER_NORMAL);
        if (v == V12) { // the OpenSSL server has no suite for such a key, and says so itself
            expect_failed(c, TLS_FAIL_NONE);
            CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
        } else {
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == VERIFY_KEY_USAGE, "verify 0x%x", c->r.verify_flags);
        }

        ROW("PIN: the right key, RSA of 1024 bits, 0x%04x", v);
        cfg = server_of(v, weak);
        c = pinned(&cfg, weak, PEER_NORMAL);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_BAD_KEY, "verify 0x%x", c->r.verify_flags);

        // A server that shows the pinned certificate and does not have its key
        for (int custom_too = 0; custom_too < 2; custom_too++) {
            ROW("%s: the certificate shown, the handshake signed with another key, 0x%04x",
                custom_too ? "CUSTOM" : "PIN", v);
            cert_t *victim = cert_make("other victim", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
            cert_t *impostor = cert_make("impostor", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
            cfg = server_of(v, impostor);
            cfg.shown_key = victim;
            // The rewritten certificate is signed with the leaf's own key, which is the root's (one key per type in
            // the key store): the chain is good, so only the handshake signature can refuse it
            c = custom_too ? custom(&cfg, root256, PEER_NORMAL, 0) : pinned(&cfg, victim, PEER_NORMAL);
            expect_failed(c, TLS_FAIL_NONE);
            CHECK(c->r.verify_flags == 0, "verify 0x%x", c->r.verify_flags);
        }
    }

    ROW("PIN: a server with an empty Certificate message");
    server_cfg_t cfg = server_of(V12, leaf256);
    conn_t *c = pinned(&cfg, leaf256, PEER_EMPTY_CERT);
    CHECK(c->r.state == TLS_STATE_FAILED && c->ret < 0 && c->r.fail_reason == TLS_FAIL_NONE &&
          c->r.verify_flags == 0, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret, c->r.fail_reason,
          c->r.verify_flags);
    CHECK(tls_sessions_open() == 0, "session still there");
    ROW("PIN: a server with no Certificate message");
    c = pinned(&cfg, leaf256, PEER_NO_CERT);
    CHECK(c->r.state == TLS_STATE_FAILED && c->ret < 0 && c->r.fail_reason == TLS_FAIL_NONE &&
          c->r.verify_flags == 0, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret, c->r.fail_reason,
          c->r.verify_flags);
    CHECK(tls_sessions_open() == 0, "session still there");

    ROW("PIN without a name");
    cfg = server_of(V13, leaf_wrong_name);
    static uint8_t pin[TLS_PIN_LEN];
    cert_spki_sha256(leaf_wrong_name, pin);
    open_t o = { .trust = TLS_TRUST_PIN, .pin = pin };
    c = start(&cfg, &o, PEER_NORMAL);
    pump(c);
    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d", c->r.state, c->ret);
    CHECK(!strcmp(server_sni(c->srv), ""), "SNI sent");
    drop(c);

    ROW("PIN leaves nothing behind for CUSTOM: the same server, another root");
    cfg = server_of(V13, leaf_other);
    c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_failed(c, TLS_FAIL_CERT_VERIFY);
}

// Two things wrong at once, or a fault that is not the leaf's: the bits decide the status the program sees
static void rows_multi_fault(void)
{
    cert_t *old_inter = cert_make("inter expired", KEY_P256, root256, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *early_inter = cert_make("inter future", KEY_P256, root256, NULL, 1, 365 * DAY, 730 * DAY, "SHA256");
    cert_t *good = cert_make("under old inter", KEY_P256, old_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *bad_name = cert_make("under old inter", KEY_P256, old_inter, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *early = cert_make("under early inter", KEY_P256, early_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *other_name = cert_make("untrusted", KEY_P256, other_root, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *other_old = cert_make("untrusted", KEY_P256, other_root, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_t *other_old_name = cert_make("untrusted", KEY_P256, other_root, "other.test", 0, -10 * DAY, -DAY,
                                       "SHA256");
    cert_t *old_name = cert_make("expired name", KEY_P256, root256, "other.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_t *old_ca = cert_make("old ca", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *twin_ca = cert_make("old ca", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cert_t *under_twin = cert_make("under twin", KEY_P256, twin_ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *old_ca_name = cert_make("old ca leaf", KEY_P256, old_ca, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *old_ca_old = cert_make("old ca leaf", KEY_P256, old_ca, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_next_eku("clientAuth");
    cert_t *client_other = cert_make("untrusted", KEY_P256, other_root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_eku("clientAuth");
    cert_t *client_old = cert_make("client old", KEY_P256, root256, "leaf.test", 0, -10 * DAY, -DAY, "SHA256");
    cert_next_eku("clientAuth");
    cert_t *client_name = cert_make("client name", KEY_P256, root256, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_constraints("critical,CA:TRUE,pathlen:0");
    cert_t *short_path = cert_make("inter pathlen", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inter_below = cert_make("inter below", KEY_P384, short_path, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *too_deep = cert_make("too deep", KEY_P256, inter_below, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    struct { const char *name; const cert_t *ca, *leaf, *inter; uint32_t bits; const cert_t *inter2; } t[] = {
        { "untrusted and for client authentication", root256, client_other, NULL,
          VERIFY_NOT_TRUSTED | VERIFY_EXT_KEY_USAGE, NULL },
        { "expired and for client authentication", root256, client_old, NULL,
          VERIFY_EXPIRED | VERIFY_EXT_KEY_USAGE, NULL },
        { "the wrong name and for client authentication", root256, client_name, NULL,
          VERIFY_NAME | VERIFY_EXT_KEY_USAGE, NULL },
        { "a chain longer than an issuer allows", root256, too_deep, inter_below, VERIFY_NOT_TRUSTED, short_path },
        { "untrusted and the wrong name", root256, other_name, NULL, VERIFY_NOT_TRUSTED | VERIFY_NAME, NULL },
        { "untrusted and expired", root256, other_old, NULL, VERIFY_NOT_TRUSTED | VERIFY_EXPIRED, NULL },
        { "expired and the wrong name", root256, old_name, NULL, VERIFY_EXPIRED | VERIFY_NAME, NULL },
        { "untrusted, expired and the wrong name", root256, other_old_name, NULL,
          VERIFY_NOT_TRUSTED | VERIFY_EXPIRED | VERIFY_NAME, NULL },
        { "an expired intermediate", root256, good, old_inter, VERIFY_EXPIRED, NULL },
        { "an intermediate not yet valid", root256, early, early_inter, VERIFY_FUTURE, NULL },
        { "an expired intermediate and the wrong name", root256, bad_name, old_inter, VERIFY_EXPIRED | VERIFY_NAME, NULL },
        { "an expired intermediate and untrusted", other_root, good, old_inter, VERIFY_NOT_TRUSTED | VERIFY_EXPIRED, NULL },
        { "an expired CA with a namesake that signed the leaf", old_ca, under_twin, NULL, VERIFY_NOT_TRUSTED, NULL },
        { "an expired CA and the wrong name", old_ca, old_ca_name, NULL, VERIFY_EXPIRED | VERIFY_NAME, NULL },
        { "an expired CA and an expired leaf", old_ca, old_ca_old, NULL, VERIFY_EXPIRED, NULL },
    };
    for (int v = V12; v <= V13; v++) {
        for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            ROW("CUSTOM: %s, 0x%04x", t[i].name, v);
            server_cfg_t cfg = server_of(v, t[i].leaf);
            cfg.inter = t[i].inter;
            cfg.more[0] = t[i].inter2;
            conn_t *c = custom(&cfg, t[i].ca, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == t[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, t[i].bits);
        }
    }
}

static void rows_versions_alerts(void)
{
    server_cfg_t cfg = server_of(V12, leaf256);
    conn_t *c;

    ROW("REQUIRE_TLS13 against a TLS 1.2 server: its protocol_version alert");
    c = custom(&cfg, root256, PEER_NORMAL, TLS_OPT_REQUIRE_TLS13);
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 70, "alert %u", c->r.alert_in);

    ROW("ServerHello version 1.1");
    c = custom(&cfg, root256, PEER_VERSION_0302, 0);
    expect_failed(c, TLS_FAIL_VERSION_REFUSED);
    CHECK((c->r.verify_flags & 0xFFFF) == 0x0302, "version 0x%x", c->r.verify_flags);

    ROW("TLS 1.2 ServerHello claiming 0x0304");
    c = custom(&cfg, root256, PEER_VERSION_0304, 0);
    expect_failed(c, TLS_FAIL_VERSION_REFUSED);
    CHECK((c->r.verify_flags & 0xFFFF) == 0x0304, "version 0x%x", c->r.verify_flags);

    ROW("a TLS 1.3 server answering 1.2: the downgrade sentinel");
    server_cfg_t both = server_of(V13, leaf256);
    both.version_min = V12;
    c = custom(&both, root256, PEER_DOWNGRADE, 0);
    expect_failed(c, TLS_FAIL_DOWNGRADE);

    ROW("close_notify during the handshake");
    cfg = server_of(V13, leaf256);
    c = custom(&cfg, root256, PEER_CLOSE_NOTIFY, 0);
    expect_failed(c, TLS_FAIL_PEER_CLOSED);

    ROW("a fatal alert during the handshake");
    c = custom(&cfg, root256, PEER_ALERT, 0);
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);

    for (int v = V12; v <= V13; v++) {
        ROW("the server's close_notify, 0x%04x", v);
        cfg = server_of(v, leaf256);
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        server_write(c->srv, (const uint8_t *)"last", 4);
        server_close_notify(c->srv);
        from_server(c);
        for (int i = 0; i < 10 && c->r.state == TLS_STATE_ESTABLISHED; i++) {
            step(c, NULL, 0, 0);
        }
        CHECK(c->r.state == TLS_STATE_CLOSED && c->ret == ESP_OK, "state %u ret %d", c->r.state, c->ret);
        CHECK(c->got_len == 4 && !memcmp(c->got, "last", 4), "got %d", c->got_len);
        CHECK(server_got_close_notify(c->srv), "close_notify not answered");
        CHECK(tls_sessions_open() == 0, "session still there");
    }
}

static void rows_entropy_mid_handshake(void)
{
    uint8_t pin[32];
    cert_spki_sha256(leaf256, pin);
    for (int pinned = 0; pinned < 2; pinned++) {
        for (int after = 0; after < 2; after++) {
            for (int v = V12; v <= V13; v++) {
                ROW("entropy source dies %s, 0x%04x%s", after ? "after the ClientHello" : "before the first step", v,
                    pinned ? ", PIN" : "");
                set_ca(root256, 7);
                open_t o = { .trust = pinned ? TLS_TRUST_PIN : TLS_TRUST_CUSTOM, .ca_tag = 7, .pin = pin,
                             .sni = "leaf.test" };
                server_cfg_t cfg = server_of(v, leaf256);
                conn_t *c = start(&cfg, &o, PEER_NORMAL);
                if (after) {
                    step(c, NULL, 0, 0);
                    CHECK(c->r.state == TLS_STATE_HANDSHAKING && c->hello_len, "no ClientHello");
                }
                env_entropy(0);
                pump(c);
                env_entropy(1);
                // TLS 1.3 may need nothing random after its ClientHello, and then finishes
                if (after && v == V13 && c->r.state == TLS_STATE_ESTABLISHED) {
                    drop(c);
                    continue;
                }
                expect_failed(c, TLS_FAIL_NO_ENTROPY);
            }
        }
    }
    // A handshake costs one seed after OPEN, however much it draws
    static const char *asked[] = { NULL, "P-256", "P-384" };
    for (int i = 0; i < 3; i++) {
        for (int v = V12; v <= V13; v++) {
            for (int pinned = 0; pinned < 2; pinned++) {
                ROW("seeds of a handshake, group %s, 0x%04x%s", asked[i] ? asked[i] : "default", v,
                    pinned ? ", PIN" : "");
                set_ca(root256, 7);
                open_t o = { .trust = pinned ? TLS_TRUST_PIN : TLS_TRUST_CUSTOM, .ca_tag = 7, .pin = pin,
                             .sni = "leaf.test" };
                server_cfg_t cfg = server_of(v, leaf256);
                cfg.groups = asked[i];
                conn_t *c = start(&cfg, &o, PEER_NORMAL);
                uint32_t before = env_seeds();
                pump(c);
                CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d", c->r.state, c->ret);
                exchange(c);
                uint32_t seeds = env_seeds() - before;
                // Where the key share offered at OPEN is the one taken, one draw follows OPEN; else there are more
                int more = (v == V12) || asked[i];
                CHECK(seeds == (uint32_t)env_seeds_after_open(), "%u seeds", (unsigned)seeds);
                if (env_seeds_after_open()) {
                    // The source dies as the handshake's seed has been given: what draws later must notice it
                    set_ca(root256, 7);
                    c = start(&cfg, &o, PEER_NORMAL);
                    env_entropy_dies_after_next_seed();
                    pump(c);
                    env_entropy(1);
                    // (a handshake with one draw only has nothing left to notice it with)
                    if (c->r.state == TLS_STATE_ESTABLISHED) {
                        CHECK(!more, "established");
                        drop(c);
                    } else {
                        expect_failed(c, TLS_FAIL_NO_ENTROPY);
                    }
                }
                tls_close_all();
            }
        }
    }

    // A server that asks for another group: the second key share is a draw after OPEN
    static const char *groups[] = { "P-256", "P-384" };
    for (int i = 0; i < 2; i++) {
        ROW("entropy source dies before the second key share, %s", groups[i]);
        set_ca(root256, 7);
        open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
        server_cfg_t cfg = server_of(V13, leaf256);
        cfg.groups = groups[i];
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        step(c, NULL, 0, 0);
        CHECK(c->r.state == TLS_STATE_HANDSHAKING && c->hello_len, "no ClientHello");
        env_entropy(0);
        pump(c);
        env_entropy(1);
        CHECK(c->hrr, "no HelloRetryRequest from the server");
        CHECK(c->hello2_len == 0, "a second ClientHello without a source");
        expect_failed(c, TLS_FAIL_NO_ENTROPY);
    }
    for (int v = V12; v <= V13; v++) {
        ROW("entropy source dies on an established session, which draws nothing, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf256);
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, leaf256);
        env_entropy(0);
        exchange(c);
        env_entropy(1);
    }
    ROW("and the next session works again");
    server_cfg_t cfg = server_of(V13, leaf256);
    conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_up(c, V13, 0, env_group(V13), 0, leaf256);
    drop(c);
}

static void rows_abort_slots_steps(void)
{
    set_ca(root256, 7);
    const open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
    uint8_t out[TLS_STEP_OUT_MAX], big[TLS_STEP_IN_MAX + 1] = { 0 };
    uint16_t a, b;
    tls_step_result_t r;

    for (int v = V12; v <= V13; v++) {
        // Abort: before anything, with the ClientHello out, and in the middle of the server's flight
        for (int steps = 0; steps < 4; steps++) {
            ROW("tls_close() after %d handshake steps, 0x%04x", steps, v);
            server_cfg_t cfg = server_of(v, leaf256);
            conn_t *c = start(&cfg, &o, PEER_NORMAL);
            for (int i = 0; i < steps && c->r.state == TLS_STATE_HANDSHAKING; i++) {
                if (i == 1 && c->to_client_len > 300) {
                    int hold = c->to_client_len - 300; // part of the flight only
                    c->to_client_len = 300;
                    step(c, NULL, 0, 0);
                    memmove(c->to_client + c->to_client_len, c->to_client + 300, (size_t)hold);
                    c->to_client_len += hold;
                } else {
                    step(c, NULL, 0, 0);
                }
            }
            if (steps && c->r.state != TLS_STATE_HANDSHAKING) {
                drop(c);
                continue;
            }
            a = 9;
            CHECK(tls_close(c->slot, c->tag, out, &a) == ESP_OK && a == 0, "%u bytes from a half handshake", a);
            CHECK(tls_sessions_open() == 0, "still there");
            CHECK(tls_step(c->slot, c->tag, 0, NULL, 0, NULL, 0, out, &a, &b, &r) == ESP_ERR_NOT_FOUND, "step after");
        }
    }
    ROW("tls_close_all() in the middle of two handshakes");
    server_cfg_t cfg = server_of(V13, leaf256);
    open_t o1 = o;
    o1.slot = 1;
    conn_t *c0 = start(&cfg, &o, PEER_NORMAL);
    conn_t *c1 = start(&cfg, &o1, PEER_NORMAL);
    step(c0, NULL, 0, 0);
    step(c1, NULL, 0, 0);
    CHECK(tls_sessions_open() == 2, "%d open", tls_sessions_open());
    tls_close_all();
    CHECK(tls_sessions_open() == 0, "%d open", tls_sessions_open());

    ROW("two sessions, step by step in turn");
    set_ca(root256, 7);
    c0 = start(&cfg, &o, PEER_NORMAL);
    c1 = start(&cfg, &o1, PEER_NORMAL);
    for (int i = 0; i < 40; i++) {
        step(c0, NULL, 0, 0);
        step(c1, NULL, 0, 0);
    }
    expect_up(c0, V13, 0, env_group(V13), 0, leaf256);
    expect_up(c1, V13, 0, env_group(V13), 0, leaf256);

    ROW("an OPEN into a used slot frees what it held");
    uint16_t old = c0->tag;
    c0 = start(&cfg, &o, PEER_NORMAL);
    CHECK(tls_sessions_open() == 2, "%d open", tls_sessions_open());
    CHECK(tls_step(0, old, 0, NULL, 0, NULL, 0, out, &a, &b, &r) == ESP_ERR_NOT_FOUND, "old tag");

    ROW("caller errors leave the session as it is");
    CHECK(tls_step(0, c0->tag, 0, NULL, 0, big, 4, out, &a, &b, &r) == ESP_ERR_INVALID_STATE, "plaintext early");
    CHECK(tls_step(0, c0->tag, 0, big, sizeof(big), NULL, 0, out, &a, &b, &r) == ESP_ERR_INVALID_ARG, "too much");
    CHECK(tls_step(0, c0->tag, 0x80, NULL, 0, NULL, 0, out, &a, &b, &r) == ESP_ERR_INVALID_ARG, "unknown flag");
    CHECK(tls_step(0, (uint16_t)(c0->tag + 50), 0, NULL, 0, NULL, 0, out, &a, &b, &r) == ESP_ERR_NOT_FOUND, "tag");
    pump(c0);
    expect_up(c0, V13, 0, env_group(V13), 0, leaf256);

    ROW("more plaintext than a step's output holds");
    CHECK(tls_step(0, c0->tag, 0, NULL, 0, big, 1536, out, &a, &b, &r) != ESP_ERR_NOT_FOUND, "step");
    exchange(c1);
    tls_close_all();
}

// ---- TLS 1.3: one X25519 share, and what a server that wants another group gets ----

static void rows_retry(void)
{
    static const struct { const char *name; int id, len; } group[] = { { "P-256", 23, 65 }, { "P-384", 24, 97 } };
    // AES-256-GCM-SHA384 changes the transcript hash that the retried handshake is bound to
    static const struct { const char *name; int id; } suite[] = {
        { NULL, 0x1303 }, { "TLS_AES_256_GCM_SHA384", 0x1302 } };
    for (int g = 0; g < 2; g++) {
        for (int s = 0; s < 2; s++) {
            for (int rsa = 0; rsa < 2; rsa++) {
                ROW("HelloRetryRequest to %s, %s leaf, suite %04X", group[g].name, rsa ? "RSA" : "ECDSA", suite[s].id);
                const cert_t *leaf = rsa ? leaf_rsa : leaf256;
                server_cfg_t cfg = server_of(V13, leaf);
                cfg.groups = group[g].name;
                cfg.suites13 = suite[s].name;
                conn_t *c = custom(&cfg, rsa ? root_rsa : root256, PEER_NORMAL, 0);
                expect_up(c, V13, suite[s].id, group[g].id, 0, leaf);
                CHECK(c->hrr, "no HelloRetryRequest from the server");
                CHECK(server_client_hellos(c->srv) == 2, "%d ClientHellos", server_client_hellos(c->srv));
                CHECK(c->hello2_len > 0, "no second ClientHello seen");
                if (c->hello2_len) {
                    hello_t a, b;
                    parse_hello(c->hello, c->hello_len, &a);
                    parse_hello(c->hello2, c->hello2_len, &b);
                    CHECK(shares_are(&a, env_hello(0)), "first shares: %d, %u", a.n_shares, a.shares[0]);
                    CHECK(b.n_key_share_ext == 1 && b.n_shares == 1 && b.shares[0] == group[g].id &&
                          b.share_len[0] == group[g].len, "second hello: %d shares, %u of %d bytes", b.n_shares,
                          b.shares[0], b.share_len[0]);
                    CHECK(!memcmp(a.random, b.random, 32), "another random in the second hello");
                    CHECK(a.n_suites == b.n_suites && !memcmp(a.suites, b.suites, (size_t)a.n_suites * 2), "suites");
                    CHECK(a.n_groups == b.n_groups && !memcmp(a.groups, b.groups, (size_t)a.n_groups * 2), "groups");
                }
                exchange(c);
            }
        }
    }
}

// A server none of whose groups the client has: its handshake_failure, which the Ultimate answers as
// "14,TLS ALERT RECEIVED: 40" (doc/uci_tls.md)
static void rows_no_common_group(void)
{
    static const char *group13[] = { "X25519MLKEM768", "SecP256r1MLKEM768", "x448", "ffdhe2048" };
    static const uint16_t id13[] = { 4588, 4587, 30, 256 };
    for (unsigned i = 0; i < sizeof(group13) / sizeof(group13[0]); i++) {
        ROW("a TLS 1.3 server with %s only", group13[i]);
        const env_hello_t *h = env_hello(0);
        int offered = 0;
        for (int j = 0; j < h->n_groups; j++) {
            offered |= (h->groups[j] == id13[i]);
        }
        server_cfg_t cfg = server_of(V13, leaf256);
        cfg.groups = group13[i];
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        if (offered) {
            expect_up(c, V13, 0, id13[i], 0, leaf256);
            exchange(c);
            continue;
        }
        expect_failed(c, TLS_FAIL_NONE);
        CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
    }
    ROW("a TLS 1.2 server with x448 only");
    server_cfg_t cfg = server_of(V12, leaf_rsa);
    cfg.groups = "x448";
    conn_t *c = custom(&cfg, root_rsa, PEER_NORMAL, 0);
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
}

// ---- TLS 1.2 ----

static void rows_tls12_policy(void)
{
    static const struct { int rsa, server_order, want; const char *name, *list; } pick[] = {
        { 0, 0, 0xCCA9, "ChaCha20 first for an ECDSA server that takes the client's order",
          "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305" },
        { 1, 0, 0xCCA8, "ChaCha20 first for an RSA server that takes the client's order",
          "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305" },
        { 1, 1, 0xC02F, "a server with its own order gets it",
          "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305" },
    };
    for (unsigned i = 0; i < sizeof(pick) / sizeof(pick[0]); i++) {
        ROW("%s", pick[i].name);
        const cert_t *leaf = pick[i].rsa ? leaf_rsa : leaf256;
        server_cfg_t cfg = server_of(V12, leaf);
        cfg.ciphers12 = pick[i].list;
        cfg.server_order = pick[i].server_order;
        conn_t *c = custom(&cfg, pick[i].rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, V12, pick[i].want, env_group(V12), 1, leaf);
        drop(c);
    }

    static const struct { int rsa; const char *name, *list; } refused[] = {
        { 1, "ECDHE-RSA with CBC only",
          "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384" },
        { 0, "ECDHE-ECDSA with CBC only",
          "ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384" },
        { 1, "static RSA with CBC (commodoreserver.com's other suite)", "AES128-SHA" },
        { 1, "static RSA with GCM", "AES128-GCM-SHA256:AES256-GCM-SHA384" },
        { 1, "finite-field DHE", "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-CHACHA20-POLY1305" },
    };
    for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        ROW("TLS 1.2 refused: %s", refused[i].name);
        server_cfg_t cfg = server_of(V12, refused[i].rsa ? leaf_rsa : leaf256);
        cfg.ciphers12 = refused[i].list;
        conn_t *c = custom(&cfg, refused[i].rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_NONE);
        CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
    }

    for (int rsa = 0; rsa < 2; rsa++) {
        ROW("renegotiation asked for by an %s server: refused", rsa ? "RSA" : "ECDSA");
        const cert_t *leaf = rsa ? leaf_rsa : leaf256;
        server_cfg_t cfg = server_of(V12, leaf);
        conn_t *c = custom(&cfg, rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, V12, 0, env_group(V12), 1, leaf);
        CHECK(server_client_hellos(c->srv) == 1 && c->alerts_out == 0, "before the request");
        CHECK(server_renegotiate(c->srv), "the server could not ask");
        from_server(c);
        for (int i = 0; i < 10 && c->r.state == TLS_STATE_ESTABLISHED; i++) {
            step(c, NULL, 0, 0);
        }
        CHECK(server_got_no_renegotiation(c->srv) == 1, "%d no_renegotiation alerts at the server",
              server_got_no_renegotiation(c->srv));
        CHECK(server_client_hellos(c->srv) == 1 && c->hello2_len == 0, "a second ClientHello");
        CHECK(c->alerts_out >= 1 && c->got_len == 0, "alerts %d, plaintext %d", c->alerts_out, c->got_len);
        drop(c);
    }
}

// ---- records above 4 KiB ----

static void rows_record_sizes(void)
{
    static uint8_t data[16384];
    for (unsigned i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 11 + 5);
    }
    static const struct { int version, id, overhead; const char *name; } suite[] = {
        { V12, 0xCCA9, 16, "ECDHE-ECDSA-CHACHA20-POLY1305" },
        { V12, 0xC02B, 24, "ECDHE-ECDSA-AES128-GCM-SHA256" }, // 8 bytes of explicit nonce, 16 of tag
        { V13, 0x1303, 17, "TLS_CHACHA20_POLY1305_SHA256" },  // 16 of tag, 1 of content type
    };
    static const int size[] = { 4096, 4097, 4113, 16384 }; // 4113: the first size a shrunk buffer cannot take
    for (unsigned s = 0; s < sizeof(suite) / sizeof(suite[0]); s++) {
        for (unsigned z = 0; z < sizeof(size) / sizeof(size[0]); z++) {
            int n = size[z];
            ROW("%d bytes each way, suite %04X", n, suite[s].id);
            server_cfg_t cfg = server_of(suite[s].version, leaf256);
            if (suite[s].version == V12) {
                cfg.ciphers12 = suite[s].name;
            } else {
                cfg.suites13 = suite[s].name;
            }
            conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
            expect_up(c, suite[s].version, suite[s].id, env_group(suite[s].version), suite[s].version == V12, leaf256);
            step(c, NULL, 0, 0); // takes what is left of the handshake (session tickets)
            CHECK(c->to_client_len == 0, "%d bytes waiting", c->to_client_len);

            // From the server: one record of n bytes
            CHECK(server_write(c->srv, data, n) == n, "server write");
            from_server(c);
            CHECK(c->to_client_len == 5 + n + suite[s].overhead &&
                  ((c->to_client[3] << 8) | c->to_client[4]) == n + suite[s].overhead,
                  "not one record: %d bytes", c->to_client_len);
            for (int i = 0; i < 100 && c->got_len < n && c->r.state == TLS_STATE_ESTABLISHED; i++) {
                step(c, NULL, 0, 0);
            }
            CHECK(c->got_len == n && !memcmp(c->got, data, (size_t)n), "client got %d bytes, ret %d", c->got_len,
                  c->ret);

            // To the server: n bytes, in steps of 1500
            for (int done = 0; done < n && c->r.state == TLS_STATE_ESTABLISHED;) {
                int part = (n - done < 1500) ? n - done : 1500;
                step(c, data + done, part, TLS_STEP_NO_READ);
                if (c->ret == ESP_OK) {
                    done += part;
                } else if (c->ret != ESP_ERR_NO_MEM) {
                    break;
                }
            }
            for (int i = 0; i < 40 && c->srv_got_len < n; i++) {
                step(c, NULL, 0, 0);
            }
            CHECK(c->srv_got_len == n && !memcmp(c->srv_got, data, (size_t)n), "server got %d bytes", c->srv_got_len);
            drop(c);
        }
    }
}

// ---- chains and signatures ----

typedef struct {
    const char *name;
    const cert_t *root, *inter, *leaf;
} chain_t;

static chain_t make_chain(const char *name, key_type_t root_key, key_type_t inter_key, key_type_t leaf_key,
                          const char *md)
{
    chain_t k = { .name = name };
    k.root = cert_make(name, root_key, NULL, NULL, 1, -DAY, 2 * DAY, md);
    k.inter = cert_make("intermediate", inter_key, k.root, NULL, 1, -DAY, 2 * DAY, md);
    k.leaf = cert_make("leaf", leaf_key, k.inter, "leaf.test", 0, -DAY, 2 * DAY, md);
    return k;
}

// One connection to a server with this chain that may sign with sigalg only. hash 0: what it signed with is not asked
static void chain_row(int version, const chain_t *k, const char *sigalg, int hash, int pss)
{
    ROW("chain %s, 0x%04x, server signs with %s", k->name, version, sigalg ? sigalg : "its default");
    server_cfg_t cfg = server_of(version, k->leaf);
    cfg.inter = k->inter;
    cfg.sigalgs = sigalg;
    conn_t *c = custom(&cfg, k->root, PEER_NORMAL, 0);
    expect_up(c, version, 0, env_group(version), version == V12, k->leaf);
    if (hash) {
        int got_hash = 0, got_pss = -1;
        CHECK(server_signature(c->srv, &got_hash, &got_pss) && got_hash == hash && got_pss == pss,
              "signed with SHA-%d, pss %d", got_hash, got_pss);
    }
    drop(c);
}

static void rows_chains(void)
{
    static const struct { const char *name, *pss_name; key_type_t key; } rsa[] = {
        { "RSA-2048", "RSA-2048, certificates signed with PSS", KEY_RSA2048 },
        { "RSA-3072", "RSA-3072, certificates signed with PSS", KEY_RSA3072 },
        { "RSA-4096", "RSA-4096, certificates signed with PSS", KEY_RSA4096 },
    };
    static const struct { const char *pkcs1, *pss; int hash; } h[] = {
        { "RSA+SHA256", "rsa_pss_rsae_sha256", 256 },
        { "RSA+SHA384", "rsa_pss_rsae_sha384", 384 },
        { "RSA+SHA512", "rsa_pss_rsae_sha512", 512 },
    };
    for (int i = 0; i < 3; i++) {
        chain_t k = make_chain(rsa[i].name, rsa[i].key, rsa[i].key, rsa[i].key, "SHA256");
        for (int j = 0; j < 3; j++) {
            chain_row(V12, &k, h[j].pkcs1, h[j].hash, 0);
            chain_row(V12, &k, h[j].pss, h[j].hash, 1);
            chain_row(V13, &k, h[j].pss, h[j].hash, 1); // TLS 1.3 has no PKCS#1 v1.5 handshake signature
        }
        chain_t p = make_chain(rsa[i].pss_name, rsa[i].key, rsa[i].key, rsa[i].key, "PSS-SHA256");
        chain_row(V12, &p, NULL, 0, 0);
        chain_row(V13, &p, NULL, 0, 0);

        chain_t other = make_chain("other root", rsa[i].key, rsa[i].key, rsa[i].key, "SHA256");
        for (int v = V12; v <= V13; v++) {
            ROW("chain %s under another root of its size, 0x%04x", rsa[i].name, v);
            server_cfg_t cfg = server_of(v, k.leaf);
            cfg.inter = k.inter;
            conn_t *c = custom(&cfg, other.root, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
            ROW("chain %s without its intermediate, 0x%04x", rsa[i].name, v);
            cfg.inter = NULL;
            c = custom(&cfg, k.root, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
        }
    }

    chain_t ec[] = {
        make_chain("P-256", KEY_P256, KEY_P256, KEY_P256, "SHA256"),
        make_chain("P-384", KEY_P384, KEY_P384, KEY_P384, "SHA384"),
        make_chain("P-256 leaf under P-384", KEY_P384, KEY_P384, KEY_P256, "SHA384"),
        make_chain("P-256 leaf under RSA-2048 under RSA-4096", KEY_RSA4096, KEY_RSA2048, KEY_P256, "SHA256"),
    };
    for (unsigned i = 0; i < sizeof(ec) / sizeof(ec[0]); i++) {
        chain_row(V12, &ec[i], NULL, 0, 0);
        chain_row(V13, &ec[i], NULL, 0, 0);
    }
    chain_row(V12, &ec[0], "ECDSA+SHA256", 256, 0);
    chain_row(V12, &ec[1], "ECDSA+SHA256", 256, 0);
    chain_row(V12, &ec[1], "ECDSA+SHA384", 384, 0);
    chain_row(V13, &ec[1], "ECDSA+SHA384", 384, 0);
}

// A server that would rather sign with SHA-512 (nginx.org and others do, with P-256 and P-384 keys) still connects:
// it takes another hash when the client does not list that one
static void rows_sha512_preferred(void)
{
    static const char *list = "ECDSA+SHA512:ECDSA+SHA384:ECDSA+SHA256";
    for (int p384 = 0; p384 < 2; p384++) {
        for (int order = 0; order < 2; order++) {
            ROW("a %s server that lists ECDSA with SHA-512 first, %s order", p384 ? "P-384" : "P-256",
                order ? "its own" : "the client's");
            const cert_t *leaf = p384 ? leaf384 : leaf256;
            server_cfg_t cfg = server_of(V12, leaf);
            cfg.sigalgs = list;
            cfg.server_order = order;
            conn_t *c = custom(&cfg, p384 ? root384 : root256, PEER_NORMAL, 0);
            expect_up(c, V12, 0, env_group(V12), 1, leaf);
            int hash = 0, pss = 0;
            CHECK(server_signature(c->srv, &hash, &pss), "no signature");
            if (env_offers_ecdsa_sha512() && order) {
                CHECK(hash == 512, "signed with SHA-%d", hash);
            } else if (!env_offers_ecdsa_sha512()) {
                CHECK(hash == 256 || hash == 384, "signed with SHA-%d", hash);
                CHECK(!order || hash == 384, "the server's second choice is SHA-384, signed with SHA-%d", hash);
            }
            drop(c);
        }
    }
}

// ---- secp521r1: such a certificate is read, no signature of it is computed (tls_verify_guard.h) ----

static void rows_p521(void)
{
    cert_t *root521 = cert_make("root521", KEY_P521, NULL, NULL, 1, -DAY, 2 * DAY, "SHA512");
    cert_t *inter521 = cert_make("inter521", KEY_P521, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *unneeded = cert_make("unneeded521", KEY_P521, root521, NULL, 1, -DAY, 2 * DAY, "SHA512");
    cert_t *under_root = cert_make("under 521 root", KEY_P256, root521, "leaf.test", 0, -DAY, 2 * DAY, "SHA512");
    cert_t *under_inter = cert_make("under 521", KEY_P256, inter521, "leaf.test", 0, -DAY, 2 * DAY, "SHA512");
    cert_t *leaf521 = cert_make("leaf521", KEY_P521, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("secp521r1: a certificate in the list that the chain does not need, last, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf256);
        cfg.more[0] = unneeded;
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, leaf256);
        drop(c);
        ROW("secp521r1: the same in the middle of the list, 0x%04x", v);
        cfg.more[1] = inter256;
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, env_group(v), v == V12, leaf256);
        drop(c);
        ROW("secp521r1: a CA's signature on the leaf, 0x%04x", v);
        {
            uint8_t der[4096], reject = 0xAA;
            int n = cert_der(root521, der, sizeof(der));
            CHECK(tls_set_ca(der, n, 7, &reject) == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_CURVE,
                  "reject %u", reject);
        }
        ROW("secp521r1: an intermediate's signature on the leaf, 0x%04x", v);
        server_cfg_t deeper = server_of(v, under_inter);
        cfg = deeper;
        cfg.inter = inter521;
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
        ROW("secp521r1: a leaf key under another root is still refused, 0x%04x", v);
        cfg = server_of(v, under_root);
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
    }
    if (env_has_bundle()) {
        server_cfg_t cfg = server_of(V13, under_root);
        roots(root521, NULL, NULL);
        bundle("a secp521r1 root of the table is not one", &cfg, VERIFY_NOT_TRUSTED);
    }
    // A secp521r1 key in the leaf: TLS 1.3 names the curve in the signature algorithm; TLS 1.2 ties it to the groups
    // offered, which do not have it
    ROW("secp521r1 leaf key, TLS 1.3: its signature algorithm is not offered");
    server_cfg_t cfg = server_of(V13, leaf521);
    conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
    if (env_alerts_p521_server()) {
        expect_failed(c, TLS_FAIL_NONE);
        CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
    } else {
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
    }
    ROW("secp521r1 leaf key, TLS 1.2: refused");
    cfg = server_of(V12, leaf521);
    c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
}

// ---- SHA-1 signatures are never part of a trust decision ----

static void rows_sha1(void)
{
    static const struct { key_type_t key; const char *name; } k[] = { { KEY_P256, "ECDSA" }, { KEY_RSA2048, "RSA" } };
    for (int i = 0; i < 2; i++) {
        cert_t *root = cert_make(k[i].name, k[i].key, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_t *inter = cert_make("intermediate signed with sha1", k[i].key, root, NULL, 1, -DAY, 2 * DAY, "SHA1");
        cert_t *leaf = cert_make("leaf", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        server_cfg_t cfg = { .leaf = leaf, .inter = inter };
        for (int v = V12; v <= V13; v++) {
            ROW("an %s intermediate signed with SHA-1, 0x%04x", k[i].name, v);
            cfg.version_min = cfg.version_max = v;
            conn_t *c = custom(&cfg, root, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags & VERIFY_BAD_MD, "verify 0x%x", c->r.verify_flags);
        }
        if (env_has_bundle()) {
            roots(root, NULL, NULL);
            bundle("an intermediate signed with SHA-1", &cfg, VERIFY_BAD_MD);
        }

        cert_t *end = cert_make("signer", k[i].key, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        for (int v = V12; v <= V13; v++) {
            for (int sha1 = 0; sha1 < 2; sha1++) {
                ROW("the server's %s handshake signature made again with %s, 0x%04x", k[i].name,
                    sha1 ? "SHA-1: refused" : "SHA-256 (control)", v);
                set_ca(root, 7);
                server_cfg_t one = server_of(v, end);
                if (v == V13) {
                    one.suites13 = "TLS_AES_128_GCM_SHA256";
                }
                open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
                conn_t *c = start(&one, &o, PEER_RESIGN);
                c->resign_leaf = end;
                c->resign_hash = sha1 ? "SHA1" : "SHA256";
                pump(c);
                CHECK(c->resigned, "nothing was signed again");
                if (v == V12) { // the server's Finished cannot match afterwards: what counts is the client's answer
                    CHECK(c->key_exchange_out == !sha1, "ClientKeyExchange %s", c->key_exchange_out ? "sent" : "not sent");
                } else if (sha1) {
                    CHECK(c->r.state == TLS_STATE_FAILED, "state %u", c->r.state);
                } else {
                    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d alert out %u", c->r.state, c->ret,
                          c->r.alert_out);
                }
                drop(c);
                tls_close_all();
            }
        }
    }
}

// ---- what a chain must not get away with ----

static void refused(const char *name, const server_cfg_t *cfg, const cert_t *ca, uint32_t bits)
{
    for (int v = V12; v <= V13; v++) {
        ROW("%s, 0x%04x", name, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        conn_t *c = custom(&one, ca, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(bits == 0xFFFFFFFFu ? c->r.verify_flags == bits : (c->r.verify_flags & bits) != 0, "verify 0x%x, want 0x%x",
              c->r.verify_flags, bits);
    }
}

#define SHAPE(...) cert_next_shape(&(cert_shape_t){ __VA_ARGS__ })

static void rows_trust(void)
{
    cert_t *root = cert_make("trust root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg = { 0 };

    cfg.leaf = cert_make("rsa1024", KEY_RSA1024, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    refused("an RSA-1024 leaf", &cfg, root, VERIFY_BAD_KEY);
    cfg.inter = cert_make("int1024", KEY_RSA1024, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("under 1024", KEY_P256, cfg.inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    refused("an RSA-1024 intermediate", &cfg, root, VERIFY_BAD_KEY);

    static const struct { const char *name; cert_shape_t shape; } ca[] = {
        { "an intermediate with CA:FALSE", { .constraints = "critical,CA:FALSE",
                                             .key_usage = "critical,digitalSignature,keyCertSign" } },
        { "an intermediate without basicConstraints", { .constraints = "" } },
        { "an intermediate without keyCertSign", { .key_usage = "critical,digitalSignature" } },
        { "an X.509 v1 intermediate", { .v1 = 1 } },
    };
    for (unsigned i = 0; i < sizeof(ca) / sizeof(ca[0]); i++) {
        cert_next_shape(&ca[i].shape);
        cfg.inter = cert_make("odd intermediate", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cfg.leaf = cert_make("under odd", KEY_P256, cfg.inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        refused(ca[i].name, &cfg, root, VERIFY_NOT_TRUSTED);
    }
    // The parser refuses an unknown critical extension, so this never reaches the verification: no verify bits
    SHAPE(.unknown_critical = 1);
    cfg.inter = cert_make("unknown critical", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("under unknown", KEY_P256, cfg.inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("an intermediate with an unknown critical extension, 0x%04x", v);
        cfg.version_min = cfg.version_max = v;
        conn_t *c = custom(&cfg, root, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
    }
    cfg.version_min = cfg.version_max = 0;
    SHAPE(.constraints = "critical,CA:TRUE,pathlen:0");
    cert_t *upper = cert_make("pathlen 0", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.inter = cert_make("below pathlen 0", KEY_P256, upper, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("under both", KEY_P256, cfg.inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cfg.more[0] = upper;
    refused("a CA below an intermediate with path length 0", &cfg, root, VERIFY_NOT_TRUSTED);

    cfg = (server_cfg_t){ 0 };
    SHAPE(.ext_key_usage = "clientAuth");
    cfg.leaf = cert_make("client only", KEY_P256, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    refused("a leaf for client authentication only", &cfg, root, 0x1000u);
    uint8_t pin[32];
    cert_spki_sha256(cfg.leaf, pin);
    for (int v = V12; v <= V13; v++) {
        ROW("PIN: a leaf for client authentication only, 0x%04x", v);
        cfg.version_min = cfg.version_max = v;
        open_t o = { .trust = TLS_TRUST_PIN, .pin = pin, .sni = "leaf.test" };
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == VERIFY_EXT_KEY_USAGE, "verify 0x%x", c->r.verify_flags);
    }
    SHAPE(.key_usage = "critical,keyAgreement");
    cfg.leaf = cert_make("key agreement", KEY_P256, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    ROW("a leaf whose key may only agree on keys, 0x0304"); // in TLS 1.2 the server would not use such a key
    cfg.version_min = cfg.version_max = V13;
    conn_t *ka = custom(&cfg, root, PEER_NORMAL, 0);
    expect_failed(ka, TLS_FAIL_CERT_VERIFY);
    CHECK(ka->r.verify_flags & VERIFY_KEY_USAGE, "verify 0x%x", ka->r.verify_flags);

    // Nine intermediates are one more than the library follows
    const cert_t *chain = root;
    static cert_t *deep[9];
    for (int i = 0; i < 9; i++) {
        char name[32];
        snprintf(name, sizeof(name), "deep %d", i);
        deep[i] = cert_make(name, KEY_P256, chain, NULL, 1, -DAY, 2 * DAY, "SHA256");
        chain = deep[i];
    }
    cfg = (server_cfg_t){ 0 };
    cfg.leaf = cert_make("deep leaf", KEY_P256, chain, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cfg.inter = deep[8];
    for (int i = 0; i < 8; i++) {
        cfg.more[i] = deep[7 - i];
    }
    refused("nine intermediates", &cfg, root, env_caps_chain() ? VERIFY_OTHER : 0xFFFFFFFFu);

    static const struct { const char *name; cert_shape_t shape; } upload[] = {
        { "keyUsage without keyCertSign", { .key_usage = "critical,digitalSignature" } },
        { "CA:FALSE with keyCertSign", { .constraints = "critical,CA:FALSE" } },
        { "no basicConstraints", { .constraints = "" } },
        { "CA:FALSE without keyUsage", { .constraints = "critical,CA:FALSE", .key_usage = "" } },
    };
    for (unsigned i = 0; i < sizeof(upload) / sizeof(upload[0]); i++) {
        ROW("SET_CA refused: %s", upload[i].name);
        cert_next_shape(&upload[i].shape);
        cert_t *odd = cert_make("odd ca", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        uint8_t der[4096], reject = 0xAA;
        int n = cert_der(odd, der, sizeof(der));
        int ret = tls_set_ca(der, n, 7, &reject);
        CHECK(ret == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_NOT_CA, "ret %d reject %u", ret, reject);
    }

    // PIN: the whole key hash, of the leaf, whatever else is sent
    cfg = server_of(V13, leaf256);
    static const struct { const char *name; int from, to; } wrong[] = {
        { "the last bit wrong", 31, 32 }, { "only the first 16 bytes right", 16, 32 },
        { "only the first byte right", 1, 32 } };
    for (int v = V12; v <= V13; v++) {
        cfg.version_min = cfg.version_max = v;
        ROW("PIN: a chain with an intermediate, 0x%04x", v);
        cert_spki_sha256(leaf256, pin);
        open_t o = { .trust = TLS_TRUST_PIN, .pin = pin, .sni = "leaf.test" };
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        expect_up(c, v, 0, env_group(v), v == V12, leaf256);
        drop(c);
        for (unsigned i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
            ROW("PIN: %s, 0x%04x", wrong[i].name, v);
            cert_spki_sha256(leaf256, pin);
            for (int b = wrong[i].from; b < wrong[i].to; b++) {
                pin[b] ^= 1;
            }
            c = start(&cfg, &o, PEER_NORMAL);
            pump(c);
            expect_failed(c, TLS_FAIL_PIN_MISMATCH);
        }
        ROW("PIN: the intermediate's key, 0x%04x", v);
        cert_spki_sha256(other_root, pin); // shares no key with leaf256
        c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        expect_failed(c, TLS_FAIL_PIN_MISMATCH);
    }
}

// A server name as a C64 may ask it, against a certificate that carries exactly that name. want 0: comes up; else the
// verify bits of the refusal
static void named(const char *asked, const char *san, uint32_t want)
{
    cert_t *leaf = cert_make("server names leaf", KEY_P256, root256, san, 0, -DAY, 2 * DAY, "SHA256");
    set_ca(root256, 7);
    for (int v = V12; v <= V13; v++) {
        ROW("server name '%s' against %s, 0x%04x", asked, san, v);
        server_cfg_t cfg = server_of(v, leaf);
        open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = asked };
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        if (!want) {
            CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u reason %u verify 0x%x", c->r.state, c->r.fail_reason,
                  c->r.verify_flags);
        } else {
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == want, "verify 0x%x, want 0x%x", c->r.verify_flags, want);
        }
        drop(c);
    }
}

static void rows_server_names(void)
{
    named("nas", "DNS:nas", 0); // one label: a server in the home network
    named("c64server", "DNS:c64server", 0);
    named("LOCALHOST", "DNS:localhost", 0);
    named("leaf.test.", "DNS:leaf.test", env_takes_trailing_dot() ? 0 : VERIFY_NAME);
    named("leaf.test", "DNS:leaf.test.", env_takes_trailing_dot() ? 0 : VERIFY_NAME);
    named("other", "DNS:nas", VERIFY_NAME);
    // Names a strict library does not take at all: a mismatch, not a fault of the module
    named("a-.lan", "DNS:a-.lan", env_takes_odd_names() ? 0 : VERIFY_NAME);
    named("host.123", "DNS:host.123", env_takes_odd_names() ? 0 : VERIFY_NAME);
    named("2001:db8::1", "IP:2001:db8::1", env_takes_odd_names() ? 0 : VERIFY_NAME);
    named("192.168.1.2", "IP:192.168.1.2", env_takes_odd_names() ? 0 : VERIFY_NAME);
    named("192.168.1.3", "IP:192.168.1.2", VERIFY_NAME);
    named("with space.test", "DNS:x.test", VERIFY_NAME);
    // An underscore is no letter of a host name; names in home networks have one all the same
    named("my_host.lan", "DNS:my_host.lan", env_takes_underscore() ? 0 : VERIFY_NAME);
    // wolfSSL matches no wildcard for a name with an internationalised label anywhere in it (review A-2, M3)
    named("www.xn--bcher-kva.leaf.test", "DNS:www.xn--bcher-kva.leaf.test", 0);
    named("xn--bcher-kva.leaf.test", "DNS:*.leaf.test", env_takes_idn_wildcard() ? 0 : VERIFY_NAME);
    named("www.xn--bcher-kva.leaf.test", "DNS:*.xn--bcher-kva.leaf.test", env_takes_idn_wildcard() ? 0 : VERIFY_NAME);
}

// A good chain (leaf, inter, root) with one more certificate that the way from the leaf to the root does not need.
// It comes up under CUSTOM, BUNDLE and PIN, whatever is wrong with that certificate. after 0: it is sent before the
// intermediate, else after it
static void unneeded(const char *what, const cert_t *root, const cert_t *inter, const cert_t *leaf, const cert_t *extra,
                     int after)
{
    uint8_t pin[32];
    cert_spki_sha256(leaf, pin);
    set_ca(root, 7);
    roots(root, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
        static const char *const mode[] = { "BUNDLE", "CUSTOM", "PIN" };
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("unneeded: %s, %s, 0x%04x", what, mode[trust], v);
            server_cfg_t cfg = { .version_min = v, .version_max = v, .leaf = leaf };
            cfg.inter = after ? inter : extra;
            cfg.more[0] = after ? extra : inter;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .pin = pin, .sni = "leaf.test" };
            conn_t *c = start(&cfg, &o, PEER_NORMAL);
            pump(c);
            CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret,
                  c->r.fail_reason, c->r.verify_flags);
            drop(c);
        }
    }
}

static void refused(const char *name, const server_cfg_t *cfg, const cert_t *ca, uint32_t bits);

static void rows_unneeded(void)
{
    cert_t *root = cert_make("unneeded root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inter = cert_make("needed inter", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *leaf = cert_make("needed leaf", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *x;
#define EXTRA(what, ...) do { x = __VA_ARGS__; unneeded(what, root, inter, leaf, x, 1); \
                              unneeded(what " (first)", root, inter, leaf, x, 0); } while (0)
    EXTRA("an expired intermediate", cert_make("x expired", KEY_P256, root, NULL, 1, -10 * DAY, -DAY, "SHA256"));
    EXTRA("an intermediate not yet valid",
          cert_make("x future", KEY_P256, root, NULL, 1, 10 * DAY, 20 * DAY, "SHA256"));
    EXTRA("an expired issue of the needed intermediate",
          cert_make("needed inter", KEY_P256, root, NULL, 1, -10 * DAY, -DAY, "SHA256"));
    EXTRA("an RSA-1024 intermediate", cert_make("x short", KEY_RSA1024, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    EXTRA("a SHA-1 intermediate", cert_make("x sha1", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA1"));
    cert_next_eku("codeSigning");
    EXTRA("an intermediate for code signing", cert_make("x signing", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    SHAPE(.key_usage = "critical,digitalSignature");
    EXTRA("a CA without keyCertSign", cert_make("x no sign", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    SHAPE(.unknown_critical = 1);
    EXTRA("an unknown critical extension",
          cert_make("x unknown", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    EXTRA("an expired server certificate",
          cert_make("x old leaf", KEY_P256, root, "leaf.test", 0, -10 * DAY, -DAY, "SHA256"));
    EXTRA("the server's certificate again", leaf);
    EXTRA("last year's server certificate",
          cert_make("needed leaf", KEY_P256, inter, "leaf.test", 0, -700 * DAY, -300 * DAY, "SHA256"));
    // Issues of the needed intermediate that could not stand on the path: left out, not picked in its place
    // (Mbed TLS takes the first of the name, and refuses)
    if (env_picks_usable_issuer()) {
        cert_next_eku("codeSigning");
        EXTRA("the needed intermediate issued for code signing",
              cert_make("needed inter", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
        EXTRA("the needed intermediate signed with SHA-1",
              cert_make("needed inter", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA1"));
        EXTRA("an issue of the needed intermediate with an RSA-1024 key",
              cert_make("needed inter", KEY_RSA1024, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    }
    cert_t *private_ca = cert_make("x private", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    EXTRA("a server certificate of a private CA",
          cert_make("x private leaf", KEY_P256, private_ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"));
    EXTRA("an old self-signed certificate",
          cert_make("x self", KEY_P256, NULL, "leaf.test", 0, -700 * DAY, -300 * DAY, "SHA256"));
    EXTRA("a brainpool certificate",
          cert_make("x brainpool", KEY_BP256, root, NULL, 1, -DAY, 2 * DAY, "SHA256"));
    cert_next_key_slot(1);
    cert_t *other = cert_make("unneeded root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    EXTRA("signed under the root's name by another CA of that name",
          cert_make("x stray", KEY_P256, other, NULL, 1, -DAY, 2 * DAY, "SHA256"));
#undef EXTRA

    // What is wrong with a certificate that the chain does need stays wrong, whatever else is sent, a second bad issue
    // of it included
    static const struct { const char *name; key_type_t key; long from, to; const char *md, *eku, *ku; uint32_t bits; }
    bad[] = {
        { "expired", KEY_P256, -10 * DAY, -DAY, "SHA256", NULL, NULL, VERIFY_EXPIRED },
        { "not yet valid", KEY_P256, 10 * DAY, 20 * DAY, "SHA256", NULL, NULL, VERIFY_FUTURE },
        { "signed with SHA-1", KEY_P256, -DAY, 2 * DAY, "SHA1", NULL, NULL, VERIFY_BAD_MD },
        { "for code signing", KEY_P256, -DAY, 2 * DAY, "SHA256", "codeSigning", NULL, VERIFY_EXT_KEY_USAGE },
        { "without keyCertSign", KEY_P256, -DAY, 2 * DAY, "SHA256", NULL, "critical,digitalSignature",
          VERIFY_NOT_TRUSTED },
        { "of RSA 1024", KEY_RSA1024, -DAY, 2 * DAY, "SHA256", NULL, NULL, VERIFY_BAD_KEY },
    };
    cert_t *beside = cert_make("x beside", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        cert_t *issue[2];
        for (int k = 0; k < 2; k++) {
            if (bad[i].eku) {
                cert_next_eku(bad[i].eku);
            }
            if (bad[i].ku) {
                SHAPE(.key_usage = bad[i].ku);
            }
            issue[k] = cert_make("bad needed", bad[i].key, root, NULL, 1, bad[i].from - k, bad[i].to, bad[i].md);
        }
        server_cfg_t cfg = { .inter = issue[0], .more = { beside, issue[1] } };
        cfg.leaf = cert_make("under bad", KEY_P256, issue[0], "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        char what[80];
        snprintf(what, sizeof(what), "the needed intermediate %s, others sent", bad[i].name);
        refused(what, &cfg, root, bad[i].bits);
    }
}

// ---- how much one Certificate message can cost ----

static int worst_verifications;

// A list that is refused for its size (bits 0x100) or not (want: the verify bits, 0: comes up), with the number of
// signatures that were checked until then
static void sized(const char *what, const server_cfg_t *cfg, const cert_t *root, uint32_t want, int most)
{
    uint8_t pin[32];
    cert_spki_sha256(cfg->leaf, pin);
    set_ca(root, 7);
    roots(root, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
        static const char *const mode[] = { "BUNDLE", "CUSTOM", "PIN" };
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("size: %s, %s, 0x%04x", what, mode[trust], v);
            server_cfg_t one = *cfg;
            one.version_min = one.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .pin = pin, .sni = "leaf.test" };
            env_count_verifications();
            conn_t *c = start(&one, &o, PEER_NORMAL);
            pump(c);
            int n = env_verifications();
            if (!want) {
                CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret,
                      c->r.fail_reason, c->r.verify_flags);
            } else {
                expect_failed(c, TLS_FAIL_CERT_VERIFY);
                CHECK(c->r.verify_flags == want, "verify 0x%x, want 0x%x", c->r.verify_flags, want);
            }
            CHECK((n < 0) || (n <= most), "%d verifications, at most %d", n, most);
            if (n > worst_verifications) {
                worst_verifications = n;
            }
            drop(c);
        }
    }
}

// A list made to cost: whatever comes of it, no more signatures are checked than a handshake may
static void hostile(const char *what, const server_cfg_t *cfg, const cert_t *root)
{
    set_ca(root, 7);
    roots(root, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("cost: %s, %s, 0x%04x", what, trust ? "CUSTOM" : "BUNDLE", v);
            server_cfg_t one = *cfg;
            one.version_min = one.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
            env_count_verifications();
            conn_t *c = start(&one, &o, PEER_NORMAL);
            pump(c);
            int n = env_verifications();
            CHECK(n <= 16, "%d verifications, at most 16", n);
            worst_verifications = (n > worst_verifications) ? n : worst_verifications;
            drop(c);
        }
    }
}

// count certificates above the server's: a ladder of CAs below the root
static void ladder(server_cfg_t *cfg, const cert_t *root, int count, key_type_t key, int padding)
{
    const cert_t *ca = root;
    *cfg = (server_cfg_t){ 0 };
    for (int i = 0; i < count; i++) {
        char cn[24];
        snprintf(cn, sizeof(cn), "ladder %d", i);
        if (padding) {
            cert_next_padding(padding);
        }
        cert_next_key_slot(1 + i); // no two on a way up with one key
        ca = cert_make(cn, key, ca, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cfg->more[count - 1 - i] = ca;
    }
    cfg->leaf = cert_make("ladder leaf", KEY_P256, ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
}

static void rows_size(void)
{
    cert_t *root = cert_make("size root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg;
    worst_verifications = 0;
    // The server's certificate counts: five above it are six
    ladder(&cfg, root, 5, KEY_P256, 0);
    sized("six certificates", &cfg, root, 0, 8);
    if (env_caps_chain()) {
        ladder(&cfg, root, 6, KEY_P256, 0);
        sized("seven certificates", &cfg, root, VERIFY_OTHER, 0);
        ladder(&cfg, root, 10, KEY_P256, 0);
        sized("eleven certificates", &cfg, root, VERIFY_OTHER, 0);
        ladder(&cfg, root, 3, KEY_P256, 4300);
        sized("over 12,288 bytes", &cfg, root, VERIFY_OTHER, 0);
        // Refused from the message's lengths, before one certificate of it is decoded: one that cannot be decoded at
        // all (an Ed25519 key) behind the limit does not change the answer
        cert_t *odd = cert_make("undecodable beyond", KEY_ED25519, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
        ladder(&cfg, root, 5, KEY_P256, 0);
        cfg.more[5] = odd;
        sized("seven certificates, the last one not decodable", &cfg, root, VERIFY_OTHER, 0);
        ladder(&cfg, root, 3, KEY_P256, 4300);
        cfg.more[3] = odd;
        sized("over 12,288 bytes, a certificate not decodable behind", &cfg, root, VERIFY_OTHER, 0);
        // Self-signed certificates, whose own signature a library may check as it reads them
        ladder(&cfg, root, 1, KEY_P256, 0);
        for (int i = 1; i < 8; i++) {
            char cn[24];
            snprintf(cn, sizeof(cn), "alone %d", i);
            cert_next_key_slot(20 + i);
            cfg.more[i] = cert_make(cn, KEY_RSA4096, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        }
        sized("nine certificates, seven of them self-signed", &cfg, root, VERIFY_OTHER, 0);
        // In records of any size: the lengths are read across them
        static const int cut[] = { 61, 1000, 16384 }; // wolfSSL does not take every split of a header
        for (unsigned i = 0; i < sizeof(cut) / sizeof(cut[0]); i++) {
            char what[64];
            ladder(&cfg, root, 6, KEY_P256, 0);
            cfg.repack = cut[i];
            cfg.suites13 = "TLS_AES_128_GCM_SHA256";
            snprintf(what, sizeof(what), "seven certificates in records of %d", cut[i]);
            sized(what, &cfg, root, VERIFY_OTHER, 0);
            ladder(&cfg, root, 5, KEY_P256, 0);
            cfg.repack = cut[i];
            cfg.suites13 = "TLS_AES_128_GCM_SHA256";
            snprintf(what, sizeof(what), "six certificates in records of %d", cut[i]);
            sized(what, &cfg, root, 0, 8);
        }
    }
    ladder(&cfg, root, 3, KEY_P256, 3000);
    sized("under 12,288 bytes", &cfg, root, 0, 8);

    // Many CAs of one name, the root's, with keys of their own: every one is a possible issuer of every other
    cert_t *named_root = cert_make("many", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ 0 };
    for (int i = 0; i < 5; i++) {
        cert_next_key_slot(11 + i);
        cfg.more[i] = cert_make("many", KEY_P256, named_root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    }
    cfg.leaf = cert_make("many leaf", KEY_P256, named_root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    hostile("five CAs of the root's name beside the path", &cfg, named_root);
    cert_next_key_slot(4);
    cert_t *forger = cert_make("many", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("forged leaf", KEY_P256, forger, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    hostile("five CAs of the root's name, the leaf signed by none of them", &cfg, named_root);
    refused("five CAs of the root's name, the leaf signed by none of them", &cfg, named_root, VERIFY_NOT_TRUSTED);
    // The same where the root is out of date: every certificate that names it is asked for its signature
    cert_t *old_root = cert_make("many", KEY_P256, NULL, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cfg.leaf = cert_make("forged leaf", KEY_P256, forger, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    hostile("five CAs of an expired root's name", &cfg, old_root);

    // Five signatures with RSA-4096 keys (4,250 ms) and the server's own with an RSA-3072 key (480 ms) are more than
    // the 4,500 ms of a handshake
    if (env_caps_chain()) {
        cert_next_key_slot(12);
        cert_t *mid_root = cert_make("budget root", KEY_RSA4096, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        server_cfg_t mid;
        ladder(&mid, mid_root, 4, KEY_RSA4096, 0);
        cert_next_key_slot(13);
        mid.leaf = cert_make("budget leaf", KEY_RSA3072, mid.more[0], "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        // The one over is the server's own, so the report is the engine's for that
        refused("more than 4,500 ms of signatures", &mid, mid_root, VERIFY_NOT_TRUSTED);
    }

    // RSA-4096, 850 ms each on the device: five verifications fit into 4,500 ms, a sixth does not
    cert_t *big = cert_make("big root", KEY_RSA4096, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    ladder(&cfg, big, 3, KEY_RSA4096, 0);
    sized("three RSA-4096 CAs", &cfg, big, 0, 5);
    if (env_caps_chain()) {
        ladder(&cfg, big, 5, KEY_RSA4096, 0);
        hostile("five RSA-4096 CAs", &cfg, big);
        refused("five RSA-4096 CAs: more than a handshake may cost", &cfg, big, VERIFY_NOT_TRUSTED);
    }
    if (worst_verifications) {
        printf("rows_size: at most %d verifications in one handshake\n", worst_verifications);
    }
}

// A certificate the library cannot decode at all (here: an Ed25519 key, which it is built without) refuses the list,
// with the same answer whether it looks its roots up (BUNDLE) or has the uploaded one (CUSTOM)
static void rows_undecodable(void)
{
    server_cfg_t cfg = server_of(V13, leaf256);
    cfg.more[0] = cert_make("ed25519 beside", KEY_ED25519, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    roots(root256, NULL, NULL);
    bundle("an Ed25519 certificate sent along", &cfg, 0xFFFFFFFFu);
    refused("an Ed25519 certificate sent along", &cfg, root256, 0xFFFFFFFFu);
}

// Certificates that the path does not need and that cannot be read: refused with the status of a certificate (93), not
// with a bare failure (13). One with an RSA key that does not decode is read well enough to be left out
static void rows_unreadable_extra(void)
{
    cert_t *root = cert_make("unreadable root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *inter = cert_make("unreadable inter", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *leaf = cert_make("unreadable leaf", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_next_name_constraints("permitted;DNS:leaf.test");
    cert_t *constrained = cert_make("x constrained", KEY_P256, root, "x.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_t *sigalg = cert_make("x sigalg", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_tamper(sigalg, TAMPER_SIG_ALG);
    cert_t *broken = cert_make("x broken key", KEY_RSA2048, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_tamper(broken, TAMPER_RSA_KEY);
    cert_t *broken_leaf = cert_make("x broken leaf", KEY_RSA2048, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cert_tamper(broken_leaf, TAMPER_RSA_KEY);
    const struct { const char *name; const cert_t *extra; } unread[] = {
        { "name constraints on a certificate that is no CA", constrained },
        { "another outer signature algorithm than the signed one", sigalg },
    };
    roots(root, NULL, NULL);
    for (unsigned i = 0; i < sizeof(unread) / sizeof(unread[0]); i++) {
        server_cfg_t cfg = { .leaf = leaf, .inter = inter, .more = { unread[i].extra } };
        bundle(unread[i].name, &cfg, 0xFFFFFFFFu);
        refused(unread[i].name, &cfg, root, 0xFFFFFFFFu);
    }
    // TLS 1.3 alone: an OpenSSL server cannot finish a TLS 1.2 handshake with such a certificate in its own list
    const cert_t *keys[] = { broken, broken_leaf };
    uint8_t pin[32];
    cert_spki_sha256(leaf, pin);
    set_ca(root, 7);
    for (unsigned i = 0; i < 2; i++) {
        for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
            ROW("unneeded: %s whose RSA key does not decode, mode %d", i ? "a server certificate" : "a CA", trust);
            server_cfg_t cfg = { .version_min = V13, .version_max = V13, .leaf = leaf, .inter = inter,
                                 .more = { keys[i] } };
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .pin = pin, .sni = "leaf.test" };
            conn_t *c = start(&cfg, &o, PEER_NORMAL);
            pump(c);
            CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret,
                  c->r.fail_reason, c->r.verify_flags);
            drop(c);
        }
    }
}

// BUNDLE takes no entry of the table that is no CA, whatever the table says (the generator refuses to emit one)
static void rows_table_entry_no_ca(void)
{
    static const struct { const char *name; cert_shape_t shape; } entry[] = {
        { "CA:FALSE", { .constraints = "critical,CA:FALSE" } },
        { "CA:FALSE with keyCertSign", { .constraints = "critical,CA:FALSE",
                                         .key_usage = "critical,digitalSignature,keyCertSign" } },
        { "without basicConstraints", { .constraints = "" } },
        { "without keyCertSign", { .key_usage = "critical,digitalSignature" } },
    };
    for (unsigned i = 0; i < sizeof(entry) / sizeof(entry[0]); i++) {
        cert_next_shape(&entry[i].shape);
        cert_next_key_slot(2);
        cert_t *root = cert_make("no ca entry", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        server_cfg_t cfg = server_of(V13, cert_make("under no ca", KEY_P256, root, "leaf.test", 0, -DAY, 2 * DAY,
                                                    "SHA256"));
        roots(root, NULL, NULL);
        char what[80];
        snprintf(what, sizeof(what), "a table entry %s", entry[i].name);
        bundle(what, &cfg, VERIFY_NOT_TRUSTED);
    }
}

// A CA's path length holds for what stands below it, a certificate of its own name with a renewed key included: that
// one is not counted, but does not end the limit
static cert_t *with_ids(const char *cn, int slot, const cert_t *issuer, const char *constraints, const char *san)
{
    cert_next_key_slot(slot);
    cert_next_key_ids(NULL);
    if (constraints) {
        SHAPE(.constraints = constraints);
    }
    return cert_make(cn, KEY_P256, issuer, san, !san, -DAY, 2 * DAY, "SHA256");
}

static void rows_path_length(void)
{
    cert_t *root = with_ids("length root", 1, NULL, NULL, NULL);
    cert_t *s = with_ids("limited", 2, root, "critical,CA:TRUE,pathlen:1", NULL);
    cert_t *renewed = with_ids("limited", 3, s, NULL, NULL);
    cert_t *x = with_ids("length x", 4, renewed, NULL, NULL);
    cert_t *y = with_ids("length y", 5, x, NULL, NULL);
    server_cfg_t cfg = { .leaf = with_ids("length leaf", 6, x, NULL, "leaf.test"), .more = { x, renewed, s } };
    roots(root, NULL, NULL);
    bundle("one CA below a renewed key below path length 1", &cfg,
           env_passes_renewed_below_limit() ? 0 : VERIFY_NOT_TRUSTED);
    cfg = (server_cfg_t){ .leaf = with_ids("length leaf", 6, y, NULL, "leaf.test"), .more = { y, x, renewed, s } };
    bundle("two CAs below a renewed key below path length 1", &cfg, VERIFY_NOT_TRUSTED);
    refused("two CAs below a renewed key below path length 1", &cfg, root, VERIFY_NOT_TRUSTED);
    // The limit is the uploaded CA's own
    cert_t *anchor = with_ids("limited", 2, NULL, "critical,CA:TRUE,pathlen:1", NULL);
    cert_t *next = with_ids("limited", 3, anchor, NULL, NULL);
    x = with_ids("length x", 4, next, NULL, NULL);
    y = with_ids("length y", 5, x, NULL, NULL);
    cfg = (server_cfg_t){ .leaf = with_ids("length leaf", 6, y, NULL, "leaf.test"), .more = { y, x, next } };
    refused("two CAs below a renewed key of an uploaded CA of path length 1", &cfg, anchor, VERIFY_NOT_TRUSTED);
}

// A CA that renewed its key with the cross certificates of RFC 4210: certificates of one name, the new key signed with
// the old one and the old with the new. Their issuer's name is their own, so a library checks their own signature
// when it reads them, and that check is made by the wrong key: it carries no trust and costs a verification
static cert_t *org(const char *cn, key_type_t key, int slot, const cert_t *issuer, long from, long to)
{
    cert_next_key_slot(slot);
    cert_next_key_ids(NULL);
    return cert_make(cn, key, issuer, NULL, 1, from, to, "SHA256");
}

// Comes up under BUNDLE with root as the table, and under CUSTOM with root uploaded
static void connects(const char *what, const server_cfg_t *cfg, const cert_t *root)
{
    roots(root, NULL, NULL);
    bundle(what, cfg, 0);
    for (int v = V12; v <= V13; v++) {
        ROW("CUSTOM: %s, 0x%04x", what, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        conn_t *c = custom(&one, root, PEER_NORMAL, 0);
        CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret,
              c->r.fail_reason, c->r.verify_flags);
        drop(c);
    }
}

#define SENT(leaf_, ...) (&(server_cfg_t){ .leaf = (leaf_), .more = { __VA_ARGS__ } })

static void rows_renewed(void)
{
    static const struct { const char *name; key_type_t key, leaf; } kind[] = {
        { "P-256", KEY_P256, KEY_P256 },
        { "RSA-2048", KEY_RSA2048, KEY_P256 },
        { "RSA-4096", KEY_RSA4096, KEY_RSA2048 },
    };
    for (unsigned k = 0; k < sizeof(kind) / sizeof(kind[0]); k++) {
        key_type_t key = kind[k].key;
        int slot = 20 + 4 * (int)k;
        char cn[24], in[24], what[96];
        snprintf(cn, sizeof(cn), "org root %u", k);
        snprintf(in, sizeof(in), "org int %u", k);
        cert_t *old = org(cn, key, slot, NULL, -DAY, 2 * DAY);
        cert_t *nwo = org(cn, key, slot + 1, old, -DAY, 2 * DAY);  // the new key, signed with the old
        cert_t *neu = org(cn, key, slot + 1, NULL, -DAY, 2 * DAY); // the new root
        cert_t *own = org(cn, key, slot, neu, -DAY, 2 * DAY);      // the old key, signed with the new
        cert_t *inter = org(in, key, slot + 2, nwo, -DAY, 2 * DAY);
        cert_next_key_ids(NULL);
        cert_t *under_inter = cert_make("org leaf", kind[k].leaf, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cert_next_key_ids(NULL);
        cert_t *under_new = cert_make("org leaf new", kind[k].leaf, nwo, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cert_next_key_ids(NULL);
        cert_t *under_old = cert_make("org leaf old", kind[k].leaf, old, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
#define UP(text, root_, ...) do { snprintf(what, sizeof(what), "renewed key, %s: %s", kind[k].name, text); \
                                  connects(what, __VA_ARGS__, root_); } while (0)
        UP("leaf, new-with-old", old, SENT(under_new, nwo));
        UP("leaf, intermediate, new-with-old", old, SENT(under_inter, inter, nwo));
        UP("leaf, intermediate, new-with-old, the new root trusted", neu, SENT(under_inter, inter, nwo));
        // Five or more verifications of RSA-4096 are more than a handshake may spend
        if (key != KEY_RSA4096) {
            UP("the old root sent too", old, SENT(under_inter, inter, nwo, old));
            UP("both cross certificates", old, SENT(under_inter, inter, nwo, own));
            UP("both cross certificates and both roots", old, SENT(under_inter, inter, nwo, own, neu, old));
            UP("the old root sent, the new one trusted", neu, SENT(under_inter, inter, nwo, old));
            UP("the new root sent and trusted", neu, SENT(under_inter, inter, neu, nwo));
        }
        // A certificate of the root's name that no path needs: the server's was signed by the root itself, and says so
        // by its key identifier. That the root is not sent must not make the other one look like the signer
        cert_t *nwo_old = org(cn, key, slot + 1, old, -9 * DAY, -DAY);
        UP("a leaf of the old root, an expired new-with-old beside", old, SENT(under_old, nwo_old));
        UP("leaf, intermediate, an expired new-with-old, the new root trusted", neu, SENT(under_inter, inter, nwo_old));
#undef UP
    }
}

// The path length of the trusted root itself, the table's as much as the uploaded one: certificates of an issuer's own
// name are not counted below it (RFC 5280), and do not end it
static void refused_both(const char *what, const server_cfg_t *cfg, const cert_t *root)
{
    roots(root, NULL, NULL);
    bundle(what, cfg, VERIFY_NOT_TRUSTED);
    refused(what, cfg, root, VERIFY_NOT_TRUSTED);
}

static void rows_root_path_length(void)
{
    for (int ids = 0; ids < 2; ids++) {
        const char *how = ids ? "key identifiers" : "no key identifiers";
        char what[120];
        cert_t *c[6];
        // root (path length 1) > the root's renewed key > a > b > server
#define MAKE(i, cn, slot, issuer, bc, san) do { \
        cert_next_key_slot(slot); \
        if (ids) { cert_next_key_ids(NULL); } \
        if (bc) { SHAPE(.constraints = bc); } \
        c[i] = cert_make(cn, KEY_P256, issuer, san, !(san), -DAY, 2 * DAY, "SHA256"); } while (0)
        MAKE(0, "deep root", 32, NULL, "critical,CA:TRUE,pathlen:1", (const char *)NULL);
        MAKE(1, "deep root", 33, c[0], (const char *)NULL, (const char *)NULL);
        MAKE(2, "deep a", 34, c[1], (const char *)NULL, (const char *)NULL);
        MAKE(3, "deep b", 35, c[2], (const char *)NULL, (const char *)NULL);
        MAKE(4, "deep leaf", 36, c[3], (const char *)NULL, "leaf.test");
        snprintf(what, sizeof(what), "a root of path length 1, two CAs below its renewed key, %s", how);
        refused_both(what, SENT(c[4], c[3], c[2], c[1]), c[0]);
        snprintf(what, sizeof(what), "the same, the root sent too, %s", how);
        refused_both(what, SENT(c[4], c[3], c[2], c[1], c[0]), c[0]);
        MAKE(5, "deep leaf", 36, c[2], (const char *)NULL, "leaf.test");
        snprintf(what, sizeof(what), "a root of path length 1, one CA below its renewed key, %s", how);
        // Without key identifiers wolfSSL picks between the two issuers of the name by itself: not asserted
        if (env_passes_renewed_below_limit()) {
            if (ids) {
                connects(what, SENT(c[5], c[2], c[1]), c[0]);
            }
        } else {
            refused_both(what, SENT(c[5], c[2], c[1]), c[0]);
        }
        // Without a renewed key
        MAKE(2, "deep a", 34, c[0], (const char *)NULL, (const char *)NULL);
        MAKE(3, "deep b", 35, c[2], (const char *)NULL, (const char *)NULL);
        MAKE(4, "deep leaf", 36, c[3], (const char *)NULL, "leaf.test");
        snprintf(what, sizeof(what), "a root of path length 1, two CAs below it, %s", how);
        refused_both(what, SENT(c[4], c[3], c[2]), c[0]);
        MAKE(5, "deep leaf", 36, c[2], (const char *)NULL, "leaf.test");
        snprintf(what, sizeof(what), "a root of path length 1, one CA below it, %s", how);
        connects(what, SENT(c[5], c[2]), c[0]);
        MAKE(0, "flat root", 37, NULL, "critical,CA:TRUE,pathlen:0", (const char *)NULL);
        MAKE(2, "flat a", 34, c[0], (const char *)NULL, (const char *)NULL);
        MAKE(5, "flat leaf", 36, c[2], (const char *)NULL, "leaf.test");
        snprintf(what, sizeof(what), "a root of path length 0, one intermediate, %s", how);
        refused_both(what, SENT(c[5], c[2]), c[0]);
        // RFC 5280 would take this one (a self-issued certificate is not counted): wolfSSL and Mbed TLS refuse it
        MAKE(1, "flat root", 33, c[0], (const char *)NULL, (const char *)NULL);
        MAKE(5, "flat leaf", 36, c[1], (const char *)NULL, "leaf.test");
        if (ids) {
            snprintf(what, sizeof(what), "a root of path length 0, only its renewed key below, %s", how);
            refused_both(what, SENT(c[5], c[1]), c[0]);
        }
#undef MAKE
    }
}

// The extended key usage of a CA certificate: one without server authentication (and not "any") does not issue a TLS
// server's certificate, at whatever height. The same for the server's own
static void exact(const char *what, const server_cfg_t *cfg, const cert_t *ca, uint32_t flags);
static void rows_ca_purpose(void)
{
    static const struct { const char *name, *eku; int ok; } use[] = {
        { "no extended key usage", NULL, 1 },
        { "serverAuth", "serverAuth", 1 },
        { "serverAuth among others", "clientAuth,serverAuth", 1 },
        { "anyExtendedKeyUsage", "anyExtendedKeyUsage", 1 },
        { "codeSigning only", "codeSigning", 0 },
        { "clientAuth only", "clientAuth", 0 },
        { "a critical codeSigning", "critical,codeSigning", 0 },
    };
    for (unsigned i = 0; i < sizeof(use) / sizeof(use[0]); i++) {
        uint32_t bits = use[i].ok ? 0 : VERIFY_EXT_KEY_USAGE;
        char what[120];
        server_cfg_t cfg = { 0 };
        if (use[i].eku) {
            cert_next_eku(use[i].eku);
        }
        cert_t *inter = cert_make("purpose inter", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cfg.leaf = cert_make("purpose leaf", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cfg.inter = inter;
        roots(root256, NULL, NULL);
        snprintf(what, sizeof(what), "an intermediate with %s", use[i].name);
        if (bits) {
            exact(what, &cfg, root256, bits);
            bundle(what, &cfg, bits);
        } else {
            connects(what, &cfg, root256);
        }
        // two up
        cert_t *low = cert_make("purpose low", KEY_P384, inter, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cfg.leaf = cert_make("purpose deep leaf", KEY_P256, low, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
        cfg.inter = low;
        cfg.more[0] = inter;
        snprintf(what, sizeof(what), "an intermediate two up with %s", use[i].name);
        if (bits) {
            exact(what, &cfg, root256, bits);
        } else {
            connects(what, &cfg, root256);
        }
        // the server's own
        cfg = (server_cfg_t){ 0 };
        if (use[i].eku) {
            cert_next_eku(use[i].eku);
        }
        cfg.leaf = cert_make("purpose own", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        snprintf(what, sizeof(what), "a server certificate with %s", use[i].name);
        if (bits) {
            exact(what, &cfg, root256, bits);
        } else {
            connects(what, &cfg, root256);
        }
    }
    // Under a CA that is not the trusted one: what each engine says of the purpose besides
    cert_next_eku("clientAuth");
    cert_t *stray = cert_make("stray inter", KEY_P256, other_root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t lone = { .inter = stray };
    lone.leaf = cert_make("stray leaf", KEY_P256, stray, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    exact("an intermediate for client authentication under another root", &lone, root256, VERIFY_NOT_TRUSTED);
    // A trust anchor is not asked; a CA's certificate of its own name (a renewed key) below it is
    server_cfg_t cfg = { 0 };
    cert_next_eku("codeSigning");
    cert_t *own = cert_make("purpose root", KEY_P384, NULL, NULL, 1, -DAY, 2 * DAY, "SHA384");
    cfg.leaf = cert_make("under purpose root", KEY_P256, own, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    roots(own, NULL, NULL);
    connects("a root for code signing, uploaded or in the table", &cfg, own);
    cert_next_eku("codeSigning");
    cert_next_key_slot(14);
    cert_t *renewed = cert_make("root256", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("under renewed", KEY_P256, renewed, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    cfg.inter = renewed;
    roots(root256, NULL, NULL);
    exact("a renewed key of the root, for code signing", &cfg, root256, VERIFY_EXT_KEY_USAGE);
}

// ---- name constraints ----

// One chain under name constraints: ca0 is the CA's on the trusted root, ca1 on an intermediate below it, ca2 on one
// below that; NULL: no such intermediate (ca0: a root without them). san and cn are the server certificate's
typedef struct {
    const char *name, *root, *inter, *below, *cn, *san, *sni;
    int ok;
} nc_t;

static const char *nc_leaf_constraints; // basicConstraints of the server's certificate, "": none; NULL: CA:FALSE

static void nc_row(const nc_t *t)
{
    char what[140];
    server_cfg_t cfg = { 0 };
    const cert_t *root = root256, *issuer;
    if (t->root) {
        cert_next_key_slot(15);
        cert_next_name_constraints(t->root);
        root = cert_make("nc root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    }
    issuer = root;
    if (t->inter) {
        cert_next_name_constraints(t->inter);
    }
    cert_t *one = cert_make("nc inter", KEY_P256, issuer, NULL, 1, -DAY, 2 * DAY, "SHA256");
    issuer = one;
    cfg.more[0] = one;
    if (t->below) {
        cert_next_name_constraints(t->below);
        cert_t *two = cert_make("nc inter two", KEY_P384, one, NULL, 1, -DAY, 2 * DAY, "SHA256");
        issuer = two;
        cfg.more[0] = two;
        cfg.more[1] = one;
    }
    if (nc_leaf_constraints) {
        cert_next_constraints(nc_leaf_constraints);
    }
    cfg.leaf = cert_make(t->cn ? t->cn : "nc leaf", KEY_P256, issuer, t->san, 0, -DAY, 2 * DAY,
                         (issuer == one) || (issuer == root) ? "SHA256" : "SHA384");
    roots(root, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            snprintf(what, sizeof(what), "%s", t->name);
            ROW("name constraints: %s, %s, 0x%04x", what, trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
            set_ca(root, 7);
            server_cfg_t s = cfg;
            s.version_min = s.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = t->sni ? t->sni : "leaf.test" };
            conn_t *c = start(&s, &o, PEER_NORMAL);
            pump(c);
            if (t->ok) {
                CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state, c->ret,
                      c->r.fail_reason, c->r.verify_flags);
            } else {
                expect_failed(c, TLS_FAIL_CERT_VERIFY);
                CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
            }
            drop(c);
        }
    }
}

#define BOTH_SAN "DNS:leaf.test"

static void rows_name_constraint_forms(void)
{
    static const nc_t t[] = {
        { "permitted, inside", NULL, "permitted;DNS:test", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "permitted, the name itself", NULL, "permitted;DNS:leaf.test", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "permitted, outside", NULL, "permitted;DNS:example.org", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "permitted, a suffix that is no label", NULL, "permitted;DNS:eaf.test", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "permitted, subdomains only, the name itself", NULL, "permitted;DNS:.leaf.test", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "permitted, one of two", NULL, "permitted;DNS:example.org,permitted;DNS:LEAF.test", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "permitted, a second name of the server outside", NULL, "permitted;DNS:leaf.test", NULL, NULL,
          "DNS:leaf.test,DNS:other.example", NULL, 0 },
        { "excluded, the name", NULL, "excluded;DNS:leaf.test", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "excluded, above the name", NULL, "excluded;DNS:test", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "excluded, another", NULL, "excluded;DNS:example.org", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "excluded, a second name of the server", NULL, "excluded;DNS:other.example", NULL, NULL,
          "DNS:leaf.test,DNS:other.example", NULL, 0 },
        { "critical, permitted, inside", NULL, "critical,permitted;DNS:leaf.test", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "critical, permitted, outside", NULL, "critical,permitted;DNS:example.org", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "critical, excluded, the name", NULL, "critical,excluded;DNS:leaf.test", NULL, NULL, BOTH_SAN, NULL, 0 },
        { "critical, excluded, another", NULL, "critical,excluded;DNS:example.org", NULL, NULL, BOTH_SAN, NULL, 1 },
        // two intermediates
        { "two up, outside", NULL, "permitted;DNS:example.org", "permitted;DNS:leaf.test", NULL, BOTH_SAN, NULL, 0 },
        { "one up, outside", NULL, "permitted;DNS:leaf.test", "permitted;DNS:example.org", NULL, BOTH_SAN, NULL, 0 },
        { "nested, inside both", NULL, "permitted;DNS:test", "critical,permitted;DNS:leaf.test", NULL, BOTH_SAN, NULL, 1 },
        { "excluded two up", NULL, "excluded;DNS:leaf.test", "permitted;DNS:test", NULL, BOTH_SAN, NULL, 0 },
        // on the trusted root
        { "on the root, inside", "permitted;DNS:leaf.test", NULL, NULL, NULL, BOTH_SAN, NULL, 1 },
        { "on the root, outside", "permitted;DNS:example.org", NULL, NULL, NULL, BOTH_SAN, NULL, 0 },
        { "on the root, critical, inside", "critical,permitted;DNS:leaf.test", NULL, NULL, NULL, BOTH_SAN, NULL, 1 },
        { "on the root, critical, excluded", "critical,excluded;DNS:test", NULL, NULL, NULL, BOTH_SAN, NULL, 0 },
        // a wildcard stands for every name it covers
        { "wildcard, all of it permitted", NULL, "permitted;DNS:leaf.test", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 1 },
        { "wildcard, permitted below a dot", NULL, "permitted;DNS:.leaf.test", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 1 },
        { "wildcard, only the name asked permitted", NULL, "permitted;DNS:a.leaf.test", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 0 },
        { "wildcard, one of its names excluded", NULL, "excluded;DNS:b.leaf.test", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 0 },
        { "wildcard, what is below its names excluded", NULL, "excluded;DNS:x.b.leaf.test", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 1 },
        { "wildcard, another excluded", NULL, "excluded;DNS:example.org", NULL, NULL, "DNS:*.leaf.test",
          "a.leaf.test", 1 },
        // the common name stands for the server when it has no DNS name
        { "common name, inside", NULL, "permitted;DNS:leaf.test", NULL, "leaf.test", NULL, NULL, 1 },
        { "common name, outside", NULL, "permitted;DNS:example.org", NULL, "leaf.test", NULL, NULL, 0 },
        { "common name beside a DNS name, not asked", NULL, "permitted;DNS:leaf.test", NULL, "other.example", BOTH_SAN,
          NULL, 1 },
        // addresses
        { "address inside", NULL, "permitted;IP:10.0.0.0/255.0.0.0", NULL, NULL, "DNS:leaf.test,IP:10.1.2.3", NULL, 1 },
        { "address outside", NULL, "permitted;IP:192.168.0.0/255.255.0.0", NULL, NULL, "DNS:leaf.test,IP:10.1.2.3",
          NULL, 0 },
        { "address excluded", NULL, "critical,excluded;IP:10.0.0.0/255.0.0.0", NULL, NULL, "DNS:leaf.test,IP:10.1.2.3",
          NULL, 0 },
        { "address not excluded", NULL, "critical,excluded;IP:11.0.0.0/255.0.0.0", NULL, NULL,
          "DNS:leaf.test,IP:10.1.2.3", NULL, 1 },
        { "an IPv6 address under IPv4 subtrees", NULL, "permitted;IP:10.0.0.0/255.0.0.0", NULL, NULL,
          "DNS:leaf.test,IP:2001:db8::1", NULL, 0 },
        { "no address under address subtrees", NULL, "permitted;IP:10.0.0.0/255.0.0.0", NULL, NULL, BOTH_SAN, NULL, 1 },
        { "an address under DNS subtrees only", NULL, "permitted;DNS:leaf.test", NULL, NULL, "DNS:leaf.test,IP:10.1.2.3",
          NULL, 1 },
    };
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        nc_row(&t[i]);
    }

    // An intermediate's own names are bound too
    cert_next_name_constraints("permitted;DNS:leaf.test");
    cert_t *top = cert_make("nc bound", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *named_inter = cert_make("nc named", KEY_P384, top, "other.example", 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg = { .more = { named_inter, top } };
    cfg.leaf = cert_make("nc leaf", KEY_P256, named_inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA384");
    roots(root256, NULL, NULL);
    refused("name constraints: an intermediate's own name outside", &cfg, root256, VERIFY_NOT_TRUSTED);

    // More subtrees than are looked at
    static char many[8000];
    int at = snprintf(many, sizeof(many), "permitted;DNS:leaf.test");
    for (int i = 0; i < 130; i++) {
        at += snprintf(many + at, sizeof(many) - (size_t)at, ",permitted;DNS:n%d.example", i);
    }
    nc_t lots = { "131 permitted subtrees", NULL, many, NULL, NULL, BOTH_SAN, NULL, 0 };
    cert_next_name_constraints(many);
    cert_t *wide = cert_make("nc wide", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t w = { .inter = wide };
    w.leaf = cert_make("nc leaf", KEY_P256, wide, lots.san, 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("name constraints: 131 permitted subtrees, 0x%04x", v);
        server_cfg_t one = w;
        one.version_min = one.version_max = v;
        conn_t *c = custom(&one, root256, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
    }

    // Name forms other than DNS names and addresses: wolfSSL evaluates them, the Mbed TLS engine does not. It refuses
    // a critical extension that holds one and passes over one that is not critical (table_env.h)
    static const struct { const char *name, *value, *san; int wolf, mbed; } other[] = {
        { "critical e-mail subtrees, no e-mail name", "critical,permitted;email:example.org", BOTH_SAN, 1, 0 },
        { "e-mail subtrees not critical, no e-mail name", "permitted;email:example.org", BOTH_SAN, 1, 1 },
        { "an e-mail name outside, not critical", "permitted;email:example.org", "DNS:leaf.test,email:a@other.test",
          0, 1 },
        { "critical URI subtrees, no URI name", "critical,permitted;URI:example.org", BOTH_SAN, 1, 0 },
        { "a DNS name outside beside an e-mail subtree, not critical",
          "permitted;email:example.org,permitted;DNS:example.org", BOTH_SAN, 0, 0 },
    };
    for (unsigned i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        nc_t o = { other[i].name, NULL, other[i].value, NULL, NULL, other[i].san, NULL,
                   env_has_all_name_forms() ? other[i].wolf : other[i].mbed };
        nc_row(&o);
    }
}

// The common name of a server certificate without a DNS name is bound by the constraints whatever the certificate says
// about being a CA
static void rows_name_constraint_common_name(void)
{
    static const struct { const char *name, *bc; int ca; } shape[] = {
        { "no basicConstraints", "", 0 },
        { "CA:FALSE", "critical,CA:FALSE", 0 },
        { "CA:TRUE", "critical,CA:TRUE", 1 },
    };
    static const struct { const char *name, *value; int ok; } under[] = {
        { "outside the permitted", "critical,permitted;DNS:example.org", 0 },
        { "in an excluded", "critical,excluded;DNS:leaf.test", 0 },
        { "inside the permitted", "critical,permitted;DNS:leaf.test", 1 },
    };
    for (unsigned i = 0; i < sizeof(shape) / sizeof(shape[0]); i++) {
        for (unsigned j = 0; j < sizeof(under) / sizeof(under[0]); j++) {
            char name[120];
            snprintf(name, sizeof(name), "common name only, %s, %s", shape[i].name, under[j].name);
            nc_t t = { name, NULL, under[j].value, NULL, "leaf.test", NULL, NULL,
                       under[j].ok && (!shape[i].ca || env_takes_ca_server_without_san()) };
            nc_leaf_constraints = shape[i].bc;
            nc_row(&t);
            nc_leaf_constraints = NULL;
        }
    }

    // Without constraints: what each engine does with a CA:TRUE server certificate that has no alternative names
    cert_t *leaf;
    cert_next_constraints("critical,CA:TRUE");
    leaf = cert_make("leaf.test", KEY_P256, root256, NULL, 0, -DAY, 2 * DAY, "SHA256");
    // And the trusted CA shown as the server's own (a self-signed server certificate, uploaded): nothing is above it
    cert_next_key_slot(17);
    SHAPE(.key_usage = "critical,digitalSignature,keyCertSign");
    cert_t *own = cert_make("leaf.test", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    // Another certificate of exactly the trusted CA's length: only its bytes tell it from the CA
    static uint8_t der[4096];
    cert_next_padding(400);
    cert_t *padded = cert_make("padded root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    int want = cert_der(padded, der, sizeof(der)), padding = 300, got = 0;
    cert_t *twin = NULL;
    for (int tries = 0; (tries < 200) && (got != want); tries++) {
        cert_next_constraints("critical,CA:TRUE");
        cert_next_padding(padding);
        twin = cert_make("leaf.test", KEY_P256, padded, NULL, 0, -DAY, 2 * DAY, "SHA256");
        got = cert_der(twin, der, sizeof(der));
        // the signature's length moves by a byte or two of its own accord
        if (got > want + 2 || got < want - 2) {
            padding += want - got;
        } else if (got != want) {
            padding += (tries % 7) ? 0 : (got < want ? 1 : -1);
        }
    }
    ROW("a certificate of the trusted CA's length is made");
    CHECK(got == want, "%d bytes, want %d", got, want);
    for (int v = V12; v <= V13; v++) {
        ROW("a CA:TRUE server certificate of the trusted CA's length, 0x%04x", v);
        server_cfg_t same = { .version_min = v, .version_max = v, .leaf = twin };
        conn_t *t = custom(&same, padded, PEER_NORMAL, 0);
        if (env_takes_ca_server_without_san()) {
            CHECK(t->r.state == TLS_STATE_ESTABLISHED, "state %u verify 0x%x", t->r.state, t->r.verify_flags);
            drop(t);
        } else {
            expect_failed(t, TLS_FAIL_CERT_VERIFY);
        }
    }
    for (int v = V12; v <= V13; v++) {
        ROW("a CA:TRUE server certificate with a common name only, unconstrained, 0x%04x", v);
        server_cfg_t one = { .version_min = v, .version_max = v, .leaf = leaf };
        conn_t *c = custom(&one, root256, PEER_NORMAL, 0);
        if (env_takes_ca_server_without_san()) {
            CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u verify 0x%x", c->r.state, c->r.verify_flags);
            drop(c);
        } else {
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags == VERIFY_NOT_TRUSTED, "verify 0x%x", c->r.verify_flags);
        }
        ROW("a self-signed server certificate that is the trusted CA, common name only, 0x%04x", v);
        server_cfg_t self = { .version_min = v, .version_max = v, .leaf = own };
        c = custom(&self, own, PEER_NORMAL, 0);
        CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u verify 0x%x", c->r.state, c->r.verify_flags);
        drop(c);
    }
}

// A server whose certificate, under an intermediate with these name constraints, has these DER bytes as its alternative
// names. In every mode and version it has to be refused (an OpenSSL server does not serve some of them in TLS 1.2: then
// the client gets its alert, and only the failure is checked)
static void refused_raw(const char *what, const char *constraints, const char *san, int san_len, const char *sni)
{
    server_cfg_t cfg = { 0 };
    if (constraints) {
        cert_next_name_constraints(constraints);
    }
    cfg.inter = cert_make("raw inter", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_raw_extension(RAW_SAN, 0, san, san_len, 1);
    cfg.leaf = cert_make("raw leaf", KEY_P256, cfg.inter, NULL, 0, -DAY, 2 * DAY, "SHA256");
    roots(root256, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("%s, %s, 0x%04x", what, trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
            set_ca(root256, 7);
            server_cfg_t s = cfg;
            s.version_min = s.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = sni };
            conn_t *c = start(&s, &o, PEER_NORMAL);
            pump(c);
            CHECK(c->r.state == TLS_STATE_FAILED, "state %u", c->r.state);
            if (v == V13) {
                CHECK((c->r.fail_reason == TLS_FAIL_CERT_VERIFY) && c->r.verify_flags, "reason %u verify 0x%x",
                      c->r.fail_reason, c->r.verify_flags);
            }
            drop(c);
        }
    }
}

#define RAW(bytes) bytes, (int)sizeof(bytes) - 1

// A dNSName or iPAddress entry is primitive. With the constructed bit set the Mbed TLS library still matches it, so it
// must not be passed over by the constraints: the certificate is refused
static void rows_constructed_san(void)
{
    refused_raw("name constraints: dNSName www.leaf.test excluded (control)", "excluded;DNS:leaf.test",
                RAW("\x30\x0F\x82\x0D" "www.leaf.test"), "www.leaf.test");
    refused_raw("a constructed dNSName, its name excluded", "excluded;DNS:leaf.test",
                RAW("\x30\x0F\xA2\x0D" "www.leaf.test"), "www.leaf.test");
    refused_raw("a constructed dNSName, outside the permitted", "permitted;DNS:example.org",
                RAW("\x30\x0F\xA2\x0D" "www.leaf.test"), "www.leaf.test");
    // wolfSSL passes over such an entry altogether, and takes no address as the name asked: nothing is matched with it
    if (!env_passes_over_constructed_address()) {
        refused_raw("a constructed iPAddress excluded, beside a DNS name", "excluded;IP:10.0.0.0/255.0.0.0",
                    RAW("\x30\x11\x82\x09" "leaf.test" "\xA7\x04\x0A\x01\x02\x03"), "leaf.test");
    }
}

// Alternative names: leaf.test behind this many dNSName entries of no bytes
static int many_empty_names(uint8_t *der, int empty)
{
    int n = 2 * empty + 11, at = 0;
    der[at++] = 0x30;
    der[at++] = 0x82;
    der[at++] = (uint8_t)(n >> 8);
    der[at++] = (uint8_t)n;
    for (int i = 0; i < empty; i++) {
        der[at++] = 0x82;
        der[at++] = 0;
    }
    memcpy(der + at, "\x82\x09" "leaf.test", 11);
    return at + 11;
}

// What a list made for it can make the constraints cost: every name is walked for every extension, so each is counted
// against TLS_X509_MAX_COMPARISONS whether or not the lists hold anything, and an extension may not be repeated
static void rows_name_constraint_work(void)
{
    static const uint8_t empty[] = { 0x30, 0x00 };
    static uint8_t names[2 * 4500 + 32];
    static const struct {
        const char *name;
        int cas, repeats, names, ok;
    } t[] = {
        { "a name constraints extension twice", 1, 2, 0, 0 },
        { "521 empty name constraints extensions over 2700 names", 1, 521, 2700, 0 },
        // the root and three intermediates, each with one: 4 x 4501 counted
        { "empty name constraints over 100 names, four CAs", 3, 1, 100, 1 },
        { "empty name constraints over 4500 names, four CAs", 3, 1, 4500, 0 },
    };
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        server_cfg_t cfg = { 0 };
        cert_next_key_slot(18);
        if (t[i].cas > 1) {
            cert_next_raw_extension(RAW_NAME_CONSTRAINTS, 0, empty, sizeof(empty), 1);
        }
        cert_t *root = cert_make("work nc root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        const cert_t *issuer = root;
        for (int k = 0; k < t[i].cas; k++) {
            char cn[32];
            snprintf(cn, sizeof(cn), "work nc inter %d", k);
            cert_next_raw_extension(RAW_NAME_CONSTRAINTS, 0, empty, sizeof(empty), t[i].repeats);
            cert_next_key_slot(19 + k);
            cert_t *ca = cert_make(cn, KEY_P256, issuer, NULL, 1, -DAY, 2 * DAY, "SHA256");
            for (int m = 4; m > 0; m--) {
                cfg.more[m] = cfg.more[m - 1];
            }
            cfg.more[0] = ca;
            issuer = ca;
        }
        cert_next_raw_extension(RAW_SAN, 0, names, many_empty_names(names, t[i].names), 1);
        cfg.leaf = cert_make("work nc leaf", KEY_P256, issuer, NULL, 0, -DAY, 2 * DAY, "SHA256");
        roots(root, NULL, NULL);
        for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
            if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
                continue;
            }
            for (int v = V12; v <= V13; v++) {
                ROW("%s, %s, 0x%04x", t[i].name, trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
                set_ca(root, 7);
                server_cfg_t s = cfg;
                s.version_min = s.version_max = v;
                open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
                conn_t *c = start(&s, &o, PEER_NORMAL);
                pump(c);
                if (t[i].ok && env_takes_empty_name_constraints()) {
                    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d reason %u verify 0x%x", c->r.state,
                          c->ret, c->r.fail_reason, c->r.verify_flags);
                    drop(c);
                } else {
                    expect_failed(c, TLS_FAIL_CERT_VERIFY);
                }
            }
        }
    }
}

// An intermediate with these DER bytes as its name constraints: the server below it is refused
static void refused_constraints(const char *what, int critical, const char *der, int len)
{
    server_cfg_t cfg = { 0 };
    cert_next_raw_extension(RAW_NAME_CONSTRAINTS, critical, der, len, 1);
    cfg.inter = cert_make("raw nc inter", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg.leaf = cert_make("raw nc leaf", KEY_P256, cfg.inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    roots(root256, NULL, NULL);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("name constraints: %s, %s, 0x%04x", what, trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
            set_ca(root256, 7);
            server_cfg_t s = cfg;
            s.version_min = s.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
            conn_t *c = start(&s, &o, PEER_NORMAL);
            pump(c);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
        }
    }
}

// A list whose length says more than there is, which must not pass for an absent one, and a base that is no name in
// the form the library reads
static void rows_malformed_constraints(void)
{
    refused_constraints("a permitted list with a bad length", 1, RAW("\x30\x02\xA0\x7F"));
    refused_constraints("an excluded list with a bad length", 1, RAW("\x30\x02\xA1\x7F"));
    refused_constraints("a permitted list longer than memory", 1, RAW("\x30\x06\xA0\x84\x7F\xFF\xFF\xFF"));
    refused_constraints("an excluded constructed dNSName, not critical", 0,
                        RAW("\x30\x0F\xA1\x0D\x30\x0B\xA2\x09" "leaf.test"));
}

// A name asked that has an empty label is no host's name, whatever a certificate says: refused, constrained or not
static void rows_names_with_empty_labels(void)
{
    static const char *const asked[] = { ".leaf.test", "leaf.test..", "leaf..test" };
    for (unsigned i = 0; i < sizeof(asked) / sizeof(asked[0]); i++) {
        char san[40], what[80];
        // the SAN is what a library would match it with
        snprintf(san, sizeof(san), "DNS:%s", strstr(asked[i], "t..") ? ".leaf.test" : asked[i]);
        snprintf(what, sizeof(what), "a name asked with an empty label, %s", asked[i]);
        cert_next_name_constraints("excluded;DNS:leaf.test");
        cert_t *inter = cert_make("empty label inter", KEY_P256, root256, NULL, 1, -DAY, 2 * DAY, "SHA256");
        server_cfg_t cfg = { .inter = inter };
        cfg.leaf = cert_make("empty label leaf", KEY_P256, inter, san, 0, -DAY, 2 * DAY, "SHA256");
        roots(root256, NULL, NULL);
        for (int v = V12; v <= V13; v++) {
            ROW("%s, 0x%04x", what, v);
            set_ca(root256, 7);
            server_cfg_t s = cfg;
            s.version_min = s.version_max = v;
            open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = asked[i] };
            conn_t *c = start(&s, &o, PEER_NORMAL);
            pump(c);
            CHECK(c->r.state == TLS_STATE_FAILED, "state %u verify 0x%x", c->r.state, c->r.verify_flags);
            drop(c);
        }
    }
}

// The curve reject reason for a CA on a curve neither engine verifies with
static void rows_ca_upload_curves(void)
{
    static const struct { const char *name; key_type_t key; } ca[] = {
        { "secp521r1", KEY_P521 }, { "brainpoolP256r1", KEY_BP256 },
    };
    for (unsigned i = 0; i < sizeof(ca) / sizeof(ca[0]); i++) {
        ROW("SET_CA: a root on %s", ca[i].name);
        cert_t *top = cert_make("curve root", ca[i].key, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        uint8_t der[4096], reject = 0xAA;
        int len = cert_der(top, der, sizeof(der));
        int ret = tls_set_ca(der, len, 7, &reject);
        CHECK(ret == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_CURVE, "ret %d reject %u", ret, reject);
        tls_close_all();
    }
}

// SET_CA takes no CA whose key no handshake may use: the reject reason of a short key, for every RSA rule
static void rows_ca_upload_keys(void)
{
    static const struct { const char *name; key_type_t key; int taken; } ca[] = {
        { "exponent 3", KEY_RSA2048_E3, 1 },
        { "4096 bits", KEY_RSA4096, 1 },
        { "1024 bits", KEY_RSA1024, 0 },
        { "exponent 65539", KEY_RSA2048_E65539, 0 },
        { "a 32 bit exponent", KEY_RSA4096_E32, 0 },
        { "4608 bits", KEY_RSA4608, 0 },
    };
    for (unsigned i = 0; i < sizeof(ca) / sizeof(ca[0]); i++) {
        ROW("SET_CA: an RSA root with %s", ca[i].name);
        cert_t *top = cert_make("upload root", ca[i].key, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        uint8_t der[4096], reject = 0xAA;
        int len = cert_der(top, der, sizeof(der));
        int ret = tls_set_ca(der, len, 7, &reject);
        if (ca[i].taken) {
            CHECK(ret == ESP_OK && reject == TLS_CA_REJECT_NONE, "ret %d reject %u", ret, reject);
        } else {
            CHECK(ret == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_RSA_KEY_SHORT, "ret %d reject %u", ret, reject);
        }
        tls_close_all();
    }
}

// ---- what else one Certificate message costs ----

// Lists inside the limits, made to make the engine read the certificates again and again: CAs of a trusted root's name,
// with its key or with others, none of their signatures good. Every certificate may be read a few times, not once for
// each pair of them
static void rows_list_work(void)
{
    cert_next_key_slot(30);
    cert_t *root = cert_make("work root", KEY_RSA2048, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_key_slot(31);
    cert_t *stranger = cert_make("work root", KEY_RSA2048, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    static const int with_root_key[] = { 4, 1, 0 };
    for (unsigned k = 0; k < sizeof(with_root_key) / sizeof(with_root_key[0]); k++) {
        server_cfg_t cfg = { 0 };
        for (int i = 0; i < 5; i++) {
            cert_next_key_slot((i < with_root_key[k]) ? 30 : 32 + i);
            cfg.more[i] = cert_make("work root", KEY_RSA2048, stranger, NULL, 1, -DAY, 2 * DAY, "SHA256");
        }
        cfg.leaf = cert_make("work leaf", KEY_P256, stranger, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        roots(root, NULL, NULL);
        uint8_t pin[32];
        cert_spki_sha256(cfg.leaf, pin);
        for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
            static const char *const mode[] = { "BUNDLE", "CUSTOM", "PIN" };
            if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
                continue;
            }
            for (int v = V12; v <= V13; v++) {
                ROW("list work: %d CAs of the root's name with its key, %d with others, %s, 0x%04x", with_root_key[k],
                    5 - with_root_key[k], mode[trust], v);
                set_ca(root, 7);
                server_cfg_t one = cfg;
                one.version_min = one.version_max = v;
                open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .pin = pin, .sni = "leaf.test" };
                env_count_verifications();
                env_count_parses();
                conn_t *c = start(&one, &o, PEER_NORMAL);
                pump(c);
                int parses = env_parses(), verifications = env_verifications();
                if (trust == TLS_TRUST_PIN) {
                    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u verify 0x%x", c->r.state, c->r.verify_flags);
                } else {
                    expect_failed(c, TLS_FAIL_CERT_VERIFY);
                }
                CHECK(parses <= LIST_WORK_MAX_PARSES, "%d certificate parses", parses);
                CHECK(verifications <= 16, "%d verifications", verifications); // the budget
                if (trust == TLS_TRUST_BUNDLE && v == V13) {
                    printf("rows_list_work: %d with the root's key, BUNDLE: %d parses, %d verifications\n",
                           with_root_key[k], parses, verifications);
                }
                drop(c);
            }
        }
    }
}

static void rows_refused_chain_work(void)
{
    server_cfg_t cfg = { 0 };
    const cert_t *issuer = other_root;
    for (int i = 0; i < 5; i++) {
        char cn[24];
        snprintf(cn, sizeof(cn), "walked %d", i);
        cert_next_key_slot(11 + i);
        issuer = cfg.more[i] = cert_make(cn, KEY_P256, issuer, NULL, 1, -DAY, 2 * DAY, "SHA256");
    }
    cfg.leaf = cert_make("walked leaf", KEY_P256, issuer, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    roots(root256, NULL, NULL);
    set_ca(root256, 7);
    for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_CUSTOM; trust++) {
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (int v = V12; v <= V13; v++) {
            ROW("list work: a refused chain of five intermediates, %s, 0x%04x",
                trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
            set_ca(root256, 7);
            server_cfg_t one = cfg;
            one.version_min = one.version_max = v;
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
            env_count_parses();
            conn_t *c = start(&one, &o, PEER_NORMAL);
            pump(c);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(env_parses() <= LIST_WORK_MAX_PARSES, "%d certificate parses", env_parses());
        }
    }
}

// The public key of a server is the server's choice, and an RSA operation costs by the length of the exponent as much
// as by the modulus: 65537 at most (what certificates use; 3 is met too), and 2048 to 4096 bits, for every key in every
// mode
static void rows_rsa_limits(void)
{
    cert_t *root = cert_make("rsa limit root", KEY_RSA2048, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg = { .leaf = cert_make("e3 leaf", KEY_RSA2048_E3, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256") };
    connects("a server key with exponent 3", &cfg, root);
    static const struct { const char *name; key_type_t key; } bad[] = {
        { "exponent 65539", KEY_RSA2048_E65539 },
        { "a 32 bit exponent", KEY_RSA4096_E32 },
        { "4608 bits", KEY_RSA4608 },
        { "1024 bits", KEY_RSA1024 },
        { "2040 bits", KEY_RSA2040 },
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char what[120];
        cert_t *end = cert_make("big key leaf", bad[i].key, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cert_t *inter = cert_make("big key inter", bad[i].key, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_t *under = cert_make("under big key", KEY_P256, inter, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        cert_t *top = cert_make("big key root", bad[i].key, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_t *below = cert_make("under big root", KEY_P256, top, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        const struct { const char *where; server_cfg_t cfg; const cert_t *root; } at[] = {
            { "the server's own key", { .leaf = end }, root },
            { "an intermediate's key", { .leaf = under, .inter = inter }, root },
            { "a trusted root's key", { .leaf = below }, top },
        };
        for (unsigned k = 0; k < sizeof(at) / sizeof(at[0]); k++) {
            roots(at[k].root, NULL, NULL);
            uint8_t der[4096], reject = 0;
            int len = cert_der(at[k].root, der, sizeof(der));
            int uploaded = tls_set_ca(der, len, 7, &reject) == ESP_OK;
            CHECK(uploaded == (at[k].root == root), "SET_CA with %s: taken %d, reject %u", bad[i].name, uploaded, reject);
            for (int trust = TLS_TRUST_BUNDLE; trust <= TLS_TRUST_PIN; trust++) {
                static const char *const mode[] = { "BUNDLE", "CUSTOM", "PIN" };
                if (((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) || ((trust == TLS_TRUST_CUSTOM) && !uploaded) ||
                    ((trust == TLS_TRUST_PIN) && (k != 0))) {
                    continue;
                }
                for (int v = V12; v <= V13; v++) {
                    snprintf(what, sizeof(what), "%s: %s", at[k].where, bad[i].name);
                    ROW("RSA limits: %s, %s, 0x%04x", what, mode[trust], v);
                    server_cfg_t one = at[k].cfg;
                    one.version_min = one.version_max = v;
                    uint8_t pin[32];
                    cert_spki_sha256(one.leaf, pin);
                    open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .pin = pin, .sni = "leaf.test" };
                    conn_t *c = start(&one, &o, PEER_NORMAL);
                    pump(c);
                    expect_failed(c, TLS_FAIL_CERT_VERIFY);
                    CHECK(c->r.verify_flags != 0, "verify 0x%x", c->r.verify_flags);
                    // The server's own key: the same answer in every mode, on both engines
                    CHECK(k != 0 || c->r.verify_flags == VERIFY_BAD_KEY, "verify 0x%x", c->r.verify_flags);
                    drop(c);
                }
            }
        }
    }
}

// A certificate that names a server by no DNS name is matched by no common name, and a date that is none is refused
static void rows_leaf_form(void)
{
    server_cfg_t cfg = { 0 };
    cfg.leaf = cert_make("leaf.test", KEY_P256, root256, "email:admin@leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    refused("a common name beside a SAN of an e-mail address only", &cfg, root256, VERIFY_NAME);
    cfg.leaf = cert_make("leaf.test", KEY_P256, root256, "IP:192.168.1.2", 0, -DAY, 2 * DAY, "SHA256");
    refused("a common name beside a SAN of an address only", &cfg, root256, VERIFY_NAME);
    cfg.leaf = cert_make("leaf.test", KEY_P256, root256, "other.test", 0, -DAY, 2 * DAY, "SHA256");
    refused("a common name beside a SAN of another name", &cfg, root256, VERIFY_NAME);
    cfg.leaf = cert_make("leaf.test", KEY_P256, root256, NULL, 0, -DAY, 2 * DAY, "SHA256");
    for (int v = V12; v <= V13; v++) {
        ROW("a common name and no SAN, 0x%04x", v);
        server_cfg_t one = cfg;
        one.version_min = one.version_max = v;
        conn_t *c = custom(&one, root256, PEER_NORMAL, 0);
        CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u verify 0x%x", c->r.state, c->r.verify_flags);
        drop(c);
    }
    static const char *const dates[] = { "20991330000000Z", "20990100000000Z", "20990132000000Z", "20990101240000Z",
                                         "20990101006000Z", "2099010100000aZ" };
    for (unsigned i = 0; i < sizeof(dates) / sizeof(dates[0]); i++) {
        char what[80];
        snprintf(what, sizeof(what), "a server certificate with notAfter %s", dates[i]);
        cert_next_not_after(dates[i]);
        cfg.leaf = cert_make("bad date", KEY_P256, root256, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        for (int v = V12; v <= V13; v++) {
            ROW("%s, 0x%04x", what, v);
            server_cfg_t one = cfg;
            one.version_min = one.version_max = v;
            conn_t *c = custom(&one, root256, PEER_NORMAL, 0);
            CHECK(c->r.state == TLS_STATE_FAILED, "state %u", c->r.state);
            drop(c);
        }
    }
}

// The server shows the certificate of the trusted CA, or an older issue of it, as its own: nothing that is passed over
// above the server's certificate is passed over there
static void rows_ca_as_server(void)
{
    static const struct { const char *name, *md; long from, to; uint32_t bits; } own[] = {
        { "a SHA-1 self-signed CA", "SHA1", -DAY, 2 * DAY, VERIFY_BAD_MD },
        { "an expired issue of the CA", "SHA256", -10 * DAY, -DAY, VERIFY_EXPIRED },
        { "an issue of the CA not yet valid", "SHA256", 10 * DAY, 20 * DAY, VERIFY_FUTURE },
    };
    for (unsigned i = 0; i < sizeof(own) / sizeof(own[0]); i++) {
        cert_next_key_slot(13);
        cert_t *ca = cert_make("shown ca", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        cert_next_key_slot(13);
        SHAPE(.key_usage = "critical,digitalSignature,keyCertSign"); // a server has to be able to sign with it
        server_cfg_t cfg = { .leaf = cert_make("shown ca", KEY_P256, NULL, "leaf.test", 1, own[i].from, own[i].to,
                                               own[i].md) };
        roots(ca, NULL, NULL);
        char what[80];
        snprintf(what, sizeof(what), "%s as the server's certificate", own[i].name);
        for (int v = V12; v <= V13; v++) {
            ROW("%s, 0x%04x", what, v);
            server_cfg_t one = cfg;
            one.version_min = one.version_max = v;
            conn_t *c = custom(&one, ca, PEER_NORMAL, 0);
            expect_failed(c, TLS_FAIL_CERT_VERIFY);
            CHECK(c->r.verify_flags & own[i].bits, "verify 0x%x, want 0x%x", c->r.verify_flags, own[i].bits);
        }
    }
    ROW("SET_CA refused: a server certificate");
    uint8_t der[4096], reject = 0xAA;
    int n = cert_der(leaf256, der, sizeof(der));
    int ret = tls_set_ca(der, n, 7, &reject);
    CHECK(ret == ESP_ERR_INVALID_ARG && reject == TLS_CA_REJECT_NOT_CA, "ret %d reject %u", ret, reject);
}

// Every allocation of a handshake that must be refused fails in turn: none of them may bring it up
static void sweep(const char *what, const server_cfg_t *cfg, const cert_t *ca, int trust)
{
    roots(ca, NULL, NULL);
    for (int v = V12; v <= V13; v++) {
        int n = 1, up = 0, failed = 1;
        ROW("allocations failing: %s, %s, 0x%04x", what, trust == TLS_TRUST_BUNDLE ? "BUNDLE" : "CUSTOM", v);
        if ((trust == TLS_TRUST_BUNDLE) && !env_has_bundle()) {
            continue;
        }
        for (; failed && (n < 4000); n++) {
            if (trust == TLS_TRUST_CUSTOM) {
                set_ca(ca, 7); // tls_close_all() drops it
            }
            server_cfg_t one = *cfg;
            one.version_min = one.version_max = v;
            conn_t *c = &conns[0];
            server_free(c->srv);
            memset(c, 0, sizeof(*c));
            c->tag = ++next_tag;
            c->srv = server_new(&one);
            open_t o = { .trust = (uint8_t)trust, .ca_tag = 7, .sni = "leaf.test" };
            uint8_t reason = 0;
            env_fail_allocation(n);
            if (open_raw(0, c->tag, &o, &reason) == ESP_OK) {
                pump(c);
            }
            failed = env_fail_allocation(0);
            up += c->r.state == TLS_STATE_ESTABLISHED;
            tls_close_all();
        }
        CHECK(!up, "%d of %d came up", up, n - 1);
        CHECK(n < 4000, "the sweep did not end");
        CHECK(n > 100, "the sweep ended after %d allocations: the handshake was not reached", n - 1);
    }
}

static void rows_allocations(void)
{
    if (env_fail_allocation(0) < 0) {
        return;
    }
    cert_t *root = cert_make("sweep root", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_t *stale = cert_make("sweep inter", KEY_P256, root, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_t *beside = cert_make("sweep beside", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg = { .leaf = cert_make("sweep leaf", KEY_P256, stale, "leaf.test", 0, -DAY, 2 * DAY, "SHA256"),
                         .inter = stale, .more = { beside } };
    sweep("an expired intermediate", &cfg, root, TLS_TRUST_CUSTOM);
    sweep("an expired intermediate", &cfg, root, TLS_TRUST_BUNDLE);
    SHAPE(.key_usage = "critical,digitalSignature");
    cert_t *no_sign = cert_make("sweep no sign", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ .leaf = cert_make("sweep leaf 2", KEY_P256, no_sign, "leaf.test", 0, -DAY, 2 * DAY,
                                            "SHA256"), .inter = no_sign };
    sweep("an intermediate without keyCertSign", &cfg, root, TLS_TRUST_CUSTOM);
    cert_next_eku("codeSigning");
    cert_t *purpose = cert_make("sweep signing", KEY_P256, root, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ .leaf = cert_make("sweep leaf 3", KEY_P256, purpose, "leaf.test", 0, -DAY, 2 * DAY,
                                            "SHA256"), .inter = purpose };
    sweep("an intermediate for code signing", &cfg, root, TLS_TRUST_CUSTOM);
    cfg = (server_cfg_t){ .leaf = cert_make("sweep mail", KEY_P256, root, "email:a@leaf.test", 0, -DAY, 2 * DAY,
                                            "SHA256") };
    sweep("a name of the common name only, beside an e-mail address", &cfg, root, TLS_TRUST_CUSTOM);
    cert_next_not_after("20991330000000Z");
    cfg.leaf = cert_make("sweep month", KEY_P256, root, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
    sweep("month 13", &cfg, root, TLS_TRUST_CUSTOM);
    cert_next_key_slot(2);
    cert_t *limit_root = with_ids("sweep limit root", 1, NULL, NULL, NULL);
    cert_t *s = with_ids("sweep limited", 2, limit_root, "critical,CA:TRUE,pathlen:1", NULL);
    cert_t *renewed = with_ids("sweep limited", 3, s, NULL, NULL);
    cert_t *x = with_ids("sweep x", 4, renewed, NULL, NULL);
    cert_t *y = with_ids("sweep y", 5, x, NULL, NULL);
    cfg = (server_cfg_t){ .leaf = with_ids("sweep deep", 6, y, NULL, "leaf.test"), .more = { y, x, renewed, s } };
    sweep("a path length under a renewed key", &cfg, limit_root, TLS_TRUST_CUSTOM);
    SHAPE(.key_usage = "critical,digitalSignature");
    cert_t *entry = cert_make("sweep entry", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ .leaf = cert_make("sweep leaf 4", KEY_P256, entry, "leaf.test", 0, -DAY, 2 * DAY, "SHA256") };
    sweep("a table entry without keyCertSign", &cfg, entry, TLS_TRUST_BUNDLE);

    ROW("after the allocation sweeps");
    conn_t *c = custom(&(server_cfg_t){ .version_min = V13, .version_max = V13, .leaf = leaf256, .inter = inter256 },
                       root256, PEER_NORMAL, 0);
    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u", c->r.state);
    drop(c);
}

// The bytes of a server's certificate, cut short and altered, given to what reads them before the library does
static void rows_hostile_bytes(void)
{
    uint8_t der[4096];
    int n = cert_der(leaf256, der, sizeof(der));
    ROW("issuer lookup on hostile bytes");
    CHECK(env_fuzz_certificate(der, n) == 0, "out of bounds");
}

static void exact(const char *what, const server_cfg_t *cfg, const cert_t *ca, uint32_t flags)
{
    for (int v = V12; v <= V13; v++) {
        ROW("%s, 0x%04x", what, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        conn_t *c = custom(&one, ca, PEER_NORMAL, 0);
        expect_failed(c, TLS_FAIL_CERT_VERIFY);
        CHECK(c->r.verify_flags == flags, "verify 0x%x, want 0x%x", c->r.verify_flags, flags);
    }
}

static void rows_selection(void)
{
    // A table root that signed nothing here has the name of the chain's intermediate: it must not stand in its way
    cert_t *signer = cert_make("sel signer", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_key_slot(1);
    cert_t *unrelated = cert_make("sel shared", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_key_slot(2);
    cert_t *named_alike = cert_make("sel shared", KEY_P256, signer, NULL, 1, -DAY, 2 * DAY, "SHA256");
    server_cfg_t cfg = { .inter = named_alike,
                         .leaf = cert_make("sel leaf", KEY_P256, named_alike, "leaf.test", 0, -DAY, 2 * DAY, "SHA256") };
    roots(signer, unrelated, NULL);
    bundle("an unrelated table root with the name of the intermediate", &cfg, 0);

    roots(signer, NULL, NULL);
    cert_t *stranger = cert_make("sel stranger", KEY_P256, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cfg = (server_cfg_t){ .leaf = cert_make("sel old", KEY_P256, stranger, "leaf.test", 0, -10 * DAY, -DAY, "SHA256") };
    bundle("an expired leaf under a root not in the table", &cfg, VERIFY_EXPIRED | VERIFY_NOT_TRUSTED);

    // The key identifier says which of two issuers of one name signed: that one is judged, however the other looks
    cert_next_key_slot(3);
    cert_next_key_ids(NULL);
    cert_t *stale = cert_make("sel twin", KEY_P256, signer, NULL, 1, -10 * DAY, -DAY, "SHA256");
    cert_next_key_slot(4);
    cert_next_key_ids(NULL);
    cert_t *good = cert_make("sel twin", KEY_P256, signer, NULL, 1, -DAY, 2 * DAY, "SHA256");
    cert_next_key_ids(NULL);
    cfg = (server_cfg_t){ .inter = stale, .more = { good },
                          .leaf = cert_make("sel under stale", KEY_P256, stale, "leaf.test", 0, -DAY, 2 * DAY,
                                            "SHA256") };
    exact("the signing intermediate expired, a good one of its name and another key beside it", &cfg, signer,
          env_reports_signing_issuer() ? VERIFY_EXPIRED : VERIFY_NOT_TRUSTED);

    // The signature that is one too many for the handshake is the server's own, in CertificateVerify
    if (env_caps_chain()) {
        cert_next_key_slot(5);
        cert_t *big = cert_make("sel big root", KEY_RSA4096, NULL, NULL, 1, -DAY, 2 * DAY, "SHA256");
        const cert_t *ca = big;
        cfg = (server_cfg_t){ 0 };
        for (int i = 0; i < 4; i++) {
            char cn[24];
            snprintf(cn, sizeof(cn), "sel big %d", i);
            cert_next_key_slot(6 + i);
            ca = cfg.more[3 - i] = cert_make(cn, KEY_RSA4096, ca, NULL, 1, -DAY, 2 * DAY, "SHA256");
        }
        cert_next_key_slot(10);
        cfg.leaf = cert_make("sel big leaf", KEY_RSA4096, ca, "leaf.test", 0, -DAY, 2 * DAY, "SHA256");
        exact("the signature of the handshake beyond the budget", &cfg, big, VERIFY_NOT_TRUSTED);
    }
}

// A field engine that does not answer as it should is not the server's certificate
static void rows_engine_fault(void)
{
    if (!env_engine_fault(0)) {
        return;
    }
    set_ca(root256, 7);
    for (int v = V12; v <= V13; v++) {
        ROW("an engine fault during the handshake, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf256);
        open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        env_engine_fault(1);
        pump(c);
        env_engine_fault(0);
        expect_failed(c, TLS_FAIL_NONE);
    }
}

// One group of rows, with what it counted
#define GROUP(rows) do { int c0 = checks, f0 = failures; rows(); \
                         printf("group %-28s %4d checks, %d failures\n", #rows, checks - c0, failures - f0); } while (0)

int main(void)
{
    env_init();
    now = (uint32_t)time(NULL);
    env_set_clock(now);
    make_pki();

    GROUP(rows_api);
    GROUP(rows_ca);
    GROUP(rows_suites_groups);
    GROUP(rows_client_hello);
    GROUP(rows_large_records);
    GROUP(rows_ems);
    GROUP(rows_signatures);
    GROUP(rows_certificates);
    GROUP(rows_ca_dates);
    GROUP(rows_same_key_intermediate);
    GROUP(rows_names_and_use);
    GROUP(rows_name_constraints);
    GROUP(rows_weak_and_forged);
    GROUP(rows_client_certificate);
    GROUP(rows_pin);
    GROUP(rows_multi_fault);
    GROUP(rows_bundle);
    GROUP(rows_bundle_fake_root);
    GROUP(rows_bundle_chains);
    GROUP(rows_bundle_memory);
    GROUP(rows_versions_alerts);
    GROUP(rows_entropy_mid_handshake);
    GROUP(rows_abort_slots_steps);
    GROUP(rows_retry);
    GROUP(rows_no_common_group);
    GROUP(rows_tls12_policy);
    GROUP(rows_record_sizes);
    GROUP(rows_chains);
    GROUP(rows_sha512_preferred);
    GROUP(rows_p521);
    GROUP(rows_sha1);
    GROUP(rows_trust);
    GROUP(rows_server_names);
    GROUP(rows_unneeded);
    GROUP(rows_size);
    GROUP(rows_undecodable);
    GROUP(rows_unreadable_extra);
    GROUP(rows_table_entry_no_ca);
    GROUP(rows_path_length);
    GROUP(rows_renewed);
    GROUP(rows_root_path_length);
    GROUP(rows_rsa_limits);
    GROUP(rows_leaf_form);
    GROUP(rows_ca_as_server);
    GROUP(rows_allocations);
    GROUP(rows_hostile_bytes);
    GROUP(rows_ca_purpose);
    GROUP(rows_name_constraint_forms);
    GROUP(rows_name_constraint_common_name);
    GROUP(rows_constructed_san);
    GROUP(rows_name_constraint_work);
    GROUP(rows_malformed_constraints);
    GROUP(rows_names_with_empty_labels);
    GROUP(rows_ca_upload_keys);
    GROUP(rows_ca_upload_curves);
    GROUP(rows_list_work);
    GROUP(rows_refused_chain_work);
    GROUP(rows_selection);
    GROUP(rows_engine_fault);
    tls_close_all();
    for (int i = 0; i < 2; i++) {
        server_free(conns[i].srv);
    }
    printf("engine_table: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
