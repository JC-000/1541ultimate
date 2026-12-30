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
#define VERIFY_BAD_MD      0x4000u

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
    if (ct_len) {
        note_records(c, out, ct_len, !c->hello_len);
        if (!c->hello_len) {
            memcpy(c->hello, out, ct_len);
            c->hello_len = ct_len;
            if (c->peer == PEER_DOWNGRADE) {
                hide_supported_versions(out, ct_len);
            }
        }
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
        expect_up(c, suite[i].version, suite[i].id, 0x001D, suite[i].version == V12, leaf);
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
        expect_up(c, V12, 0, 29, 1, leaf);
        drop(c);
        ROW("TLS 1.2 %s server without the extended master secret: accepted, ems 0", rsa ? "RSA" : "ECDSA");
        cfg.no_ems = 1;
        c = custom(&cfg, rsa ? root_rsa : root256, PEER_NORMAL, 0);
        expect_up(c, V12, 0, 29, 0, leaf);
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
            expect_up(c, sig[i].version, 0, 29, sig[i].version == V12, sig[i].leaf);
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

static void rows_client_hello(void)
{
    static const uint16_t all[] = { 0x1303, 0x1302, 0x1301, 0xCCA8, 0xCCA9, 0xC02C, 0xC030, 0xC02B, 0xC02F };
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
        int want = only13 ? 3 : 9;
        CHECK(n == want && !memcmp(h.suites, all, (size_t)want * 2), "%d suites, first %04X", n, h.suites[0]);
        CHECK(h.n_groups == 3 && h.groups[0] == 29 && h.groups[1] == 23 && h.groups[2] == 24, "%d groups",
              h.n_groups);
        CHECK(h.n_key_share_ext == 1 && h.n_shares == 1 && h.shares[0] == 29 && h.share_len[0] == 32,
              "%d key_share extensions, %d shares, first %u of %d bytes", h.n_key_share_ext, h.n_shares, h.shares[0],
              h.share_len[0]);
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
    env_set_roots(p, len, n);
}

// A BUNDLE connection that must come up (flags 0) or be refused with exactly these verify bits
static void bundle(const char *name, const server_cfg_t *cfg, uint32_t flags)
{
    for (int v = V12; v <= V13; v++) {
        ROW("BUNDLE: %s, 0x%04x", name, v);
        server_cfg_t one = *cfg;
        one.version_min = one.version_max = v;
        open_t o = { .trust = TLS_TRUST_BUNDLE, .sni = "leaf.test" };
        conn_t *c = start(&one, &o, PEER_NORMAL);
        pump(c);
        if (!flags) {
            expect_up(c, v, 0, 29, v == V12, one.leaf);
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
    if (!env_has_bundle()) {
        return;
    }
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
    roots(NULL, NULL, NULL);
    cfg = server_of(V13, leaf256);
    bundle("an empty table", &cfg, VERIFY_NOT_TRUSTED);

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
    roots(twin_a, NULL, NULL);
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

static void rows_pin(void)
{
    uint8_t pin[32];
    cert_spki_sha256(leaf_wrong_name, pin);
    for (int v = V12; v <= V13; v++) {
        ROW("PIN: the right key, wrong name, unknown root, 0x%04x", v);
        server_cfg_t cfg = server_of(v, leaf_wrong_name);
        open_t o = { .trust = TLS_TRUST_PIN, .pin = pin, .sni = "leaf.test" };
        conn_t *c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        expect_up(c, v, 0, 29, v == V12, leaf_wrong_name);
        drop(c);

        ROW("PIN: another key, 0x%04x", v);
        cfg = server_of(v, leaf384);
        c = start(&cfg, &o, PEER_NORMAL);
        pump(c);
        expect_failed(c, TLS_FAIL_PIN_MISMATCH);
    }
    ROW("PIN without a name");
    server_cfg_t cfg = server_of(V13, leaf_wrong_name);
    open_t o = { .trust = TLS_TRUST_PIN, .pin = pin };
    conn_t *c = start(&cfg, &o, PEER_NORMAL);
    pump(c);
    CHECK(c->r.state == TLS_STATE_ESTABLISHED, "state %u ret %d", c->r.state, c->ret);
    CHECK(!strcmp(server_sni(c->srv), ""), "SNI sent");
    drop(c);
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
    for (int after = 0; after < 2; after++) {
        for (int v = V12; v <= V13; v++) {
            ROW("entropy source dies %s, 0x%04x", after ? "after the ClientHello" : "before the first step", v);
            set_ca(root256, 7);
            open_t o = { .trust = TLS_TRUST_CUSTOM, .ca_tag = 7, .sni = "leaf.test" };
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
    ROW("and the next session works again");
    server_cfg_t cfg = server_of(V13, leaf256);
    conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
    expect_up(c, V13, 0, 29, 0, leaf256);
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
    expect_up(c0, V13, 0, 29, 0, leaf256);
    expect_up(c1, V13, 0, 29, 0, leaf256);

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
    expect_up(c0, V13, 0, 29, 0, leaf256);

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
                    CHECK(a.n_shares == 1 && a.shares[0] == 29 && a.share_len[0] == 32, "first share");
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
    for (unsigned i = 0; i < sizeof(group13) / sizeof(group13[0]); i++) {
        ROW("a TLS 1.3 server with %s only", group13[i]);
        if (env_has_hybrid() && strstr(group13[i], "MLKEM")) {
            continue;
        }
        server_cfg_t cfg = server_of(V13, leaf256);
        cfg.groups = group13[i];
        conn_t *c = custom(&cfg, root256, PEER_NORMAL, 0);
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
        expect_up(c, V12, pick[i].want, 29, 1, leaf);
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
        expect_up(c, V12, 0, 29, 1, leaf);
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
            expect_up(c, suite[s].version, suite[s].id, 29, suite[s].version == V12, leaf256);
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
    expect_up(c, version, 0, 29, version == V12, k->leaf);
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
            expect_up(c, V12, 0, 29, 1, leaf);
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
        expect_up(c, v, 0, 29, v == V12, leaf256);
        drop(c);
        ROW("secp521r1: the same in the middle of the list, 0x%04x", v);
        cfg.more[1] = inter256;
        c = custom(&cfg, root256, PEER_NORMAL, 0);
        expect_up(c, v, 0, 29, v == V12, leaf256);
        drop(c);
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
    expect_failed(c, TLS_FAIL_NONE);
    CHECK(c->r.alert_in == 40, "alert %u", c->r.alert_in);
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
#define VERIFY_KEY_USAGE 0x800u
#define VERIFY_BAD_KEY   0x10000u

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
        expect_failed(c, TLS_FAIL_NONE);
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
    refused("nine intermediates: a list past the guard's limit", &cfg, root, 0x100u);

    static const struct { const char *name; cert_shape_t shape; } upload[] = {
        { "keyUsage without keyCertSign", { .key_usage = "critical,digitalSignature" } },
        { "CA:FALSE with keyCertSign", { .constraints = "critical,CA:FALSE" } },
        { "no basicConstraints", { .constraints = "" } },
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
        expect_up(c, v, 0, 29, v == V12, leaf256);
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

int main(void)
{
    env_init();
    now = (uint32_t)time(NULL);
    env_set_clock(now);
    make_pki();

    rows_api();
    rows_ca();
    rows_suites_groups();
    rows_client_hello();
    rows_large_records();
    rows_ems();
    rows_signatures();
    rows_certificates();
    rows_pin();
    rows_bundle();
    rows_versions_alerts();
    rows_entropy_mid_handshake();
    rows_abort_slots_steps();
    rows_retry();
    rows_no_common_group();
    rows_tls12_policy();
    rows_record_sizes();
    rows_chains();
    rows_sha512_preferred();
    rows_p521();
    rows_sha1();
    rows_trust();
    tls_close_all();
    for (int i = 0; i < 2; i++) {
        server_free(conns[i].srv);
    }
    printf("engine_table: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
