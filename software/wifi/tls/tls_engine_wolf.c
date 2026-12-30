/* tls_engine_wolf.c: tls_engine.h on wolfSSL, for the soft-CPU TLS client: a TLS 1.3 client with the hardened TLS 1.2
 * fallback of tls_engine.c, whose answers (fail reasons, verify bits, alerts, stats) it gives. Connections are made and
 * driven through the glue only (system/wolf_ecc_cb.h). The bio callbacks never block. Everything runs on one task.
 *
 * Needs, from the start-up code: wolfSSL_Init() and wolf_ecc_register(); from the build: software/system/tls_port
 * (tls_port_wolf.c, tls_port_time_us()) and wolf_glue_time().
 *
 * Trust modes CUSTOM, BUNDLE (the root table of system/trust_roots, the roots picked when the server's certificates
 * are there: roots_wolf.h) and PIN. */
#include <string.h>
#include <stdlib.h>
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "cmd_buffer.h"
#include "wifi_modem.h"
#include "tls_rng_gate.h"
#include "sntp.h"
#include "tls_engine.h"
#include "tls_port.h"
#include "wolf_ecc_cb.h"
#include "roots_wolf.h"
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/memory.h>

#ifndef TLS_IN_BUF_SIZE // a host test shrinks it to reach a full input buffer while handshaking
#define TLS_IN_BUF_SIZE  (2 * TLS_STEP_IN_MAX) // unread ciphertext from the Ultimate
#endif
#define TLS_OUT_BUF_SIZE 2048                  // ciphertext not yet collected by a step
#define TLS_ALERT_ROOM   64                    // step room kept free of plaintext for an alert
#define TLS_RECORD_ROOM  64                    // more than a record adds to its plaintext
#define TLS_PATH_MAX     10                    // the server's certificate and the library's nine intermediates
#define TLS_SH_MAX       2048                  // the server's first message, read for its version

_Static_assert(TLS_OUT_BUF_SIZE > TLS_STEP_IN_MAX + TLS_RECORD_ROOM, "one step of plaintext must fit the output buffer");

// The verify bits the Ultimate decodes: mbedTLS's numbers
#define VERIFY_EXPIRED      0x00000001u
#define VERIFY_NAME         0x00000004u
#define VERIFY_NOT_TRUSTED  0x00000008u
#define VERIFY_FUTURE       0x00000200u
#define VERIFY_KEY_USAGE     0x00000800u
#define VERIFY_EXT_KEY_USAGE 0x00001000u
#define VERIFY_OTHER        0x00000100u // a certificate list over the limits of wolf_ecc_cb.h
#define VERIFY_BAD_MD       0x00004000u
#define VERIFY_BAD_KEY      0x00010000u
#define VERIFY_NEVER_RAN    0xFFFFFFFFu

typedef struct {
    WOLFSSL_CTX *ctx;          // one per session: the glue allows one connection object per context
    WOLFSSL *ssl;
    uint16_t tag;
    uint8_t trust;
    uint8_t opts;
    wolf_ecc_pin_t pin;        // PIN: the glue's verify callback fills it
    roots_wolf_t roots;        // BUNDLE: what the table gave
    wolf_ecc_anchors_t anchors;
    wolf_ecc_budget_t budget;  // the signatures of this handshake
    uint8_t anchor[TLS_CA_MAX_LEN]; // the CUSTOM CA this session was opened with
    int anchor_len;
    uint32_t anchor_dates;     // VERIFY_EXPIRED or VERIFY_FUTURE: the anchor was not loaded for its dates
    char name[TLS_SNI_MAX_LEN + 1];
    uint8_t name_refused;      // no name the library matches a certificate against: the first step says 94
    // What the certificate check told (cert_seen)
    int cert_error;            // of the first certificate refused, 0: none
    uint32_t cert_flags;
    uint8_t anchor_named;      // the way up from the server's certificate ends at the anchor's name
    uint8_t *top;              // with anchor_dates: a copy of the certificate that names it, its signature unchecked
    int top_len;
    // BUNDLE: copies of the way from the server's certificate up to the first one that names a root outside its dates,
    // their signatures unchecked
    uint8_t *path[TLS_PATH_MAX];
    int path_len[TLS_PATH_MAX];
    int path_count;
    uint8_t root_dates;        // ROOTS_WOLF_*: of such a root, once the signatures up to it have been found to hold
    uint8_t leaf_seen;
    wolf_ecc_list_walk_t walk; // over what is received: the length of a certificate list in the clear (TLS 1.2)
    // The server's first handshake message, until it has been read (sh_note)
    uint8_t *sh;
    int sh_len;
    uint16_t sh_version;       // what it chose, 0 until read
    uint8_t sh_supported_versions;
    uint8_t sh_sentinel;       // its random ends in the RFC 8446 4.1.3 downgrade mark
    tls_session_stats_t stats;
    int in_off;
    int in_len;
    int out_len;
    uint8_t alert_out;         // of a fatal alert sent in the clear
    uint8_t in_buf[TLS_IN_BUF_SIZE];
    uint8_t out_buf[TLS_OUT_BUF_SIZE];
} tls_session_t;

static const char *TAG = "tls";
static tls_session_t *sessions[TLS_MAX_SESSIONS];
static uint8_t custom_ca[TLS_CA_MAX_LEN];
static int custom_ca_len;
static uint16_t custom_ca_tag;

// wolfSSL hands over whole records unless this takes less than it was given, so a plaintext alert is seen whole
static int tls_bio_send(WOLFSSL *ssl, char *buf, int len, void *ctx)
{
    tls_session_t *s = (tls_session_t *)ctx;
    const uint8_t *b = (const uint8_t *)buf;
    int room = TLS_OUT_BUF_SIZE - s->out_len;
    (void)ssl;
    for (int p = 0; p + 7 <= len; p += 5 + ((b[p + 3] << 8) | b[p + 4])) {
        // An alert record of two bytes is not encrypted
        if ((b[p] == 21) && (b[p + 3] == 0) && (b[p + 4] == 2) && (b[p + 5] == 2)) {
            s->alert_out = b[p + 6];
        }
    }
    if (room == 0) {
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    if (len > room) {
        len = room;
    }
    memcpy(s->out_buf + s->out_len, buf, len);
    s->out_len += len;
    return len;
}

static int tls_bio_recv(WOLFSSL *ssl, char *buf, int len, void *ctx)
{
    tls_session_t *s = (tls_session_t *)ctx;
    int avail = s->in_len - s->in_off;
    (void)ssl;
    if (avail == 0) {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
    if (len > avail) {
        len = avail;
    }
    memcpy(buf, s->in_buf + s->in_off, len);
    s->in_off += len;
    return len;
}

static uint32_t verify_bits_of(int faults)
{
    uint32_t bits = 0;
    if (faults & WOLF_ECC_CERT_NAME) {
        bits |= VERIFY_NAME;
    }
    if (faults & WOLF_ECC_CERT_EXPIRED) {
        bits |= VERIFY_EXPIRED;
    }
    if (faults & WOLF_ECC_CERT_FUTURE) {
        bits |= VERIFY_FUTURE;
    }
    if (faults & WOLF_ECC_CERT_KEY_USAGE) {
        bits |= VERIFY_KEY_USAGE;
    }
    if (faults & WOLF_ECC_CERT_EXT_KEY_USAGE) {
        bits |= VERIFY_EXT_KEY_USAGE;
    }
    return bits;
}

// Copies the certificates of walked[] for tls_classify(). Without memory none: the chain is then only not trusted
static void keep_path(tls_session_t *s, const WOLFSSL_BUFFER_INFO *certs, const int *walked, int count)
{
    for (int i = 0; i < count; i++) {
        const WOLFSSL_BUFFER_INFO *c = &certs[walked[i]];
        s->path[i] = (uint8_t *)XMALLOC(c->length, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (!s->path[i]) {
            return; // path_count stays 0; tls_free() frees what there is
        }
        memcpy(s->path[i], c->buffer, c->length);
        s->path_len[i] = (int)c->length;
    }
    s->path_count = count;
}

// Whether a root outside its dates completes the way that was kept: every signature up to it holds. Checked after the
// handshake call, not this deep in it (as for the CUSTOM CA)
static int dated_root_of_path(const tls_session_t *s)
{
    int n = s->path_count;
    for (int i = 0; i + 1 < n; i++) {
        if (!wolf_ecc_signed_by(s->path[i], s->path_len[i], s->path[i + 1], s->path_len[i + 1])) {
            return 0;
        }
    }
    return n ? roots_wolf_dated_signer(s->roots.table, s->path[n - 1], s->path_len[n - 1]) : 0;
}

// Follows the issuer names from the server's certificate towards the anchor, through what the server sent: the dates
// of the issuers on the way count, as in tls_engine.c, and anchor_named says whether the way ends at the anchor. The
// anchor is the uploaded CA or, with BUNDLE, a root of the table: what the server sent beyond it is not on the way
static void note_path(tls_session_t *s, const WOLFSSL_BUFFER_INFO *certs, int count)
{
    int at = 0;
    int walked[TLS_PATH_MAX], kept = 0;
    for (int step = 0; step < count; step++) {
        const WOLFSSL_BUFFER_INFO *c = &certs[at];
        if (step < TLS_PATH_MAX) {
            walked[step] = at;
        }
        if (s->trust == TLS_TRUST_BUNDLE) {
            int roots = roots_wolf_issuers(s->roots.table, c->buffer, c->length);
            // The dated root nearest to the server's certificate
            if ((roots & (ROOTS_WOLF_EXPIRED | ROOTS_WOLF_FUTURE)) && !kept && (step < TLS_PATH_MAX)) {
                keep_path(s, certs, walked, step + 1);
                kept = 1;
            }
            if (roots & ROOTS_WOLF_IN_DATE) {
                return;
            }
        }
        if (roots_wolf_names_issuer(c->buffer, c->length, s->anchor, (size_t)s->anchor_len)) {
            s->anchor_named = 1;
            // With the anchor left out for its dates the library has not tried this signature, and a namesake's is
            // not the anchor's. Checked after the handshake call (tls_classify), not this deep in it
            if (s->anchor_dates && (s->top = (uint8_t *)XMALLOC(c->length, NULL, DYNAMIC_TYPE_TMP_BUFFER))) {
                memcpy(s->top, c->buffer, c->length);
                s->top_len = (int)c->length;
            }
            return;
        }
        int next = 0;
        for (int i = 1; (i < count) && !next; i++) {
            if ((i != at) && roots_wolf_names_issuer(c->buffer, c->length, certs[i].buffer, certs[i].length)) {
                next = i;
            }
        }
        if (!next) {
            return;
        }
        at = next;
        int faults = wolf_ecc_cert_faults(certs[at].buffer, certs[at].length, NULL);
        if (faults > 0) {
            s->cert_flags |= verify_bits_of(faults & (WOLF_ECC_CERT_EXPIRED | WOLF_ECC_CERT_FUTURE));
        }
    }
}

// The glue's certificate observer: what the Ultimate is told about the server's certificate. It cannot change a verdict.
static void cert_seen(void *arg, int accepted, int error, int depth, const WOLFSSL_BUFFER_INFO *certs, int count)
{
    tls_session_t *s = (tls_session_t *)arg;
    if (count < 1) {
        return;
    }
    if (accepted) {
        if ((depth == 0) && !s->leaf_seen) {
            s->leaf_seen = wolf_ecc_spki_sha256(certs[0].buffer, certs[0].length, s->stats.spki_sha256) == 0;
        }
        return;
    }
    if (s->cert_error) {
        return;
    }
    s->cert_error = error ? error : VERIFY_CERT_ERROR;

    // The library stops at the first thing wrong. What the certificates show by themselves is added to it
    int faults = wolf_ecc_cert_faults(certs[0].buffer, certs[0].length, s->name);
    if (faults > 0) {
        s->cert_flags |= verify_bits_of(faults);
    }
    note_path(s, certs, count);
}

// The verify bits of a refused certificate, from the library's error and from what cert_seen() added
static uint32_t verify_flags_of(const tls_session_t *s)
{
    uint32_t flags = s->cert_flags;
    switch (s->cert_error) {
    case ASN_AFTER_DATE_E:
        flags |= VERIFY_EXPIRED;
        break;
    case ASN_BEFORE_DATE_E:
        flags |= VERIFY_FUTURE;
        break;
    case DOMAIN_NAME_MISMATCH:
        flags |= VERIFY_NAME;
        break;
    case ASN_SIG_OID_E:
    case ASN_SIG_HASH_E:
    case HASH_TYPE_E:
        flags |= VERIFY_BAD_MD;
        break;
    case EXTKEYUSE_AUTH_E:
        flags |= VERIFY_EXT_KEY_USAGE;
        break;
    case KEYUSE_SIGNATURE_E:
    case KEYUSE_ENCIPHER_E:
        flags |= VERIFY_KEY_USAGE;
        break;
    case RSA_KEY_SIZE_E:
        flags |= VERIFY_BAD_KEY;
        break;
    default:
        flags |= VERIFY_NOT_TRUSTED;
        break;
    }
    if (s->trust == TLS_TRUST_BUNDLE) {
        if (!s->roots.named) {
            flags |= VERIFY_NOT_TRUSTED;
        } else if (s->root_dates && (flags & VERIFY_NOT_TRUSTED)) {
            // No path was found, and a root that was left out for its dates had signed: that is what is wrong
            flags &= ~VERIFY_NOT_TRUSTED;
            flags |= (s->root_dates & ROOTS_WOLF_EXPIRED) ? VERIFY_EXPIRED : 0;
            flags |= (s->root_dates & ROOTS_WOLF_FUTURE) ? VERIFY_FUTURE : 0;
        }
    } else if (!s->anchor_named) {
        flags |= VERIFY_NOT_TRUSTED; // nothing the server sent even claims to come from the anchor
    } else if (s->anchor_dates) {
        // The anchor was left out for its dates, so the library found no signer. That is what is wrong, not trust
        flags = (flags & ~VERIFY_NOT_TRUSTED) | s->anchor_dates;
    }
    return flags;
}

// 00:00 UTC on the day this file was compiled: a clock before it cannot be right
static time_t tls_build_time(void)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *date = __DATE__; // "Mmm dd yyyy"
    int m = 1;
    while ((m < 12) && strncmp(months + 3 * (m - 1), date, 3)) {
        m++;
    }
    int d = atoi(date + 4);
    int y = atoi(date + 7) - (m <= 2);
    // Days since 1970-01-01 in the proleptic Gregorian calendar (days_from_civil)
    int era = y / 400;
    int yoe = y - era * 400;
    int doy = (153 * (m + ((m > 2) ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (time_t)(era * 146097 + doe - 719468) * 86400;
}

// The one clock is the SNTP client's: an OPEN's unix_time sets nothing
static uint8_t tls_clock_source(void)
{
    return (sntp_has_time() && (tls_port_now() > tls_build_time())) ? TLS_TIME_SNTP : TLS_TIME_NONE;
}

static tls_session_t *tls_find(uint8_t slot, uint16_t tag)
{
    if (slot >= TLS_MAX_SESSIONS) {
        return NULL;
    }
    tls_session_t *s = sessions[slot];
    return (s && (s->tag == tag)) ? s : NULL;
}

// The session holds no plaintext: what comes goes straight into the caller's buffer and what goes is taken from the
// caller's. It is wiped as a whole all the same, so that nothing added later is left behind
static void tls_free(tls_session_t *s)
{
    for (int i = 0; i < TLS_MAX_SESSIONS; i++) {
        if (sessions[i] == s) {
            sessions[i] = NULL;
        }
    }
    wolfSSL_free(s->ssl);       // wipes its keys and record buffers
    wolfSSL_CTX_free(s->ctx);
    XFREE(s->sh, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(s->top, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    for (int i = 0; i < TLS_PATH_MAX; i++) {
        XFREE(s->path[i], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    wc_ForceZero(s, sizeof(*s));
    XFREE(s, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

int tls_sessions_open(void)
{
    int n = 0;
    for (int i = 0; i < TLS_MAX_SESSIONS; i++) {
        if (sessions[i]) {
            n++;
        }
    }
    return n;
}

// A library error as tls_step() and tls_open() return it: negative, and not ESP_FAIL, which means no reply
static int tls_error(int err)
{
    return ((err < 0) && (err != ESP_FAIL)) ? err : SOCKET_ERROR_E;
}

// Builds a complete session without putting it in the table; frees it on failure
static int tls_setup(tls_session_t **out, uint16_t tag, const tls_open_params_t *p)
{
    *out = NULL;
    tls_session_t *s = (tls_session_t *)XMALLOC(sizeof(tls_session_t), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (!s) {
        return ESP_ERR_NO_MEM;
    }
    memset(s, 0, sizeof(*s));
    s->tag = tag;
    s->trust = p->trust;
    s->opts = p->opts;
    s->alert_out = TLS_ALERT_NONE;
    s->stats.state = TLS_STATE_HANDSHAKING;
    s->stats.time_source = tls_clock_source(); // NONE only with PIN
    s->stats.esp_time = (s->stats.time_source == TLS_TIME_NONE) ? 0 : (uint32_t)tls_port_now();
    memcpy(s->name, p->sni, p->sni_len);
    if (p->trust == TLS_TRUST_CUSTOM) { // the uploaded CA is nothing to BUNDLE
        memcpy(s->anchor, custom_ca, custom_ca_len);
        s->anchor_len = custom_ca_len;
    }

    int ret = 0;
    s->sh = (uint8_t *)XMALLOC(TLS_SH_MAX, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    s->ctx = wolfSSL_CTX_new((p->opts & TLS_OPT_REQUIRE_TLS13) ? wolfTLSv1_3_client_method()
                                                                : wolfTLS_client_method());
    if (!s->sh || !s->ctx) {
        ret = ESP_ERR_NO_MEM;
    }
    if (ret == 0) {
        ret = wolf_ecc_ctx_configure(s->ctx); // suites, groups, the verify callback, VERIFY_PEER
    }
    if ((ret == 0) && (p->opts & TLS_OPT_REQUIRE_TLS13)) {
        ret = wolf_ecc_ctx_tls13_suites(s->ctx);
    }
    if (ret == 0) {
        wolfSSL_CTX_SetIORecv(s->ctx, tls_bio_recv);
        wolfSSL_CTX_SetIOSend(s->ctx, tls_bio_send);
    }
    if ((ret == 0) && (p->trust == TLS_TRUST_CUSTOM)) {
        // With no anchor loaded every chain is refused: the library has no signer for it
        ret = wolf_ecc_load_root(s->ctx, s->anchor, s->anchor_len);
        if (ret == ASN_AFTER_DATE_E) {
            s->anchor_dates = VERIFY_EXPIRED;
            ret = 0;
        } else if (ret == ASN_BEFORE_DATE_E) {
            s->anchor_dates = VERIFY_FUTURE;
            ret = 0;
        }
    }
    if (ret == 0) {
        // The key shares of the ClientHello are made here: part of the handshake time, as in tls_engine.c
        int64_t start = esp_timer_get_time();
        ret = wolf_ecc_connection_new(s->ctx, &s->ssl);
        s->stats.handshake_us = (uint32_t)(esp_timer_get_time() - start);
    }
    if ((ret == 0) && (s->trust != TLS_TRUST_PIN)) {
        // The certificates that are not on the way to an issuer are left out; BUNDLE also picks its roots then
        if (s->trust == TLS_TRUST_BUNDLE) {
            s->roots.table = tls_port_roots();
            s->anchors.choose = roots_wolf_choose;
            s->anchors.arg = &s->roots;
        }
        if (s->trust == TLS_TRUST_CUSTOM) {
            s->anchors.anchor = s->anchor;
            s->anchors.anchor_len = (unsigned)s->anchor_len;
        }
        s->anchors.name_checked = 1;
        ret = wolf_ecc_connection_anchors(s->ctx, s->ssl, &s->anchors);
    }
    if (ret == 0) {
        wolfSSL_SetIOReadCtx(s->ssl, s);
        wolfSSL_SetIOWriteCtx(s->ssl, s);
        if (p->sni_len && // only PIN goes without a name, and PIN does not check one
            (wolfSSL_UseSNI(s->ssl, WOLFSSL_SNI_HOST_NAME, s->name, (word16)p->sni_len) != WOLFSSL_SUCCESS)) {
            ret = ESP_ERR_NO_MEM;
        } else if (p->sni_len && (p->trust != TLS_TRUST_PIN) &&
                   (wolfSSL_check_domain_name(s->ssl, s->name) != WOLFSSL_SUCCESS)) {
            // Without memory the library says so. Else it does not take the name (an IP address, a label ending in
            // '-'): no certificate can match it, which is what the Ultimate is told, and nothing is sent
            if (wolfSSL_get_error(s->ssl, 0) == MEMORY_ERROR) {
                ret = ESP_ERR_NO_MEM;
            } else {
                s->name_refused = 1;
            }
        }
    }
    if ((ret == 0) && (p->trust == TLS_TRUST_PIN)) {
        memcpy(s->pin.pin, p->pin, TLS_PIN_LEN);
        ret = wolf_ecc_connection_pin(s->ssl, &s->pin);
    }
    if (ret != 0) {
        ESP_LOGW(TAG, "Open failed: %d", ret);
        tls_free(s);
        return (ret > 0) ? ret : tls_error(ret);
    }
    *out = s;
    return 0;
}

int tls_open(uint8_t slot, uint16_t tag, const tls_open_params_t *p, uint8_t *reason)
{
    tls_rng_gate_bind_task();
    *reason = TLS_OPEN_REASON_NONE;
    // Verifying without a host name would skip the name check, so only PIN may go without one
    if ((slot >= TLS_MAX_SESSIONS) || (tag == 0) || (p->trust > TLS_TRUST_PIN) ||
        (p->opts & ~TLS_OPT_REQUIRE_TLS13) || (p->time_source > TLS_TIME_NIOS) ||
        (p->sni_len < 0) || (p->sni_len > TLS_SNI_MAX_LEN) || (memchr(p->sni, 0, p->sni_len) != NULL) ||
        ((p->trust != TLS_TRUST_PIN) && (p->sni_len == 0))) {
        return ESP_ERR_INVALID_ARG;
    }
    // The slot is the Ultimate's: whatever it still holds there is an orphan (its OPEN or CLOSE was lost)
    if (sessions[slot]) {
        ESP_LOGW(TAG, "OPEN into slot %d frees the session held there under tag %u", slot, sessions[slot]->tag);
        tls_free(sessions[slot]);
    }
    if (entropy_source() == ENTROPY_NONE) {
        *reason = TLS_OPEN_REASON_NO_ENTROPY;
        return ESP_ERR_INVALID_STATE;
    }
    if ((p->trust != TLS_TRUST_PIN) && (tls_clock_source() == TLS_TIME_NONE)) {
        // Never verify against a 1970 clock: every validity check would be meaningless
        ESP_LOGW(TAG, "Open refused: BUNDLE and CUSTOM need a clock, and SNTP has given none");
        *reason = TLS_OPEN_REASON_NO_TIME;
        return ESP_ERR_INVALID_STATE;
    }
    if ((p->trust == TLS_TRUST_CUSTOM) && !(custom_ca_len && (p->ca_tag != 0) && (custom_ca_tag == p->ca_tag))) {
        *reason = TLS_OPEN_REASON_NO_CUSTOM_CA;
        return ESP_ERR_INVALID_STATE;
    }
    tls_session_t *s = NULL;
    tls_rng_gate_take_refusal(); // one left by an earlier session is not this one's
    int ret = tls_setup(&s, tag, p);
    if (ret != 0) {
        // The connection object seeds its generator and makes the key shares
        if (tls_rng_gate_take_refusal()) {
            *reason = TLS_OPEN_REASON_NO_ENTROPY;
            return ESP_ERR_INVALID_STATE;
        }
        return ret;
    }
    sessions[slot] = s;
    return ESP_OK;
}

// Reads the version out of a ServerHello (or HelloRetryRequest), its handshake header included
static void sh_read(tls_session_t *s, const uint8_t *m, int len)
{
    const uint8_t *p = m + 4, *end = m + len;
    if ((m[0] != 2) || (end - p < 2 + 32 + 1)) {
        return;
    }
    uint16_t version = (uint16_t)((p[0] << 8) | p[1]);
    const uint8_t *tail = p + 2 + 32 - 8;
    s->sh_sentinel = !memcmp(tail, "\x44\x4F\x57\x4E\x47\x52\x44", 7) && (tail[7] <= 1);
    s->sh_version = version;
    p += 2 + 32;
    if (end - p < 1 + p[0] + 2 + 1 + 2) {
        return; // no extensions
    }
    p += 1 + p[0] + 2 + 1;
    const uint8_t *eend = p + 2 + ((p[0] << 8) | p[1]);
    if (eend > end) {
        eend = end;
    }
    for (p += 2; eend - p >= 4; p += 4 + ((p[2] << 8) | p[3])) {
        if ((p[0] == 0) && (p[1] == 43) && (eend - p >= 6)) { // supported_versions
            s->sh_supported_versions = 1;
            s->sh_version = (uint16_t)((p[4] << 8) | p[5]);
        }
    }
}

// Looks for the server's first handshake message at the front of in_buf, across records, until it is there whole.
// The library has read none of it yet when its last byte arrives, or only record headers and a part.
static void sh_note(tls_session_t *s, const uint8_t *data, int len)
{
    if (!s->sh) {
        return;
    }
    if (len > TLS_SH_MAX - s->sh_len) {
        len = TLS_SH_MAX - s->sh_len;
    }
    memcpy(s->sh + s->sh_len, data, len);
    s->sh_len += len;

    int message = 0, give_up = (s->sh_len == TLS_SH_MAX);
    uint8_t *m = (uint8_t *)XMALLOC(TLS_SH_MAX, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    for (int p = 0; m && (p + 5 <= s->sh_len);) {
        int n = (s->sh[p + 3] << 8) | s->sh[p + 4];
        if (s->sh[p] != 22) {
            give_up = 1; // an alert, say: no ServerHello comes first
            break;
        }
        int have = (s->sh_len - p - 5 < n) ? s->sh_len - p - 5 : n;
        memcpy(m + message, s->sh + p + 5, have);
        message += have;
        if (message >= 4) {
            int want = 4 + ((m[1] << 16) | (m[2] << 8) | m[3]);
            if (message >= want) {
                sh_read(s, m, want);
                give_up = 1; // done with it
                break;
            }
        }
        p += 5 + n;
    }
    XFREE(m, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (give_up) {
        XFREE(s->sh, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        s->sh = NULL;
    }
}

// The versions a ServerHello may choose: 1.3 by supported_versions, or 1.2 without it, unless 1.3 is required. The
// library refuses most others itself; this says so before it reads the message, whatever it would do.
static int sh_refused(const tls_session_t *s)
{
    if (!s->sh_version) {
        return 0;
    }
    if (s->sh_supported_versions) {
        return s->sh_version != 0x0304;
    }
    return (s->sh_version != 0x0303) || ((s->opts & TLS_OPT_REQUIRE_TLS13) != 0);
}

// Refuses such a ServerHello: a protocol_version alert in the clear, and the failure
static int tls_refuse_version(tls_session_t *s, tls_step_result_t *r)
{
    static const uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 70 };
    r->fail_reason = TLS_FAIL_VERSION_REFUSED;
    r->verify_flags = s->sh_version;
    if (TLS_OUT_BUF_SIZE - s->out_len >= (int)sizeof(alert)) {
        memcpy(s->out_buf + s->out_len, alert, sizeof(alert));
        s->out_len += sizeof(alert);
        s->alert_out = 70;
    }
    return VERSION_ERROR;
}

// Whether err says that a certificate could not be read: its structure, a key or an algorithm the library does not
// have. Asked only before the server's certificate has been accepted
static int undecodable(int err)
{
    return ((err <= ASN_PARSE_E) && (err >= ASN_UNKNOWN_OID_E)) || (err == ASN_ALT_NAME_E) || (err == ASN_ECC_KEY_E) ||
           (err == ECC_CURVE_OID_E) || (err == ASN_LEN_E) ||
           // name constraints where none may be, and two signature algorithms that differ
           (err == ASN_NAME_INVALID_E) || (err == ASN_SIG_OID_E);
}

// A certificate list over the limits, seen in the input before the library read it (TLS 1.2): nothing of it is
// decoded. A bad_certificate alert in the clear, as the Mbed TLS engine sends it
static int tls_refuse_list(tls_session_t *s, tls_step_result_t *r)
{
    static const uint8_t alert[] = { 21, 3, 3, 0, 2, 2, 42 };
    r->fail_reason = TLS_FAIL_CERT_VERIFY;
    r->verify_flags = VERIFY_OTHER;
    if (TLS_OUT_BUF_SIZE - s->out_len >= (int)sizeof(alert)) {
        memcpy(s->out_buf + s->out_len, alert, sizeof(alert));
        s->out_len += sizeof(alert);
        s->alert_out = 42;
    }
    return MAX_CHAIN_ERROR;
}

// Classifies a failed handshake for the Ultimate's failure reasons. The Ultimate infers nothing from bare codes.
static void tls_classify(tls_session_t *s, int err, tls_step_result_t *r)
{
    WOLFSSL_ALERT_HISTORY alerts;
    memset(&alerts, 0xff, sizeof(alerts));
    wolfSSL_get_alert_history(s->ssl, &alerts);

    if (tls_rng_gate_take_refusal()) {
        // A draw found no entropy source: not the peer's
        r->fail_reason = TLS_FAIL_NO_ENTROPY;
    } else if (alerts.last_rx.code == close_notify) {
        r->fail_reason = TLS_FAIL_PEER_CLOSED;
    } else if (alerts.last_rx.level == alert_fatal) {
        r->fail_reason = TLS_FAIL_NONE; // alert_in says it
    } else if (wolf_ecc_stats()->error == WC_HW_E) {
        r->fail_reason = TLS_FAIL_NONE; // the engine: a certificate would look forged (wolf_ecc_cb.h)
    } else if (s->sh_version && !s->sh_supported_versions && s->sh_sentinel) {
        r->fail_reason = TLS_FAIL_DOWNGRADE;
    } else if ((s->anchors.refused == WOLF_ECC_CHAIN_TOO_LONG) || (err == MAX_CHAIN_ERROR) ||
               (s->pin.error == MAX_CHAIN_ERROR)) {
        // MAX_CHAIN_ERROR: more certificates than the library holds
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        r->verify_flags = VERIFY_OTHER;
    } else if (s->anchors.refused == WOLF_ECC_CHAIN_BAD_DATE) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        r->verify_flags = VERIFY_NEVER_RAN; // as for a certificate that cannot be read
    } else if (s->anchors.refused == WOLF_ECC_CHAIN_NO_DNS_NAME) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        r->verify_flags = VERIFY_NAME;
    } else if ((s->anchors.refused == WOLF_ECC_CHAIN_PATH_LENGTH) ||
               (s->anchors.refused == WOLF_ECC_CHAIN_CA_AS_SERVER)) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        r->verify_flags = VERIFY_NOT_TRUSTED;
    } else if (s->budget.refused) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY; // a signature was not checked: more work than a handshake may cost
        r->verify_flags = VERIFY_NOT_TRUSTED;
    } else if (s->pin.error) {
        r->fail_reason = s->pin.mismatch ? TLS_FAIL_PIN_MISMATCH : TLS_FAIL_CERT_VERIFY;
        r->verify_flags = verify_bits_of(s->pin.usage);
        if (s->pin.mismatch) {
            r->verify_flags |= VERIFY_NOT_TRUSTED;
        } else if (!r->verify_flags) {
            r->verify_flags = (s->pin.error == RSA_KEY_SIZE_E) ? VERIFY_BAD_KEY : VERIFY_NOT_TRUSTED;
        }
    } else if (s->cert_error) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        // No copy (no memory) counts as not signed: not trusted is all that is then said
        if (s->anchor_dates && s->anchor_named &&
            !(s->top && wolf_ecc_signed_by(s->top, s->top_len, s->anchor, s->anchor_len))) {
            s->anchor_named = 0;
        }
        s->root_dates = (uint8_t)dated_root_of_path(s);
        r->verify_flags = verify_flags_of(s);
    } else if ((wolf_ecc_stats()->error == RSA_KEY_SIZE_E) || (err == WC_KEY_SIZE_E)) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY; // an RSA key that is not used (wolf_ecc_cb.h): the handshake signature's
        r->verify_flags = VERIFY_BAD_KEY;
    } else if (!s->leaf_seen && (err == BUFFER_E) && (wolf_ecc_list_seen() || s->walk.listed)) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY; // a key in a certificate that is longer than the library holds
        r->verify_flags = VERIFY_NEVER_RAN;
    } else if (!s->leaf_seen && (err == NOT_CA_ERROR)) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY; // an issuer on the way up is no CA: the library tells no callback
        r->verify_flags = VERIFY_NOT_TRUSTED;
    } else if ((err == ASN_PARSE_E) || (!s->leaf_seen && undecodable(err))) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY; // a Certificate message refused before anything was verified
        r->verify_flags = VERIFY_NEVER_RAN;
    }
}

// Runs the handshake until the library wants input or output, the handshake is over, or it fails
static int tls_handshake(tls_session_t *s, tls_step_result_t *r)
{
    if (s->name_refused) {
        r->fail_reason = TLS_FAIL_CERT_VERIFY;
        r->verify_flags = VERIFY_NAME;
        return DOMAIN_NAME_MISMATCH;
    }
    if (sh_refused(s)) {
        return tls_refuse_version(s, r);
    }
    if (s->walk.over) {
        return tls_refuse_list(s, r);
    }
    tls_rng_gate_take_refusal(); // one left by an earlier session is not this one's
    wolf_ecc_stats_clear();
    wolf_ecc_set_cert_observer(cert_seen, s);
    wolf_ecc_set_budget(&s->budget);
    wolf_ecc_list_seen(); // in TLS 1.3: says whether a failure came with or after the certificate list
    int64_t start = esp_timer_get_time();
    int ret = wolf_ecc_connect(s->ssl);
    s->stats.handshake_us += (uint32_t)(esp_timer_get_time() - start);
    wolf_ecc_set_cert_observer(NULL, NULL);

    if (ret != WOLFSSL_SUCCESS) {
        int err = wolfSSL_get_error(s->ssl, ret);
        if ((err == WOLFSSL_ERROR_WANT_READ) || (err == WOLFSSL_ERROR_WANT_WRITE)) {
            wolf_ecc_set_budget(NULL);
            return 0;
        }
        tls_classify(s, err, r); // may check signatures: still counted
        wolf_ecc_set_budget(NULL);
        return tls_error(err);
    }
    wolf_ecc_set_budget(NULL);
    s->stats.tls_version = (wolfSSL_GetVersion(s->ssl) == WOLFSSL_TLSV1_3) ? 0x0304 : 0x0303;
    s->stats.ciphersuite = (uint16_t)wolfSSL_get_current_cipher_suite(s->ssl);
    s->stats.group = (uint16_t)wolf_ecc_group(s->ssl);
    // As tls_engine.c reports it: the extended master secret of a TLS 1.2 session, 0 for TLS 1.3
    s->stats.ems = (s->stats.tls_version == 0x0303) && wolf_ecc_ems(s->ssl);
    if (s->trust == TLS_TRUST_PIN) {
        // Not left to the callback alone: the key that was compared is compared again
        s->leaf_seen = s->pin.leaf_seen && !memcmp(s->pin.spki, s->pin.pin, TLS_PIN_LEN);
        memcpy(s->stats.spki_sha256, s->pin.spki, TLS_PIN_LEN);
    }
    if ((s->stats.group == 0) || !s->leaf_seen) {
        // Neither is ever so once ESTABLISHED. A server certificate that was not shown to cert_seen() cannot be
        // known to have been checked: fail closed
        ESP_LOGE(TAG, "Group or server certificate not seen: session refused");
        return VERIFY_CERT_ERROR;
    }
    s->stats.state = TLS_STATE_ESTABLISHED;
    return 0;
}

int tls_step(uint8_t slot, uint16_t tag, uint8_t flags, const uint8_t *ct_in, int ct_in_len, const uint8_t *pt_in,
             int pt_in_len, uint8_t *out, uint16_t *ct_out_len, uint16_t *pt_out_len, tls_step_result_t *r)
{
    tls_session_t *s = tls_find(slot, tag);
    *ct_out_len = 0;
    *pt_out_len = 0;
    r->alert_in = TLS_ALERT_NONE;
    r->alert_out = TLS_ALERT_NONE;
    r->fail_reason = TLS_FAIL_NONE;
    r->verify_flags = 0;
    if (!s) {
        r->state = TLS_STATE_CLOSED;
        return ESP_ERR_NOT_FOUND;
    }
    r->state = s->stats.state;

    // Caller errors consume nothing, return nothing and leave the session as it is
    if ((flags & ~TLS_STEP_NO_READ) || (ct_in_len < 0) || (pt_in_len < 0) || (ct_in_len + pt_in_len > TLS_STEP_IN_MAX)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (pt_in_len && (s->stats.state != TLS_STATE_ESTABLISHED)) {
        return ESP_ERR_INVALID_STATE;
    }
    // A full buffer refuses the input with ESP_ERR_NO_MEM, but the step still returns output,
    // so the Ultimate can send the same step again until it is taken
    int ret = 0;
    int refused = (ct_in_len > TLS_IN_BUF_SIZE - (s->in_len - s->in_off)) ? ESP_ERR_NO_MEM : ESP_OK;
    // wolfSSL_write() must never see WANT_WRITE: it would keep the record for a repeat call
    if (!refused && pt_in_len && (pt_in_len + TLS_RECORD_ROOM > TLS_OUT_BUF_SIZE - s->out_len)) {
        refused = ESP_ERR_NO_MEM;
    }

    if (!refused) {
        if (s->in_off) {
            memmove(s->in_buf, s->in_buf + s->in_off, s->in_len - s->in_off);
            s->in_len -= s->in_off;
            s->in_off = 0;
        }
        if (ct_in_len) { // ct_in may be NULL then
            memcpy(s->in_buf + s->in_len, ct_in, ct_in_len);
        }
        s->in_len += ct_in_len;
        s->stats.ct_in_bytes += ct_in_len;
        if (s->stats.state == TLS_STATE_HANDSHAKING) {
            sh_note(s, ct_in, ct_in_len);
            wolf_ecc_list_walk(&s->walk, ct_in, ct_in_len);
        }
    }
    // While handshaking only the handshake drains in_buf, so it also runs when the input was refused:
    // otherwise a full in_buf would refuse every resend of the step
    int just_established = 0;
    if (s->stats.state == TLS_STATE_HANDSHAKING) {
        ret = tls_handshake(s, r);
        just_established = (s->stats.state == TLS_STATE_ESTABLISHED);
    } else if (!refused && pt_in_len) {
        int n = wolf_ecc_write(s->ssl, pt_in, pt_in_len);
        if (n == pt_in_len) {
            s->stats.pt_in_bytes += pt_in_len;
        } else {
            ret = tls_error(wolfSSL_get_error(s->ssl, n));
        }
    }
    // From here on out may be written: the input is either consumed or refused

    // No plaintext from the step that reaches ESTABLISHED (the Ultimate reads STATS right after it), nor from
    // a NO_READ step (a WRITE's): what is pending stays in the engine for the next plain step
    int ct_len = (s->out_len < TLS_STEP_OUT_MAX) ? s->out_len : TLS_STEP_OUT_MAX;
    int pt_len = 0;
    while ((ret == 0) && (s->stats.state == TLS_STATE_ESTABLISHED) && !just_established && !(flags & TLS_STEP_NO_READ) &&
           (ct_len + pt_len + TLS_ALERT_ROOM < TLS_STEP_OUT_MAX)) {
        int in_before = s->in_off;
        int n = wolf_ecc_read(s->ssl, out + ct_len + pt_len, TLS_STEP_OUT_MAX - TLS_ALERT_ROOM - ct_len - pt_len);
        if (n > 0) {
            pt_len += n;
            continue;
        }
        int err = wolfSSL_get_error(s->ssl, n);
        if (err == WOLFSSL_ERROR_ZERO_RETURN) {
            // The peer's close_notify is answered with our own. Best effort: it goes out with this step
            wolf_ecc_shutdown(s->ssl);
            s->stats.state = TLS_STATE_CLOSED;
        } else if ((err == WOLFSSL_ERROR_WANT_READ) || (err == WOLFSSL_ERROR_WANT_WRITE) || (err == 0)) {
            // A record that gave no plaintext (a session ticket, a HelloRequest, an empty one) while more input
            // waits: read on. The read took input, so this ends
            if ((s->in_off > in_before) && (s->in_off < s->in_len)) {
                continue;
            }
            break;
        } else {
            ret = tls_error(err);
        }
    }
    s->stats.pt_out_bytes += pt_len;

    if (ret != 0) {
        WOLFSSL_ALERT_HISTORY alerts;
        memset(&alerts, 0xff, sizeof(alerts));
        wolfSSL_get_alert_history(s->ssl, &alerts);
        if ((alerts.last_rx.level == alert_fatal) && (alerts.last_rx.code != close_notify)) {
            r->alert_in = (uint8_t)alerts.last_rx.code;
        }
        r->alert_out = s->alert_out;
        s->stats.state = TLS_STATE_FAILED;
        ESP_LOGW(TAG, "Session %d/%u failed: %d, reason %d, verify 0x%x", slot, tag, ret, r->fail_reason,
                 (unsigned)r->verify_flags);
    }

    // Ciphertext the reads produced (a fatal alert before the session is freed) goes out in this
    // step too: move the plaintext up into the room the reads left for it
    int ct_all = (s->out_len < TLS_STEP_OUT_MAX - pt_len) ? s->out_len : TLS_STEP_OUT_MAX - pt_len;
    if (ct_all > ct_len) {
        memmove(out + ct_all, out + ct_len, pt_len);
        ct_len = ct_all;
    }
    memcpy(out, s->out_buf, ct_len);
    memmove(s->out_buf, s->out_buf + ct_len, s->out_len - ct_len);
    s->out_len -= ct_len;
    s->stats.ct_out_bytes += ct_len;
    *ct_out_len = ct_len;
    *pt_out_len = pt_len;

    r->state = s->stats.state;
    if ((s->stats.state == TLS_STATE_FAILED) || (s->stats.state == TLS_STATE_CLOSED)) {
        tls_free(s);
    }
    return ret ? ret : refused;
}

int tls_close(uint8_t slot, uint16_t tag, uint8_t *out, uint16_t *ct_out_len)
{
    *ct_out_len = 0;
    tls_session_t *s = tls_find(slot, tag);
    if (!s) {
        return ESP_ERR_NOT_FOUND;
    }
    // Best effort: close_notify lands in out_buf behind anything still pending there. A session still
    // handshaking has nothing to close, and its half flight is not sent.
    if (s->stats.state == TLS_STATE_ESTABLISHED) {
        wolf_ecc_shutdown(s->ssl);
        int n = (s->out_len < TLS_STEP_OUT_MAX) ? s->out_len : TLS_STEP_OUT_MAX;
        memcpy(out, s->out_buf, n);
        *ct_out_len = n;
    }
    tls_free(s);
    return ESP_OK;
}

static void tls_drop_ca(void)
{
    custom_ca_len = 0;
    custom_ca_tag = 0;
}

void tls_close_all(void)
{
    for (int i = 0; i < TLS_MAX_SESSIONS; i++) {
        if (sessions[i]) {
            tls_free(sessions[i]);
        }
    }
    tls_drop_ca();
}

int tls_set_ca(const uint8_t *der, int der_len, uint16_t ca_tag, uint8_t *reject)
{
    *reject = TLS_CA_REJECT_NONE;
    // The one held is dropped first: on any error none is held (a session keeps its own copy)
    tls_drop_ca();
    if ((der_len <= 0) || (der_len > TLS_CA_MAX_LEN) || (ca_tag == 0)) {
        return ESP_ERR_INVALID_ARG;
    }
    int ret = wolf_ecc_ca_check(der, (unsigned)der_len);
    switch (ret) {
    case WOLF_ECC_CA_OK:
        break;
    case WOLF_ECC_CA_RSA_SHORT:
        *reject = TLS_CA_REJECT_RSA_KEY_SHORT;
        break;
    case WOLF_ECC_CA_CURVE:
        *reject = TLS_CA_REJECT_CURVE;
        break;
    case KEYUSAGE_E: // the parser's word for a CA:FALSE certificate, or one without basicConstraints, that may sign
    case WOLF_ECC_CA_NOT_CA:
        *reject = TLS_CA_REJECT_NOT_CA;
        break;
    default:
        ESP_LOGW(TAG, "CA refused: %d", ret);
        return tls_error(ret);
    }
    if (*reject != TLS_CA_REJECT_NONE) {
        ESP_LOGW(TAG, "CA refused: reject %d", *reject);
        return ESP_ERR_INVALID_ARG;
    }
    memcpy(custom_ca, der, der_len);
    custom_ca_len = der_len;
    custom_ca_tag = ca_tag;
    return ESP_OK;
}

int tls_get_stats(uint8_t slot, uint16_t tag, tls_session_stats_t *stats)
{
    memset(stats, 0, sizeof(tls_session_stats_t));
    stats->state = TLS_STATE_CLOSED;
    if ((slot == TLS_SLOT_GLOBAL) && (tag == 0)) {
        stats->time_source = tls_clock_source();
        stats->esp_time = (stats->time_source == TLS_TIME_NONE) ? 0 : (uint32_t)tls_port_now();
        return ESP_OK;
    }
    tls_session_t *s = tls_find(slot, tag);
    if (!s) {
        return ESP_ERR_NOT_FOUND;
    }
    *stats = s->stats;
    return ESP_OK;
}
