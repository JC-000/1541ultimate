/*
 * How far down the stack the connection calls of the client go, on the CPU it is
 * for. wolf_ecc_scrub_stack() has to reach further than that, or what a
 * handshake derives stays behind. The glue of this image is built with a scrub
 * of 16 bytes (depth.sh), so that what is measured is the call and not the
 * scrub; WOLF_ECC_SCRUB_BYTES here is the one that ships.
 *
 * One connection, to a server on the host: depth.py carries the bytes over the
 * serial port. To it go frames, a letter and two bytes of length: 'S' for the
 * server, 'L' for the log. From it come two bytes of flags, two of length, the
 * trust anchor, and then what the server sends.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "wolf_ecc_cb.h"
#include "roots_wolf.h"
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "field_engine_model.h"
#include "trng.h"

#define PAINT (32 * 1024)
#define MARGIN_MIN 512
#define MARGIN_MIN_BUNDLE 1024 // the chain check, which calls further down than the others
#define FLAG_KEY_UPDATE 1
#define FLAG_BUNDLE 2 // the anchor is a table of one root, picked when the certificates are there
// Nothing of a connection is shallower than this: a smaller figure is no measure
#define DEPTH_LEAST 2000

#define UART ((volatile uint8_t *)0x10000000)
#define RTC ((volatile uint32_t *)0x00101000) // goldfish: nanoseconds

static void uart_put(uint8_t c)
{
    while (!(UART[5] & 0x20)) {
    }
    UART[0] = c;
}

static uint8_t uart_get(void)
{
    while (!(UART[5] & 0x01)) {
    }
    return UART[0];
}

static void frame(char kind, const void *data, int size)
{
    const uint8_t *p = (const uint8_t *)data;

    uart_put((uint8_t)kind);
    uart_put((uint8_t)(size >> 8));
    uart_put((uint8_t)size);
    for (int i = 0; i < size; i++) {
        uart_put(p[i]);
    }
}

time_t wolf_glue_time(time_t *t)
{
    uint32_t low = RTC[0], high = RTC[1];
    time_t now = (time_t)((((uint64_t)high << 32) | low) / 1000000000u);

    if (t) {
        *t = now;
    }
    return now;
}

// A test seed: the values do not matter here
uint32_t trng_read_seed(void)
{
    static uint32_t x = 0x1541;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return ((uint32_t)TRNG_ES16 << 30) | (x >> 16);
}

// The records of the server, one at a time, so that the library waits for no more
// than it asks for
static int receive(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    static int left;
    static uint8_t header[5];
    static int at = 5;

    (void)ssl;
    (void)ctx;
    if (at == 5 && !left) {
        for (int i = 0; i < 5; i++) {
            header[i] = uart_get();
        }
        left = header[3] << 8 | header[4];
        at = 0;
    }
    int n = 0;
    while (n < size && at < 5) {
        buffer[n++] = (char)header[at++];
    }
    while (n < size && at == 5 && left) {
        buffer[n++] = (char)uart_get();
        left--;
    }
    return n;
}

static int transmit(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    (void)ssl;
    (void)ctx;
    frame('S', buffer, size);
    return size;
}

static WOLFSSL_CTX *ctx;
static WOLFSSL *ssl;
static char data[16];

static int call_new(void) { return wolf_ecc_connection_new(ctx, &ssl); }
static int call_connect(void) { return wolf_ecc_connect(ssl); }
static int call_write(void) { return wolf_ecc_write(ssl, "ping", 4); }
static int call_read(void) { return wolf_ecc_read(ssl, data, 4); }
static int call_rekey(void) { return wolf_ecc_write(ssl, "rekey", 5); }
static int call_update_keys(void) { return wolf_ecc_update_keys(ssl); }
static int call_shutdown(void) { return wolf_ecc_shutdown(ssl); }

// Painting and searching happen in this frame, so nothing but the call is below it
static __attribute__((noinline)) int depth_of(int (*call)(void), int *result)
{
    register uint8_t *sp __asm__("sp");
    volatile uint8_t *below = sp - PAINT;

    for (int i = 0; i < PAINT; i++) {
        below[i] = 0xA5;
    }
    *result = call();
    for (int i = 0; i < PAINT; i++) {
        if (below[i] != 0xA5) {
            return PAINT - i;
        }
    }
    return 0;
}

static int deepest;

// The image ends without a figure: says where
static int stop(const char *why, int code)
{
    char line[80];

    snprintf(line, sizeof(line), "  stopped: %s (%d)\n", why, code);
    frame('L', line, (int)strlen(line));
    return 2;
}

static void say(const char *what, int (*call)(void), int want, int *ok)
{
    char line[96];
    int result, depth = depth_of(call, &result);

    int good = (want < 0) ? result < 0 : result == want;
    snprintf(line, sizeof(line), "  %-24s %5d bytes, result %d%s\n", what, depth, result,
             good ? "" : " (NOT AS EXPECTED)");
    frame('L', line, (int)strlen(line));
    *ok &= good;
    if (depth > deepest) {
        deepest = depth;
    }
}

// The anchor as a root table (root_table.h) of one, and what a connection looks it up with
static root_entry_t entry;
static root_table_t table = { 0, &entry, 1 };
static roots_wolf_t picked = { .table = &table };
static wolf_ecc_anchors_t anchors = { .choose = roots_wolf_choose, .arg = &picked, .name_checked = 1 };
static wolf_ecc_budget_t budget;

// A self-signed root: its subject is the second Name in it that reads as its issuer
static int table_of(const unsigned char *root, int size)
{
    size_t length = 0;
    const uint8_t *issuer = roots_wolf_issuer(root, (size_t)size, &length);

    for (const uint8_t *p = issuer ? issuer + length : NULL; p && p + length <= root + size; p++) {
        if (!memcmp(p, issuer, length)) {
            table.der = root;
            entry.der_len = (uint16_t)size;
            entry.subject = (uint16_t)(p - root);
            entry.subject_len = (uint16_t)length;
            return 0;
        }
    }
    return -1;
}

int main(void)
{
    static unsigned char root[4096];
    char line[128];
    int ok = 1;
    int flags = uart_get() << 8;
    flags |= uart_get();
    int refused = flags >> 8; // the read is to fail: too many HelloRequests
    int size = uart_get() << 8;
    size |= uart_get();
    for (int i = 0; i < size && i < (int)sizeof(root); i++) {
        root[i] = uart_get();
    }

    fem_init(32, 4);
    int code = wolfSSL_Init();
    if (code != WOLFSSL_SUCCESS) {
        return stop("wolfSSL_Init", code);
    }
    code = wolf_ecc_register(1);
    if (code != 0) {
        return stop("wolf_ecc_register", code);
    }
    ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    if (!ctx || wolf_ecc_ctx_configure(ctx) != 0) {
        return stop("context", 0);
    }
    code = (flags & FLAG_BUNDLE) ? table_of(root, size) : wolf_ecc_load_root(ctx, root, size);
    if (code != 0) {
        return stop("trust anchor", code);
    }
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);

    say("wolf_ecc_connection_new", call_new, 0, &ok);
    if (!ssl || wolfSSL_check_domain_name(ssl, "localhost") != WOLFSSL_SUCCESS ||
        wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "localhost", 9) != WOLFSSL_SUCCESS) {
        return stop("connection", wolf_ecc_stats()->error);
    }
    if (flags & FLAG_BUNDLE) {
        wolf_ecc_set_budget(&budget);
        if (wolf_ecc_connection_anchors(ctx, ssl, &anchors) != 0) {
            return stop("anchors", 0);
        }
    }
    say("wolf_ecc_connect", call_connect, WOLFSSL_SUCCESS, &ok);
    say("wolf_ecc_write", call_write, 4, &ok);
    say("wolf_ecc_read", call_read, refused ? -1 : 4, &ok);
    if (flags & FLAG_KEY_UPDATE) {
        say("write, to be rekeyed", call_rekey, 5, &ok);
        say("write", call_write, 4, &ok);
        say("read of a KeyUpdate", call_read, 4, &ok);
        say("wolf_ecc_update_keys", call_update_keys, WOLFSSL_SUCCESS, &ok);
    }
    if (!refused) {
        int result;
        int depth = depth_of(call_shutdown, &result);
        deepest = depth > deepest ? depth : deepest;
        snprintf(line, sizeof(line), "  %-24s %5d bytes, result %d\n", "wolf_ecc_shutdown", depth, result);
        frame('L', line, (int)strlen(line));
    }

    int margin = WOLF_ECC_SCRUB_BYTES - deepest;
    int least = (flags & FLAG_BUNDLE) ? MARGIN_MIN_BUNDLE : MARGIN_MIN;
    ok &= deepest >= DEPTH_LEAST && margin >= least;
    snprintf(line, sizeof(line), "  %s: deepest %d, scrub %d, margin %d (least %d): %s\n",
             wolfSSL_get_version(ssl), deepest, WOLF_ECC_SCRUB_BYTES, margin, least, ok ? "ok" : "FAILED");
    frame('L', line, (int)strlen(line));
    return ok ? 0 : 1;
}
