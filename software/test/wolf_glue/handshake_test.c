/*
 * Handshakes of the shipping client build in memory (a socket pair): TLS 1.3
 * against test_server (wolfSSL), TLS 1.2 against tls12_server (OpenSSL). The
 * client has no software ECC; the counters of the device say which operations it
 * did.
 *
 *   handshake_test <test_server> <certificate directory> <tls12_server>
 */
// The cases choose the key shares themselves
#define WOLF_ECC_ALLOW_DIRECT_CALLS
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "glue_test.h"
#include <wolfssl/wolfcrypt/asn.h> // sizeof(DecodedCert)
// internal.h has a 'handshake' of its own
#define handshake wolfssl_handshake
#include <wolfssl/internal.h>      // the verify callback of a context
#undef handshake

// The cases leave the last members of hs_t at zero
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"

extern char **environ;
static const char *server_path, *server12_path, *certs;

typedef struct {
    const char *name;
    const char *root;         // <certs>/<root>.der is the trust anchor; several with commas
    const char *chain, *key;  // of the server
    const char *server_group; // the only group the server takes, or "any"
    int key_share;            // the group of the client's first key share
    const char *host;         // name to check, default localhost
    long clock_ahead;         // seconds, from after the trust anchor is loaded
    int clock_unset;          // the clock says 0, from after the trust anchor is loaded
    int device_error;         // what the device says stopped a refused handshake
    const char *cipher;       // the only suite the client offers, or NULL
    int bulk;                 // after "pong": one full record each way, counted
    const char *server_suites; // the server's list, or NULL for its default
    int server_client_order;   // the server takes the client's preference
    const char *server12;      // tls12_server with these options, not test_server
    int tamper;                // what is changed on the way, see below
    int tamper_value;
} hs_t;

// What the path between the two does to a record
enum {
    TAMPER_NONE,
    TAMPER_VERSIONS,   // the ClientHello loses supported_versions: TLS 1.2 to a server
    TAMPER_SIGNATURE,  // the last byte of ServerKeyExchange, part of its signature
    TAMPER_RENEG_INFO, // the ServerHello loses renegotiation_info
    TAMPER_SAYS_13,    // the version field of the ServerHello says 0x0304
    TAMPER_MARK,       // the server random ends in "DOWNGRD" and tamper_value
    TAMPER_SIGALGS     // the ClientHello offers tamper_value only, to make a
                       // server sign with what the client did not offer
};

typedef struct {
    int ok;                 // handshake and exchange of data succeeded
    int error;              // wolfSSL_get_error
    wolf_ecc_stats_t load;  // while the trust anchor was loaded
    wolf_ecc_stats_t hs;    // during the handshake
    char group[48], cipher[48];
    unsigned long write_batches, read_batches; // of the bitsliced AES, h->bulk
    // Of what the client sent: how many ClientHellos, and of the first one the
    // length of its record and the groups of its key shares, in their order
    int hellos, hello_size, shares;
    uint16_t share[4];
    char version[16];
    int ems_before, ems;           // wolf_ecc_ems() before the handshake and after
    int hash_algo, sig_algo;       // of the server's signature
    int tampered;                  // a record was changed
    int ske_sigalg;                // of ServerKeyExchange, when records are taken apart
    int alerts_sent, hs_sent;      // records of these types after the handshake
    int nonces, nonces_counted_on; // explicit nonces of the records sent, and how
                                   // many are the one before plus one
    // What tls12_server saw
    int server_alert, server_alert_level, server_hellos;
} result_t;

// Runs of the bitsliced AES: the Makefile builds a copy of the library's aes.c
// with this counter in bs_encrypt() and links it in front of the library
unsigned long aes_batches;

// A full record is 1025 blocks with the one for the tag, so 65 runs of 16 blocks.
// One run per block is over a thousand
#define RECORD 16384
#define RECORD_BATCHES_MIN 64
#define RECORD_BATCHES_MAX 70

static unsigned char sent[RECORD], echoed[RECORD];

static void bulk_exchange(WOLFSSL *ssl, result_t *result)
{
    int got = 0, n = 1;

    for (int i = 0; i < RECORD; i++) {
        sent[i] = (unsigned char)(i * 7 + (i >> 9));
    }
    aes_batches = 0;
    result->ok = wolf_ecc_write(ssl, sent, RECORD) == RECORD;
    result->write_batches = aes_batches;
    aes_batches = 0;
    while (result->ok && n > 0 && got < RECORD) {
        n = wolf_ecc_read(ssl, echoed + got, RECORD - got);
        got += n > 0 ? n : 0;
    }
    result->read_batches = aes_batches;
    result->ok = result->ok && got == RECORD && !memcmp(sent, echoed, RECORD);
}

static int be16(const unsigned char *p)
{
    return p[0] << 8 | p[1];
}

static int tamper, tampered, tamper_value, ske_sigalg;

// The extension of this type in [p, end), its type and length first, or NULL
static const unsigned char *find_extension(const unsigned char *p, const unsigned char *end, int type)
{
    for (; p + 4 <= end; p += 4 + be16(p + 2)) {
        if (be16(p) == type) {
            return p;
        }
    }
    return NULL;
}

// The extension of this type in [p, end) gets a type that nobody knows
static int rename_extension(unsigned char *p, const unsigned char *end, int type)
{
    for (; p + 4 <= end; p += 4 + be16(p + 2)) {
        if (be16(p) == type) {
            p[0] = 0x7a;
            p[1] = 0x7a;
            return 1;
        }
    }
    return 0;
}

// A record of the server, as OpenSSL sends them: one handshake message in each
static void alter_server_record(unsigned char *r, int length)
{
    if (r[0] != 22 || length < 6) {
        return;
    }
    if (tamper == TAMPER_SIGNATURE && r[5] == 12) {
        r[length - 1] ^= 1;
        tampered = 1;
    } else if (r[5] == 12 && tamper == TAMPER_SIGALGS) {
        // curve type, group, the point with its length, the algorithm
        const unsigned char *p = r + 5 + 4 + 3;
        ske_sigalg = be16(p + 1 + p[0]);
    } else if (r[5] == 2 && tamper == TAMPER_MARK) {
        unsigned char *mark = r + 5 + 4 + 2 + 32 - 8;
        memcpy(mark, "DOWNGRD", 7);
        mark[7] = (unsigned char)tamper_value;
        tampered = 1;
    } else if (r[5] == 2 && tamper == TAMPER_SAYS_13) {
        r[10] = 4;
        tampered = 1;
    } else if (r[5] == 2 && tamper == TAMPER_RENEG_INFO) {
        unsigned char *p = r + 5 + 4 + 2 + 32;
        p += 1 + p[0]; // session id
        p += 2 + 1;    // suite, compression
        tampered = rename_extension(p + 2, p + 2 + be16(p), 0xff01);
    }
}

static int receive(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    static unsigned char record[5 + 18500];
    static int length, at;
    int fd = *(int *)ctx;
    (void)ssl;

    if (tamper == TAMPER_NONE || tamper == TAMPER_VERSIONS) {
        ssize_t n = recv(fd, buffer, (size_t)size, 0);
        length = at = 0;
        return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    if (at == length) {
        at = length = 0;
        if (recv(fd, record, 5, MSG_WAITALL) != 5 || be16(record + 3) > (int)sizeof(record) - 5 ||
            recv(fd, record + 5, (size_t)be16(record + 3), MSG_WAITALL) != be16(record + 3)) {
            return WOLFSSL_CBIO_ERR_CONN_CLOSE;
        }
        length = 5 + be16(record + 3);
        alter_server_record(record, length);
    }
    int n = size < length - at ? size : length - at;
    memcpy(buffer, record + at, (size_t)n);
    at += n;
    return n;
}

// The records the client sends, taken apart as they go by
static struct {
    unsigned char head[5 + 8];
    int have, left, encrypting, connected;
    int alerts, handshakes, nonces, counted_on;
    uint64_t nonce;
} out;

static void look_at_sent(const unsigned char *p, size_t n)
{
    while (n) {
        if (out.left) {
            size_t skip = n < (size_t)out.left ? n : (size_t)out.left;
            p += skip;
            n -= skip;
            out.left -= (int)skip;
            continue;
        }
        out.head[out.have++] = *p++;
        n--;
        if (out.have < 5 || (out.have < 13 && out.have < 5 + be16(out.head + 3))) {
            continue;
        }
        int type = out.head[0];
        if (out.connected) {
            out.alerts += type == 21;
            out.handshakes += type == 22;
        }
        if (out.encrypting && out.have == 13) {
            uint64_t nonce = 0;
            for (int i = 5; i < 13; i++) {
                nonce = nonce << 8 | out.head[i];
            }
            out.counted_on += out.nonces && nonce == out.nonce + 1;
            out.nonce = nonce;
            out.nonces++;
        }
        out.encrypting |= type == 20; // ChangeCipherSpec
        out.left = 5 + be16(out.head + 3) - out.have;
        out.have = 0;
    }
}

// The first bytes the client sent: its ClientHello, and a second one if there is
static unsigned char hello[8192];
static int hello_length;

static int transmit(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    static unsigned char altered[8192];
    (void)ssl;
    // The first record is the ClientHello
    if ((tamper == TAMPER_VERSIONS || tamper == TAMPER_SIGALGS) && !hello_length && size > 100 &&
        size <= (int)sizeof(altered)) {
        memcpy(altered, buffer, (size_t)size);
        unsigned char *p = altered + 5 + 4 + 2 + 32;
        p += 1 + p[0];    // session id
        p += 2 + be16(p); // cipher suites
        p += 1 + p[0];    // compression
        if (tamper == TAMPER_VERSIONS) {
            tampered = rename_extension(p + 2, p + 2 + be16(p), 43);
        } else {
            unsigned char *list = (unsigned char *)find_extension(p + 2, p + 2 + be16(p), 13);
            for (int i = 6; list && i < 4 + be16(list + 2); i += 2) {
                list[i] = (unsigned char)(tamper_value >> 8);
                list[i + 1] = (unsigned char)tamper_value;
                tampered = 1;
            }
        }
        buffer = (char *)altered;
    }
    ssize_t n = send(*(int *)ctx, buffer, (size_t)size, 0);
    if (n > 0) {
        look_at_sent((const unsigned char *)buffer, (size_t)n);
        size_t room = sizeof(hello) - (size_t)hello_length;
        size_t take = (size_t)n < room ? (size_t)n : room;
        memcpy(hello + hello_length, buffer, take);
        hello_length += (int)take;
    }
    return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

// The ClientHellos among the records that were sent: a handshake record in the
// clear whose message is of type 1. Everything after the ServerHello is type 23
static void read_hellos(result_t *result)
{
    // Up to the ChangeCipherSpec: what follows it in TLS 1.2 is encrypted and
    // still of type 22, with anything as its first byte
    for (int at = 0; at + 6 <= hello_length && hello[at] != 20; at += 5 + be16(hello + at + 3)) {
        if (hello[at] != 22 || hello[at + 5] != 1) {
            continue;
        }
        if (++result->hellos > 1) {
            continue;
        }
        result->hello_size = 5 + be16(hello + at + 3);
        if (at + result->hello_size > hello_length) {
            continue;
        }
        const unsigned char *end = hello + at + result->hello_size;
        const unsigned char *p = hello + at + 5 + 4 + 2 + 32;
        p += 1 + p[0];    // session id
        p += 2 + be16(p); // cipher suites
        p += 1 + p[0];    // compression
        for (p += 2; p + 4 <= end; p += 4 + be16(p + 2)) {
            if (be16(p) != 51) {
                continue;
            }
            const unsigned char *list = p + 6, *stop = list + be16(p + 4);
            for (; list + 4 <= stop && result->shares < 4; list += 4 + be16(list + 2)) {
                result->share[result->shares++] = (uint16_t)be16(list);
            }
        }
    }
}

static const char *in_certs(const char *name, const char *suffix)
{
    static char path[8][600];
    static int next;
    next = (next + 1) % 8;
    snprintf(path[next], sizeof(path[next]), "%s/%s%s", certs, name, suffix);
    return path[next];
}

// The fault cases: the operation before which the fault is put in, and the count of
// those seen since the trust anchor was loaded
static int fault_at = -1, operation;

// Set: connection() leaves its WOLFSSL object here, open
static WOLFSSL **keep_open;

// The library has no memory while this is set
static int heap_empty;

// One allocation of this many bytes fails, after 'fail_skip' more of them
static size_t fail_size;
static int fail_skip;

// Called by connection() when it has its object, and after the handshake
static void (*after_new)(void), (*after_connect)(void);

// Called by connection() when it is done with the object, the socket still open
static void (*before_free)(WOLFSSL *ssl);

// wolf_ecc_load_root() of <certs>/<name>.der
static int load_root(WOLFSSL_CTX *ctx, const char *name)
{
    static unsigned char root[8192];
    FILE *f = fopen(in_certs(name, ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;

    if (f) {
        fclose(f);
    }
    CHECK(size > 0, "no root %s", name);
    return wolf_ecc_load_root(ctx, root, size);
}

static void load_roots(WOLFSSL_CTX *ctx, const hs_t *h)
{
    static unsigned char root[8192];
    char names[200];

    snprintf(names, sizeof(names), "%s", h->root);
    for (char *name = strtok(names, ","); name; name = strtok(NULL, ",")) {
        FILE *f = fopen(in_certs(name, ".der"), "rb");
        long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
        if (f) {
            fclose(f);
        }
        CHECK(size > 0, "no root %s", name);
        CHECK(wolfSSL_CTX_load_verify_buffer(ctx, root, size, WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS,
              "%s: root %s does not load", h->name, name);
    }
}

static WOLFSSL_CTX *context_new(void)
{
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0, "context");
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);
    return ctx;
}

// One connection in a context that has its trust anchors
static result_t connection(WOLFSSL_CTX *ctx, const hs_t *h)
{
    result_t result;
    int pair[2], status;
    char answer[8] = { 0 };

    memset(&result, 0, sizeof(result));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) {
        abort();
    }
    // Not fork(): on macOS the handlers that run in a forked child allocate, and
    // under ASan that now and then aborts the child before it gets to exec
    // ("os_unfair_lock is corrupt"), which shows as a connection closed
    pid_t child;
    posix_spawn_file_actions_t files;
    // A server without a suite list ends the arguments there
    char *const arguments[] = { (char *)server_path, (char *)in_certs(h->chain, ".pem"),
                                (char *)in_certs(h->key, ".key"), (char *)h->server_group,
                                (char *)h->server_suites, h->server_client_order ? "client-order" : NULL, NULL };
    static char options[400];
    char *arguments12[12] = { (char *)server12_path, (char *)in_certs(h->chain, ".pem"),
                              (char *)in_certs(h->key, ".key") };
    const char *report_path = in_certs("server12", ".report");
    if (h->server12) {
        int n = 3;
        snprintf(options, sizeof(options), "%s", h->server12);
        for (char *o = strtok(options, " "); o && n < 11; o = strtok(NULL, " ")) {
            arguments12[n++] = o;
        }
        unlink(report_path);
    }
    // The server exits without freeing. The leaks of the client are still looked for
    setenv("ASAN_OPTIONS", "detect_leaks=0", 1);
    if (posix_spawn_file_actions_init(&files) || posix_spawn_file_actions_addclose(&files, pair[0]) ||
        posix_spawn_file_actions_adddup2(&files, pair[1], 0) ||
        (h->server12 && posix_spawn_file_actions_addopen(&files, 3, report_path, O_WRONLY | O_CREAT | O_TRUNC,
                                                         0600)) ||
        posix_spawn(&child, h->server12 ? server12_path : server_path, &files, NULL,
                    h->server12 ? arguments12 : arguments, environ)) {
        abort();
    }
    posix_spawn_file_actions_destroy(&files);
    close(pair[1]);

    WOLFSSL *ssl = NULL;
    wolf_ecc_stats_clear();
    hello_length = 0;
    memset(&out, 0, sizeof(out));
    tamper = h->tamper;
    tamper_value = h->tamper_value;
    tampered = 0;
    ske_sigalg = 0;
    test_time_offset = h->clock_ahead;
    test_time_unset = h->clock_unset;
    operation = 0;

    result.error = wolf_ecc_connection_new(ctx, &ssl);
    if (ssl) {
        const char *host = h->host ? h->host : "localhost";
        if (after_new) {
            after_new();
        }
        wolfSSL_SetIOReadCtx(ssl, &pair[0]);
        wolfSSL_SetIOWriteCtx(ssl, &pair[0]);
        CHECK(wolfSSL_check_domain_name(ssl, host) == WOLFSSL_SUCCESS, "name check");
        CHECK(wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, (unsigned short)strlen(host)) == WOLFSSL_SUCCESS,
              "sni");
        if (h->cipher) {
            CHECK(wolfSSL_set_cipher_list(ssl, h->cipher) == WOLFSSL_SUCCESS, "cipher list");
        }
        // A case that names a share replaces those of the client with that one,
        // and counts from there. 0: as the client ships
        int share = WOLFSSL_SUCCESS;
        if (h->key_share) {
            CHECK(wolfSSL_NoKeyShares(ssl) == WOLFSSL_SUCCESS, "no key shares");
            wolf_ecc_stats_clear();
            share = wolfSSL_UseKeyShare(ssl, (word16)h->key_share);
        }
        result.ems_before = wolf_ecc_ems(ssl);
        if (share != WOLFSSL_SUCCESS) {
            result.error = share;
        } else {
            int connected = wolf_ecc_connect(ssl) == WOLFSSL_SUCCESS;
            if (after_connect) {
                after_connect();
            }
            out.connected = connected;
            result.ems = wolf_ecc_ems(ssl);
            if (connected) {
                result.hash_algo = ssl->options.peerHashAlgo;
                result.sig_algo = ssl->options.peerSigAlgo;
                snprintf(result.version, sizeof(result.version), "%s", wolfSSL_get_version(ssl));
                result.ok = wolf_ecc_write(ssl, "ping", 4) == 4 && wolf_ecc_read(ssl, answer, 4) == 4 &&
                            !strcmp(answer, "pong");
            }
            if (result.ok && h->bulk) {
                bulk_exchange(ssl, &result);
            }
            if (!result.ok) {
                result.error = wolfSSL_get_error(ssl, 0);
            } else {
                snprintf(result.group, sizeof(result.group), "%s", wolfSSL_get_curve_name(ssl));
                snprintf(result.cipher, sizeof(result.cipher), "%s", wolfSSL_get_cipher_name(ssl));
            }
        }
    }
    result.hs = *wolf_ecc_stats();
    read_hellos(&result);
    result.tampered = tampered;
    result.ske_sigalg = ske_sigalg;
    result.alerts_sent = out.alerts;
    result.hs_sent = out.handshakes;
    result.nonces = out.nonces;
    result.nonces_counted_on = out.counted_on;
    if (before_free && ssl) {
        before_free(ssl);
    }
    tamper = TAMPER_NONE;
    test_time_offset = 0;
    test_time_unset = 0;
    if (keep_open) {
        *keep_open = ssl;
    } else {
        wolfSSL_free(ssl);
    }
    close(pair[0]);
    waitpid(child, &status, 0);
    CHECK(!WIFEXITED(status) || WEXITSTATUS(status) != 2, "%s: the server did not start", h->name);
    if (h->server12) {
        FILE *f = fopen(report_path, "r");
        char line[200];
        while (f && fgets(line, sizeof(line), f)) {
            int level, description;
            if (sscanf(line, "alert %d %d", &level, &description) == 2 && !result.server_alert) {
                result.server_alert_level = level;
                result.server_alert = description;
            }
            (void)sscanf(line, "hellos %d", &result.server_hellos);
        }
        if (f) {
            fclose(f);
        }
    }
    return result;
}

// A connection in a context of its own
static result_t handshake(const hs_t *h)
{
    WOLFSSL_CTX *ctx = context_new();

    wolf_ecc_stats_clear();
    load_roots(ctx, h);
    wolf_ecc_stats_t load = *wolf_ecc_stats();
    result_t result = connection(ctx, h);
    result.load = load;
    wolfSSL_CTX_free(ctx);
    return result;
}

static uint32_t done_by_device(const wolf_ecc_stats_t *s)
{
    uint32_t n = s->x25519_keygen + s->x25519_shared;
    for (int i = 0; i < WOLF_ECC_CURVES; i++) {
        n += s->ec_keygen[i] + s->ecdh[i] + s->verify[i];
    }
    return n;
}

// Exactly these operations, each counted by the device
typedef struct {
    uint32_t keygen256, keygen384, ecdh256, ecdh384, verify256, verify384, x_keygen, x_shared;
} ops_t;

static result_t must_succeed(const hs_t *h, const ops_t *want)
{
    result_t r = handshake(h);
    const wolf_ecc_stats_t *s = &r.hs;

    printf("  %-34s %s: keygen %u/%u ecdh %u/%u verify %u/%u x25519 %u/%u routed %u\n", h->name,
           r.ok ? "ok" : "FAILED", s->ec_keygen[0], s->ec_keygen[1], s->ecdh[0], s->ecdh[1], s->verify[0],
           s->verify[1], s->x25519_keygen, s->x25519_shared, s->routed);
    CHECK(r.ok, "%s: error %d", h->name, r.error);
    CHECK(s->ec_keygen[0] == want->keygen256 && s->ec_keygen[1] == want->keygen384, "%s: EC keygen", h->name);
    CHECK(s->ecdh[0] == want->ecdh256 && s->ecdh[1] == want->ecdh384, "%s: ECDH", h->name);
    CHECK(s->verify[0] == want->verify256 && s->verify[1] == want->verify384, "%s: verify", h->name);
    CHECK(s->x25519_keygen == want->x_keygen && s->x25519_shared == want->x_shared, "%s: X25519", h->name);
    CHECK(s->failed == 0, "%s: %u failed operations", h->name, s->failed);
    // A root that names its own key is not checked against itself
    CHECK(r.load.routed == 0 && done_by_device(&r.load) == 0, "%s: operations while loading the root", h->name);
    // A call without a device id during a handshake is a path past the context
    CHECK(s->routed == 0, "%s: %u calls without a device id", h->name, s->routed);
    return r;
}

// 'error' is what wolfSSL_get_error() has to give: a refusal for another reason
// is no proof of the one the case is about
static void must_fail(const hs_t *h, int error, const char *why)
{
    result_t r = handshake(h);
    printf("  %-34s refused: error %d, %u device operations, %u failed\n", h->name, r.error,
           done_by_device(&r.hs), r.hs.failed);
    CHECK(!r.ok, "%s: succeeded although %s", h->name, why);
    CHECK(r.error == error, "%s: error %d, expected %d", h->name, r.error, error);
    // A refusal of a certificate is told apart from a failure of the device
    CHECK(r.hs.error == h->device_error, "%s: device error %d, expected %d", h->name, r.hs.error,
          h->device_error);
}

static const hs_t case_a = { "x25519, P-256 chain", "p256-root", "p256-chain", "p256-leaf", "any",
                             WOLFSSL_ECC_X25519, NULL };
static const hs_t case_b = { "P-384, P-384 chain", "p384-root", "p384-chain", "p384-leaf", "any",
                             WOLFSSL_ECC_SECP384R1, NULL };
static const ops_t ops_a = { 0, 0, 0, 0, 3, 0, 1, 1 };
static const ops_t ops_b = { 0, 1, 0, 1, 0, 3, 0, 0 };

static void good_handshakes(void)
{
    must_succeed(&case_a, &ops_a);
    must_succeed(&case_b, &ops_b);
#ifndef WOLF_GLUE_NO_PQ
    // The share the test names, alone
    hs_t c = { "X25519MLKEM768, P-256 chain", "p256-root", "p256-chain", "p256-leaf", "hybrid",
               WOLFSSL_X25519MLKEM768, NULL };
    must_succeed(&c, &ops_a);
#endif
    hs_t d = { "P-256, P-256 chain", "p256-root", "p256-chain", "p256-leaf", "any", WOLFSSL_ECC_SECP256R1, NULL };
    ops_t od = { 1, 0, 1, 0, 3, 0, 0, 0 };
    must_succeed(&d, &od);
    // P-384 CA and intermediate, P-256 leaf: two certificates and CertificateVerify
    hs_t e = { "x25519, P-384 CA, P-256 leaf", "mixed-root", "mixed-chain", "mixed-leaf", "any",
               WOLFSSL_ECC_X25519, NULL };
    ops_t oe = { 0, 0, 0, 0, 1, 2, 1, 1 };
    must_succeed(&e, &oe);
    // HelloRetryRequest: the second key share is made on the device too
    hs_t f = { "x25519 share, server wants P-384", "p384-root", "p384-chain", "p384-leaf", "p384",
               WOLFSSL_ECC_X25519, NULL };
    ops_t of = { 0, 1, 0, 1, 0, 3, 1, 0 };
    must_succeed(&f, &of);
#ifndef WOLF_GLUE_NO_RSA
    hs_t g = { "x25519, RSA chain (software)", "rsa-root", "rsa-chain", "rsa-leaf", "any", WOLFSSL_ECC_X25519,
               NULL };
    ops_t og = { 0, 0, 0, 0, 0, 0, 1, 1 };
    must_succeed(&g, &og);
#endif
}

// What the first ClientHello of the client offers, byte for byte: nothing may be
// added, dropped or moved, in particular no SHA-1 or MD5, no session ticket, no
// pre-shared key and no early data. 'hello' is the record as it was sent
static const unsigned char offered_suites[] = {
    0x13, 0x03, 0x13, 0x01, 0x13, 0x02, // TLS 1.3: ChaCha20, AES-128, AES-256
#ifndef WOLF_GLUE_NO_TLS12
    // ECDHE: ChaCha20, AES-128, AES-256, each for ECDSA and then for RSA
    0xcc, 0xa9,
  #ifndef NO_RSA
    0xcc, 0xa8,
  #endif
    0xc0, 0x2b,
  #ifndef NO_RSA
    0xc0, 0x2f,
  #endif
    0xc0, 0x2c,
  #ifndef NO_RSA
    0xc0, 0x30,
  #endif
#endif
};

static const unsigned char offered_sigalgs[] = {
#ifdef WOLF_GLUE_MLDSA
  #ifndef NO_RSA
    0x00, 0x1e,
  #else
    0x00, 0x0c,
  #endif
#else
  #ifndef NO_RSA
    0x00, 0x18,
  #else
    0x00, 0x06,
  #endif
#endif
    0x06, 0x03, 0x05, 0x03, 0x04, 0x03, // ECDSA with SHA-512, -384, -256
#ifdef WOLF_GLUE_MLDSA
    0x09, 0x04, 0x09, 0x05, 0x09, 0x06, // ML-DSA-44, -65, -87
#endif
#ifndef NO_RSA
    0x08, 0x06, 0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, // RSA-PSS
    0x06, 0x01, 0x05, 0x01, 0x04, 0x01, // RSA PKCS #1
#endif
};

static const unsigned char offered_groups[] = {
#ifndef WOLF_GLUE_NO_PQ
    0x00, 0x08, 0x11, 0xec,
#else
    0x00, 0x06,
#endif
    0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, // X25519, P-256, P-384
};

static void client_hello_policy(void)
{
#ifndef WOLF_GLUE_NO_TLS12
    static const unsigned char versions[] = { 0x04, 0x03, 0x04, 0x03, 0x03 };
#else
    static const unsigned char versions[] = { 0x02, 0x03, 0x04 };
#endif
    static const unsigned char formats[] = { 0x01, 0x00 };
#ifndef WOLF_GLUE_NO_TLS12
    static const unsigned char empty_reneg[] = { 0x00 };
#endif
    static const unsigned char name[] = { 0, 12, 0, 0, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't' };
    // Every extension there may be. 'value' NULL: its content is checked elsewhere
    static const struct { int type, size; const unsigned char *value; } extensions[] = {
        { 0, sizeof(name), name },
        { 10, sizeof(offered_groups), offered_groups },
        { 11, sizeof(formats), formats },
        { 13, sizeof(offered_sigalgs), offered_sigalgs },
        { 43, sizeof(versions), versions },
        { 51, 0, NULL }, // key shares: key_shares()
#ifndef WOLF_GLUE_NO_TLS12
        { 23, 0, formats },        // extended master secret
        { 0xff01, 1, empty_reneg }, // renegotiation_info, of a first handshake
#endif
    };
    const int expected = (int)(sizeof(extensions) / sizeof(extensions[0]));
    int seen[sizeof(extensions) / sizeof(extensions[0])] = { 0 };
    const unsigned char *end = hello + 5 + be16(hello + 3);
    const unsigned char *p = hello + 5 + 4;

    CHECK(hello[0] == 22 && hello[5] == 1 && end <= hello + hello_length, "no ClientHello");
    CHECK(be16(p) == 0x0303, "legacy version %04x", be16(p));
    p += 2 + 32;
    CHECK(p[0] == 0, "session id of %d bytes", p[0]);
    p += 1 + p[0];
    CHECK(be16(p) == sizeof(offered_suites) && !memcmp(p + 2, offered_suites, sizeof(offered_suites)),
          "cipher suites of the ClientHello (%d bytes)", be16(p));
    p += 2 + be16(p);
    CHECK(p[0] == 1 && p[1] == 0, "compression methods");
    p += 1 + p[0];
    CHECK(p + 2 + be16(p) == end, "length of the extensions");
    for (p += 2; p + 4 <= end; p += 4 + be16(p + 2)) {
        int i = 0;
        while (i < expected && extensions[i].type != be16(p)) {
            i++;
        }
        CHECK(i < expected, "extension %d is offered", be16(p));
        if (i < expected) {
            seen[i]++;
            CHECK(!extensions[i].value || (be16(p + 2) == extensions[i].size &&
                                           !memcmp(p + 4, extensions[i].value, (size_t)extensions[i].size)),
                  "extension %d is not as designed", be16(p));
        }
    }
    for (int i = 0; i < expected; i++) {
        CHECK(seen[i] == 1, "extension %d is offered %d times", extensions[i].type, seen[i]);
    }
}

// What wolf_ecc_ctx_configure() gives when the application chooses nothing
static void defaults(void)
{
    hs_t h = { "defaults", "p256-root", "p256-chain", "p256-leaf", "any", 0, NULL };
    result_t r = handshake(&h);
    printf("  %-34s %s: %s %s\n", h.name, r.ok ? "ok" : "FAILED", r.group, r.cipher);
    CHECK(r.ok, "%s: error %d", h.name, r.error);
#ifndef WOLF_GLUE_NO_PQ
    CHECK(strstr(r.group, "MLKEM768") != NULL, "group %s", r.group);
#endif
    client_hello_policy();
    // The other groups are offered too
    static const struct { const char *server; int ops; } others[] = { { "x25519", 5 }, { "p256", 5 }, { "p384", 5 } };
    for (int i = 0; i < 3; i++) {
        h.server_group = others[i].server;
        h.name = others[i].server;
        r = handshake(&h);
        CHECK(r.ok, "offered group %s: error %d", h.name, r.error);
    }
}

// The client as it ships (no share chosen by the test): the first ClientHello
// carries the hybrid and then plain X25519, so a server that has either of them
// answers it. 'hellos' counts what the client sent: 2 means a HelloRetryRequest
#ifndef WOLF_GLUE_NO_PQ
#define SHARES 2
#else
#define SHARES 1
#endif
static void key_shares(void)
{
    static const struct {
        const char *name, *server, *chain_name, *group;
        int hellos;
        ops_t ops; // without the key generations of the shares
    } cases[] = {
        { "server with X25519 only", "x25519", "p256", "X25519", 1, { 0, 0, 0, 0, 3, 0, 0, 1 } },
#ifndef WOLF_GLUE_NO_PQ
        { "server with the hybrid only", "hybrid", "p256", "X25519MLKEM768", 1, { 0, 0, 0, 0, 3, 0, 0, 1 } },
#endif
        // These two ask again: what shows that the count sees a retry
        { "server with P-384 only", "p384", "p384", "SECP384R1", 2, { 0, 1, 0, 1, 0, 3, 0, 0 } },
        { "server with P-256 only", "p256", "p256", "SECP256R1", 2, { 1, 0, 1, 0, 3, 0, 0, 0 } },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char root[20], chain[20], leaf[20];
        snprintf(root, sizeof(root), "%s-root", cases[i].chain_name);
        snprintf(chain, sizeof(chain), "%s-chain", cases[i].chain_name);
        snprintf(leaf, sizeof(leaf), "%s-leaf", cases[i].chain_name);
        hs_t h = { cases[i].name, root, chain, leaf, cases[i].server, 0, NULL };
        ops_t want = cases[i].ops;
        want.x_keygen = SHARES;
        result_t r = must_succeed(&h, &want);
        printf("  %-34s %d ClientHello(s), the first %d bytes, %d share(s), group %s\n", h.name, r.hellos,
               r.hello_size, r.shares, r.group);
        CHECK(r.hellos == cases[i].hellos, "%s: %d ClientHellos", h.name, r.hellos);
        CHECK(!strcmp(r.group, cases[i].group), "%s: group %s", h.name, r.group);
        CHECK(r.shares == SHARES, "%s: %d key shares", h.name, r.shares);
#ifndef WOLF_GLUE_NO_PQ
        CHECK(r.share[0] == WOLFSSL_X25519MLKEM768 && r.share[1] == WOLFSSL_ECC_X25519,
              "%s: shares %04x %04x", h.name, r.share[0], r.share[1]);
#else
        CHECK(r.share[0] == WOLFSSL_ECC_X25519, "%s: share %04x", h.name, r.share[0]);
#endif
    }
}

// The defaults against servers that have one of the three suites only, and against
// servers that have all three, with AES first in their own list
static void server_suites(void)
{
#define CHACHA "TLS13-CHACHA20-POLY1305-SHA256"
#define AES128 "TLS13-AES128-GCM-SHA256"
#define AES256 "TLS13-AES256-GCM-SHA384"
    static const struct {
        const char *name, *suites;
        int client_order;
        const char *taken; // by the name of the connection
    } cases[] = {
        { "server with AES-128 only", AES128, 0, AES128 },
        { "server with AES-256 only", AES256, 0, AES256 },
        { "server with ChaCha20 only", CHACHA, 0, CHACHA },
        { "server takes the client's order", AES256 ":" AES128 ":" CHACHA, 1, CHACHA },
        // The same list without it: the case above is about the client's order
        { "server takes its own order", AES256 ":" AES128 ":" CHACHA, 0, AES256 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hs_t h = { cases[i].name, "p256-root", "p256-chain", "p256-leaf", "any", 0, NULL };
        h.server_suites = cases[i].suites;
        h.server_client_order = cases[i].client_order;
        result_t r = handshake(&h);
        printf("  %-34s %s: %s\n", h.name, r.ok ? "ok" : "FAILED", r.cipher);
        CHECK(r.ok, "%s: error %d", h.name, r.error);
        CHECK(!strcmp(r.cipher, cases[i].taken), "%s: suite %s", h.name, r.cipher);
    }
#undef CHACHA
#undef AES128
#undef AES256
}

// A trust anchor without an authority key id has its own signature checked as it
// is loaded, by a call that carries no device id
static void self_signature(void)
{
    hs_t h = { "root without authority key id", "noakid-root", "noakid-chain", "noakid-leaf", "any",
               WOLFSSL_ECC_X25519, NULL };
    result_t r = handshake(&h);
    printf("  %-34s %s: at load verify %u, routed %u\n", h.name, r.ok ? "ok" : "FAILED", r.load.verify[0],
           r.load.routed);
    CHECK(r.ok, "%s: error %d", h.name, r.error);
    CHECK(r.load.verify[0] == 1 && r.load.routed == 1, "%s: self signature not checked on the device", h.name);
    CHECK(r.hs.routed == 0 && r.hs.verify[0] == 3, "%s: handshake", h.name);
}

static void bad_handshakes(void)
{
    hs_t h = case_a;
    h.name = "wrong root";
    h.root = "p384-root";
    must_fail(&h, ASN_NO_SIGNER_E, "the root is another");

    h = case_a;
    h.name = "root with the right name, wrong key";
    h.root = "p256-evil-root";
    must_fail(&h, ASN_NO_SIGNER_E, "the root key is another");

    h = case_a;
    h.name = "bad intermediate signature";
    h.chain = "p256-badint-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the intermediate is not signed by the root");

    h = case_a;
    h.name = "bad leaf signature";
    h.chain = "p256-badleaf-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the leaf is not signed by the intermediate");

    h = case_a;
    h.name = "leaf signature with a byte after it";
    h.device_error = ASN_ECC_KEY_E;
    h.chain = "p256-trail-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the signature of the leaf is not DER");

    h = case_a;
    h.name = "leaf signature with a negative INTEGER";
    h.device_error = ASN_ECC_KEY_E;
    h.chain = "p256-neg-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the signature of the leaf is not DER");

    h = case_a;
    h.name = "bad CertificateVerify";
    h.key = "p256-other";
    must_fail(&h, VERIFY_SIGN_ERROR, "the server does not have the key of its certificate");

    h = case_b;
    h.name = "bad intermediate signature, P-384";
    h.chain = "p384-badint-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the intermediate is not signed by the root");

    h = case_b;
    h.name = "bad leaf signature, P-384";
    h.chain = "p384-badleaf-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the leaf is not signed by the intermediate");

    h = case_b;
    h.name = "bad CertificateVerify, P-384";
    h.key = "p384-other";
    must_fail(&h, VERIFY_SIGN_ERROR, "the server does not have the key of its certificate");

    h = case_a;
    h.name = "wrong host name";
    h.host = "other.example";
    must_fail(&h, DOMAIN_NAME_MISMATCH, "the certificate is for another host");

    h = case_a;
    h.name = "clock 20 years ahead";
    h.clock_ahead = 20L * 365 * 86400;
    must_fail(&h, ASN_AFTER_DATE_E, "the certificates have expired");
}

// A new root that an old one has cross signed: x-chain is leaf, intermediate,
// cross certificate. The path is accepted through whichever of the two roots is
// trusted. The device verifies the signature of every CA certificate that was sent
// and has a known signer, the leaf's and CertificateVerify.
static void cross_signed(void)
{
    static const ops_t new_root = { 0, 0, 0, 0, 3, 0, 1, 1 }; // intermediate, leaf, CertificateVerify
    static const ops_t old_root = { 0, 0, 0, 0, 4, 0, 1, 1 }; // and the cross certificate
    hs_t h = { "cross signed, new root trusted", "xnew-root", "x-chain", "x-leaf", "any", WOLFSSL_ECC_X25519,
               NULL };
    must_succeed(&h, &new_root);
    h.name = "cross signed, reversed, new root";
    h.chain = "x-rev-chain";
    must_succeed(&h, &new_root);
    h.name = "cross signed, old root trusted";
    h.chain = "x-chain";
    h.root = "xold-root";
    must_succeed(&h, &old_root);
    // Not on the path, so not looked at
    h.name = "bad cross certificate, new root";
    h.chain = "x-badcross-chain";
    h.root = "xnew-root";
    must_succeed(&h, &new_root);
    // Expired, and not on the path
    h.name = "expired cross certificate, new root";
    h.chain = "x-shortcross-chain";
    h.clock_ahead = 30L * 86400;
    must_succeed(&h, &new_root);
}

// The same layout, everything that must not pass. 'root' is the one trusted
static void cross_signed_bad(const char *root)
{
    hs_t h = { "", root, "x-chain", "x-leaf", "any", WOLFSSL_ECC_X25519, NULL };
    char name[80];
#define REFUSE(label, chain_, error_, why)                        \
    do {                                                          \
        hs_t c = h;                                               \
        snprintf(name, sizeof(name), "%s, %s", label, root);      \
        c.name = name;                                            \
        c.chain = chain_;                                         \
        must_fail(&c, error_, why);                               \
    } while (0)
    REFUSE("bad x intermediate", "x-badint-chain", ASN_SIG_CONFIRM_E, "the intermediate is not signed by the new root");
    REFUSE("bad x leaf", "x-badleaf-chain", ASN_SIG_CONFIRM_E, "the leaf is not signed by the intermediate");
    // Chains under a CA that no trusted root signed. Each is refused for that and
    // nothing else: with its root trusted too the same connection succeeds
    static const struct { const char *label, *chain; } rogue[] = {
        { "rogue chain", "rogue-chain" },
        { "rogue chain plus real", "rogue-mixed-chain" },
        { "rogue chain with its root", "rogue-full-chain" },
    };
    for (int i = 0; i < 3; i++) {
        hs_t c = h;
        snprintf(name, sizeof(name), "%s, %s", rogue[i].label, root);
        c.name = name;
        c.chain = rogue[i].chain;
        c.key = "rogue-leaf";
        must_fail(&c, ASN_NO_SIGNER_E, "no trusted root signed it");
        char both[80];
        snprintf(both, sizeof(both), "%s,rogue-root", root);
        snprintf(name, sizeof(name), "%s, %s, control", rogue[i].label, root);
        c.root = both;
        result_t r = handshake(&c);
        CHECK(r.ok, "%s: error %d with the rogue root trusted", name, r.error);
    }
    h.key = "p256-other";
    REFUSE("bad x CertificateVerify", "x-chain", VERIFY_SIGN_ERROR, "the server does not have the key");
    h.key = "x-leaf";
    h.host = "other.example";
    REFUSE("wrong x host", "x-chain", DOMAIN_NAME_MISMATCH, "the certificate is for another host");
    h.host = NULL;
    h.clock_ahead = 30L * 86400;
    h.key = "x-shortleaf";
    REFUSE("expired x leaf", "x-shortleaf-chain", ASN_AFTER_DATE_E, "the leaf has expired");
    h.key = "x-undershort";
    REFUSE("expired x intermediate", "x-shortint-chain", ASN_AFTER_DATE_E, "the intermediate has expired");
#undef REFUSE
}

// Both roots of a cross signing trusted, as a real store holds them. The cross
// certificate is then not needed, whatever state it is in
static void cross_signed_both(void)
{
    static const char *const roots[] = { "xold-root,xnew-root", "xnew-root,xold-root" };
    static const ops_t ops = { 0, 0, 0, 0, 4, 0, 1, 1 };
    static const struct { const char *label, *chain; long ahead; } cross[] = {
        { "good cross, both roots", "x-chain", 0 },
        { "expired cross, both roots", "x-shortcross-chain", 30L * 86400 },
        { "bad cross, both roots", "x-badcross-chain", 0 },
        { "cross not valid yet, both roots", "x-notyetcross-chain", 0 },
        { "bad cross first, both roots", "x-rev-badcross-chain", 0 }, // passed over at depth 1
    };
    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 5; j++) {
            hs_t h = { cross[j].label, roots[i], cross[j].chain, "x-leaf", "any", WOLFSSL_ECC_X25519, NULL };
            h.clock_ahead = cross[j].ahead;
            must_succeed(&h, &ops);
        }
        cross_signed_bad(roots[i]);
    }
    // Only a certificate with the name and the key of a trusted root is passed
    // over, only for its date or signature, and never the one of the server
    hs_t h = { "expired cross, another key", "xold-root,xnew-root", "x-otherkey-chain", "x-leaf", "any",
               WOLFSSL_ECC_X25519, NULL };
    h.clock_ahead = 30L * 86400;
    must_fail(&h, ASN_AFTER_DATE_E, "the expired certificate is for another key");
    static const char *const claims[][2] = { { "claimed key id, P-256 key", "x-claim-p256-chain" },
                                             { "claimed key id, P-384 key", "x-claim-p384-chain" } };
    for (int i = 0; i < 2; i++) {
        h.name = claims[i][0];
        h.chain = claims[i][1];
        must_fail(&h, ASN_AFTER_DATE_E, "another key claims the identifier of the trusted root");
    }
    h.clock_ahead = 0;
    h.name = "bad cross, another name";
    h.chain = "x-othername-chain";
    must_fail(&h, ASN_SIG_CONFIRM_E, "the badly signed certificate is for another name");
    h.name = "cross outside the name constraints";
    h.chain = "x-outside-chain";
    h.root = "ncold-root,xnew-root";
    must_fail(&h, ASN_NAME_INVALID_E, "the cross certificate breaks a name constraint");
    h.name = "expired leaf with a root's name";
    h.chain = "x-anchorleaf";
    h.key = "xnew-root";
    h.root = "xold-root,xnew-root";
    h.clock_ahead = 30L * 86400;
    must_fail(&h, ASN_AFTER_DATE_E, "the certificate of the server has expired");
}

// What lies below a passed-over certificate is checked as if it had not been
// sent: with the trusted copy's key and under its constraints. That rests on the
// library finding the trusted copy first, and these rows are its check
static void below_passed_over(void)
{
    static const char *const both[] = { "xold-root,xnew-root", "xnew-root,xold-root" };
    static const struct { const char *label, *chain, *key; long ahead; int error; } rows[] = {
        // Another's intermediate under the trusted name
        { "forged cross, foreign int", "atk-fr-chain", "atk-leaf", 0, ASN_SIG_CONFIRM_E },
        { "forged key, foreign int", "atk-key-chain", "atk-leaf", 0, ASN_SIG_CONFIRM_E },
        { "forged cross, foreign, no key ids", "atk-na-fr-chain", "atk-noid-leaf", 0, ASN_SIG_CONFIRM_E },
        // Bad children of the right CAs
        { "bad cross, bad int", "x-bad-badint-chain", "x-leaf", 0, ASN_SIG_CONFIRM_E },
        { "bad cross, bad leaf", "x-bad-badleaf-chain", "x-leaf", 0, ASN_SIG_CONFIRM_E },
        { "bad cross, expired int", "x-bad-shortint-chain", "x-undershort", 30L * 86400, ASN_AFTER_DATE_E },
        { "bad cross, expired leaf", "x-bad-shortleaf-chain", "x-shortleaf", 30L * 86400, ASN_AFTER_DATE_E },
        { "bad cross, wrong key", "x-badcross-chain", "p256-other", 0, VERIFY_SIGN_ERROR },
        { "expired cross, bad int", "x-short-badint-chain", "x-leaf", 30L * 86400, ASN_SIG_CONFIRM_E },
        { "expired cross, bad leaf", "x-short-badleaf-chain", "x-leaf", 30L * 86400, ASN_SIG_CONFIRM_E },
        { "expired cross, expired int", "x-short-shortint-chain", "x-undershort", 30L * 86400, ASN_AFTER_DATE_E },
        { "expired cross, expired leaf", "x-short-shortleaf-chain", "x-shortleaf", 30L * 86400,
          ASN_AFTER_DATE_E },
    };
    for (int i = 0; i < 2; i++) {
        for (unsigned j = 0; j < sizeof(rows) / sizeof(rows[0]); j++) {
            char name[80];
            snprintf(name, sizeof(name), "%s, %s", rows[j].label, both[i]);
            hs_t h = { name, both[i], rows[j].chain, rows[j].key, "any", WOLFSSL_ECC_X25519, NULL };
            h.clock_ahead = rows[j].ahead;
            must_fail(&h, rows[j].error, "a certificate below the passed-over one is bad");
        }
    }
    // A constraint of the trusted root that the forged copy of it does not have.
    // Control: with the forged copy as the anchor instead the chain is taken
    static const struct { const char *tag, *root; int error; } limits[] = {
        { "ncr", "ncold-root", ASN_NAME_INVALID_E },
        { "ncr-na", "ncold-root", ASN_NAME_INVALID_E },
        { "p0r", "p0-root", ASN_PATHLEN_INV_E },
    };
    for (unsigned i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        char name[80], trusted[80], chain[40], leaf[40];
        snprintf(name, sizeof(name), "%s, forged copy without it", limits[i].tag);
        snprintf(trusted, sizeof(trusted), "%s,xold-root", limits[i].root);
        snprintf(chain, sizeof(chain), "%s-f-chain", limits[i].tag);
        snprintf(leaf, sizeof(leaf), "%s-leaf", limits[i].tag);
        hs_t h = { name, trusted, chain, leaf, "any", WOLFSSL_ECC_X25519, NULL };
        must_fail(&h, limits[i].error, "the trusted root forbids this chain");
        snprintf(name, sizeof(name), "%s, control", limits[i].tag);
        snprintf(trusted, sizeof(trusted), "%s-forged", limits[i].root);
        snprintf(chain, sizeof(chain), "%s-chain", limits[i].tag);
        result_t r = handshake(&h);
        printf("  %-34s %s: error %d\n", name, r.ok ? "ok" : "refused", r.error);
        CHECK(r.ok, "%s: error %d with the forged copy trusted", name, r.error);
    }
}

// Only the whole key counts. The passed-over certificate has the trusted name and
// key identifier, a key that agrees with the trusted one in one half, and a
// signature that does not verify. It is refused itself, so neither the chain below
// it that is good without it nor the one with a bad intermediate gets further,
// whatever the library would find first
static void half_the_key(void)
{
    static const char *const both[] = { "xold-root,xnew-root", "xnew-root,xold-root" };
    static const struct { const char *label, *chain; } rows[] = {
        { "first half of the key, good int", "x-half1-chain" },
        { "first half of the key, bad int", "x-half1-badint-chain" },
        { "second half of the key, good int", "x-half2-chain" },
        { "second half of the key, bad int", "x-half2-badint-chain" },
    };
    for (int i = 0; i < 2; i++) {
        for (unsigned j = 0; j < sizeof(rows) / sizeof(rows[0]); j++) {
            char name[80];
            snprintf(name, sizeof(name), "%s, %s", rows[j].label, both[i]);
            hs_t h = { name, both[i], rows[j].chain, "x-leaf", "any", WOLFSSL_ECC_X25519, NULL };
            must_fail(&h, ASN_SIG_CONFIRM_E, "the passed-over certificate has another key");
        }
    }
}

// The callback without the memory to look at a certificate does not pass it over.
// Each allocation of a DecodedCert of one handshake fails in turn, the callback's
// among them
static void no_memory_to_look(void)
{
    hs_t h = { "", "xold-root,xnew-root", "x-badcross-chain", "x-leaf", "any", WOLFSSL_ECC_X25519, NULL };
    int n = 0, fired = 1, bad_signature = 0;

    for (; fired && n < 20; n++) {
        char name[80];
        snprintf(name, sizeof(name), "no DecodedCert number %d", n);
        h.name = name;
        WOLFSSL_CTX *ctx = context_new();
        load_roots(ctx, &h);
        fail_skip = n;
        fail_size = sizeof(DecodedCert);
        result_t r = connection(ctx, &h);
        fail_size = 0;
        fired = fail_skip < 0;
        printf("  %-34s %s: error %d\n", name, r.ok ? "ok" : "refused", r.error);
        CHECK(r.ok == !fired, "%s: %s, error %d", name, r.ok ? "accepted" : "refused", r.error);
        bad_signature += r.error == ASN_SIG_CONFIRM_E;
        wolfSSL_CTX_free(ctx);
    }
    // Without the callback's the library's own error stands, without one of the
    // library's there is a memory error
    CHECK(!fired && bad_signature == 1, "%d allocations, the callback's %d times", n - 1, bad_signature);
}

// What no handshake of this build gives the callback: a certificate that the
// library accepts (no WOLFSSL_VERIFY_CB_ALL_CERTS) and a depth outside the chain
static void callback_bounds(void)
{
    static unsigned char root[8192];
    FILE *f = fopen(in_certs("xnew-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
    if (f) {
        fclose(f);
    }
    WOLFSSL_CTX *ctx = context_new();
    CHECK(size > 0 && load_root(ctx, "xnew-root") == 0, "root");

    // Every entry is the trusted certificate itself: only the numbers decide
    WOLFSSL_BUFFER_INFO chain[3];
    for (int i = 0; i < 3; i++) {
        chain[i].buffer = root;
        chain[i].length = (word32)size;
    }
    static const struct { const char *label; int preverify, error, depth, total, result; } rows[] = {
        { "accepted by the library", 1, 0, 0, 1, 1 },
        { "below the end of the chain", 0, ASN_SIG_CONFIRM_E, 1, 2, 1 },
        { "at the end of the chain", 0, ASN_SIG_CONFIRM_E, 1, 1, 0 },
        { "past the end of the chain", 0, ASN_SIG_CONFIRM_E, 2, 1, 0 },
        { "the server's certificate", 0, ASN_SIG_CONFIRM_E, 0, 2, 0 },
    };
    for (unsigned i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        WOLFSSL_X509_STORE_CTX store;
        memset(&store, 0, sizeof(store));
        store.error = rows[i].error;
        store.error_depth = rows[i].depth;
        store.totalCerts = rows[i].total;
        store.certs = chain;
        store.userCtx = wolfSSL_CTX_GetCertManager(ctx);
        int ret = ctx->verifyCallback(rows[i].preverify, &store);
        CHECK(ret == rows[i].result, "callback, %s: %d", rows[i].label, ret);
    }
    wolfSSL_CTX_free(ctx);
}

static void cross_signed_refusals(void)
{
    cross_signed_bad("xnew-root");
    cross_signed_bad("xold-root");
    hs_t h = { "bad cross certificate, old root", "xold-root", "x-badcross-chain", "x-leaf", "any",
               WOLFSSL_ECC_X25519, NULL };
    must_fail(&h, ASN_SIG_CONFIRM_E, "the cross certificate is not signed by the old root");
    h.name = "expired cross certificate, old root";
    h.chain = "x-shortcross-chain";
    h.clock_ahead = 30L * 86400;
    must_fail(&h, ASN_AFTER_DATE_E, "the cross certificate has expired");
    h.clock_ahead = 0;
    h.name = "self signed new root, old root";
    h.chain = "x-selfsigned-chain";
    must_fail(&h, ASN_NO_SIGNER_E, "the chain ends in a root that is not trusted");
    h.name = "cross signed, unrelated root";
    h.chain = "x-chain";
    h.root = "p256-root";
    must_fail(&h, ASN_NO_SIGNER_E, "no path leads to the trusted root");
}

// RSA below 2048 bits. 'rsa-root' and RSA 2048 are accepted in good_handshakes().
// There is no case for curves below 256 bits: TLS 1.3 has no signature with one,
// and none is built
static void short_keys(void)
{
#ifndef WOLF_GLUE_NO_RSA
    hs_t h = { "RSA 1024 leaf", "rsa-root", "weak-leaf-chain", "weak-leaf", "any", WOLFSSL_ECC_X25519, NULL };
    must_fail(&h, RSA_KEY_SIZE_E, "the key of the leaf has 1024 bits");
    h.name = "RSA 1024 intermediate";
    h.chain = "weak-int-chain";
    h.key = "weak-under";
    must_fail(&h, RSA_KEY_SIZE_E, "the key of the intermediate has 1024 bits");
#endif
}

// The RSA rule of wolf_ecc_cb.h, on each level of a chain. The library on its own
// compares a CA key's DER length with 2048 bits
static void rsa_keys(void)
{
#ifndef WOLF_GLUE_NO_RSA
    static const char *const refused[] = { "rsa1024e", "rsa1952", "rsa2040", "rsa2048e33" };
    static const char *const accepted[] = { "rsa2048e3", "rsa2048e32", "rsa3072", "rsa4096" };
    static const ops_t ops = { 0, 0, 0, 0, 0, 0, 1, 1 };
    char name[40], root[40], chain[40], key[40];
    hs_t h = { name, root, chain, key, "any", WOLFSSL_ECC_X25519, NULL };

    for (int i = 0; i < 4; i++) {
        const char *k = refused[i];
        snprintf(name, sizeof(name), "%s leaf", k);
        snprintf(root, sizeof(root), "rsa-root");
        snprintf(chain, sizeof(chain), "%s-leaf-chain", k);
        snprintf(key, sizeof(key), "%s-leaf", k);
        // A short modulus in the leaf is refused by the library before the device
        // sees the key
        h.device_error = i < 3 ? 0 : RSA_KEY_SIZE_E;
        must_fail(&h, RSA_KEY_SIZE_E, "the key of the leaf is not allowed");
        h.device_error = RSA_KEY_SIZE_E;
        snprintf(name, sizeof(name), "%s intermediate", k);
        snprintf(chain, sizeof(chain), "%s-int-chain", k);
        snprintf(key, sizeof(key), "%s-under", k);
        must_fail(&h, ASN_SIG_CONFIRM_E, "the key of the intermediate is not allowed");
        snprintf(name, sizeof(name), "%s root", k);
        snprintf(root, sizeof(root), "%s-root", k);
        snprintf(chain, sizeof(chain), "%s-root-chain", k);
        snprintf(key, sizeof(key), "%s-end", k);
        must_fail(&h, ASN_SIG_CONFIRM_E, "the key of the root is not allowed");
    }
    for (int i = 0; i < 4; i++) {
        const char *k = accepted[i];
        snprintf(name, sizeof(name), "%s chain", k);
        snprintf(root, sizeof(root), "%s-root", k);
        snprintf(chain, sizeof(chain), "%s-chain", k);
        snprintf(key, sizeof(key), "%s-leaf", k);
        must_succeed(&h, &ops);
    }
#endif
}

// wolf_ecc_load_root() refuses a trust anchor that could not verify anything,
// when it is loaded rather than at the first connection
static void root_loading(void)
{
    static const struct { const char *name; int result; } roots[] = {
#ifndef WOLF_GLUE_NO_RSA
        { "rsa-root", 0 },                      { "rsa2048e3-root", 0 },
        { "rsa2048e32-root", 0 },               { "rsa3072-root", 0 },
        { "rsa4096-root", 0 },                  { "rsa1024e-root", RSA_KEY_SIZE_E },
        { "rsa1952-root", RSA_KEY_SIZE_E },     { "rsa2040-root", RSA_KEY_SIZE_E },
        { "rsa2048e33-root", RSA_KEY_SIZE_E }, { "pss2048-root", 0 },
        { "pss1952-root", RSA_KEY_SIZE_E },
#endif
        { "p256-root", 0 },                     { "p384-root", 0 },
        { "noakid-root", 0 },                   { "serial0-root", 0 },
    };
    static unsigned char root[8192];

    for (unsigned i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        FILE *f = fopen(in_certs(roots[i].name, ".der"), "rb");
        long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
        if (f) {
            fclose(f);
        }
        WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
        CHECK(size > 0 && ctx && wolf_ecc_ctx_configure(ctx) == 0, "context for %s", roots[i].name);
        int ret = wolf_ecc_load_root(ctx, root, size);
        CHECK(ret == roots[i].result, "load %s: %d, expected %d", roots[i].name, ret, roots[i].result);
        // Not a certificate, and a certificate cut short
        CHECK(wolf_ecc_load_root(ctx, root, size / 2) == ASN_PARSE_E, "half of %s", roots[i].name);
        wolfSSL_CTX_free(ctx);
    }
}

// The X25519 private keys that the device made, as the library's key objects hold
// them, and the blocks of the heap taken while they are watched for
#define SCALARS 4
#define BLOCKS 512
static unsigned char scalar[SCALARS][32];
static int scalars;
static size_t *block[BLOCKS];
static int watching, blocks_lost, given_back_holding;

static int holds_a_scalar(const unsigned char *p, size_t n)
{
    int found = 0;

    for (int i = 0; i < scalars; i++) {
        for (size_t at = 0; at + 32 <= n; at++) {
            found += !memcmp(p + at, scalar[i], 32);
        }
    }
    return found;
}

// How often a private key is on the heap in use
static int on_the_heap(void)
{
    int found = 0;

    for (int i = 0; i < BLOCKS; i++) {
        found += block[i] ? holds_a_scalar((unsigned char *)(block[i] + 2), block[i][0]) : 0;
    }
    return found;
}

static void watch(size_t *from, size_t *to)
{
    for (int i = 0; i < BLOCKS; i++) {
        if (block[i] == from) {
            block[i] = to;
            return;
        }
    }
    blocks_lost += to != NULL;
}

// Heap in use by the library, for the case below
static long heap_live;
static void *heap_take(size_t n)
{
    int fail = heap_empty;
    if (fail_size && n == fail_size && fail_skip-- == 0) {
        fail = 1;
    }
    size_t *p = fail ? NULL : malloc(n + 16);
    if (!p) {
        return NULL;
    }
    *p = n;
    heap_live += (long)n;
    if (watching) {
        memset(p + 2, 0, n);
        watch(NULL, p);
    }
    return p + 2;
}

static void heap_give(void *p)
{
    if (p) {
        size_t *q = (size_t *)p - 2;
        heap_live -= (long)*q;
        if (watching) {
            given_back_holding += holds_a_scalar(p, *q);
            watch(q, NULL);
        }
        free(q);
    }
}

static void *heap_change(void *p, size_t n)
{
    void *q = heap_take(n);
    if (p && q) {
        size_t old = ((size_t *)p)[-2];
        memcpy(q, p, old < n ? old : n);
        heap_give(p);
    }
    return q;
}

// One context for several connections. What a server sent in one of them must
// not count in the next
static void reused_context(void)
{
    hs_t h = case_a;
    WOLFSSL_CTX *ctx = context_new();
    load_roots(ctx, &h);
    h.name = "reused context, first";
    result_t r = connection(ctx, &h);
    CHECK(r.ok, "%s: error %d", h.name, r.error);
    h.name = "intermediate of the first is not sent";
    h.chain = "p256-leaf";
    r = connection(ctx, &h);
    printf("  %-34s %s: error %d\n", h.name, r.ok ? "ACCEPTED" : "refused", r.error);
    CHECK(!r.ok && r.error == ASN_NO_SIGNER_E, "%s: error %d", h.name, r.error);
    wolfSSL_CTX_free(ctx);

    // The intermediate runs out between the two connections
    hs_t e = { "intermediate before it runs out", "xnew-root", "x-shortint-chain", "x-undershort", "any",
               WOLFSSL_ECC_X25519, NULL };
    ctx = context_new();
    load_roots(ctx, &e);
    r = connection(ctx, &e);
    CHECK(r.ok, "%s: error %d", e.name, r.error);
    e.name = "expired intermediate, sent again";
    e.clock_ahead = 30L * 86400;
    r = connection(ctx, &e);
    CHECK(!r.ok && r.error == ASN_AFTER_DATE_E, "%s: error %d", e.name, r.error);
    e.name = "expired intermediate, not sent";
    e.chain = "x-undershort";
    r = connection(ctx, &e);
    printf("  %-34s %s: error %d\n", e.name, r.ok ? "ACCEPTED" : "refused", r.error);
    CHECK(!r.ok && r.error == ASN_NO_SIGNER_E, "%s: error %d", e.name, r.error);
    wolfSSL_CTX_free(ctx);

    // A server sends the cross certificate of a root that is loaded afterwards.
    // The context then has that key already, as something a server brought
    hs_t o = { "cross certificate before its root", "xold-root", "x-chain", "x-leaf", "any", WOLFSSL_ECC_X25519,
               NULL };
    ctx = context_new();
    load_roots(ctx, &o);
    r = connection(ctx, &o);
    CHECK(r.ok, "%s: error %d", o.name, r.error);
    // Refused, and not silently without effect, while a connection object exists
    WOLFSSL *held = wolfSSL_new(ctx);
    int ret = load_root(ctx, "xnew-root");
    CHECK(held && ret == BAD_STATE_E, "root load with a connection object: %d", ret);
    wolfSSL_free(held);
    ret = load_root(ctx, "xnew-root");
    CHECK(ret == 0, "root load after a connection: %d", ret);
    o.name = "root loaded after a connection";
    o.chain = "x-newonly-chain";
    for (int i = 0; i < 3; i++) {
        r = connection(ctx, &o);
        printf("  %-34s %s: error %d\n", o.name, r.ok ? "ok" : "refused", r.error);
        CHECK(r.ok, "%s, connection %d: error %d", o.name, i + 1, r.error);
    }
    wolfSSL_CTX_free(ctx);

    // What the verify callback takes to look at a certificate, it gives back
    hs_t p = { "heap after a passed-over one", "xold-root,xnew-root", "x-badcross-chain", "x-leaf", "any",
               WOLFSSL_ECC_X25519, NULL };
    CHECK(handshake(&p).ok, "%s", p.name);
    long before = heap_live;
    CHECK(handshake(&p).ok, "%s, again", p.name);
    CHECK(heap_live == before, "%s: %ld bytes more", p.name, heap_live - before);

    // Fifty servers with an intermediate each
    char chain[20], key[20];
    hs_t m = { "50 intermediates, one context", "p256-root", chain, key, "any", WOLFSSL_ECC_X25519, NULL };
    ctx = context_new();
    load_roots(ctx, &m);
    long first = 0;
    int connected = 0;
    for (int i = 0; i < 50; i++) {
        snprintf(chain, sizeof(chain), "many%02d-chain", i);
        snprintf(key, sizeof(key), "many%02d-leaf", i);
        r = connection(ctx, &m);
        connected += r.ok;
        if (i == 0) {
            first = heap_live;
        }
    }
    printf("  %-34s %d connected, heap %ld bytes more after the last than after the first\n", m.name, connected,
           heap_live - first);
    CHECK(connected == 50, "%s: %d connected", m.name, connected);
    CHECK(first > 0 && heap_live - first < 100, "%s: the heap grew by %ld", m.name, heap_live - first);
    wolfSSL_CTX_free(ctx);
}

// One connection object per context: while one exists, open and idle included,
// another is refused, and says why
static void one_connection_object(void)
{
    hs_t h = case_a;
    h.name = "a connection kept open";
    WOLFSSL_CTX *ctx = context_new();
    load_roots(ctx, &h);
    WOLFSSL *open = NULL;
    keep_open = &open;
    result_t r = connection(ctx, &h);
    keep_open = NULL;
    CHECK(r.ok && open, "%s: error %d", h.name, r.error);

    WOLFSSL *second = open;
    int ret = wolf_ecc_connection_new(ctx, &second);
    printf("  %-34s second object: %d\n", h.name, ret);
    CHECK(ret == BAD_STATE_E && !second, "second connection object: %d", ret);
    wolfSSL_free(open);

    heap_empty = 1;
    second = (WOLFSSL *)&h;
    ret = wolf_ecc_connection_new(ctx, &second);
    heap_empty = 0;
    CHECK(ret == MEMORY_E && !second, "connection object without memory: %d", ret);

    h.name = "after the open one is freed";
    r = connection(ctx, &h);
    CHECK(r.ok, "%s: error %d", h.name, r.error);
    wolfSSL_CTX_free(ctx);
}

// A clock that was never set says 0. Dates are checked all the same: no trust
// anchor loads, and one that was loaded in time verifies nothing
static void clock_unset(void)
{
    static unsigned char root[8192];
    FILE *f = fopen(in_certs("p256-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
    if (f) {
        fclose(f);
    }
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0, "context");
    test_time_unset = 1;
    int ret = wolfSSL_CTX_load_verify_buffer(ctx, root, size, WOLFSSL_FILETYPE_ASN1);
    test_time_unset = 0;
    printf("  %-34s root load: %d\n", "clock unset", ret);
    CHECK(ret == ASN_BEFORE_DATE_E, "root load with the clock unset: %d", ret);
    wolfSSL_CTX_free(ctx);

    hs_t h = case_a;
    h.name = "clock unset after the load";
    h.clock_unset = 1;
    must_fail(&h, ASN_BEFORE_DATE_E, "no date of the chain has been reached at 0");
}

#ifndef WOLF_GLUE_NO_TLS12
#ifdef WC_AES_BITSLICED
static void batched(const char *what, int bits, unsigned long batches);
#endif

// The six suites of TLS 1.2, each against a server that has only that one. The
// operations, the records through the device and the explicit nonces
static void tls12_suites(void)
{
    static const struct {
        const char *suite, *chain_name;
        int bits; // of AES, 0 for ChaCha20
    } cases[] = {
        { "ECDHE-ECDSA-CHACHA20-POLY1305", "p256", 0 },
        { "ECDHE-ECDSA-AES128-GCM-SHA256", "p256", 128 },
        { "ECDHE-ECDSA-AES256-GCM-SHA384", "p256", 256 },
#ifndef NO_RSA
        { "ECDHE-RSA-CHACHA20-POLY1305", "rsa", 0 },
        { "ECDHE-RSA-AES128-GCM-SHA256", "rsa", 128 },
        { "ECDHE-RSA-AES256-GCM-SHA384", "rsa", 256 },
#endif
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char root[20], chain[20], leaf[20], options[80];
        snprintf(root, sizeof(root), "%s-root", cases[i].chain_name);
        snprintf(chain, sizeof(chain), "%s-chain", cases[i].chain_name);
        snprintf(leaf, sizeof(leaf), "%s-leaf", cases[i].chain_name);
        snprintf(options, sizeof(options), "cipher=%s groups=X25519", cases[i].suite);
        hs_t h = { .name = cases[i].suite, .root = root, .chain = chain, .key = leaf, .server12 = options,
                   .bulk = 1 };
        ops_t want = { 0, 0, 0, 0, strcmp(cases[i].chain_name, "rsa") ? 3 : 0, 0, SHARES + 1, 1 };
        result_t r = must_succeed(&h, &want);
        printf("  %-34s %s %s: aes_gcm %u, nonces %d\n", "", r.version, r.cipher, r.hs.aes_gcm, r.nonces);
        CHECK(!strcmp(r.version, "TLSv1.2"), "%s: version %s", h.name, r.version);
        CHECK(!strcmp(r.cipher, cases[i].suite), "%s: suite %s", h.name, r.cipher);
        CHECK(r.hellos == 1, "%s: %d ClientHellos", h.name, r.hellos);
#ifdef WC_AES_BITSLICED
        // Finished each way, "ping" and "pong", a full record each way
        CHECK(r.hs.aes_gcm == (cases[i].bits ? 6u : 0u), "%s: %u AES-GCM calls on the device", h.name,
              r.hs.aes_gcm);
        if (cases[i].bits) {
            batched("1.2 record through wolf_ecc_write()", cases[i].bits, r.write_batches);
            batched("1.2 record through wolf_ecc_read()", cases[i].bits, r.read_batches);
        }
#endif
        // Finished, "ping", the record: the explicit nonce counts up
        if (cases[i].bits) {
            CHECK(r.nonces == 3 && r.nonces_counted_on == 2, "%s: %d nonces, %d counted on", h.name, r.nonces,
                  r.nonces_counted_on);
        }
    }
}

// The three groups of the TLS 1.2 key exchange
static void tls12_groups(void)
{
    static const struct { const char *group, *curve; ops_t ops; } cases[] = {
        { "X25519", "X25519", { 0, 0, 0, 0, 3, 0, SHARES + 1, 1 } },
        { "P-256", "SECP256R1", { 1, 0, 1, 0, 3, 0, SHARES, 0 } },
        { "P-384", "SECP384R1", { 0, 1, 0, 1, 3, 0, SHARES, 0 } },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char options[40], name[40];
        snprintf(options, sizeof(options), "groups=%s", cases[i].group);
        snprintf(name, sizeof(name), "1.2 key exchange %s", cases[i].group);
        hs_t h = { .name = name, .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
                   .server12 = options };
        result_t r = must_succeed(&h, &cases[i].ops);
        CHECK(!strcmp(r.version, "TLSv1.2") && !strcmp(r.group, cases[i].curve), "%s: %s %s", name, r.version,
              r.group);
    }
}

// What the server can sign ServerKeyExchange with. In TLS 1.2 the code point of
// ECDSA with SHA-512 does not say which curve
static const struct {
    const char *name, *sigalg, *chain_name;
    int hash, sig;
} signatures[] = {
    { "SKE ecdsa P-256, SHA-256", "ECDSA+SHA256", "p256", sha256_mac, ecc_dsa_sa_algo },
    { "SKE ecdsa P-256, SHA-512", "ECDSA+SHA512", "p256", sha512_mac, ecc_dsa_sa_algo },
    { "SKE ecdsa P-384, SHA-256", "ECDSA+SHA256", "p384", sha256_mac, ecc_dsa_sa_algo },
    { "SKE ecdsa P-384, SHA-512", "ECDSA+SHA512", "p384", sha512_mac, ecc_dsa_sa_algo },
#ifndef NO_RSA
    { "SKE rsa_pkcs1_sha512", "RSA+SHA512", "rsa", sha512_mac, rsa_sa_algo },
    { "SKE rsa_pkcs1_sha256", "RSA+SHA256", "rsa", sha256_mac, rsa_sa_algo },
    { "SKE rsa_pss_sha256", "RSA-PSS+SHA256", "rsa", sha256_mac, rsa_pss_sa_algo },
    { "SKE rsa_pss_sha512", "RSA-PSS+SHA512", "rsa", sha512_mac, rsa_pss_sa_algo },
#endif
};

static void signature_case(size_t i, int bad)
{
    char root[20], chain[20], leaf[20], options[60];
    snprintf(root, sizeof(root), "%s-root", signatures[i].chain_name);
    snprintf(chain, sizeof(chain), "%s-chain", signatures[i].chain_name);
    snprintf(leaf, sizeof(leaf), "%s-leaf", signatures[i].chain_name);
    snprintf(options, sizeof(options), "sigalgs=%s", signatures[i].sigalg);
    hs_t h = { .name = signatures[i].name, .root = root, .chain = chain, .key = leaf, .server12 = options,
               .tamper = bad ? TAMPER_SIGNATURE : TAMPER_NONE };
    result_t r = handshake(&h);
    printf("  %-34s %s: hash %d sig %d, verify %u/%u, error %d%s\n", h.name, r.ok ? "ok" : "refused",
           r.hash_algo, r.sig_algo, r.hs.verify[0], r.hs.verify[1], r.error, bad ? " (signature altered)" : "");
    CHECK(r.hs.routed == 0, "%s: %u calls without a device id", h.name, r.hs.routed);
    if (bad) {
        CHECK(r.tampered, "%s: nothing was altered", h.name);
        CHECK(!r.ok, "%s: succeeded with an altered signature", h.name);
        // RSA: the padding of what the altered signature opens to is checked
        // first. ECDSA: the device says no
        int refusal = signatures[i].sig == ecc_dsa_sa_algo ? VERIFY_SIGN_ERROR
                      : signatures[i].sig == rsa_sa_algo ? RSA_PAD_E : BAD_PADDING_E;
        CHECK(r.error == refusal, "%s: error %d", h.name, r.error);
        CHECK(r.hs.error == 0, "%s: device error %d", h.name, r.hs.error);
    } else {
        CHECK(r.ok, "%s: error %d", h.name, r.error);
        CHECK(r.hash_algo == signatures[i].hash && r.sig_algo == signatures[i].sig, "%s: signed with %d/%d",
              h.name, r.hash_algo, r.sig_algo);
    }
}

static void tls12_signatures(void)
{
    for (size_t i = 0; i < sizeof(signatures) / sizeof(signatures[0]); i++) {
        signature_case(i, 0);
    }
}

static void tls12_bad_signatures(void)
{
    for (size_t i = 0; i < sizeof(signatures) / sizeof(signatures[0]); i++) {
        signature_case(i, 1);
    }
}

// ServerKeyExchange signed with what the client did not offer: SHA-1 and
// SHA-224. The server is made to by changing the offer on the way; the client
// refuses the message itself, before it would verify or answer anything
static void tls12_unoffered_signatures(void)
{
    static const struct { const char *name, *chain_name; int sigalg; } cases[] = {
        { "SKE signed with SHA-1, ECDSA", "p256", 0x0203 },
        { "SKE signed with SHA-224, ECDSA", "p256", 0x0303 },
#ifndef NO_RSA
        { "SKE signed with SHA-1, RSA", "rsa", 0x0201 },
        { "SKE signed with SHA-224, RSA", "rsa", 0x0301 },
#endif
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char root[20], chain[20], leaf[20];
        int ecdsa = !strcmp(cases[i].chain_name, "p256");
        snprintf(root, sizeof(root), "%s-root", cases[i].chain_name);
        snprintf(chain, sizeof(chain), "%s-chain", cases[i].chain_name);
        snprintf(leaf, sizeof(leaf), "%s-leaf", cases[i].chain_name);
        // Security level 0: OpenSSL signs with SHA-1 at no other
        hs_t h = { .name = cases[i].name, .root = root, .chain = chain, .key = leaf,
                   .server12 = ecdsa ? "groups=X25519 cipher=ECDHE-ECDSA-AES128-GCM-SHA256@SECLEVEL=0"
                                     : "groups=X25519 cipher=ECDHE-RSA-AES128-GCM-SHA256@SECLEVEL=0",
                   .tamper = TAMPER_SIGALGS, .tamper_value = cases[i].sigalg };
        result_t r = handshake(&h);
        printf("  %-34s refused: error %d, signed with %04x, verify %u\n", h.name, r.error, r.ske_sigalg,
               r.hs.verify[0]);
        CHECK(r.tampered && r.ske_sigalg == cases[i].sigalg, "%s: the server signed with %04x", h.name,
              r.ske_sigalg);
        CHECK(!r.ok && r.error == MATCH_SUITE_ERROR, "%s: ok %d, error %d", h.name, r.ok, r.error);
        // The two certificates of the chain, and not ServerKeyExchange
        CHECK(r.hs.verify[0] == (ecdsa ? 2u : 0u) && r.hs.x25519_shared == 0, "%s: %u verifications", h.name,
              r.hs.verify[0]);
    }
}

// The extended master secret is offered and not required, and the application can
// ask whether the connection has it
static void tls12_ems(void)
{
    hs_t h = { .name = "1.2 server with EMS", .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
               .server12 = "groups=X25519" };
    result_t r = handshake(&h);
    printf("  %-34s %s: ems %d before, %d after\n", h.name, r.ok ? "ok" : "FAILED", r.ems_before, r.ems);
    CHECK(r.ok && r.ems == 1 && r.ems_before == 0, "%s: ok %d, ems %d/%d", h.name, r.ok, r.ems_before, r.ems);

    h.name = "1.2 server without EMS";
    h.server12 = "noems";
    r = handshake(&h);
    printf("  %-34s %s: ems %d before, %d after, error %d\n", h.name, r.ok ? "ok" : "FAILED", r.ems_before,
           r.ems, r.error);
    CHECK(r.ok && r.ems == 0 && r.ems_before == 0, "%s: ok %d, ems %d/%d", h.name, r.ok, r.ems_before, r.ems);

    // TLS 1.3 has it by design
    hs_t t = case_a;
    t.name = "1.3: always bound";
    r = handshake(&t);
    CHECK(r.ok && r.ems == 1 && r.ems_before == 0, "%s: ok %d, ems %d/%d", t.name, r.ok, r.ems_before, r.ems);
}

// Servers that have only what the client does not offer. Each gets the
// ClientHello and answers with an alert
static void tls12_refused(void)
{
    static const struct { const char *name, *cipher, *chain_name; } cases[] = {
        { "CBC only, ECDSA, SHA-256", "ECDHE-ECDSA-AES128-SHA256", "p256" },
        { "CBC only, ECDSA, SHA-1", "ECDHE-ECDSA-AES128-SHA", "p256" },
#ifndef NO_RSA
        { "CBC only, RSA", "ECDHE-RSA-AES128-SHA", "rsa" },
        { "static RSA key exchange", "AES128-GCM-SHA256", "rsa" },
        { "DHE only", "DHE-RSA-AES128-GCM-SHA256", "rsa" },
#endif
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char root[20], chain[20], leaf[20], options[60];
        snprintf(root, sizeof(root), "%s-root", cases[i].chain_name);
        snprintf(chain, sizeof(chain), "%s-chain", cases[i].chain_name);
        snprintf(leaf, sizeof(leaf), "%s-leaf", cases[i].chain_name);
        snprintf(options, sizeof(options), "cipher=%s", cases[i].cipher);
        hs_t h = { .name = cases[i].name, .root = root, .chain = chain, .key = leaf, .server12 = options };
        result_t r = handshake(&h);
        printf("  %-34s refused: error %d, server saw %d ClientHello\n", h.name, r.error, r.server_hellos);
        CHECK(!r.ok && r.error == FATAL_ERROR, "%s: ok %d, error %d", h.name, r.ok, r.error);
        CHECK(r.server_hellos == 1, "%s: %d ClientHellos at the server", h.name, r.server_hellos);
    }

    // A client certificate that is asked for, even as an option: this build
    // (WOLFSSL_NO_CLIENT_AUTH) does not send the empty Certificate message that
    // TLS 1.2 wants then, so the handshake fails
    hs_t c = { .name = "server asks for a certificate", .root = "p256-root", .chain = "p256-chain",
               .key = "p256-leaf", .server12 = "clientcert" };
    result_t r = handshake(&c);
    printf("  %-34s %s: error %d\n", c.name, r.ok ? "ACCEPTED" : "refused", r.error);
    // The server closes while the client is still sending its flight, so the
    // client sees either the alert or the closed socket
    CHECK(!r.ok && (r.error == FATAL_ERROR || r.error == SOCKET_ERROR_E) && r.server_hellos == 1,
          "%s: ok %d, error %d", c.name, r.ok, r.error);

    hs_t i = { .name = "no renegotiation_info", .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
               .server12 = "groups=X25519", .tamper = TAMPER_RENEG_INFO };
    r = handshake(&i);
    printf("  %-34s refused: error %d\n", i.name, r.error);
    CHECK(r.tampered && !r.ok && r.error == SECURE_RENEGOTIATION_E, "%s: ok %d, error %d", i.name, r.ok, r.error);

    i.name = "ServerHello says 0x0304";
    i.tamper = TAMPER_SAYS_13;
    r = handshake(&i);
    printf("  %-34s refused: error %d\n", i.name, r.error);
    CHECK(r.tampered && !r.ok && r.error == VERSION_ERROR, "%s: ok %d, error %d", i.name, r.ok, r.error);
}

// The state of the connection that the HelloRequest rows left, and what a
// write and a read on it do then
static struct {
    int closed, level, code, written, read;
} after;

static void after_hello_requests(WOLFSSL *ssl)
{
    char more[8];

    after.closed = ssl->options.isClosed || ssl->options.fatalAlert;
    after.level = ssl->alert_history.last_tx.level;
    after.code = ssl->alert_history.last_tx.code;
    after.written = wolf_ecc_write(ssl, "more", 4);
    // A read of a connection that is up would wait for the server
    after.read = after.closed ? wolf_ecc_read(ssl, more, sizeof(more)) : 0;
}

// Every HelloRequest after the handshake is refused alike, with the
// no_renegotiation warning, and the data behind it arrives. No second handshake
// follows. The fifth one ends the connection, with a fatal alert
static void tls12_renegotiation(void)
{
    static const struct { int requests, ok, alerts; } cases[] = {
        { 1, 1, 1 }, { 2, 1, 2 }, { 4, 1, 4 },
        // The fifth is warned about too, by the library, before the glue closes
        { 5, 0, 6 },
        // And nothing after it is read
        { 9, 0, 6 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char options[20], name[40];
        snprintf(options, sizeof(options), "reneg=%d", cases[i].requests);
        snprintf(name, sizeof(name), "server sends %d HelloRequest(s)", cases[i].requests);
        hs_t h = { .name = name, .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
                   .server12 = options };
        before_free = after_hello_requests;
        result_t r = handshake(&h);
        before_free = NULL;
        printf("  %-34s %s: error %d, sent %d alert, %d handshake records, %d ClientHello\n", h.name,
               r.ok ? "data" : "closed", r.error, r.alerts_sent, r.hs_sent, r.server_hellos);
        CHECK(r.ok == cases[i].ok, "%s: ok %d, error %d", h.name, r.ok, r.error);
        CHECK(r.alerts_sent == cases[i].alerts && r.hs_sent == 0, "%s: %d alerts, %d handshake records", h.name,
              r.alerts_sent, r.hs_sent);
        // What the server saw, where the connection stays: a client that has
        // closed it may be gone before the server gets to read
        if (cases[i].ok) {
            CHECK(r.server_alert_level == 1 && r.server_alert == no_renegotiation, "%s: alert %d/%d", h.name,
                  r.server_alert_level, r.server_alert);
            CHECK(r.server_hellos == 1, "%s: %d ClientHellos at the server", h.name, r.server_hellos);
        }
        CHECK(done_by_device(&r.hs) == SHARES + 5, "%s: %u device operations", h.name, done_by_device(&r.hs));
        if (cases[i].ok) {
            CHECK(!after.closed && after.written == 4, "%s: not up afterwards (%d)", h.name, after.written);
        } else {
            // Closed for good: the alert is out, and every later call fails
            CHECK(r.error == DUPLICATE_MSG_E, "%s: error %d", h.name, r.error);
            CHECK(after.level == alert_fatal && after.code == unexpected_message, "%s: last alert %d/%d", h.name,
                  after.level, after.code);
            CHECK(after.written < 0 && after.read < 0, "%s: written %d, read %d after the end", h.name,
                  after.written, after.read);
        }
    }
}

// A server that has TLS 1.3 and is made to answer with 1.2 marks its random
// (RFC 8446 4.1.3), and the client, which offered 1.3, refuses that
static void tls12_downgrade(void)
{
    hs_t h = { .name = "server with 1.3 and 1.2", .root = "p256-root", .chain = "p256-chain",
               .key = "p256-leaf", .server12 = "tls13" };
    result_t r = handshake(&h);
    printf("  %-34s %s: %s\n", h.name, r.ok ? "ok" : "FAILED", r.version);
    CHECK(r.ok && !strcmp(r.version, "TLSv1.3"), "%s: error %d, %s", h.name, r.error, r.version);

    h.name = "downgraded on the way";
    h.tamper = TAMPER_VERSIONS;
    r = handshake(&h);
    printf("  %-34s refused: error %d, %u device operations\n", h.name, r.error, done_by_device(&r.hs));
    CHECK(r.tampered && !r.ok && r.error == VERSION_ERROR, "%s: ok %d, error %d", h.name, r.ok, r.error);

    // The mark itself, put into a 1.2 ServerHello: "DOWNGRD" and 1 for TLS 1.2,
    // 0 for 1.1 and below. Another last byte is no mark, and what fails then is
    // the signature over the changed random
    static const struct { const char *name; int last, error; } marks[] = {
        { "random ends in DOWNGRD 01", 1, VERSION_ERROR },
        { "random ends in DOWNGRD 00", 0, VERSION_ERROR },
        { "random ends in DOWNGRD 02", 2, VERIFY_SIGN_ERROR },
    };
    for (size_t i = 0; i < sizeof(marks) / sizeof(marks[0]); i++) {
        hs_t m = { .name = marks[i].name, .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
                   .server12 = "groups=X25519", .tamper = TAMPER_MARK, .tamper_value = marks[i].last };
        r = handshake(&m);
        printf("  %-34s refused: error %d\n", m.name, r.error);
        CHECK(r.tampered && !r.ok && r.error == marks[i].error, "%s: ok %d, error %d", m.name, r.ok, r.error);
    }

    // The same change with a server that has no 1.3: no mark, and the refusal
    // is another one (the two sides saw different ClientHellos)
    h.name = "the change alone, 1.2 server";
    h.server12 = "groups=X25519";
    r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    CHECK(r.tampered && !r.ok && r.error != VERSION_ERROR, "%s: ok %d, error %d", h.name, r.ok, r.error);
}
#else
static void tls12_compiled_out(void)
{
    hs_t h = { .name = "TLS 1.2 compiled out", .root = "p256-root", .chain = "p256-chain", .key = "p256-leaf",
               .server12 = "groups=X25519" };
    result_t r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    // The server's protocol_version alert
    CHECK(!r.ok && r.error == FATAL_ERROR && r.server_hellos == 1, "%s: ok %d, error %d", h.name, r.ok, r.error);
}
#endif

// The device with a fault put in front of one of its operations
static enum { STUCK_RESULT, BAD_STATUS } fault_kind;

static int faulty_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    // Only the operations the device takes are counted
    int ours = info->algo_type == WC_ALGO_TYPE_PK &&
               (info->pk.type == WC_PK_TYPE_EC_KEYGEN || info->pk.type == WC_PK_TYPE_ECDH ||
                info->pk.type == WC_PK_TYPE_ECDSA_VERIFY || info->pk.type == WC_PK_TYPE_CURVE25519_KEYGEN ||
                info->pk.type == WC_PK_TYPE_CURVE25519);
    if (ours && operation++ == fault_at) {
        if (fault_kind == STUCK_RESULT) {
            fem_stick_bit(0, 0, 1);
        } else {
            fem_force_status(0xFFFFFFFFu);
        }
    }
    return wolf_ecc_cb(devId, info, ctx);
}

static void engine_healthy_again(void)
{
    fem_stick_bit(0, 0, -1);
    fem_force_status(0);
    CHECK(wolf_ecc_register(1) == 0, "register again");
}

static int keep_scalar(int devId, wc_CryptoInfo *info, void *ctx)
{
    int ret = wolf_ecc_cb(devId, info, ctx);

    if (ret == 0 && info->algo_type == WC_ALGO_TYPE_PK && info->pk.type == WC_PK_TYPE_CURVE25519_KEYGEN &&
        scalars < SCALARS) {
        memcpy(scalar[scalars++], info->pk.curve25519kg.key->k, 32);
    }
    return ret;
}

static int held_after_new, held_after_connect;
static void count_after_new(void) { held_after_new = on_the_heap(); }
static void count_after_connect(void) { held_after_connect = on_the_heap(); }

// The private key of the share that the server does not take is freed by the
// library. It holds no copy of it then, and none is left on the heap once the
// handshake is over, refused ones when the object is freed
static void unused_shares(void)
{
    static const struct {
        const char *name, *server, *chain_name, *root;
        int ok;
        const char *server12;
    } cases[] = {
#ifndef WOLF_GLUE_NO_TLS12
        // TLS 1.2 takes none of the shares and makes a key of its own
        { "shares: TLS 1.2, X25519", "any", "p256", "p256-root", 1, "groups=X25519" },
        { "shares: TLS 1.2, P-256", "any", "p256", "p256-root", 1, "groups=P-256" },
#endif
        { "shares: hybrid taken", "hybrid", "p256", "p256-root", 1 },
        { "shares: X25519 taken", "x25519", "p256", "p256-root", 1 },
        { "shares: neither, P-384", "p384", "p384", "p384-root", 1 },
        { "shares: refused handshake", "x25519", "p256", "p384-root", 0 },
    };
    // What the count is worth: a key that is given back as it is
    watching = 1;
    scalars = 1;
    memset(scalar[0], 0x5A, 32);
    unsigned char *planted = heap_take(64);
    memcpy(planted + 8, scalar[0], 32);
    CHECK(on_the_heap() == 1, "the count does not see a key on the heap");
    given_back_holding = 0;
    heap_give(planted);
    CHECK(given_back_holding == 1, "the count does not see a key given back");
    watching = 0;

    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
    CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, keep_scalar, NULL) == 0, "keeping device");
    after_new = count_after_new;
    after_connect = count_after_connect;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
#ifdef WOLF_GLUE_NO_PQ
        if (!strcmp(cases[i].server, "hybrid")) {
            continue;
        }
#endif
        char chain[20], leaf[20];
        snprintf(chain, sizeof(chain), "%s-chain", cases[i].chain_name);
        snprintf(leaf, sizeof(leaf), "%s-leaf", cases[i].chain_name);
        hs_t h = { cases[i].name, cases[i].root, chain, leaf, cases[i].server, 0, NULL };
        h.server12 = cases[i].server12;
        int keys = SHARES + (cases[i].server12 && strstr(cases[i].server12, "X25519") ? 1 : 0);
        scalars = 0;
        given_back_holding = 0;
        blocks_lost = 0;
        held_after_new = held_after_connect = -1;
        memset(block, 0, sizeof(block));
        WOLFSSL_CTX *ctx = context_new();
        load_roots(ctx, &h);
        watching = 1;
        result_t r = connection(ctx, &h);
        watching = 0;
        wolfSSL_CTX_free(ctx);
        printf("  %-34s %s: %d keys, on the heap %d then %d, given back unwiped %d\n", h.name,
               r.ok ? "ok" : "refused", scalars, held_after_new, held_after_connect, given_back_holding);
        CHECK(r.ok == cases[i].ok, "%s: error %d", h.name, r.error);
        CHECK(scalars == keys, "%s: %d keys", h.name, scalars);
        CHECK(held_after_new == SHARES, "%s: %d on the heap after connection_new", h.name, held_after_new);
        if (cases[i].ok) {
            CHECK(held_after_connect == 0, "%s: %d on the heap after the handshake", h.name, held_after_connect);
        }
        CHECK(given_back_holding == 0, "%s: %d given back unwiped", h.name, given_back_holding);
        CHECK(blocks_lost == 0, "%s: more blocks than are watched", h.name);
    }
    after_new = after_connect = NULL;
    engine_healthy_again();
}

// A share that cannot be made: no object, an error that is told apart, and the
// context is free for the next one
static void share_fails(void)
{
    WOLFSSL_CTX *ctx = context_new();
    WOLFSSL *ssl = (WOLFSSL *)ctx;

    wolf_ecc_stats_clear();
    fem_force_status(0xFFFFFFFFu);
    int ret = wolf_ecc_connection_new(ctx, &ssl);
    printf("  %-34s %d, device error %d\n", "engine fault making a share", ret, wolf_ecc_stats()->error);
    CHECK(ret != 0 && !ssl, "share with a faulty engine: %d", ret);
    CHECK(wolf_ecc_stats()->error == WC_HW_E, "device error %d", wolf_ecc_stats()->error);
    engine_healthy_again();
    ret = wolf_ecc_connection_new(ctx, &ssl);
    CHECK(ret == 0 && ssl, "object after a failed share: %d", ret);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}

// 'operations' is the number of device operations of the handshake 'base'
static void engine_faults(const hs_t *base, const char *label, int operations)
{
    char name[80];

    for (fault_kind = STUCK_RESULT; fault_kind <= BAD_STATUS; fault_kind++) {
        for (fault_at = 0; fault_at < operations; fault_at++) {
            engine_healthy_again();
            wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
            CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, faulty_cb, NULL) == 0, "faulty device");
            hs_t h = *base;
            snprintf(name, sizeof(name), "%s, %s at %d", label,
                     fault_kind == STUCK_RESULT ? "stuck bit" : "status", fault_at);
            h.name = name;
            result_t r = handshake(&h);
            printf("  %-34s refused: error %d, %u done, %u failed\n", name, r.error, done_by_device(&r.hs),
                   r.hs.failed);
            CHECK(!r.ok, "%s: succeeded", name);
            // The TLS error may be that of a forged certificate (-155); this not
            CHECK(fault_kind == STUCK_RESULT ? r.hs.error != 0 : r.hs.error == WC_HW_E, "%s: device error %d",
                  name, r.hs.error);
            CHECK(r.hs.failed >= 1, "%s: no failed operation", name);
            CHECK(done_by_device(&r.hs) == (uint32_t)fault_at, "%s: %u operations before", name,
                  done_by_device(&r.hs));
        }
    }
    fault_at = -1;
    engine_healthy_again();
}

// One engine fault disables the engine. Nothing recovers by itself:
// wolf_ecc_recover() runs the self test again and registers again
static void recovery(void)
{
    hs_t h = case_a;

    // One wrong status during the first operation, then a healthy engine again
    fem_force_status(0xFFFFFFFFu);
    h.name = "handshake with a fault";
    CHECK(!handshake(&h).ok, "%s: succeeded", h.name);
    fem_force_status(0);
    h.name = "after a fault, engine healthy";
    result_t r = handshake(&h);
    printf("  %-34s refused: error %d, %u done\n", h.name, r.error, done_by_device(&r.hs));
    CHECK(!r.ok, "%s: the engine came back by itself", h.name);
    CHECK(r.hs.error == WC_HW_E, "%s: device error %d", h.name, r.hs.error);
    CHECK(wolf_ecc_recover() == 0, "recover");
    h.name = "after wolf_ecc_recover()";
    must_succeed(&h, &ops_a);

    // Recovery with an engine that computes wrong leaves nothing registered
    fem_stick_bit(0, 0, 1);
    CHECK(wolf_ecc_recover() == WC_HW_E, "recovered a broken engine");
    h.name = "after a failed recovery";
    r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    CHECK(!r.ok && done_by_device(&r.hs) == 0, "%s: an operation was done", h.name);
    fem_stick_bit(0, 0, -1);
    CHECK(wolf_ecc_recover() == 0, "recover after a failed recovery");
    h.name = "after the second recovery";
    must_succeed(&h, &ops_a);
}

static void no_engine(void)
{
    // Never enabled
    CHECK(wolf_ecc_register(0) != 0, "registered without an engine");
    CHECK(wolf_ecc_recover() != 0, "recovered an engine that is not there");
    hs_t h = case_a;
    h.name = "no engine";
    result_t r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    CHECK(!r.ok && done_by_device(&r.hs) == 0, "handshake without an engine");
    // Wrong arithmetic at start-up: the known answer test refuses
    fem_stick_bit(0, 0, 1);
    CHECK(wolf_ecc_register(1) != 0, "registered a broken engine");
    h.name = "engine failed its self test";
    r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    CHECK(!r.ok && done_by_device(&r.hs) == 0, "handshake with a broken engine");
    engine_healthy_again();
}

static void seed_source(void)
{
    unsigned long before = trng_reads;
    must_succeed(&case_a, &ops_a);
    CHECK(trng_reads > before, "the seed did not come from the TRNG");
    trng_dead = 1;
    hs_t h = case_a;
    h.name = "dead TRNG";
    result_t r = handshake(&h);
    printf("  %-34s refused: error %d\n", h.name, r.error);
    CHECK(!r.ok && done_by_device(&r.hs) == 0, "handshake with a dead TRNG");
    trng_dead = 0;
}

#ifdef WC_AES_BITSLICED
static void batched(const char *what, int bits, unsigned long batches)
{
    printf("  AES-%d-GCM %-34s %lu runs of the bitsliced AES\n", bits, what, batches);
    CHECK(batches >= RECORD_BATCHES_MIN && batches <= RECORD_BATCHES_MAX, "AES-%d %s: %lu batches", bits, what,
          batches);
}

// The records of TLS 1.3 are encrypted and decrypted in place, on an Aes that
// carries the device id of the context. These are the calls of tls13.c
static void aes_in_place(void)
{
    static unsigned char record[RECORD + 1], plain[RECORD + 1];
    static const unsigned char key[32] = { 1, 2, 3 }, nonce[12] = { 4 }, aad[5] = { 23, 3, 3, 64, 17 };
    unsigned char used[12], tag[16];
    Aes aes;

    for (int bits = 128; bits <= 256; bits += 128) {
        for (int i = 0; i <= RECORD; i++) {
            plain[i] = record[i] = (unsigned char)(i * 13);
        }
        CHECK(wc_AesInit(&aes, NULL, WOLF_ECC_DEVID) == 0 && wc_AesGcmSetKey(&aes, key, bits / 8) == 0 &&
                  wc_AesGcmSetExtIV(&aes, nonce, sizeof(nonce)) == 0, "key");
        aes_batches = 0;
        CHECK(wc_AesGcmEncrypt_ex(&aes, record, record, RECORD + 1, used, sizeof(used), tag, sizeof(tag), aad,
                                  sizeof(aad)) == 0, "encrypt");
        batched("16 KiB record, encrypt in place", bits, aes_batches);
        aes_batches = 0;
        CHECK(wc_AesGcmDecrypt(&aes, record, record, RECORD + 1, used, sizeof(used), tag, sizeof(tag), aad,
                               sizeof(aad)) == 0 && !memcmp(record, plain, sizeof(plain)), "decrypt");
        batched("16 KiB record, decrypt in place", bits, aes_batches);
        wc_AesFree(&aes);
    }
}

// The same through a connection, both directions
static void aes_records(void)
{
    static const char *suites[] = { "TLS13-AES128-GCM-SHA256", "TLS13-AES256-GCM-SHA384" };

    for (int i = 0; i < 2; i++) {
        hs_t h = case_a;
        h.name = suites[i];
        h.cipher = suites[i];
        h.bulk = 1;
        result_t r = handshake(&h);
        CHECK(r.ok, "%s: error %d", h.name, r.error);
        batched("record through wolf_ecc_write()", 128 + 128 * i, r.write_batches);
        batched("record through wolf_ecc_read()", 128 + 128 * i, r.read_batches);
    }
}
#endif

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: handshake_test test_server certificate_directory tls12_server\n");
        return 2;
    }
    server_path = argv[1];
    certs = argv[2];
    server12_path = argv[3];
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(600);
    fem_init(32, 4);
    CHECK(wolfSSL_SetAllocators(heap_take, heap_give, heap_change) == 0, "allocators");
    CHECK(wolfSSL_Init() == WOLFSSL_SUCCESS, "init");
    // Nothing to recover before the first registration
    CHECK(wolf_ecc_recover() != 0, "recovered what was never registered");
    CHECK(wolf_ecc_register(1) == 0, "register");

    good_handshakes();
    defaults();
    key_shares();
    server_suites();
#ifndef WOLF_GLUE_NO_TLS12
    tls12_suites();
    tls12_groups();
    tls12_signatures();
    tls12_bad_signatures();
    tls12_unoffered_signatures();
    tls12_ems();
    tls12_refused();
    tls12_renegotiation();
    tls12_downgrade();
#else
    tls12_compiled_out();
#endif
    self_signature();
    bad_handshakes();
    cross_signed();
    cross_signed_refusals();
    cross_signed_both();
    below_passed_over();
    half_the_key();
    no_memory_to_look();
    callback_bounds();
    short_keys();
    rsa_keys();
    root_loading();
    reused_context();
    one_connection_object();
    clock_unset();
    // As the client ships, so that the key generations of the shares are among the
    // operations. Then: shared secret and three verifies; or the retry's key
    // generation, its shared secret and three verifies
    static const hs_t shipped_a = { "x25519 server", "p256-root", "p256-chain", "p256-leaf", "x25519", 0, NULL };
    static const hs_t shipped_b = { "P-384 server", "p384-root", "p384-chain", "p384-leaf", "p384", 0, NULL };
    engine_faults(&shipped_a, "x25519", SHARES + 4);
    engine_faults(&shipped_b, "P-384", SHARES + 5);
#ifndef WOLF_GLUE_NO_TLS12
    // TLS 1.2: the shares of the ClientHello, then the key of ClientKeyExchange,
    // its shared secret and three verifications
    static const hs_t shipped_c = { .name = "1.2 x25519", .root = "p256-root", .chain = "p256-chain",
                                    .key = "p256-leaf", .server12 = "groups=X25519" };
    static const hs_t shipped_d = { .name = "1.2 P-384", .root = "p384-root", .chain = "p384-chain",
                                    .key = "p384-leaf", .server12 = "groups=P-384" };
    engine_faults(&shipped_c, "1.2 x25519", SHARES + 5);
    engine_faults(&shipped_d, "1.2 P-384", SHARES + 5);
#endif
    share_fails();
    unused_shares();
    recovery();
    no_engine();
    seed_source();
    must_succeed(&case_b, &ops_b);
#ifdef WC_AES_BITSLICED
    aes_in_place();
    aes_records();
#endif

    wolf_ecc_unregister();
    wolfSSL_Cleanup();
    return report("handshake_test");
}
