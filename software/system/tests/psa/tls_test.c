/*
 * TLS 1.3 handshakes of the library's client with its server, with the driver in
 * the client's path, and who did the elliptic curve arithmetic.
 *   tls_test <directory of gen_certs.sh>
 * The server runs in the same process and uses the same library, so counts are
 * taken around each call of one end. The server signs in software, which shows
 * that the counting works.
 *
 *   tls_test <pki> peer <server program>    client here, server in another program
 *   tls_test <pki> serve <p256|p384>        that other program, on stdin and stdout
 * These two serve the build without any software ECC, whose library cannot sign.
 */
// for the one private function that square_root_counted() calls
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "support.h"
#include "mbedtls/pk.h"
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
#include "mbedtls/private/ecp.h"
#endif
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

typedef struct {
    unsigned char data[1 << 17];
    size_t head, tail;
} pipe_t;

typedef struct {
    pipe_t *in, *out; // memory, or
    int fd;           // a socket
} bio_t;

static int bio_send(void *context, const unsigned char *data, size_t length)
{
    bio_t *bio = context;
    if (!bio->out) {
        ssize_t n = write(bio->fd, data, length);
        return n > 0 ? (int)n : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (bio->out->head == bio->out->tail) {
        bio->out->head = bio->out->tail = 0;
    }
    if (length > sizeof(bio->out->data) - bio->out->tail) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    memcpy(bio->out->data + bio->out->tail, data, length);
    bio->out->tail += length;
    return (int)length;
}

static int bio_recv(void *context, unsigned char *data, size_t length)
{
    bio_t *bio = context;
    if (!bio->in) {
        ssize_t n = read(bio->fd, data, length);
        return n > 0 ? (int)n : MBEDTLS_ERR_SSL_CONN_EOF;
    }
    size_t have = bio->in->tail - bio->in->head;
    if (!have) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (length > have) {
        length = have;
    }
    memcpy(data, bio->in->data + bio->in->head, length);
    bio->in->head += length;
    return (int)length;
}

static const char *pki;

static size_t load(const char *set, const char *name, unsigned char *out, size_t max)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s-%s.der", pki, set, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("cannot open %s\n", path);
        exit(2);
    }
    size_t n = fread(out, 1, max, f);
    fclose(f);
    return n;
}

typedef struct {
    const char *set;      // p256 or p384
    uint16_t group;
    const char *root;     // name of the trusted certificate
    const char *key;      // the server's signing key
    int corrupt;          // flip a byte of the leaf's signature
    int corrupt_inter;    // of the intermediate's
    unsigned long fault_op; // engine operation of the client that runs faulty, 0: none
    int fault_kind;         // see fault_arm()
} scenario_t;

typedef struct {
    int client_result;    // 0: handshake and data went through
    int steps;
    uint32_t flags;       // verification flags of the client
    counts_t client, server;
} outcome_t;

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_x509_crt chain;
    mbedtls_pk_context key;
    uint16_t groups[2];
} end_t;

static unsigned char root_der[2048];
static size_t root_der_length;

// Like the firmware's CA store: the roots stay DER until a chain asks for them
static int ca_lookup(void *context, const mbedtls_x509_crt *child, mbedtls_x509_crt **candidates)
{
    (void)context;
    (void)child;
    mbedtls_x509_crt *root = calloc(1, sizeof(*root));
    mbedtls_x509_crt_init(root);
    int ret = mbedtls_x509_crt_parse_der(root, root_der, root_der_length);
    if (ret) {
        mbedtls_x509_crt_free(root);
        free(root);
        return ret;
    }
    *candidates = root;
    return 0;
}

static int setup(end_t *end, int endpoint, bio_t *bio)
{
    mbedtls_ssl_init(&end->ssl);
    mbedtls_ssl_config_init(&end->config);
    mbedtls_x509_crt_init(&end->chain);
    mbedtls_pk_init(&end->key);
    int ret = mbedtls_ssl_config_defaults(&end->config, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_min_tls_version(&end->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&end->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_set_bio(&end->ssl, bio, bio_send, bio_recv, NULL);
    return ret;
}

static void teardown(end_t *end)
{
    mbedtls_ssl_free(&end->ssl);
    mbedtls_ssl_config_free(&end->config);
    mbedtls_x509_crt_free(&end->chain);
    mbedtls_pk_free(&end->key);
}

static void server_setup(end_t *server, const scenario_t *s, bio_t *bio)
{
    unsigned char der[2048];
    CHECK(setup(server, MBEDTLS_SSL_IS_SERVER, bio) == 0, "server defaults");
    size_t n = load(s->set, "leaf", der, sizeof(der));
    if (s->corrupt) {
        der[n - 5] ^= 1;
    }
    CHECK(mbedtls_x509_crt_parse_der(&server->chain, der, n) == 0, "leaf");
    n = load(s->set, "inter", der, sizeof(der));
    if (s->corrupt_inter) {
        der[n - 5] ^= 1;
    }
    CHECK(mbedtls_x509_crt_parse_der(&server->chain, der, n) == 0, "intermediate");
    n = load(s->set, s->key, der, sizeof(der));
    CHECK(mbedtls_pk_parse_key(&server->key, der, n, NULL, 0) == 0, "server key");
    CHECK(mbedtls_ssl_conf_own_cert(&server->config, &server->chain, &server->key) == 0, "own cert");
    CHECK(mbedtls_ssl_setup(&server->ssl, &server->config) == 0, "server setup");
}

static int client_setup(end_t *client, const scenario_t *s, bio_t *bio)
{
    root_der_length = load(s->set, s->root, root_der, sizeof(root_der));
    int ret = setup(client, MBEDTLS_SSL_IS_CLIENT, bio);
    client->groups[0] = s->group;
    client->groups[1] = MBEDTLS_SSL_IANA_TLS_GROUP_NONE;
    mbedtls_ssl_conf_groups(&client->config, client->groups);
    mbedtls_ssl_conf_authmode(&client->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_cb(&client->config, ca_lookup, NULL);
    if (!ret) {
        ret = mbedtls_ssl_setup(&client->ssl, &client->config);
    }
    if (!ret) {
        ret = mbedtls_ssl_set_hostname(&client->ssl, "leaf.test");
    }
    return ret;
}

static int want(int ret)
{
    return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE;
}

// Data both ways once the handshake is over
static int exchange(end_t *client, end_t *server)
{
    unsigned char got[8];
    int ret = mbedtls_ssl_write(&client->ssl, (const unsigned char *)"ping", 4);
    if (ret != 4) {
        return ret;
    }
    if (server) {
        ret = mbedtls_ssl_read(&server->ssl, got, sizeof(got));
        if (ret != 4 || memcmp(got, "ping", 4)) {
            return -1;
        }
        if (mbedtls_ssl_write(&server->ssl, (const unsigned char *)"pong", 4) != 4) {
            return -1;
        }
    }
    ret = mbedtls_ssl_read(&client->ssl, got, sizeof(got));
    return (ret == 4 && !memcmp(got, "pong", 4)) ? 0 : -1;
}

#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
static void run(const scenario_t *s, outcome_t *out)
{
    static pipe_t to_server, to_client;
    static end_t client, server;
    bio_t client_bio = { &to_client, &to_server, -1 }, server_bio = { &to_server, &to_client, -1 };
    counts_t before, delta;
    int ret = 0, server_ret = MBEDTLS_ERR_SSL_WANT_READ;

    memset(out, 0, sizeof(*out));
    to_server.head = to_server.tail = to_client.head = to_client.tail = 0;
    before = counted;
    server_setup(&server, s, &server_bio);
    delta = counts_since(&before);
    counts_add(&out->server, &delta);
    before = counted;
    ret = client_setup(&client, s, &client_bio);
    CHECK(ret == 0, "client setup %d", ret);

    fault_arm(s->fault_op, s->fault_kind);
    for (int i = 0; i < 200 && !mbedtls_ssl_is_handshake_over(&client.ssl); i++) {
        before = counted;
        fault_window(1); // the server, which runs in between, is left alone
        ret = mbedtls_ssl_handshake_step(&client.ssl);
        fault_window(0);
        delta = counts_since(&before);
        counts_add(&out->client, &delta);
        out->steps++;
        if (ret && !want(ret)) {
            break;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
            before = counted;
            server_ret = mbedtls_ssl_handshake(&server.ssl);
            delta = counts_since(&before);
            counts_add(&out->server, &delta);
            if (server_ret && !want(server_ret)) {
                break;
            }
        }
    }
    out->flags = mbedtls_ssl_get_verify_result(&client.ssl);
    if (mbedtls_ssl_is_handshake_over(&client.ssl)) {
        before = counted;
        server_ret = mbedtls_ssl_handshake(&server.ssl);
        delta = counts_since(&before);
        counts_add(&out->server, &delta);
        ret = server_ret ? server_ret : exchange(&client, &server);
    } else if (!ret || want(ret)) {
        ret = server_ret; // the server gave up, or nothing moved
    }
    out->client_result = ret;
    teardown(&client);
    teardown(&server);
}

#endif

static scenario_t scenario(const char *set, uint16_t group)
{
    scenario_t s = { set, group, "root", "leaf-key", 0, 0, 0, 0 };
    return s;
}

#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
static void refused(const scenario_t *s, const char *what, unsigned long verifies)
{
    outcome_t o;
    run(s, &o);
    printf("%s: client result -0x%04x, verify flags 0x%08x\n", what, -o.client_result, (unsigned)o.flags);
    CHECK(o.client_result != 0 && !want(o.client_result), "%s: accepted", what);
    CHECK(counts_software(&o.client) == 0, "%s: software ECC in the client", what);
    // refused by a signature, not before one was looked at
    CHECK(!verifies || o.client.n[HW_VERIFY] == verifies, "%s: %lu verifications, expected %lu", what,
          o.client.n[HW_VERIFY], verifies);
}

// The two suites of the brief: who computed, and how often
static void positive(void)
{
    static const struct {
        const char *set, *name;
        uint16_t group;
        int x;
    } rows[] = {
        { "p256", "X25519 with a P-256 chain", MBEDTLS_SSL_IANA_TLS_GROUP_X25519, 1 },
        { "p384", "secp384r1 with a P-384 chain", MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, 0 },
    };
    for (int i = 0; i < 2; i++) {
        scenario_t s = scenario(rows[i].set, rows[i].group);
        outcome_t o;
        engine_up(32, 4);
        run(&s, &o);
        printf("%s: result %d, %d client steps\n", rows[i].name, o.client_result, o.steps);
        counts_print("  client", &o.client);
        counts_print("  server", &o.server);
        CHECK(o.client_result == 0, "%s: handshake -0x%04x", rows[i].name, -o.client_result);
        CHECK(o.flags == 0, "%s: verify flags", rows[i].name);
        CHECK(counts_software(&o.client) == 0, "%s: software ECC ran in the client", rows[i].name);
        CHECK(o.client.n[rows[i].x ? HW_X_PUBLIC : HW_PUBLIC_KEY] == 1, "%s: key share", rows[i].name);
        CHECK(o.client.n[rows[i].x ? HW_X_SHARED : HW_ECDH] == 1, "%s: shared secret", rows[i].name);
        // leaf by intermediate, intermediate by root, CertificateVerify
        CHECK(o.client.n[HW_VERIFY] == 3, "%s: %lu verifications", rows[i].name, o.client.n[HW_VERIFY]);
        CHECK(o.server.n[SW_ECP_MUL] > 0, "%s: the server's signature was not counted", rows[i].name);
    }
}

static void negative(void)
{
    static const uint16_t groups[2] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 };
    static const char *const sets[2] = { "p256", "p384" };

    for (int i = 0; i < 2; i++) {
        engine_up(32, 4);
        scenario_t s = scenario(sets[i], groups[i]);
        s.root = "wrongroot";
        refused(&s, "root of another name", 0);
        s = scenario(sets[i], groups[i]);
        s.root = "samenameroot";
        refused(&s, "root of the same name, another key", 2);
        s = scenario(sets[i], groups[i]);
        s.corrupt_inter = 1;
        refused(&s, "bad signature on the intermediate", 2);
        s = scenario(sets[i], groups[i]);
        s.corrupt = 1;
        refused(&s, "bad signature on the leaf certificate", 2);
        s = scenario(sets[i], groups[i]);
        s.key = "other-key";
        refused(&s, "CertificateVerify with another key", 3);
    }
}

// A fault in each engine operation of the client in turn must end the handshake
static void engine_faults(void)
{
    static const uint16_t groups[2] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 };
    static const char *const sets[2] = { "p256", "p384" };

    for (int i = 0; i < 2; i++) {
        scenario_t s = scenario(sets[i], groups[i]);
        outcome_t clean;
        engine_up(32, 4);
        run(&s, &clean);
        unsigned long operations = counts_engine(&clean.client);
        // key share, shared secret, two keys, three verifications and their keys
        CHECK(clean.client_result == 0 && operations == 12, "%s: %lu engine operations", sets[i], operations);
        for (int kind = 0; kind < 2; kind++) {
            unsigned long failed = 0;
            for (unsigned long op = 1; op <= operations; op++) {
                outcome_t o;
                engine_up(32, 4);
                unsigned before = ecc_psa_driver_engine_errors();
                s.fault_op = op;
                s.fault_kind = kind;
                run(&s, &o);
                CHECK(fault_fired(), "%s fault %d: operation %lu not reached", sets[i], kind, op);
                CHECK(counts_software(&o.client) == 0, "%s fault %d operation %lu: software took over",
                      sets[i], kind, op);
                CHECK(o.client_result != 0 && !want(o.client_result),
                      "%s fault %d operation %lu: handshake succeeded", sets[i], kind, op);
                // a wrong status register is told apart; wrong arithmetic may look
                // like a bad signature or a bad key
                CHECK(kind || ecc_psa_driver_engine_errors() > before, "%s operation %lu: not counted",
                      sets[i], op);
                failed += o.client_result != 0;
            }
            printf("%s engine fault kind %d: %lu of %lu faulted operations end the handshake\n", sets[i],
                   kind, failed, operations);
        }
    }
    fault_arm(0, 0);
}

// An FPGA without the engine: the built-in code, and the same outcome
static void no_engine(void)
{
    scenario_t s = scenario("p384", MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1);
    outcome_t o;
    engine_absent();
    run(&s, &o);
    counts_print("no engine, client", &o.client);
    CHECK(o.client_result == 0, "no engine: -0x%04x", -o.client_result);
    CHECK(counts_engine(&o.client) == 0 && counts_software(&o.client) > 0, "no engine: who computed");
}
#endif

#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
// After a start-up check that failed there is no TLS, with or without an engine:
// a client does not get as far as sending its ClientHello. No server is needed,
// which would be refused by the same driver
static void tls_refused(const char *what)
{
    static const uint16_t groups[2] = { MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
                                        MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 };
    for (int i = 0; i < 2; i++) {
        static pipe_t to_server, to_client;
        static end_t client;
        bio_t bio = { &to_client, &to_server, -1 };
        scenario_t s = scenario("p256", groups[i]);
        to_server.head = to_server.tail = to_client.head = to_client.tail = 0;
        counts_t before = counted;
        int ret = client_setup(&client, &s, &bio);
        if (!ret) {
            ret = mbedtls_ssl_handshake(&client.ssl);
        }
        counts_t delta = counts_since(&before);
        CHECK(ret != 0 && !want(ret), "%s: TLS served, group 0x%04x", what, groups[i]);
        CHECK(to_server.head == 0, "%s: a ClientHello was sent", what);
        CHECK(counts_software(&delta) == 0, "%s: software ECC in the client", what);
        teardown(&client);
    }
}

// The start-up check succeeds only with an engine that the driver can use
static void wiring_without_engine(void)
{
    engine_absent();
    CHECK(ecc_psa_driver_check_wiring() != PSA_SUCCESS, "wiring check, never enabled");
    tls_refused("never enabled");
    engine_enable_fails();
    CHECK(ecc_psa_driver_check_wiring() != PSA_SUCCESS, "wiring check, enable failed");
    tls_refused("enable failed");
    engine_up(32, 4);
    ecc_psa_driver_attach(NULL);
    CHECK(ecc_psa_driver_check_wiring() != PSA_SUCCESS, "wiring check, engine taken away");
    tls_refused("engine taken away");

    // a later enable and check succeed, and TLS runs again
    engine_up(32, 4);
    counts_t before = counted;
    CHECK(ecc_psa_driver_check_wiring() == PSA_SUCCESS, "wiring check after an enable");
    counts_t delta = counts_since(&before);
    CHECK(counts_software(&delta) == 0, "software ECC in the wiring check");
    scenario_t s = scenario("p384", MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1);
    outcome_t o;
    run(&s, &o);
    CHECK(o.client_result == 0, "after a good check: -0x%04x", -o.client_result);
}
#endif

// A compressed point needs a square root, which the engine does not do and the
// driver API has no entry point for. With software ECC in the build the counter
// must show it; without, the certificate is refused.
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
// The square root by itself: the library function the certificate parser uses
static void square_root_counted(void)
{
    // the base point of P-256, compressed
    static const char *const G = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    unsigned char point[33];
    mbedtls_ecp_group group;
    mbedtls_ecp_point p;

    hex_to_bytes(G, point, sizeof(point));
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&p);
    CHECK(mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0, "group");
    counts_t before = counted;
    CHECK(mbedtls_ecp_point_read_binary(&group, &p, point, sizeof(point)) == 0, "read point");
    counts_t delta = counts_since(&before);
    CHECK(counts_software(&delta) > 0, "a software square root that no counter shows");
    mbedtls_ecp_point_free(&p);
    mbedtls_ecp_group_free(&group);
}
#endif

static void compressed_keys(void)
{
    static const char *const sets[2] = { "p256", "p384" };
    for (int i = 0; i < 2; i++) {
        unsigned char der[2048];
        mbedtls_x509_crt certificate;
        counts_t before, delta;
        size_t n = load(sets[i], "zip", der, sizeof(der));
        mbedtls_x509_crt_init(&certificate);
        before = counted;
        int ret = mbedtls_x509_crt_parse_der(&certificate, der, n);
        delta = counts_since(&before);
        mbedtls_x509_crt_free(&certificate);
        printf("%s leaf with a compressed key: parse -0x%04x, %lu software calls\n", sets[i], -ret,
               counts_software(&delta));
#ifdef U1541_ECC_NO_SOFTWARE_FALLBACK
        CHECK(ret != 0, "%s: compressed key accepted", sets[i]);
#else
        CHECK(ret == 0, "%s: compressed key -0x%04x", sets[i], -ret);
        CHECK(counts_software(&delta) > 0, "%s: software arithmetic not counted", sets[i]);
#endif
    }
}

static void dead_trng(void)
{
    mbedtls_psa_crypto_free();
    trng_dead(1);
    psa_status_t status = psa_crypto_init();
    printf("psa_crypto_init with a dead TRNG: %d\n", (int)status);
    CHECK(status != PSA_SUCCESS, "initialised without entropy");
    trng_dead(0);
}

// The other program: one server connection on stdin and stdout
static int serve(const char *set)
{
    static end_t server;
    bio_t bio = { NULL, NULL, 0 };
    scenario_t s = scenario(set, 0);
    unsigned char got[8];
    int ret;

    // one descriptor for both directions: it is a socket
    server_setup(&server, &s, &bio);
    do {
        ret = mbedtls_ssl_handshake(&server.ssl);
    } while (want(ret));
    if (!ret && mbedtls_ssl_read(&server.ssl, got, sizeof(got)) == 4) {
        mbedtls_ssl_write(&server.ssl, (const unsigned char *)"pong", 4);
    }
    teardown(&server);
    return ret ? 1 : 0;
}

static void with_peer(const char *program, const char *set, uint16_t group, const char *root, int accept)
{
    static end_t client;
    int fds[2], status = 0, ret;
    counts_t before, delta;

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair");
    pid_t child = fork();
    if (child == 0) {
        dup2(fds[1], 0);
        close(fds[0]);
        close(fds[1]);
        execl(program, program, pki, "serve", set, (char *)NULL);
        _exit(127);
    }
    close(fds[1]);
    bio_t bio = { NULL, NULL, fds[0] };
    scenario_t s = scenario(set, group);
    s.root = root;
    before = counted;
    ret = client_setup(&client, &s, &bio);
    CHECK(ret == 0, "client setup %d", ret);
    do {
        ret = mbedtls_ssl_handshake(&client.ssl);
    } while (want(ret));
    if (!ret) {
        ret = exchange(&client, NULL);
    }
    delta = counts_since(&before);
    close(fds[0]);
    waitpid(child, &status, 0);
    teardown(&client);
    printf("%s against the other program, root %s: client result %d\n", set, root, ret);
    counts_print("  client", &delta);
    CHECK(accept ? ret == 0 : ret != 0, "%s root %s: result -0x%04x", set, root, -ret);
    if (accept) {
        CHECK(delta.n[HW_VERIFY] == 3, "%s: %lu verifications", set, delta.n[HW_VERIFY]);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: %s <pki directory> [peer <program> | serve <set>]\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    pki = argv[1];
    platform_setup();
    if (argc == 4 && !strcmp(argv[2], "serve")) {
        engine_absent();
        return serve(argv[3]);
    }
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
    // a library in which the verification does not reach the driver: see run.sh
    if (argc == 3 && (!strcmp(argv[2], "miswired") || !strcmp(argv[2], "otherpath"))) {
        engine_up(32, 4);
        psa_status_t status = ecc_psa_driver_check_wiring();
        printf("wiring check of the %s library: %d\n", argv[2], (int)status);
        CHECK(status == PSA_ERROR_GENERIC_ERROR, "the missing verify call was not noticed");
        tls_refused(argv[2]);
        return test_report(!strcmp(argv[2], "miswired") ? "tls_miswired" : "tls_otherpath");
    }
#endif
    if (argc == 4 && !strcmp(argv[2], "peer")) {
        engine_up(32, 4);
        CHECK(ecc_psa_driver_check_wiring() == PSA_SUCCESS, "wiring check");
        with_peer(argv[3], "p256", MBEDTLS_SSL_IANA_TLS_GROUP_X25519, "root", 1);
        with_peer(argv[3], "p384", MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, "root", 1);
        with_peer(argv[3], "p384", MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, "wrongroot", 0);
        engine_absent();
#ifdef U1541_ECC_NO_SOFTWARE_FALLBACK
        with_peer(argv[3], "p256", MBEDTLS_SSL_IANA_TLS_GROUP_X25519, "root", 0);
#endif
        compressed_keys();
        dead_trng();
        return test_report("tls_peer");
    }
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
    engine_up(32, 4);
    CHECK(ecc_psa_driver_check_wiring() == PSA_SUCCESS, "wiring check");
    positive();
    negative();
    engine_faults();
    no_engine();
    wiring_without_engine();
#endif
    compressed_keys();
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
    square_root_counted();
#endif
    dead_trng();
    return test_report("tls");
}
