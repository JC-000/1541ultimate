/*
 * The private scalars and shared secrets that wolf_ecc_cb.c holds in local
 * buffers must be gone when it returns. Each operation runs on a thread whose
 * stack is an array of this test, which is searched afterwards. The same for
 * what AES-GCM makes of its key: the GHASH key H and the round keys, after a key
 * setup, after a record, and after the calls of a connection to test_server.
 *
 * Built without the sanitizers, which move and poison locals (Makefile, plain/).
 *
 *   residue_test <test_server> <certificate directory>
 */
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "glue_test.h"
// internal.h has a 'handshake' of its own
#define handshake wolfssl_handshake
#include <wolfssl/internal.h>      // the keys and Aes objects of a connection
#undef handshake

#define TEST_RNG_DEVID 0x7E57
#define STACK_BYTES (256 * 1024)

static unsigned char stack[STACK_BYTES] __attribute__((aligned(16384)));

static byte next_random[48];
static int rng_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type != WC_ALGO_TYPE_RNG || info->rng.sz > sizeof(next_random)) {
        return CRYPTOCB_UNAVAILABLE;
    }
    memcpy(info->rng.out, next_random, info->rng.sz);
    return 0;
}

static wc_CryptoInfo *operation_info;
static int operation_result;

static void operate(void)
{
    operation_result = wolf_ecc_cb(WOLF_ECC_DEVID, operation_info, NULL);
}

// What the scan itself is worth: a function that leaves a buffer behind
static const byte *planted;
static __attribute__((noinline)) void plant(void)
{
    volatile byte copy[32];
    for (int i = 0; i < 32; i++) {
        copy[i] = planted[i];
    }
    (void)copy[0]; // gcc: a read, or it says the array is not used
}
// The end of a thread uses the stack too. What is looked for has to lie below
// that, so the call is made far down
static void (*called)(void);
static void *far_down(void *arg)
{
    byte pad[64 * 1024];

    (void)arg;
    // The compiler must keep the whole array, before the call and after it
    __asm__ volatile("" : : "r"(pad) : "memory");
    called();
    __asm__ volatile("" : : "r"(pad) : "memory");
    return NULL;
}

static void on_own_stack(void (*fn)(void))
{
    pthread_attr_t attr;
    pthread_t thread;

    memset(stack, 0, sizeof(stack));
    called = fn;
    if (pthread_attr_init(&attr) || pthread_attr_setstack(&attr, stack, sizeof(stack)) ||
        pthread_create(&thread, &attr, far_down, NULL) || pthread_join(thread, NULL)) {
        abort();
    }
    pthread_attr_destroy(&attr);
}

// 16 bytes of the secret in a row, in either order of the bytes
static int on_the_stack(const byte *secret, int n)
{
    byte reversed[48];

    for (int i = 0; i < n; i++) {
        reversed[i] = secret[n - 1 - i];
    }
    for (size_t at = 0; at + 16 <= sizeof(stack); at++) {
        for (int part = 0; part + 16 <= n; part += 16) {
            if (!memcmp(stack + at, secret + part, 16) || !memcmp(stack + at, reversed + part, 16)) {
                return 1;
            }
        }
    }
    return 0;
}

static void run(wc_CryptoInfo *info, const char *name)
{
    operation_info = info;
    operation_result = -1;
    on_own_stack(operate);
    CHECK(operation_result == 0, "%s: %d", name, operation_result);
}

static void nothing_left(const byte *secret, int n, const char *name)
{
    CHECK(!on_the_stack(secret, n), "%s left on the stack", name);
}

// No byte pattern of these repeats or occurs by chance
static void fill(byte *out, int n, unsigned seed)
{
    for (int i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        out[i] = (byte)(seed >> 16);
    }
    out[0] &= 0x7F; // below the group order
}

#ifdef WC_AES_BITSLICED
// The round keys of FIPS-197, to know what to look for
static byte sbox(byte x)
{
    byte inverse = 0, out = 0;

    for (int i = 1; i < 256 && !inverse; i++) {
        byte a = x, b = (byte)i, p = 0;
        for (int k = 0; k < 8; k++, b >>= 1) {
            p ^= (b & 1) ? a : 0;
            a = (byte)((a << 1) ^ ((a & 0x80) ? 0x1B : 0));
        }
        inverse = (p == 1) ? (byte)i : 0;
    }
    for (int k = 0; k < 5; k++) {
        out ^= (byte)((inverse << k) | (inverse >> (8 - k)));
    }
    return out ^ 0x63;
}

static int expand(const byte *key, int key_length, byte *out)
{
    int total = (key_length == 16 ? 11 : 15) * 16;
    byte rcon = 1;

    memcpy(out, key, (size_t)key_length);
    for (int i = key_length; i < total; i += 4) {
        byte t[4];
        memcpy(t, out + i - 4, 4);
        if (i % key_length == 0) {
            byte first = t[0];
            t[0] = sbox(t[1]) ^ rcon;
            t[1] = sbox(t[2]);
            t[2] = sbox(t[3]);
            t[3] = sbox(first);
            rcon = (byte)((rcon << 1) ^ ((rcon & 0x80) ? 0x1B : 0));
        } else if (key_length == 32 && i % key_length == 16) {
            for (int k = 0; k < 4; k++) {
                t[k] = sbox(t[k]);
            }
        }
        for (int k = 0; k < 4; k++) {
            out[i + k] = out[i + k - key_length] ^ t[k];
        }
    }
    return total;
}

// How many places of the stack hold 8 bytes in a row of the secret
static int traces_of(const byte *secret, int n)
{
    int found = 0;

    for (size_t at = 0; at + 8 <= sizeof(stack); at++) {
        for (int from = 0; from + 8 <= n; from++) {
            if (!memcmp(stack + at, secret + from, 8)) {
                found++;
                break;
            }
        }
    }
    return found;
}

// What AES-GCM derives from the key, kept here off the scanned stack
typedef struct {
    byte schedule[240], h[16];
#ifdef GCM_INT_MUL
    byte m0[sizeof(((Aes *)0)->gcm.M0)];
#endif
    int schedule_length;
} aes_secrets_t;

static void secrets_of(aes_secrets_t *s, const Aes *aes, const byte *key, int key_length)
{
    s->schedule_length = expand(key, key_length, s->schedule);
    memcpy(s->h, aes->gcm.H, sizeof(s->h));
#ifdef GCM_INT_MUL
    memcpy(s->m0, &aes->gcm.M0, sizeof(s->m0));
#endif
}

static void no_aes_secrets(const aes_secrets_t *s, int bits, const char *after)
{
    int h = traces_of(s->h, sizeof(s->h)), m0 = 0;
#ifdef GCM_INT_MUL
    m0 = traces_of(s->m0, sizeof(s->m0));
#endif
    int keys = traces_of(s->schedule, s->schedule_length);

    CHECK(!h && !m0 && !keys, "AES-%d after %s: on the stack H %d, H as GHASH keeps it %d, round keys %d", bits,
          after, h, m0, keys);
}

static Aes gcm;
static aes_secrets_t expected;
static byte gcm_key[32], record[802], record_tag[16];
static const byte gcm_nonce[12] = { 9 };
static int gcm_bits, gcm_result;
// The record before, and the keystream of the last batch that covers it: the one
// after 15 blocks and two batches of 16
static byte record_plain[802], last_stream[802 - 752];

static void gcm_set_key(void)
{
    gcm_result = wc_AesGcmSetKey(&gcm, gcm_key, (word32)gcm_bits / 8);
    wolf_ecc_scrub_stack();
}

static void gcm_encrypt(void)
{
    gcm_result = wc_AesGcmEncrypt(&gcm, record, record, sizeof(record), gcm_nonce, 12, record_tag, 16, NULL, 0);
}

static void gcm_decrypt(void)
{
    gcm_result = wc_AesGcmDecrypt(&gcm, record, record, sizeof(record), gcm_nonce, 12, record_tag, 16, NULL, 0);
}

static void aes_on_the_device(void)
{
    for (gcm_bits = 128; gcm_bits <= 256; gcm_bits += 128) {
        fill(gcm_key, 32, 555u + (unsigned)gcm_bits);
        CHECK(wc_AesInit(&gcm, NULL, WOLF_ECC_DEVID) == 0, "init");
        on_own_stack(gcm_set_key);
        CHECK(gcm_result == 0, "set key: %d", gcm_result);
        secrets_of(&expected, &gcm, gcm_key, gcm_bits / 8);
        no_aes_secrets(&expected, gcm_bits, "key setup");
        fill(record_plain, sizeof(record_plain), 77u + (unsigned)gcm_bits);
        memcpy(record, record_plain, sizeof(record));
        on_own_stack(gcm_encrypt);
        CHECK(gcm_result == 0, "encrypt: %d", gcm_result);
        for (size_t i = 0; i < sizeof(last_stream); i++) {
            last_stream[i] = record[752 + i] ^ record_plain[752 + i];
        }
        CHECK(!traces_of(last_stream, sizeof(last_stream)), "AES-%d: keystream left by encrypt", gcm_bits);
        no_aes_secrets(&expected, gcm_bits, "a record encrypted");
        on_own_stack(gcm_decrypt);
        CHECK(gcm_result == 0, "decrypt: %d", gcm_result);
        CHECK(!traces_of(last_stream, sizeof(last_stream)), "AES-%d: keystream left by decrypt", gcm_bits);
        no_aes_secrets(&expected, gcm_bits, "a record decrypted");
        wc_AesFree(&gcm);
    }
}

// A connection, each call on a stack of its own
static const char *server_path, *certs;
static int sock;
static WOLFSSL *connection;
static int call_result;
static char answer[4];

// Records that receive() still hands out, -1 without a limit, and what is left of
// the one it is in. After the last it would block
static int records_left = -1, record_rest;

static int receive(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    (void)ssl;
    (void)ctx;
    if (records_left >= 0) {
        if (!record_rest) {
            byte header[5];
            if (!records_left) {
                return WOLFSSL_CBIO_ERR_WANT_READ;
            }
            if (recv(sock, header, sizeof(header), MSG_PEEK | MSG_WAITALL) != (ssize_t)sizeof(header)) {
                return WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }
            record_rest = 5 + (header[3] << 8 | header[4]);
            records_left--;
        }
        size = size < record_rest ? size : record_rest;
    }
    ssize_t n = recv(sock, buffer, (size_t)size, 0);
    if (n > 0 && records_left >= 0) {
        record_rest -= (int)n;
    }
    return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

static int transmit(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    ssize_t n = send(sock, buffer, (size_t)size, 0);
    (void)ssl;
    (void)ctx;
    return n > 0 ? (int)n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

static void call_connect(void)
{
    call_result = wolf_ecc_connect(connection);
}

static void call_write(void)
{
    call_result = wolf_ecc_write(connection, "ping", 4);
}

static void call_read(void)
{
    call_result = wolf_ecc_read(connection, answer, 4);
}

static const char *in_certs(const char *name, const char *suffix)
{
    static char path[4][600];
    static int next;
    next = (next + 1) % 4;
    snprintf(path[next], sizeof(path[next]), "%s/%s%s", certs, name, suffix);
    return path[next];
}

// A direction that has its key: without one H is zero
static int one_direction(Aes *aes, const byte *key, const char *after)
{
    static const byte none[16];
    static aes_secrets_t secrets;
    int bits = connection->specs.key_size * 8;

    if (!aes || !memcmp(aes->gcm.H, none, sizeof(none))) {
        return 0;
    }
    secrets_of(&secrets, aes, key, bits / 8);
    no_aes_secrets(&secrets, bits, after);
    return 1;
}

static int directions(const char *after)
{
    return one_direction(connection->encrypt.aes, connection->keys.client_write_key, after) +
           one_direction(connection->decrypt.aes, connection->keys.server_write_key, after);
}

static void both_directions(const char *after)
{
    CHECK(directions(after) == 2, "%s: keys are missing", after);
}

// A connection to test_server, up to where the client has made its object
static pid_t serve(WOLFSSL_CTX *ctx, const char *suite)
{
    int pair[2];

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) {
        abort();
    }
    pid_t child = fork();
    if (child == 0) {
        close(pair[0]);
        dup2(pair[1], 0);
        setenv("ASAN_OPTIONS", "detect_leaks=0", 1);
        execl(server_path, server_path, in_certs("p256-chain", ".pem"), in_certs("p256-leaf", ".key"), "any",
              (char *)NULL);
        _exit(2);
    }
    close(pair[1]);
    sock = pair[0];
    records_left = -1;
    record_rest = 0;
    CHECK(wolf_ecc_connection_new(ctx, &connection) == 0, "connection");
    CHECK(wolfSSL_set_cipher_list(connection, suite) == WOLFSSL_SUCCESS, "cipher list");
    return child;
}

static void hang_up(pid_t child)
{
    int status;

    wolfSSL_free(connection);
    close(sock);
    waitpid(child, &status, 0);
}

// wolf_ecc_read() and wolf_ecc_write() do the handshake that is still owed. With
// the ServerHello alone they derive the handshake keys and return, and no record
// follows whose own scrub would reach what that left
static void cut_off_handshake(WOLFSSL_CTX *ctx, const char *suite, void (*call)(void), const char *after)
{
    pid_t child = serve(ctx, suite);

    records_left = 1;
    on_own_stack(call);
    CHECK(call_result <= 0 && wolfSSL_get_error(connection, call_result) == WOLFSSL_ERROR_WANT_READ,
          "%s: %d, error %d", after, call_result, wolfSSL_get_error(connection, call_result));
    CHECK(directions(after) > 0, "%s: no key yet", after);
    hang_up(child);
}

// A read that gets a KeyUpdate and nothing else: new keys both ways, the one of
// the client's after its own KeyUpdate has gone out
static void key_update_alone(void)
{
    byte old_server[16], old_client[16];

    CHECK(wolf_ecc_write(connection, "rekey", 5) == 5, "ask for a KeyUpdate");
    memcpy(old_server, connection->keys.server_write_key, 16);
    memcpy(old_client, connection->keys.client_write_key, 16);
    records_left = 1;
    on_own_stack(call_read);
    CHECK(call_result <= 0 && wolfSSL_get_error(connection, call_result) == WOLFSSL_ERROR_WANT_READ,
          "KeyUpdate: %d", call_result);
    CHECK(memcmp(old_server, connection->keys.server_write_key, 16) &&
              memcmp(old_client, connection->keys.client_write_key, 16), "the keys did not change");
    both_directions("a read of a KeyUpdate alone");
    records_left = -1;
}

static void aes_in_a_connection(const char *suite)
{
    static unsigned char root[8192];
    FILE *f = fopen(in_certs("p256-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
    if (f) {
        fclose(f);
    }
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0 && wolf_ecc_load_root(ctx, root, size) == 0, "context");
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);
    cut_off_handshake(ctx, suite, call_write, "wolf_ecc_write() in the handshake");
    cut_off_handshake(ctx, suite, call_read, "wolf_ecc_read() in the handshake");
    pid_t child = serve(ctx, suite);

    on_own_stack(call_connect);
    CHECK(call_result == WOLFSSL_SUCCESS, "%s: connect %d", suite, wolfSSL_get_error(connection, 0));
    both_directions("wolf_ecc_connect()");
    on_own_stack(call_write);
    CHECK(call_result == 4, "%s: write %d", suite, call_result);
    both_directions("wolf_ecc_write()");
    on_own_stack(call_read);
    CHECK(call_result == 4 && !memcmp(answer, "pong", 4), "%s: read %d", suite, call_result);
    both_directions("wolf_ecc_read()");
    key_update_alone();
    on_own_stack(call_write);
    CHECK(call_result == 4, "%s: write after the KeyUpdate %d", suite, call_result);
    on_own_stack(call_read);
    CHECK(call_result == 4 && !memcmp(answer, "ping", 4), "%s: read after the KeyUpdate %d", suite, call_result);
    both_directions("a record with the new keys");

    hang_up(child);
    wolfSSL_CTX_free(ctx);
}
#endif

// The key shares that wolf_ecc_connection_new() makes, outside the connect
// wrapper. The device of this case also gives the random bytes, so that it is
// known what the X25519 keys and ML-KEM are made of
#define DRAWS 8
static byte drawn[DRAWS][64], made[2][32];
static int draw_size[DRAWS], draws, keys_made;

static int share_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    if (info->algo_type == WC_ALGO_TYPE_RNG && info->rng.sz <= sizeof(drawn[0]) && draws < DRAWS) {
        fill(info->rng.out, (int)info->rng.sz, 2000u + (unsigned)draws);
        draw_size[draws] = (int)info->rng.sz;
        memcpy(drawn[draws++], info->rng.out, info->rng.sz);
        return 0;
    }
    int ret = wolf_ecc_cb(devId, info, ctx);
    if (ret == 0 && info->algo_type == WC_ALGO_TYPE_PK && info->pk.type == WC_PK_TYPE_CURVE25519_KEYGEN &&
        keys_made < 2) {
        memcpy(made[keys_made++], info->pk.curve25519kg.key->k, 32);
    }
    return ret;
}

static WOLFSSL_CTX *share_ctx;
static WOLFSSL *share_ssl;
static int share_result;

// Where the caller of wolf_ecc_connection_new() stands on the stack
static const byte *share_caller;

static void call_connection_new(void)
{
    share_caller = __builtin_frame_address(0);
    share_result = wolf_ecc_connection_new(share_ctx, &share_ssl);
}

static void shares_on_the_stack(void)
{
#ifndef WOLF_GLUE_NO_PQ
    const int keys = 2, least = 3; // two X25519 keys and the seed of ML-KEM
#else
    const int keys = 1, least = 1;
#endif
    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
    CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, share_cb, NULL) == 0, "share device");
    share_ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    CHECK(share_ctx && wolf_ecc_ctx_configure(share_ctx) == 0, "context");
    on_own_stack(call_connection_new);
    CHECK(share_result == 0, "connection with shares: %d", share_result);
    CHECK(keys_made == keys && draws >= least && draws < DRAWS, "%d keys, %d draws", keys_made, draws);
    // Cleared on the way out, as the connect wrapper does: the searches below only
    // know some of what a key generation leaves. From a little under the caller,
    // past the frames of the call itself, to near the end of the scrub
    int dirty = 0;
    for (const byte *at = share_caller - 3800; at < share_caller - 512; at++) {
        dirty += *at != 0;
    }
    CHECK(!dirty, "connection_new: %d bytes below the call are not cleared", dirty);
    for (int i = 0; i < keys_made; i++) {
        nothing_left(made[i], 32, "connection_new: an X25519 private key");
    }
    for (int i = 0; i < draws; i++) {
        for (int at = 0; at + 16 <= draw_size[i]; at += 16) {
            CHECK(!on_the_stack(drawn[i] + at, 16), "connection_new: random draw %d, byte %d, left on the stack",
                  i, at);
        }
    }
    wolfSSL_free(share_ssl);
    wolfSSL_CTX_free(share_ctx);
}

int main(int argc, char **argv)
{
    static const struct { int id, bytes; const char *name; } curves[] = {
        { ECC_SECP256R1, 32, "P-256" }, { ECC_SECP384R1, 48, "P-384" }
    };
    static WC_RNG rng;
    static ecc_key own, peer;
    static curve25519_key x1, x2;
    static byte shared[48], secret[48], k[32];
    static word32 length;
    static wc_CryptoInfo info;
    char name[64];

#ifdef WC_AES_BITSLICED
    if (argc != 3) {
        fprintf(stderr, "usage: residue_test test_server certificate_directory\n");
        return 2;
    }
    server_path = argv[1];
    certs = argv[2];
    signal(SIGPIPE, SIG_IGN);
#else
    (void)argc;
    (void)argv;
#endif
    fem_init(32, 4);
    CHECK(wolfCrypt_Init() == 0, "init");
    CHECK(wolf_ecc_register(1) == 0, "register");
    CHECK(wc_CryptoCb_RegisterDevice(TEST_RNG_DEVID, rng_cb, NULL) == 0, "test rng");
    CHECK(wc_InitRng_ex(&rng, NULL, TEST_RNG_DEVID) == 0, "rng");

    fill(secret, 32, 1);
    planted = secret;
    on_own_stack(plant);
    CHECK(on_the_stack(secret, 32), "the scan does not find a buffer that was left");

    for (int i = 0; i < 2; i++) {
        int n = curves[i].bytes;
        const char *curve = curves[i].name;

        fill(secret, n, 7u + (unsigned)i);
        CHECK(wc_ecc_init_ex(&own, NULL, WOLF_ECC_DEVID) == 0, "init");
        CHECK(wc_ecc_init_ex(&peer, NULL, WOLF_ECC_DEVID) == 0, "init");
        memcpy(next_random, secret, (size_t)n);
        memset(&info, 0, sizeof(info));
        info.algo_type = WC_ALGO_TYPE_PK;
        info.pk.type = WC_PK_TYPE_EC_KEYGEN;
        info.pk.eckg.rng = &rng;
        info.pk.eckg.key = &own;
        info.pk.eckg.size = n;
        info.pk.eckg.curveId = curves[i].id;
        snprintf(name, sizeof(name), "%s key generation", curve);
        run(&info, name);
        snprintf(name, sizeof(name), "%s: the generated private key", curve);
        nothing_left(secret, n, name);

        fill(next_random, n, 99u + (unsigned)i);
        CHECK(wc_ecc_make_key_ex(&rng, n, &peer, curves[i].id) == 0, "peer");
        memset(&info, 0, sizeof(info));
        info.algo_type = WC_ALGO_TYPE_PK;
        info.pk.type = WC_PK_TYPE_ECDH;
        info.pk.ecdh.private_key = &own;
        info.pk.ecdh.public_key = &peer;
        info.pk.ecdh.out = shared;
        info.pk.ecdh.outlen = &length;
        length = sizeof(shared);
        snprintf(name, sizeof(name), "%s ECDH", curve);
        run(&info, name);
        snprintf(name, sizeof(name), "%s ECDH: the private key", curve);
        nothing_left(secret, n, name);
        snprintf(name, sizeof(name), "%s ECDH: the shared secret", curve);
        nothing_left(shared, n, name);
        wc_ecc_free(&own);
        wc_ecc_free(&peer);
    }

    // Clamped already, so that the drawn and the stored scalar are the same bytes
    fill(k, 32, 1234);
    k[0] &= 248;
    k[31] = (byte)((k[31] & 127) | 64);
    CHECK(wc_curve25519_init_ex(&x1, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_curve25519_init_ex(&x2, NULL, WOLF_ECC_DEVID) == 0, "init");
    memcpy(next_random, k, 32);
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_CURVE25519_KEYGEN;
    info.pk.curve25519kg.rng = &rng;
    info.pk.curve25519kg.key = &x1;
    info.pk.curve25519kg.size = 32;
    run(&info, "X25519 key generation");
    nothing_left(k, 32, "X25519: the generated private key");

    fill(next_random, 32, 4321);
    CHECK(wc_curve25519_make_key(&rng, 32, &x2) == 0, "peer");
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_CURVE25519;
    info.pk.curve25519.private_key = &x1;
    info.pk.curve25519.public_key = &x2;
    info.pk.curve25519.out = shared;
    info.pk.curve25519.outlen = &length;
    info.pk.curve25519.endian = EC25519_LITTLE_ENDIAN;
    length = 32;
    run(&info, "X25519 shared secret");
    nothing_left(k, 32, "X25519 shared secret: the private key");
    nothing_left(shared, 32, "X25519: the shared secret");

    CHECK(wolfSSL_Init() == WOLFSSL_SUCCESS, "init");
    shares_on_the_stack();
    // The device of the client again
    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
    CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, wolf_ecc_cb, NULL) == 0, "device");
#ifdef WC_AES_BITSLICED
    aes_on_the_device();
    aes_in_a_connection("TLS13-AES128-GCM-SHA256");
    aes_in_a_connection("TLS13-AES256-GCM-SHA384");
#endif

    wc_curve25519_free(&x1);
    wc_curve25519_free(&x2);
    wc_FreeRng(&rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("residue_test");
}
