/*
 * The private scalars and shared secrets that wolf_ecc_cb.c holds in local
 * buffers must be gone when it returns. Each operation runs on a thread whose
 * stack is an array of this test, which is searched afterwards. The same for
 * what AES-GCM makes of its key: the GHASH key H and the round keys, after a key
 * setup, after a record, and after the calls of a connection to test_server.
 *
 * For TLS 1.2, against tls12_server, which says what the master secret is: the
 * premaster secret, the master secret, what HMAC makes of the two and the keys
 * of the records, on the stack after each call and in the heap, what the library
 * has given back included.
 *
 * Built without the sanitizers, which move and poison locals (Makefile, plain/).
 *
 *   residue_test <test_server> <certificate directory> <tls12_server>
 */
// The second wolfSSL_UseKeyShare() of the ML-KEM case
#define WOLF_ECC_ALLOW_DIRECT_CALLS
#include <fcntl.h>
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

static const char *server_path, *certs;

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

static void call_update_keys(void)
{
    call_result = wolf_ecc_update_keys(connection);
}

static void call_shutdown(void)
{
    call_result = wolf_ecc_shutdown(connection);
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
    // A KeyUpdate of the client's own, then the end: both through the wrappers
    on_own_stack(call_update_keys);
    CHECK(call_result == WOLFSSL_SUCCESS, "%s: update_keys %d", suite, wolfSSL_get_error(connection, call_result));
    both_directions("wolf_ecc_update_keys()");
    on_own_stack(call_shutdown);
    CHECK(call_result == WOLFSSL_SUCCESS || call_result == WOLFSSL_SHUTDOWN_NOT_DONE, "%s: shutdown %d", suite,
          call_result);
    both_directions("wolf_ecc_shutdown()");

    hang_up(child);
    wolfSSL_CTX_free(ctx);
}
#endif

// The TLS 1.2 rows are built on the connection code above
#if !defined(WOLF_GLUE_NO_TLS12) && defined(WC_AES_BITSLICED)
#define RESIDUE12
#endif
// The ML-KEM private key, which needs the heap as well
#if !defined(WOLF_GLUE_NO_PQ) && defined(WC_AES_BITSLICED)
#define RESIDUE_KEM
#endif
#if defined(RESIDUE12) || defined(RESIDUE_KEM)
#define RESIDUE_HEAP
#endif

#ifdef RESIDUE_HEAP
// The heap of the library: the blocks in use, and a copy of everything that was
// given back while 'recording'
#define BLOCKS 2048
#define ARENA (16 * 1024 * 1024)
static size_t *block[BLOCKS];
static byte arena[ARENA], live[ARENA];
static size_t arena_used, live_used;
static int recording, lost;

static void *heap_take(size_t n)
{
    size_t *p = calloc(1, n + 16);
    if (!p) {
        return NULL;
    }
    *p = n;
    for (int i = 0; i < BLOCKS; i++) {
        if (!block[i]) {
            block[i] = p;
            return p + 2;
        }
    }
    lost++;
    return p + 2;
}

static void heap_give(void *ptr)
{
    if (!ptr) {
        return;
    }
    size_t *p = (size_t *)ptr - 2;
    if (recording) {
        if (arena_used + *p <= ARENA) {
            memcpy(arena + arena_used, ptr, *p);
            arena_used += *p;
        } else {
            lost++;
        }
    }
    for (int i = 0; i < BLOCKS; i++) {
        if (block[i] == p) {
            block[i] = NULL;
        }
    }
    free(p);
}

static void *heap_change(void *ptr, size_t n)
{
    void *q = heap_take(n);
    if (ptr && q) {
        size_t old = ((size_t *)ptr)[-2];
        memcpy(q, ptr, old < n ? old : n);
        heap_give(ptr);
    }
    return q;
}

static __attribute__((unused)) void copy_live(void)
{
    for (int i = 0; i < BLOCKS; i++) {
        if (block[i] && live_used + *block[i] <= ARENA) {
            memcpy(live + live_used, block[i] + 2, *block[i]);
            live_used += *block[i];
        } else if (block[i]) {
            lost++;
        }
    }
}

#endif

#ifdef RESIDUE12
// The premaster secret, from the device that computes it
static byte premaster[48];
static int premaster_size;

static int keep_shared(int devId, wc_CryptoInfo *info, void *ctx)
{
    int ret = wolf_ecc_cb(devId, info, ctx);

    if (ret == 0 && info->algo_type == WC_ALGO_TYPE_PK && info->pk.type == WC_PK_TYPE_CURVE25519) {
        premaster_size = 32;
        memcpy(premaster, info->pk.curve25519.out, 32);
    }
    if (ret == 0 && info->algo_type == WC_ALGO_TYPE_PK && info->pk.type == WC_PK_TYPE_ECDH) {
        premaster_size = (int)*info->pk.ecdh.outlen;
        memcpy(premaster, info->pk.ecdh.out, (size_t)premaster_size);
    }
    return ret;
}

// Whether 16 bytes of the secret in a row are in the area: as they are, in the
// opposite order, or as the words of SHA-256 and SHA-512 hold them
static int found_in(const byte *area, size_t size, const byte *secret, int n)
{
    static const int swapped[] = { 0, 3, 7 }; // index ^ this
    byte form[4][128];

    if (n > 128) {
        abort();
    }
    for (int f = 0; f < 3; f++) {
        for (int i = 0; i < n; i++) {
            form[f][i] = secret[(i ^ swapped[f]) < n ? (i ^ swapped[f]) : i];
        }
    }
    for (int i = 0; i < n; i++) {
        form[3][i] = secret[n - 1 - i];
    }
    for (size_t at = 0; at + 16 <= size; at++) {
        for (int part = 0; part + 16 <= n; part += 16) {
            for (int f = 0; f < 4; f++) {
                if (area[at] == form[f][part] && !memcmp(area + at, form[f] + part, 16)) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

// What a TLS 1.2 handshake derives, by name. 'heap_may' marks what a connection
// that is open holds anyway: the keys of its records
typedef struct {
    char name[48];
    byte value[64];
    int size, heap_may;
} secret_t;

#define SECRETS 24
static secret_t secret_list[SECRETS];
static int secret_count;

static void add_secret(const char *name, const void *value, int size, int heap_may)
{
    secret_t *s = &secret_list[secret_count++];
    if (secret_count > SECRETS || size > (int)sizeof(s->value)) {
        abort();
    }
    snprintf(s->name, sizeof(s->name), "%s", name);
    memcpy(s->value, value, (size_t)size);
    s->size = size;
    s->heap_may = heap_may;
}

// The key of an HMAC and what is made of it before any data: the two pads and the
// states of the hash after them
static void add_hmac_key(const char *what, const byte *key, int size, int sha384)
{
    static wc_Sha256 sha2;
    static wc_Sha384 sha3;
    byte pad[128];
    int block_size = sha384 ? 128 : 64;
    char name[48];

    add_secret(what, key, size, 0);
    for (int outer = 0; outer < 2; outer++) {
        memset(pad, outer ? 0x5c : 0x36, sizeof(pad));
        for (int i = 0; i < size; i++) {
            pad[i] ^= key[i];
        }
        snprintf(name, sizeof(name), "%s, %s pad", what, outer ? "outer" : "inner");
        add_secret(name, pad, size, 0);
        snprintf(name, sizeof(name), "%s, %s hash state", what, outer ? "outer" : "inner");
        if (sha384) {
            CHECK(wc_InitSha384(&sha3) == 0 && wc_Sha384Update(&sha3, pad, (word32)block_size) == 0, "sha384");
            add_secret(name, sha3.digest, 64, 0);
        } else {
            CHECK(wc_InitSha256(&sha2) == 0 && wc_Sha256Update(&sha2, pad, (word32)block_size) == 0, "sha256");
            add_secret(name, sha2.digest, 32, 0);
        }
    }
}

static int from_hex(const char *hex, byte *out, int room)
{
    int n = 0;
    unsigned v;
    while (n < room && sscanf(hex + 2 * n, "%2x", &v) == 1) {
        out[n++] = (byte)v;
    }
    return n;
}

// The secrets of the connection that tls12_server has reported
static void secrets_of_12(const char *report_path, int bits, int sha384, int chacha)
{
    static byte master[48], cr[32], sr[32], keys[2 * 32 + 2 * 12];
    char line[256];
    int got = 0;
    FILE *f = fopen(report_path, "r");

    while (f && fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "master ", 7)) {
            got |= from_hex(line + 7, master, 48) == 48;
        } else if (!strncmp(line, "client_random ", 14)) {
            got |= (from_hex(line + 14, cr, 32) == 32) << 1;
        } else if (!strncmp(line, "server_random ", 14)) {
            got |= (from_hex(line + 14, sr, 32) == 32) << 2;
        }
    }
    if (f) {
        fclose(f);
    }
    CHECK(got == 7, "the server did not say what the secrets are (%d)", got);
    int key_size = bits / 8, iv_size = chacha ? 12 : 4;
    CHECK(wolfSSL_DeriveTlsKeys(keys, (word32)(2 * key_size + 2 * iv_size), master, 48, sr, cr, 1,
                                sha384 ? sha384_mac : sha256_mac) == 0, "key block");
    secret_count = 0;
    add_hmac_key("premaster secret", premaster, premaster_size, sha384);
    add_hmac_key("master secret", master, 48, sha384);
    add_secret("client write key", keys, key_size, 1);
    add_secret("server write key", keys + key_size, key_size, 1);
    if (!chacha) {
        static byte schedule[2][240], h[2][16];
        static const byte zero[16];
        for (int side = 0; side < 2; side++) {
            static Aes aes;
            int size = expand(keys + side * key_size, key_size, schedule[side]);
            CHECK(wc_AesInit(&aes, NULL, INVALID_DEVID) == 0 &&
                      wc_AesSetKey(&aes, keys + side * key_size, (word32)key_size, NULL, AES_ENCRYPTION) == 0 &&
                      wc_AesEcbEncrypt(&aes, h[side], zero, 16) == 0, "H");
            wc_AesFree(&aes);
            // The round keys after the key itself
            for (int at = key_size, part = 0; at + 48 <= size && part < 2; at += 64, part++) {
                add_secret("round keys", schedule[side] + at, 48, 1);
            }
            add_secret("GHASH key", h[side], 16, 1);
        }
    }
}

#define CALLS 3
static byte stacks[CALLS][STACK_BYTES];
static const char *const call_names[CALLS] = { "wolf_ecc_connect()", "wolf_ecc_write()", "wolf_ecc_read()" };

static const char *server12_path;

static pid_t serve12(WOLFSSL_CTX *ctx, const char *suite, const char *group, const char *report_path)
{
    int pair[2];
    char cipher[80], groups[40];

    snprintf(cipher, sizeof(cipher), "cipher=%s", suite);
    snprintf(groups, sizeof(groups), "groups=%s", group);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) {
        abort();
    }
    unlink(report_path);
    pid_t child = fork();
    if (child == 0) {
        int report = open(report_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        close(pair[0]);
        dup2(pair[1], 0);
        dup2(report, 3);
        execl(server12_path, server12_path, in_certs("p256-chain", ".pem"), in_certs("p256-leaf", ".key"), cipher,
              groups, (char *)NULL);
        _exit(2);
    }
    close(pair[1]);
    sock = pair[0];
    records_left = -1;
    record_rest = 0;
    CHECK(wolf_ecc_connection_new(ctx, &connection) == 0, "connection");
    return child;
}

static void nothing_in(const byte *area, size_t size, int heap, const char *where, const char *suite)
{
    for (int i = 0; i < secret_count; i++) {
        const secret_t *s = &secret_list[i];
        if (!heap || !s->heap_may) {
            CHECK(!found_in(area, size, s->value, s->size), "%s: %s %s", suite, s->name, where);
        }
    }
}

static void await_report(const char *path)
{
    for (int tries = 0; tries < 500; tries++) {
        char text[512] = { 0 };
        FILE *f = fopen(path, "r");
        size_t n = f ? fread(text, 1, sizeof(text) - 1, f) : 0;
        if (f) {
            fclose(f);
        }
        if (n && strstr(text, "server_random ") && text[n - 1] == '\n') {
            return;
        }
        usleep(10000);
    }
}

// Every call of a connection, and what is in the heap while it is open and after
// it is gone. 'cut' ends the server's part after its first flight: the call makes
// the keys and returns
static void tls12_connection(const char *suite, const char *group, int bits, int sha384, int chacha,
                             void (*cut)(void))
{
    static byte root[8192];
    static void (*const calls[CALLS])(void) = { call_connect, call_write, call_read };
    char report_path[700], where[80];
    FILE *f = fopen(in_certs("p256-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;

    if (f) {
        fclose(f);
    }
    snprintf(report_path, sizeof(report_path), "%s/residue12.report", certs);
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0 && wolf_ecc_load_root(ctx, root, size) == 0, "context");
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);

    arena_used = live_used = 0;
    premaster_size = 0;
    recording = 1;
    pid_t child = serve12(ctx, suite, group, report_path);
    memset(stacks, 0, sizeof(stacks));
    if (cut) {
        records_left = 4; // ServerHello, Certificate, ServerKeyExchange, ServerHelloDone
        on_own_stack(cut);
        memcpy(stacks[0], stack, sizeof(stack));
        CHECK(call_result <= 0 && wolfSSL_get_error(connection, call_result) == WOLFSSL_ERROR_WANT_READ,
              "%s cut off: %d, error %d", suite, call_result, wolfSSL_get_error(connection, call_result));
    } else {
        for (int i = 0; i < CALLS; i++) {
            on_own_stack(calls[i]);
            memcpy(stacks[i], stack, sizeof(stack));
            CHECK(i ? call_result == 4 : call_result == WOLFSSL_SUCCESS, "%s: %s: %d, error %d", suite,
                  call_names[i], call_result, wolfSSL_get_error(connection, call_result));
        }
        CHECK(!strcmp(wolfSSL_get_cipher_name(connection), suite), "suite %s", wolfSSL_get_cipher_name(connection));
    }
    copy_live();
    if (cut) {
        // The server's last flight goes to a socket that must still be open
        await_report(report_path);
    }
    hang_up(child);
    recording = 0;
    CHECK(premaster_size && !lost, "premaster %d, %d blocks lost", premaster_size, lost);
    // Also when cut off: the client's Finished has gone out, so the server gets
    // to the end of its handshake and reports
    secrets_of_12(report_path, bits, sha384, chacha);
    for (int i = 0; i < (cut ? 1 : CALLS); i++) {
        snprintf(where, sizeof(where), "on the stack after %s", cut ? "a cut off handshake" : call_names[i]);
        nothing_in(stacks[i], sizeof(stacks[i]), 0, where, suite);
    }
    // Before the handshake is done the library needs what it has derived
    if (!cut) {
        nothing_in(live, live_used, 1, "in the heap of the open connection", suite);
    }
    nothing_in(arena, arena_used, 0, "in a block the library has given back", suite);
    wolfSSL_CTX_free(ctx);
}

// Each wrapper wipes the master secret by itself: wolf_ecc_write() and
// wolf_ecc_read() do a handshake that is still owed, and nothing else may be
// called after it. 'records': what the server's handshake is, so that the read
// returns when it is done
static void tls12_one_wrapper(void (*call)(void), int records, const char *name)
{
    static byte root[8192];
    char report_path[700], where[80];
    const char *suite = "ECDHE-ECDSA-AES128-GCM-SHA256";
    FILE *f = fopen(in_certs("p256-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;

    if (f) {
        fclose(f);
    }
    snprintf(report_path, sizeof(report_path), "%s/residue12.report", certs);
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLS_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0 && wolf_ecc_load_root(ctx, root, size) == 0, "context");
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);
    live_used = 0;
    premaster_size = 0;
    pid_t child = serve12(ctx, suite, "X25519", report_path);
    records_left = records;
    on_own_stack(call);
    records_left = -1;
    CHECK(wolfSSL_is_init_finished(connection), "%s: no handshake (%d, error %d)", name, call_result,
          wolfSSL_get_error(connection, call_result));
    copy_live();
    await_report(report_path);
    hang_up(child);
    secrets_of_12(report_path, 128, 0, 0);
    snprintf(where, sizeof(where), "in the heap after %s alone", name);
    nothing_in(live, live_used, 1, where, suite);
    wolfSSL_CTX_free(ctx);
}

static void tls12_residue(void)
{
    // What the search is worth: a block given back with a secret in it
    static byte planted_secret[48];
    fill(planted_secret, 48, 31337);
    arena_used = 0;
    recording = 1;
    byte *p = heap_take(200);
    memcpy(p + 40, planted_secret, 48);
    heap_give(p);
    recording = 0;
    CHECK(found_in(arena, arena_used, planted_secret, 48), "the search does not find a secret given back");
    planted = planted_secret;
    on_own_stack(plant);
    CHECK(found_in(stack, sizeof(stack), planted_secret, 32), "the search does not find one on the stack");

    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
    CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, keep_shared, NULL) == 0, "keeping device");
    tls12_connection("ECDHE-ECDSA-AES128-GCM-SHA256", "X25519", 128, 0, 0, NULL);
    tls12_connection("ECDHE-ECDSA-AES256-GCM-SHA384", "P-384", 256, 1, 0, NULL);
    tls12_connection("ECDHE-ECDSA-CHACHA20-POLY1305", "P-256", 256, 0, 1, NULL);
    tls12_connection("ECDHE-ECDSA-AES256-GCM-SHA384", "X25519", 256, 1, 0, call_write);
    tls12_connection("ECDHE-ECDSA-AES128-GCM-SHA256", "X25519", 128, 0, 0, call_read);
    tls12_one_wrapper(call_connect, -1, "wolf_ecc_connect()");
    tls12_one_wrapper(call_write, -1, "wolf_ecc_write()");
    // ServerHello to ServerHelloDone, ChangeCipherSpec and Finished
    tls12_one_wrapper(call_read, 6, "wolf_ecc_read()");
    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
    CHECK(wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, wolf_ecc_cb, NULL) == 0, "device");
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

#ifdef RESIDUE_KEM
// The entry of the hybrid among the key shares of the connection
static KeyShareEntry *hybrid_share(WOLFSSL *ssl)
{
    for (TLSX *x = ssl->extensions; x; x = x->next) {
        for (KeyShareEntry *e = x->type == TLSX_KEY_SHARE ? (KeyShareEntry *)x->data : NULL; e; e = e->next) {
            if (e->group == WOLFSSL_X25519MLKEM768) {
                return e;
            }
        }
    }
    return NULL;
}

// The ML-KEM-768 private key of the hybrid share, encoded as s (1152 bytes), the
// public key, its hash and z: s and z are secret. The library has to wipe it,
// when the share is taken, when it is not, and when the object is freed before
// the server has answered. 'group': the only one test_server takes, or NULL for
// no handshake at all
static void mlkem_key_wiped(const char *group)
{
    static byte root[8192], s[64], z[32];
    const char *name = group ? group : "freed at once";
    FILE *f = fopen(in_certs("p256-root", ".der"), "rb");
    long size = f ? (long)fread(root, 1, sizeof(root), f) : 0;
    int pair[2], status;
    pid_t child = 0;

    if (f) {
        fclose(f);
    }
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    CHECK(ctx && wolf_ecc_ctx_configure(ctx) == 0 && wolf_ecc_load_root(ctx, root, size) == 0, "context");
    wolfSSL_CTX_SetIORecv(ctx, receive);
    wolfSSL_CTX_SetIOSend(ctx, transmit);
    if (group) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) {
            abort();
        }
        child = fork();
        if (child == 0) {
            close(pair[0]);
            dup2(pair[1], 0);
            execl(server_path, server_path, in_certs("p256-chain", ".pem"), in_certs("p256-leaf", ".key"), group,
                  (char *)NULL);
            _exit(2);
        }
        close(pair[1]);
        sock = pair[0];
        records_left = -1;
    }
    arena_used = 0;
    recording = 1;
    CHECK(wolf_ecc_connection_new(ctx, &connection) == 0, "%s: connection", name);
    KeyShareEntry *share = hybrid_share(connection);
    CHECK(share && share->privKey && share->privKeyLen == 2400, "%s: no hybrid share", name);
    if (share && share->privKey) {
        memcpy(s, share->privKey, sizeof(s));
        memcpy(z, share->privKey + 2400 - 32, sizeof(z));
        // A second call for a group that has its share makes no key and changes
        // nothing: there is no first key to lose
        const byte *first = share->privKey;
        uint32_t keys = wolf_ecc_stats()->x25519_keygen;
        CHECK(wolfSSL_UseKeyShare(connection, WOLFSSL_X25519MLKEM768) == WOLFSSL_SUCCESS &&
                  wolfSSL_UseKeyShare(connection, WOLFSSL_ECC_X25519) == WOLFSSL_SUCCESS,
              "%s: second UseKeyShare", name);
        share = hybrid_share(connection);
        CHECK(share && share->privKey == first && !memcmp(share->privKey, s, sizeof(s)) &&
                  wolf_ecc_stats()->x25519_keygen == keys, "%s: a second UseKeyShare made a key", name);
    }
    if (group) {
        CHECK(wolf_ecc_connect(connection) == WOLFSSL_SUCCESS, "%s: connect %d", name,
              wolfSSL_get_error(connection, 0));
    }
    copy_live();
    wolfSSL_free(connection);
    recording = 0;
    CHECK(!lost, "%d blocks lost", lost);
    CHECK(!found_in(arena, arena_used, s, sizeof(s)) && !found_in(arena, arena_used, z, sizeof(z)),
          "%s: the ML-KEM private key is in a block the library has given back", name);
    if (group) {
        close(sock);
        waitpid(child, &status, 0);
    }
    wolfSSL_CTX_free(ctx);
}
#endif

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

    if (argc != 4) {
        fprintf(stderr, "usage: residue_test test_server certificate_directory tls12_server\n");
        return 2;
    }
    server_path = argv[1];
    certs = argv[2];
#ifdef RESIDUE12
    server12_path = argv[3];
#endif
#ifdef RESIDUE_HEAP
    CHECK(wolfSSL_SetAllocators(heap_take, heap_give, heap_change) == 0, "allocators");
#endif
    signal(SIGPIPE, SIG_IGN);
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
#ifdef RESIDUE_KEM
    mlkem_key_wiped(NULL);
    mlkem_key_wiped("x25519"); // the hybrid is not taken
    mlkem_key_wiped("hybrid");
#endif
#ifdef RESIDUE12
    tls12_residue();
#endif

    wc_curve25519_free(&x1);
    wc_curve25519_free(&x2);
    wc_FreeRng(&rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("residue_test");
}
