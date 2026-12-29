/*
 * The private scalars and shared secrets that wolf_ecc_cb.c holds in local
 * buffers must be gone when it returns. Each operation runs on a thread whose
 * stack is an array of this test, which is searched afterwards.
 *
 * Built without the sanitizers, which move and poison locals (Makefile, plain/).
 *
 *   residue_test
 */
#include <pthread.h>
#include "glue_test.h"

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

int main(void)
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

    wc_curve25519_free(&x1);
    wc_curve25519_free(&x2);
    wc_FreeRng(&rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("residue_test");
}
