/*
 * Known answers for every operation the device takes, asked for through the
 * wolfCrypt API, with the vector files of the engine code. A refusal has to come
 * back as an error (or, for a signature, as "not verified").
 *
 *   kat_test <p256 vectors> <p384 vectors> <x25519 vectors>
 */
#include "glue_test.h"

#define TEST_RNG_DEVID 0x7E57

// A generator that returns the next private key of a vector
static byte next_random[64];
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

static int unhex(byte *out, const char *text)
{
    size_t n = strlen(text) / 2;
    if (!strcmp(text, "-")) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(text + 2 * i, "%2x", &v) != 1) {
            abort();
        }
        out[i] = (byte)v;
    }
    return (int)n;
}

static WC_RNG vector_rng;
static int verify_ok, verify_refused, hash_not_taken;

static void ec_keygen_case(int curve_id, int n, int expected, const char *d, const char *x, const char *y)
{
    byte want_x[48], want_y[48], qx[48], qy[48];
    word32 xl = (word32)n, yl = (word32)n;
    ecc_key key;
    int ret;

    unhex(next_random, d);
    CHECK(wc_ecc_init_ex(&key, NULL, WOLF_ECC_DEVID) == 0, "init");
    ret = wc_ecc_make_key_ex(&vector_rng, n, &key, curve_id);
    if (expected == 0) {
        unhex(want_x, x);
        unhex(want_y, y);
        CHECK(ret == 0, "keygen %d for %.16s", ret, d);
        CHECK(wc_ecc_export_public_raw(&key, qx, &xl, qy, &yl) == 0, "export");
        CHECK(!memcmp(qx, want_x, n) && !memcmp(qy, want_y, n), "public key of %.16s", d);
    } else {
        CHECK(ret != 0, "keygen accepted the scalar %.16s", d);
    }
    wc_ecc_free(&key);
}

static void ec_ecdh_case(int curve_id, int n, int expected, const char *d, const char *x, const char *y,
                         const char *shared)
{
    byte db[48], xb[48], yb[48], want[48], got[48];
    word32 length = sizeof(got);
    ecc_key priv, peer;
    int ret;

    unhex(db, d);
    unhex(xb, x);
    unhex(yb, y);
    CHECK(wc_ecc_init_ex(&priv, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_ecc_init_ex(&peer, NULL, WOLF_ECC_DEVID) == 0, "init");
    ret = wc_ecc_import_private_key_ex(db, n, NULL, 0, &priv, curve_id);
    if (ret == 0) {
        ret = wc_ecc_import_unsigned(&peer, xb, yb, NULL, curve_id);
    }
    if (ret == 0) {
        ret = wc_ecc_shared_secret(&priv, &peer, got, &length);
    }
    if (expected == 0) {
        unhex(want, shared);
        CHECK(ret == 0 && length == (word32)n && !memcmp(got, want, n), "ecdh %d for %.16s / %.16s", ret, d, x);
    } else {
        CHECK(ret != 0, "ecdh accepted %.16s / %.16s", d, x);
    }
    wc_ecc_free(&priv);
    wc_ecc_free(&peer);
}

static void ec_verify_case(int curve_id, int n, int expected, const char *x, const char *y, const char *hash,
                           const char *r, const char *s)
{
    byte xb[48], yb[48], h[200], rb[48], sb[48], der[120];
    word32 derlen = sizeof(der);
    ecc_key key;
    int res = 0, ret, hlen;

    unhex(xb, x);
    unhex(yb, y);
    hlen = unhex(h, hash);
    unhex(rb, r);
    unhex(sb, s);
    CHECK(wc_ecc_init_ex(&key, NULL, WOLF_ECC_DEVID) == 0, "init");
    ret = wc_ecc_import_unsigned(&key, xb, yb, NULL, curve_id);
    if (ret == 0) {
        ret = wc_ecc_rs_raw_to_sig(rb, n, sb, n, der, &derlen);
    }
    if (ret == 0) {
        res = 0;
        ret = wc_ecc_verify_hash(der, derlen, h, hlen, &res, &key);
    }
    if (hlen < WC_MIN_DIGEST_SIZE_FOR_VERIFY || hlen > WC_MAX_DIGEST_SIZE) {
        // wolfCrypt takes no hash of this length
        CHECK(ret != 0 && res == 0, "a %d byte hash was taken", hlen);
        hash_not_taken++;
    } else if (expected == 0) {
        CHECK(ret == 0 && res == 1, "good signature refused: ret %d res %d, hash %d bytes, r %.16s", ret, res,
              hlen, r);
        verify_ok += (res == 1);
    } else {
        CHECK(res == 0, "bad signature accepted: ret %d, r %.16s", ret, r);
        verify_refused++;
    }
    wc_ecc_free(&key);
}

// A public value of the vector file is judged by an ECDH with any private key
static void ec_public_case(int curve_id, int n, int expected, const char *x, const char *y)
{
    byte db[48] = { 0 }, xb[48], yb[48], got[48];
    word32 length = sizeof(got);
    ecc_key priv, peer;
    int ret;

    db[n - 1] = 7;
    unhex(xb, x);
    unhex(yb, y);
    CHECK(wc_ecc_init_ex(&priv, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_ecc_init_ex(&peer, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_ecc_import_private_key_ex(db, n, NULL, 0, &priv, curve_id) == 0, "private");
    ret = wc_ecc_import_unsigned(&peer, xb, yb, NULL, curve_id);
    if (ret == 0) {
        ret = wc_ecc_shared_secret(&priv, &peer, got, &length);
    }
    CHECK((ret == 0) == (expected == 0), "public key %.16s: %d", x, ret);
    wc_ecc_free(&priv);
    wc_ecc_free(&peer);
}

static void ec_file(const char *path, int curve_id, int n)
{
    static char text[2048];
    char kind[8], a[5][401];
    int expected, lines = 0;
    FILE *f = fopen(path, "r");

    if (!f) {
        CHECK(0, "cannot open %s", path);
        return;
    }
    while (fgets(text, sizeof(text), f)) {
        int got = sscanf(text, "%7s %d %400s %400s %400s %400s %400s", kind, &expected, a[0], a[1], a[2], a[3], a[4]);
        if (got >= 4 && !strcmp(kind, "KEY")) {
            ec_keygen_case(curve_id, n, expected, a[0], a[1], got >= 5 ? a[2] : "-");
        } else if (got == 4 && !strcmp(kind, "PUB")) {
            ec_public_case(curve_id, n, expected, a[0], a[1]);
        } else if (got == 6 && !strcmp(kind, "DH")) {
            ec_ecdh_case(curve_id, n, expected, a[0], a[1], a[2], a[3]);
        } else if (got == 7 && !strcmp(kind, "VER")) {
            ec_verify_case(curve_id, n, expected, a[0], a[1], a[2], a[3], a[4]);
        } else {
            CHECK(got <= 0 || kind[0] == '#' || !strcmp(kind, "CURVE"), "unread vector line: %.40s", text);
            continue;
        }
        lines++;
    }
    fclose(f);
    printf("  %s: %d cases\n", path, lines);
    CHECK(lines > 100, "%s: only %d cases", path, lines);
}

static void clamp(byte *k)
{
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

static int x_refused_by_library;

static void x_case(const char *kind, int expected, const char *k, const char *u, const char *out)
{
    byte kb[32], ub[32], want[32], got[32];
    word32 length = sizeof(got);
    curve25519_key priv, peer;
    int ret;

    unhex(kb, k);
    CHECK(wc_curve25519_init_ex(&priv, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_curve25519_init_ex(&peer, NULL, WOLF_ECC_DEVID) == 0, "init");
    if (!strcmp(kind, "PUB")) {
        memcpy(next_random, kb, 32); // the device clamps it, as RFC 7748 does
        ret = wc_curve25519_make_key(&vector_rng, 32, &priv);
        CHECK(ret == 0, "keygen %d", ret);
        CHECK(wc_curve25519_export_public_ex(&priv, got, &length, EC25519_LITTLE_ENDIAN) == 0, "export");
        unhex(want, u);
        CHECK(!memcmp(got, want, 32), "public key of %.16s", k);
    } else {
        uint32_t asked = wolf_ecc_stats()->x25519_shared + wolf_ecc_stats()->failed;
        unhex(ub, u);
        clamp(kb);
        ret = wc_curve25519_import_private_ex(kb, 32, &priv, EC25519_LITTLE_ENDIAN);
        CHECK(ret == 0, "import private %d", ret);
        ret = wc_curve25519_import_public_ex(ub, 32, &peer, EC25519_LITTLE_ENDIAN);
        if (ret == 0) {
            ret = wc_curve25519_shared_secret_ex(&priv, &peer, got, &length, EC25519_LITTLE_ENDIAN);
        }
        if (ret != 0 && asked == wolf_ecc_stats()->x25519_shared + wolf_ecc_stats()->failed) {
            x_refused_by_library++; // a peer value wolfCrypt does not pass on
        } else if (expected == 0) {
            unhex(want, out);
            CHECK(ret == 0 && !memcmp(got, want, 32), "shared secret %d for %.16s / %.16s", ret, k, u);
        } else {
            CHECK(ret != 0, "shared secret accepted for %.16s", u);
        }
    }
    wc_curve25519_free(&priv);
    wc_curve25519_free(&peer);
}

static void x_file(const char *path)
{
    static char text[1024];
    char kind[8], a[3][100];
    int expected, lines = 0;
    FILE *f = fopen(path, "r");

    if (!f) {
        CHECK(0, "cannot open %s", path);
        return;
    }
    while (fgets(text, sizeof(text), f)) {
        int got = sscanf(text, "%7s %d %99s %99s %99s", kind, &expected, a[0], a[1], a[2]);
        if (got == 4 && !strcmp(kind, "PUB")) {
            x_case(kind, expected, a[0], a[1], NULL);
        } else if (got == 5 && !strcmp(kind, "DH")) {
            x_case(kind, expected, a[0], a[1], a[2]);
        } else {
            continue; // ITER lines: the iteration test is the engine tests'
        }
        lines++;
    }
    fclose(f);
    printf("  %s: %d cases, %d peer values refused by wolfCrypt itself\n", path, lines, x_refused_by_library);
    CHECK(lines > 100, "%s: only %d cases", path, lines);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: kat_test p256 p384 x25519\n");
        return 2;
    }
    fem_init(32, 4);
    CHECK(wolfCrypt_Init() == 0, "init");
    CHECK(wolf_ecc_register(1) == 0, "register");
    CHECK(wc_CryptoCb_RegisterDevice(TEST_RNG_DEVID, rng_cb, NULL) == 0, "test rng");
    CHECK(wc_InitRng_ex(&vector_rng, NULL, TEST_RNG_DEVID) == 0, "rng");

    ec_file(argv[1], ECC_SECP256R1, 32);
    ec_file(argv[2], ECC_SECP384R1, 48);
    x_file(argv[3]);

    const wolf_ecc_stats_t *s = wolf_ecc_stats();
    printf("  signatures: %d accepted, %d refused, %d with a hash wolfCrypt does not take\n", verify_ok,
           verify_refused, hash_not_taken);
    printf("  device: keygen %u/%u ecdh %u/%u verify %u/%u x25519 %u/%u, refused or failed %u\n",
           s->ec_keygen[0], s->ec_keygen[1], s->ecdh[0], s->ecdh[1], s->verify[0], s->verify[1], s->x25519_keygen,
           s->x25519_shared, s->failed);
    for (int i = 0; i < WOLF_ECC_CURVES; i++) {
        CHECK(s->ec_keygen[i] && s->ecdh[i] && s->verify[i], "curve %d not reached", i);
    }
    CHECK(s->x25519_keygen && s->x25519_shared, "x25519 not reached");

    wc_FreeRng(&vector_rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("kat_test");
}
