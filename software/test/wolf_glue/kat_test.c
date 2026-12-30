/*
 * Known answers for every operation the device takes, asked for through the
 * wolfCrypt API, with the vector files of the engine code. A refusal has to come
 * back as an error (or, for a signature, as "not verified").
 *
 *   kat_test <p256 vectors> <p384 vectors> <x25519 vectors>
 */
#include "glue_test.h"
#include "wolf_gcm.h"
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/error-ssl.h>
#include "trng_mbedtls.h"
#include "wolf_seed.h"
#include "ecc_fe.h"
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/sha256.h>

#define TEST_RNG_DEVID 0x7E57

// A generator that returns the next private key of a vector
static byte next_random[64];
static int bad_draws; // this many draws give bytes of FF first
static int rng_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type != WC_ALGO_TYPE_RNG || info->rng.sz > sizeof(next_random)) {
        return CRYPTOCB_UNAVAILABLE;
    }
    if (bad_draws) {
        bad_draws--;
        memset(info->rng.out, 0xFF, info->rng.sz);
        return 0;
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

// The device function on its own: what a caller of the library cannot easily ask
// for. A good signature of the P-256 vector file is read from 'path'.
static void device_edges(const char *path)
{
    static char text[2048];
    char kind[8], a[5][401];
    byte qx[48], qy[48], hash[200], r[48], s[48], der[160], out[48], out2[32];
    word32 derlen = sizeof(der), length;
    int expected, hlen = 0, res;
    ecc_key key, p256, p384;
    curve25519_key x1, x2;
    wc_CryptoInfo info;
    FILE *f = fopen(path, "r");

    while (f && fgets(text, sizeof(text), f)) {
        if (sscanf(text, "%7s %d %400s %400s %400s %400s %400s", kind, &expected, a[0], a[1], a[2], a[3], a[4]) == 7 &&
            !strcmp(kind, "VER") && expected == 0 && strlen(a[2]) == 64) {
            unhex(qx, a[0]);
            unhex(qy, a[1]);
            hlen = unhex(hash, a[2]);
            unhex(r, a[3]);
            unhex(s, a[4]);
            break;
        }
    }
    CHECK(hlen == 32, "no signature to work with");
    if (f) {
        fclose(f);
    }
    wc_ecc_init_ex(&key, NULL, WOLF_ECC_DEVID);
    CHECK(wc_ecc_import_unsigned(&key, qx, qy, NULL, ECC_SECP256R1) == 0, "import");
    CHECK(wc_ecc_rs_raw_to_sig(r, 32, s, 32, der, &derlen) == 0, "der");

#define VERIFY(sig_, len_)                                     \
    do {                                                       \
        memset(&info, 0, sizeof(info));                        \
        info.algo_type = WC_ALGO_TYPE_PK;                      \
        info.pk.type = WC_PK_TYPE_ECDSA_VERIFY;                \
        info.pk.eccverify.sig = (sig_);                        \
        info.pk.eccverify.siglen = (len_);                     \
        info.pk.eccverify.hash = hash;                         \
        info.pk.eccverify.hashlen = 32;                        \
        info.pk.eccverify.res = &res;                          \
        info.pk.eccverify.key = &key;                          \
        res = 1;                                               \
        expected = wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL);   \
    } while (0)

    VERIFY(der, derlen);
    CHECK(expected == 0 && res == 1, "good signature %d %d", expected, res);
    // *res is left at 0 by every refusal
    byte junk[8] = { 0x31, 6, 2, 1, 1, 2, 1, 1 };
    VERIFY(junk, sizeof(junk));
    CHECK(expected != 0 && res == 0, "not DER: %d %d", expected, res);
    // r of 33 significant bytes is longer than the group order
    byte long_number[33], long_sig[160];
    word32 long_len = sizeof(long_sig);
    memset(long_number, 0x11, sizeof(long_number));
    CHECK(wc_ecc_rs_raw_to_sig(long_number, 33, s, 32, long_sig, &long_len) == 0, "der");
    VERIFY(long_sig, long_len);
    CHECK(expected == 0 && res == 0, "long r: %d %d", expected, res);
    fem_stick_bit(0, 0, 1);
    VERIFY(der, derlen);
    // Which error depends on the check that trips first
    CHECK(expected != 0 && res == 0, "engine fault: %d %d", expected, res);
    fem_stick_bit(0, 0, -1);
    CHECK(wolf_ecc_register(1) == 0, "register again");
    CHECK(wc_CryptoCb_RegisterDevice(TEST_RNG_DEVID, rng_cb, NULL) == ALREADY_E, "test rng kept");

    // ECDH: keys of two curves, and a result buffer that is too short
    wc_ecc_init_ex(&p256, NULL, WOLF_ECC_DEVID);
    wc_ecc_init_ex(&p384, NULL, WOLF_ECC_DEVID);
    memset(next_random, 7, sizeof(next_random));
    CHECK(wc_ecc_make_key_ex(&vector_rng, 32, &p256, ECC_SECP256R1) == 0, "keygen");
    CHECK(wc_ecc_make_key_ex(&vector_rng, 48, &p384, ECC_SECP384R1) == 0, "keygen");
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDH;
    info.pk.ecdh.private_key = &p256;
    info.pk.ecdh.public_key = &p384;
    info.pk.ecdh.out = out;
    info.pk.ecdh.outlen = &length;
    length = sizeof(out);
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == ECC_BAD_ARG_E, "two curves");
    info.pk.ecdh.public_key = &p256;
    length = 31;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == BUFFER_E, "short ECDH buffer");

    // Key generation: the curve from the size alone, and sizes that are not ours
    ecc_key by_size;
    wc_ecc_init_ex(&by_size, NULL, WOLF_ECC_DEVID);
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_EC_KEYGEN;
    info.pk.eckg.rng = &vector_rng;
    info.pk.eckg.key = &by_size;
    info.pk.eckg.size = 48;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == 0 && by_size.dp && by_size.dp->id == ECC_SECP384R1,
          "keygen by size 48");
    info.pk.eckg.size = 32;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == 0 && by_size.dp && by_size.dp->id == ECC_SECP256R1,
          "keygen by size 32");
    info.pk.eckg.size = 66;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "keygen of 66 bytes");

    // A generator whose every draw is outside 1 .. n-1
    static const int fills[] = { 0x00, 0xFF };
    for (int i = 0; i < 2; i++) {
        ecc_key none;
        wc_ecc_init_ex(&none, NULL, WOLF_ECC_DEVID);
        memset(next_random, fills[i], sizeof(next_random));
        CHECK(wc_ecc_make_key_ex(&vector_rng, 32, &none, ECC_SECP256R1) == ECC_PRIV_KEY_E,
              "a key from bytes of %02x", fills[i]);
        wc_ecc_free(&none);
    }

    // A scalar outside the range is drawn again, eight times at the most
    static const int bad[] = { 1, 7, 8 };
    for (int i = 0; i < 3; i++) {
        ecc_key again;
        byte d[32];
        word32 dl = sizeof(d);
        wc_ecc_init_ex(&again, NULL, WOLF_ECC_DEVID);
        memset(next_random, 7, sizeof(next_random));
        bad_draws = bad[i];
        int ret = wc_ecc_make_key_ex(&vector_rng, 32, &again, ECC_SECP256R1);
        if (bad[i] < 8) {
            CHECK(ret == 0 && wc_ecc_export_private_only(&again, d, &dl) == 0 && !memcmp(d, next_random, 32),
                  "after %d bad draws: %d", bad[i], ret);
        } else {
            CHECK(ret == ECC_PRIV_KEY_E, "after %d bad draws: %d", bad[i], ret);
        }
        CHECK(bad_draws == 0, "%d of %d bad draws left", bad_draws, bad[i]);
        wc_ecc_free(&again);
    }

    // X25519 keys are stored clamped (RFC 7748 section 5), whatever was drawn
    for (int i = 0; i < 2; i++) {
        byte k[32];
        word32 kl = sizeof(k);
        curve25519_key made;
        wc_curve25519_init_ex(&made, NULL, WOLF_ECC_DEVID);
        memset(next_random, fills[i], sizeof(next_random));
        CHECK(wc_curve25519_make_key(&vector_rng, 32, &made) == 0, "keygen");
        CHECK(wc_curve25519_export_private_raw_ex(&made, k, &kl, EC25519_LITTLE_ENDIAN) == 0, "export");
        CHECK((k[0] & 7) == 0 && (k[31] & 0x80) == 0 && (k[31] & 0x40) != 0,
              "not clamped, drawn %02x: %02x .. %02x", fills[i], k[0], k[31]);
        wc_curve25519_free(&made);
    }
    memset(next_random, 7, sizeof(next_random));

    // X25519: the other byte order, a short buffer, another size
    wc_curve25519_init_ex(&x1, NULL, WOLF_ECC_DEVID);
    wc_curve25519_init_ex(&x2, NULL, WOLF_ECC_DEVID);
    CHECK(wc_curve25519_make_key(&vector_rng, 32, &x1) == 0, "keygen");
    memset(next_random, 9, sizeof(next_random));
    CHECK(wc_curve25519_make_key(&vector_rng, 32, &x2) == 0, "keygen");
    length = 32;
    CHECK(wc_curve25519_shared_secret_ex(&x1, &x2, out, &length, EC25519_LITTLE_ENDIAN) == 0, "shared");
    length = 32;
    CHECK(wc_curve25519_shared_secret_ex(&x1, &x2, out2, &length, EC25519_BIG_ENDIAN) == 0, "shared");
    int mirrored = 1;
    for (int i = 0; i < 32; i++) {
        mirrored &= out[i] == out2[31 - i];
    }
    CHECK(mirrored, "big endian is not the reverse");
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_CURVE25519;
    info.pk.curve25519.private_key = &x1;
    info.pk.curve25519.public_key = &x2;
    info.pk.curve25519.out = out;
    info.pk.curve25519.outlen = &length;
    info.pk.curve25519.endian = EC25519_LITTLE_ENDIAN;
    length = 31;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == BUFFER_E, "short X25519 buffer");
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_CURVE25519_KEYGEN;
    info.pk.curve25519kg.rng = &vector_rng;
    info.pk.curve25519kg.key = &x1;
    info.pk.curve25519kg.size = 16;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "X25519 of 16 bytes");

    // What the device does not implement
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_SIGN;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "signing");
    // Another kind of operation, whatever its bytes look like
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_HASH;
    info.pk.type = WC_PK_TYPE_EC_KEYGEN;
    info.pk.eckg.rng = &vector_rng;
    info.pk.eckg.key = &by_size;
    info.pk.eckg.size = 32;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "hash");

    // A key with no curve is not one of ours
    ecc_key no_curve;
    wc_ecc_init_ex(&no_curve, NULL, WOLF_ECC_DEVID);
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDH;
    info.pk.ecdh.private_key = &no_curve;
    info.pk.ecdh.public_key = &p256;
    info.pk.ecdh.out = out;
    info.pk.ecdh.outlen = &length;
    length = sizeof(out);
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "ECDH without a curve");
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_VERIFY;
    info.pk.eccverify.sig = der;
    info.pk.eccverify.siglen = derlen;
    info.pk.eccverify.hash = hash;
    info.pk.eccverify.hashlen = 32;
    info.pk.eccverify.res = &res;
    info.pk.eccverify.key = &no_curve;
    res = 1;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE && res == 0, "verify without a curve");
    wc_ecc_free(&no_curve);
    CHECK(wolf_ecc_ctx_configure(NULL) == BAD_FUNC_ARG, "no context configured");

    wc_ecc_free(&key);
    wc_ecc_free(&p256);
    wc_ecc_free(&p384);
    wc_ecc_free(&by_size);
    wc_curve25519_free(&x1);
    wc_curve25519_free(&x2);
}

// One DER element with a short form length
static int tlv(byte *out, int tag, const byte *value, int n)
{
    int at = 0;
    out[at++] = (byte)tag;
    if (n > 127) {
        out[at++] = 0x81;
    }
    out[at++] = (byte)n;
    memcpy(out + at, value, (size_t)n);
    return at + n;
}

static int der_pair(byte *out, const byte *r, int rl, const byte *s, int sl)
{
    byte body[200];
    int n = tlv(body, 0x02, r, rl);
    n += tlv(body + n, 0x02, s, sl);
    return tlv(out, 0x30, body, n);
}

// The signature encodings the software path of the library refuses, given to the
// device. Only the one DER encoding of r and s is taken.
static ecc_key strict_key;
static byte strict_hash[32];

static void der_case(const char *name, const byte *sig, int len, int want_error)
{
    wc_CryptoInfo info;
    int res = 1;
    byte *copy = malloc(len ? (size_t)len : 1); // exact size: ASan sees a read past it

    memcpy(copy, sig, (size_t)len);
    memset(&info, 0, sizeof(info));
    info.algo_type = WC_ALGO_TYPE_PK;
    info.pk.type = WC_PK_TYPE_ECDSA_VERIFY;
    info.pk.eccverify.sig = copy;
    info.pk.eccverify.siglen = (word32)len;
    info.pk.eccverify.hash = strict_hash;
    info.pk.eccverify.hashlen = sizeof(strict_hash);
    info.pk.eccverify.res = &res;
    info.pk.eccverify.key = &strict_key;
    int ret = wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL);
    free(copy);
    CHECK(res == 0, "%s: accepted (ret %d)", name, ret);
    CHECK(!want_error || ret == ASN_ECC_KEY_E, "%s: ret %d", name, ret);
}

static void der_strictness(const char *path)
{
    static char text[2048];
    static const char *order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    char kind[8], a[5][401];
    byte qx[32], qy[32], hash[200], r[34] = { 0 }, s[34] = { 0 }, n[33] = { 0 }, sig[200], t[220];
    byte zero[1] = { 0 };
    int expected, found = 0, l, res = 0;
    FILE *f = fopen(path, "r");

    // A good signature whose r and s have the top bit set: DER puts 00 before them
    while (f && !found && fgets(text, sizeof(text), f)) {
        if (sscanf(text, "%7s %d %400s %400s %400s %400s %400s", kind, &expected, a[0], a[1], a[2], a[3], a[4]) == 7 &&
            !strcmp(kind, "VER") && expected == 0 && strlen(a[2]) == 64 && a[3][0] >= '8' && a[4][0] >= '8') {
            unhex(qx, a[0]);
            unhex(qy, a[1]);
            unhex(hash, a[2]);
            unhex(r + 1, a[3]);
            unhex(s + 1, a[4]);
            found = 1;
        }
    }
    if (f) {
        fclose(f);
    }
    CHECK(found, "no signature with the top bits set");
    unhex(n + 1, order);
    memcpy(strict_hash, hash, sizeof(strict_hash));
    CHECK(wc_ecc_init_ex(&strict_key, NULL, WOLF_ECC_DEVID) == 0, "init");
    CHECK(wc_ecc_import_unsigned(&strict_key, qx, qy, NULL, ECC_SECP256R1) == 0, "import");

    l = der_pair(sig, r, 33, s, 33);
    CHECK(wc_ecc_verify_hash(sig, (word32)l, hash, 32, &res, &strict_key) == 0 && res == 1, "good signature");

    memcpy(t, sig, (size_t)l);
    t[l] = 0;
    der_case("a byte after the SEQUENCE", t, l + 1, 1);
    memcpy(t, sig, (size_t)l);
    t[1] = (byte)(t[1] + 2);
    t[l] = 0x05;
    t[l + 1] = 0x00;
    der_case("an element after s", t, l + 2, 1);
    der_case("negative r", t, der_pair(t, r + 1, 32, s, 33), 1);
    der_case("negative s", t, der_pair(t, r, 33, s + 1, 32), 1);
    // As long as the DER encoding, so that only its bytes tell them apart
    l = der_pair(t, r + 1, 32, s, 33);
    t[l] = 0;
    der_case("negative r and a byte after the SEQUENCE", t, l + 1, 1);
    l = der_pair(sig, r, 33, s, 33);
    byte padded[35] = { 0 };
    memcpy(padded + 1, r, 33);
    der_case("r with a needless 00", t, der_pair(t, padded, 34, s, 33), 1);
    memcpy(padded + 1, s, 33);
    der_case("s with a needless 00", t, der_pair(t, r, 33, padded, 34), 1);
    // Lengths in a longer form than needed. l is 2 + 70 here
    t[0] = 0x30;
    t[1] = 0x81;
    memcpy(t + 2, sig + 1, (size_t)l - 1);
    der_case("SEQUENCE length in one long byte", t, l + 1, 1);
    t[1] = 0x82;
    t[2] = 0;
    memcpy(t + 3, sig + 1, (size_t)l - 1);
    der_case("SEQUENCE length in two long bytes", t, l + 2, 1);
    memcpy(t, sig, 3);
    t[1] = (byte)(t[1] + 1);
    t[3] = 0x81;
    memcpy(t + 4, sig + 3, (size_t)l - 3);
    der_case("INTEGER length in one long byte", t, l + 1, 1);
    memcpy(t, sig, (size_t)l);
    t[1] = 0x80;
    t[l] = 0;
    t[l + 1] = 0;
    der_case("indefinite length", t, l + 2, 1);
    memcpy(t, sig, (size_t)l);
    t[0] = 0x31;
    der_case("SET for SEQUENCE", t, l, 1);
    memcpy(t, sig, (size_t)l);
    t[2] = 0x03;
    der_case("BIT STRING for INTEGER", t, l, 1);
    der_case("truncated", sig, l - 1, 1);
    der_case("empty", sig, 0, 1);
    der_case("an empty SEQUENCE", (const byte *)"\x30\x00", 2, 1);
    der_case("an empty INTEGER", t, der_pair(t, r, 0, s, 33), 0);
    // Well formed, outside 1 .. n-1
    der_case("r = 0", t, der_pair(t, zero, 1, s, 33), 0);
    der_case("s = 0", t, der_pair(t, r, 33, zero, 1), 0);
    der_case("r = n", t, der_pair(t, n, 33, s, 33), 0);
    der_case("s = n", t, der_pair(t, r, 33, n, 33), 0);
    // r + n and s + n: 33 significant bytes
    for (int which = 0; which < 2; which++) {
        byte sum[33];
        const byte *v = which ? s : r;
        unsigned carry = 0;
        for (int i = 32; i >= 0; i--) {
            unsigned x = v[i] + n[i] + carry;
            sum[i] = (byte)x;
            carry = x >> 8;
        }
        der_case(which ? "s + n" : "r + n", t,
                 which ? der_pair(t, r, 33, sum, 33) : der_pair(t, sum, 33, s, 33), 0);
    }
    wc_ecc_free(&strict_key);
}

// A second entropy source that counts what it is asked for
static int source_calls, source_longest;
static int source_yes(void)
{
    return 1;
}
static int source_fetch(uint8_t *buf, size_t len)
{
    source_calls++;
    if ((int)len > source_longest) {
        source_longest = (int)len;
    }
    memset(buf, 0x5A, len);
    return (int)len;
}

static void seed_edges(void)
{
    static const trng_second_source_t source = { source_yes, source_yes, source_fetch };
    byte seed[300];
    int any = 0;

    CHECK(trng_mbedtls_set_second_source(&source) == 0, "second source");
    // The generator the seeds come from (wolf_seed.c) takes two batches when it starts and one for each request
    wolf_seed_stop();
    memset(seed, 0, sizeof(seed));
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == 0, "seed");
    CHECK(source_calls == 3 && source_longest == 128, "%d fetches of up to %d", source_calls, source_longest);
    for (int i = 260; i < 300; i++) {
        any |= seed[i];
    }
    CHECK(any, "the end of the seed was not written");
    source_calls = 0;
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == 0, "second seed");
    CHECK(source_calls == 1, "%d fetches once it is up", source_calls);
    trng_mbedtls_set_second_source(NULL);

    // The TRNG dies in the request's batch of 256 words: nothing of the seed remains
    memset(seed, 0xAA, sizeof(seed));
    trng_dies_at = trng_reads + 128;
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == WC_HW_E, "seed with a TRNG that died");
    any = 0;
    for (unsigned i = 0; i < sizeof(seed); i++) {
        any |= seed[i];
    }
    CHECK(!any, "bytes of a failed seed are left");
    trng_dies_at = 0;
    // ... and the next request starts it again, with the large batches
    CHECK(trng_mbedtls_set_second_source(&source) == 0, "second source");
    source_calls = 0;
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == 0, "seed after the source is back");
    CHECK(source_calls == 3, "%d fetches after a failure", source_calls);
    trng_mbedtls_set_second_source(NULL);
}

// No memory for the working context: MEMORY_E, and nothing is done
// and every working context that was taken has to be given back
static int no_context;
static void *contexts[4];
static int contexts_live;
static void *test_malloc(size_t n)
{
    if (n != sizeof(ecc_fe_t)) {
        return malloc(n);
    }
    void *p = no_context ? NULL : malloc(n);
    for (int i = 0; p && i < 4; i++) {
        if (!contexts[i]) {
            contexts[i] = p;
            contexts_live++;
            break;
        }
    }
    return p;
}
static void test_free(void *p)
{
    for (int i = 0; p && i < 4; i++) {
        if (contexts[i] == p) {
            contexts[i] = NULL;
            contexts_live--;
        }
    }
    free(p);
}

static void memory_edges(void)
{
    ecc_key a, b;
    byte out[32], hash[32] = { 1 }, sig[72];
    word32 length = sizeof(out), siglen = sizeof(sig);
    byte one[32];
    int res = 1;

    memset(next_random, 7, sizeof(next_random));
    wc_ecc_init_ex(&a, NULL, WOLF_ECC_DEVID);
    wc_ecc_init_ex(&b, NULL, WOLF_ECC_DEVID);
    CHECK(wc_ecc_make_key_ex(&vector_rng, 32, &a, ECC_SECP256R1) == 0, "keygen");
    memset(one, 0x11, sizeof(one));
    CHECK(wc_ecc_rs_raw_to_sig(one, 32, one, 32, sig, &siglen) == 0, "sig");
    wolf_ecc_stats_clear();
    no_context = 1;
    CHECK(wc_ecc_make_key_ex(&vector_rng, 32, &b, ECC_SECP256R1) == MEMORY_E, "keygen without memory");
    CHECK(wc_ecc_shared_secret(&a, &a, out, &length) == MEMORY_E, "ECDH without memory");
    CHECK(wc_ecc_verify_hash(sig, siglen, hash, sizeof(hash), &res, &a) == MEMORY_E && res == 0,
          "verify without memory");
    const wolf_ecc_stats_t *s = wolf_ecc_stats();
    CHECK(s->failed == 3 && !s->ec_keygen[0] && !s->ecdh[0] && !s->verify[0], "%u failed", s->failed);
    CHECK(s->error == MEMORY_E, "error %d", s->error);
    // The first error stays: a signature that is not DER, then no memory
    wolf_ecc_stats_clear();
    CHECK(s->error == 0, "error %d after a clear", s->error);
    no_context = 0;
    CHECK(wc_ecc_verify_hash(sig, siglen - 1, hash, sizeof(hash), &res, &a) != 0, "a signature cut short");
    int first = s->error;
    no_context = 1;
    CHECK(first != 0 && first != MEMORY_E, "error %d for a signature cut short", first);
    CHECK(wc_ecc_verify_hash(sig, siglen, hash, sizeof(hash), &res, &a) == MEMORY_E && s->error == first,
          "error %d, was %d", s->error, first);
    // Each operation on its own says what stopped it
    wolf_ecc_stats_clear();
    CHECK(wc_ecc_shared_secret(&a, &a, out, &length) == MEMORY_E && s->error == MEMORY_E, "ECDH: %d", s->error);
    wolf_ecc_stats_clear();
    CHECK(wc_ecc_verify_hash(sig, siglen, hash, sizeof(hash), &res, &a) == MEMORY_E && s->error == MEMORY_E,
          "verify: %d", s->error);
    CHECK(wolf_ecc_register(1) == MEMORY_E, "register without memory");
    CHECK(wc_ecc_verify_hash(sig, siglen, hash, sizeof(hash), &res, &a) == NO_VALID_DEVID, "still registered");
    no_context = 0;
    CHECK(wolf_ecc_recover() == 0, "recover");
    wc_ecc_free(&a);
    wc_ecc_free(&b);
}

// Which RSA keys the device lets the library use. It does no RSA itself, so an
// allowed key is "unavailable"
static void rsa_rule(void)
{
#ifndef WOLF_GLUE_NO_RSA
    static const struct { int bits; uint64_t e; int allowed; } c[] = {
        { 2048, 65537, 1 },       { 2048, 3, 1 },           { 2048, 43147, 1 },
        { 2048, 65539, 0 },       { 2048, 0xFFFFFFFFu, 0 }, { 4096, 65537, 1 },
        { 4096, 3, 1 },           { 4097, 65537, 0 },       { 2047, 65537, 0 },
        { 2040, 65537, 0 },       { 1024, 65537, 0 },       { 2048, 1, 0 },
        { 2048, 2, 0 },           { 2048, 65536, 0 },       { 2048, 0x100000001ull, 0 },
    };

    for (unsigned i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        byte n[520], e[8];
        word32 length = (word32)(c[i].bits + 7) / 8;
        // Only the sizes count: an odd number with exactly that many bits
        memset(n, 0x5A, sizeof(n));
        n[0] = (byte)(1u << ((c[i].bits - 1) % 8));
        n[length - 1] |= 1;
        for (int j = 0; j < 8; j++) {
            e[j] = (byte)(c[i].e >> (8 * (7 - j)));
        }
        int skip = 0;
        while (e[skip] == 0) {
            skip++;
        }
        RsaKey key;
        wc_CryptoInfo info;
        CHECK(wc_InitRsaKey_ex(&key, NULL, WOLF_ECC_DEVID) == 0, "rsa key");
        CHECK(wc_RsaPublicKeyDecodeRaw(n, length, e + skip, (word32)(8 - skip), &key) == 0, "rsa import");
        memset(&info, 0, sizeof(info));
        info.algo_type = WC_ALGO_TYPE_PK;
        info.pk.type = WC_PK_TYPE_RSA;
        info.pk.rsa.key = &key;
        int ret = wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL);
        CHECK(ret == (c[i].allowed ? CRYPTOCB_UNAVAILABLE : RSA_KEY_SIZE_E),
              "RSA %d bits, e %llu: %d", c[i].bits, (unsigned long long)c[i].e, ret);
        wc_FreeRsaKey(&key);
    }
#endif
}

// AES-GCM: known answers, every length, long records, tags and overlapping
// buffers. handshake_test counts the batches and sends one full record each way.
#define GCM_MAX 16385
static byte gcm_plain[GCM_MAX], gcm_sealed[GCM_MAX], gcm_work[GCM_MAX];

// Encrypt and decrypt, each to another buffer and in place, and what has to be
// refused: a changed tag, ciphertext or additional data
static void gcm_case(Aes *aes, const char *name, const byte *iv, const byte *plain, int length, const byte *aad,
                     int aad_length, const byte *sealed, const byte *tag)
{
    byte got_tag[16];

    CHECK(wc_AesGcmEncrypt(aes, gcm_work, plain, length, iv, 12, got_tag, 16, aad, aad_length) == 0, "%s", name);
    CHECK(!memcmp(gcm_work, sealed, length) && !memcmp(got_tag, tag, 16), "%s: encrypt", name);
    memcpy(gcm_work, plain, length);
    CHECK(wc_AesGcmEncrypt(aes, gcm_work, gcm_work, length, iv, 12, got_tag, 16, aad, aad_length) == 0, "%s", name);
    CHECK(!memcmp(gcm_work, sealed, length) && !memcmp(got_tag, tag, 16), "%s: encrypt in place", name);
    CHECK(wc_AesGcmDecrypt(aes, gcm_work, sealed, length, iv, 12, tag, 16, aad, aad_length) == 0 &&
              !memcmp(gcm_work, plain, length), "%s: decrypt", name);
    memcpy(gcm_work, sealed, length);
    CHECK(wc_AesGcmDecrypt(aes, gcm_work, gcm_work, length, iv, 12, tag, 16, aad, aad_length) == 0 &&
              !memcmp(gcm_work, plain, length), "%s: decrypt in place", name);

    memcpy(got_tag, tag, 16);
    got_tag[15] ^= 1;
    CHECK(wc_AesGcmDecrypt(aes, gcm_work, sealed, length, iv, 12, got_tag, 16, aad, aad_length) == AES_GCM_AUTH_E,
          "%s: a changed tag", name);
    if (length) {
        byte *changed = malloc(length);
        memcpy(changed, sealed, length);
        changed[length - 1] ^= 0x80;
        CHECK(wc_AesGcmDecrypt(aes, gcm_work, changed, length, iv, 12, tag, 16, aad, aad_length) == AES_GCM_AUTH_E,
              "%s: a changed ciphertext", name);
        free(changed);
    }
    if (aad_length) {
        byte changed[32];
        memcpy(changed, aad, aad_length);
        changed[0] ^= 1;
        CHECK(wc_AesGcmDecrypt(aes, gcm_work, sealed, length, iv, 12, tag, 16, changed, aad_length) == AES_GCM_AUTH_E,
              "%s: changed additional data", name);
    }
}

// Test cases 1-4 (AES-128) and 13-16 (AES-256) of McGrew and Viega, "The
// Galois/Counter Mode of Operation", those with a 96 bit IV as TLS uses
static void gcm_published(int device)
{
#define K "feffe9928665731c6d6a8f9467308308"
#define IV "cafebabefacedbaddecaf888"
#define P60                                                                  \
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c9" \
    "5956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
#define C128                                                                 \
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b" \
    "25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
#define C256                                                                 \
    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e4" \
    "8590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
#define Z16 "00000000000000000000000000000000"
#define Z12 "000000000000000000000000"
#define AAD "feedfacedeadbeeffeedfacedeadbeefabaddad2"
    static const struct { const char *name, *key, *iv, *plain, *aad, *sealed, *tag; } c[] = {
        { "GCM case 1", Z16, Z12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a" },
        { "GCM case 2", Z16, Z12, Z16, "", "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf" },
        { "GCM case 3", K, IV, P60 "1aafd255", "", C128 "473f5985", "4d5c2af327cd64a62cf35abd2ba6fab4" },
        { "GCM case 4", K, IV, P60, AAD, C128, "5bc94fbc3221a5db94fae95ae7121a47" },
        { "GCM case 13", Z16 Z16, Z12, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b" },
        { "GCM case 14", Z16 Z16, Z12, Z16, "", "cea7403d4d606b6e074ec5d3baf39d18",
          "d0d1c8a799996bf0265b98b5d48ab919" },
        { "GCM case 15", K K, IV, P60 "1aafd255", "", C256 "898015ad", "b094dac5d93471bdec1a502270e3cc6c" },
        { "GCM case 16", K K, IV, P60, AAD, C256, "76fc6ece0f4e1768cddf8853bb2d551b" },
    };

    for (unsigned i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        byte key[32], iv[12], plain[64], aad[20], sealed[64], tag[16];
        int key_length = unhex(key, c[i].key), length = unhex(plain, c[i].plain);
        int aad_length = unhex(aad, c[i].aad);
        Aes aes;

        unhex(iv, c[i].iv);
        unhex(sealed, c[i].sealed);
        unhex(tag, c[i].tag);
        CHECK(wc_AesInit(&aes, NULL, device) == 0 && wc_AesGcmSetKey(&aes, key, key_length) == 0, "%s: key",
              c[i].name);
        gcm_case(&aes, c[i].name, iv, plain, length, aad, aad_length, sealed, tag);
        wc_AesFree(&aes);
    }
}

// Lengths around 16 and 32 blocks and a full TLS record. The digest is over
// every ciphertext and tag in order, computed with another implementation
// (Python cryptography 50.0.2, on OpenSSL).
static void gcm_lengths(int device)
{
    static const int lengths[] = { 0,   1,   15,  16,  17,  31,  32,   33,   255,   256,
                                   257, 271, 272, 511, 512, 513, 1024, 4095, 16384, 16385 };
    static const byte want[2][32] = {
        { 0xba, 0x5d, 0xec, 0x33, 0x72, 0xd7, 0x3a, 0xeb, 0xe9, 0xd4, 0x6e, 0xc4, 0xf0, 0x16, 0x06, 0xdf,
          0x7b, 0x80, 0x24, 0xa4, 0xf9, 0x45, 0xd0, 0x64, 0x5d, 0xd4, 0x2a, 0xb2, 0x67, 0x6e, 0x3b, 0xcc },
        { 0xbf, 0xaf, 0x16, 0x49, 0xef, 0x1b, 0xd7, 0xcb, 0xd5, 0xef, 0xb6, 0xed, 0x06, 0x5a, 0xba, 0xa7,
          0x3c, 0xf1, 0x4f, 0xfd, 0x44, 0x85, 0x02, 0xa3, 0x25, 0xa0, 0xc9, 0xb4, 0xf2, 0x3f, 0xfd, 0x66 },
    };
    static const byte aad[5] = { 23, 3, 3, 0x40, 0x11 };
    byte key[32], iv[12], tag[16], digest[32];

    for (int i = 0; i < 32; i++) {
        key[i] = (byte)(i * 7 + 1);
    }
    for (int i = 0; i < 12; i++) {
        iv[i] = (byte)(0x30 + i);
    }
    for (int i = 0; i < GCM_MAX; i++) {
        gcm_plain[i] = (byte)(i * 31 + (i >> 8));
    }
    for (int k = 0; k < 2; k++) {
        Aes aes;
        wc_Sha256 sha;
        CHECK(wc_AesInit(&aes, NULL, device) == 0 && wc_AesGcmSetKey(&aes, key, 16 + 16 * k) == 0, "key");
        CHECK(wc_InitSha256(&sha) == 0, "sha");
        for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            char name[40];
            snprintf(name, sizeof(name), "AES-%d-GCM, %d bytes", 128 + 128 * k, lengths[i]);
            CHECK(wc_AesGcmEncrypt(&aes, gcm_sealed, gcm_plain, lengths[i], iv, 12, tag, 16, aad, 5) == 0, "%s", name);
            wc_Sha256Update(&sha, gcm_sealed, lengths[i]);
            wc_Sha256Update(&sha, tag, 16);
            gcm_case(&aes, name, iv, gcm_plain, lengths[i], aad, 5, gcm_sealed, tag);
        }
        CHECK(wc_Sha256Final(&sha, digest) == 0 && !memcmp(digest, want[k], 32),
              "AES-%d-GCM does not agree with the other implementation", 128 + 128 * k);
        wc_Sha256Free(&sha);
        wc_AesFree(&aes);
    }
}

// The device against the library with buffers apart, which is its batched path
static void gcm_every_length(void)
{
    enum { MOST = 600 };
    static byte plain[MOST], library[MOST], space[MOST + 8];
    static const byte key[32] = { 8 }, aad[32] = { 9 };
    byte iv[12] = { 10 }, tag[16], got_tag[16];
    Aes ours, theirs;

    for (int bits = 128; bits <= 256; bits += 128) {
        CHECK(wc_AesInit(&ours, NULL, WOLF_ECC_DEVID) == 0 && wc_AesGcmSetKey(&ours, key, bits / 8) == 0, "key");
        CHECK(wc_AesInit(&theirs, NULL, INVALID_DEVID) == 0 && wc_AesGcmSetKey(&theirs, key, bits / 8) == 0, "key");
        for (int n = 0; n <= MOST; n++) {
            byte *data = space + n % 4;
            int aad_length = (n * 7) % 33;
            iv[11] = (byte)n;
            iv[10] = (byte)(n >> 8);
            for (int i = 0; i < n; i++) {
                plain[i] = (byte)(i * 29 + n);
            }
            memcpy(data, plain, n);
            int ret = wc_AesGcmEncrypt(&theirs, library, plain, n, iv, 12, tag, 16, aad, aad_length);
            ret |= wc_AesGcmEncrypt(&ours, data, data, n, iv, 12, got_tag, 16, aad, aad_length);
            CHECK(ret == 0 && !memcmp(data, library, n) && !memcmp(got_tag, tag, 16), "AES-%d: %d bytes", bits, n);
            ret = wc_AesGcmDecrypt(&ours, data, data, n, iv, 12, tag, 16, aad, aad_length);
            CHECK(ret == 0 && !memcmp(data, plain, n), "AES-%d: decrypt %d bytes", bits, n);
            // A refused record is not decrypted. wolf_gcm.c also leaves it as it
            // was; the library's table AES (WOLF_GLUE_AES_FAST) writes first
            memcpy(data, library, n);
            tag[n % 16] ^= 1;
            ret = wc_AesGcmDecrypt(&ours, data, data, n, iv, 12, tag, 16, aad, aad_length);
            CHECK(ret == AES_GCM_AUTH_E, "AES-%d: wrong tag, %d bytes", bits, n);
#ifdef WC_AES_BITSLICED
            CHECK(!memcmp(data, library, n), "AES-%d: written after a wrong tag, %d bytes", bits, n);
#endif
        }
        wc_AesFree(&ours);
        wc_AesFree(&theirs);
    }
}

// An output that starts before the input and overlaps it, through the device as
// the connections use it: the right result, as with the table AES. One that
// starts inside the input is refused
static void gcm_overlap(void)
{
    enum { LENGTH = 802, ROOM = 32 };
    static byte plain[LENGTH], sealed[LENGTH], space[ROOM + LENGTH + ROOM];
    static const byte key[32] = { 5 }, iv[12] = { 6 }, aad[5] = { 7 };
    byte tag[16], got_tag[16];
    Aes aes;

    for (int i = 0; i < LENGTH; i++) {
        plain[i] = (byte)(i * 11 + 3);
    }
    for (int bits = 128; bits <= 256; bits += 128) {
        CHECK(wc_AesInit(&aes, NULL, WOLF_ECC_DEVID) == 0 && wc_AesGcmSetKey(&aes, key, bits / 8) == 0, "key");
        CHECK(wc_AesGcmEncrypt(&aes, sealed, plain, LENGTH, iv, 12, tag, 16, aad, 5) == 0, "seal");
        for (int back = 1; back <= 17; back += (back < 4) ? 1 : 4) {
            byte *in = space + ROOM, *out = in - back;
            memcpy(in, plain, LENGTH);
            CHECK(wc_AesGcmEncrypt(&aes, out, in, LENGTH, iv, 12, got_tag, 16, aad, 5) == 0 &&
                      !memcmp(out, sealed, LENGTH) && !memcmp(got_tag, tag, 16),
                  "AES-%d encrypt, out %d before in", bits, back);
            memcpy(in, sealed, LENGTH);
            CHECK(wc_AesGcmDecrypt(&aes, out, in, LENGTH, iv, 12, tag, 16, aad, 5) == 0 &&
                      !memcmp(out, plain, LENGTH), "AES-%d decrypt, out %d before in", bits, back);
        }
#ifdef WC_AES_BITSLICED
        for (int ahead = 1; ahead <= 16; ahead += 5) {
            byte *in = space + ROOM, *out = in + ahead;
            memcpy(in, sealed, LENGTH);
            CHECK(wc_AesGcmDecrypt(&aes, out, in, LENGTH, iv, 12, tag, 16, aad, 5) == BAD_FUNC_ARG &&
                      !memcmp(in, sealed, LENGTH), "AES-%d decrypt, out %d after in", bits, ahead);
            CHECK(wc_AesGcmEncrypt(&aes, out, in, LENGTH, iv, 12, got_tag, 16, aad, 5) == BAD_FUNC_ARG &&
                      !memcmp(in, sealed, LENGTH), "AES-%d encrypt, out %d after in", bits, ahead);
        }
#endif
        wc_AesFree(&aes);
    }
}

// Other buffers of a call inside the output. The library reads the nonce before
// it writes anything, and so does a caller who opens a packet onto its own start.
// Lengths around the batches: 240 bytes go with the block of the tag, then 256
static void gcm_packets(void)
{
    static const int lengths[] = { 1, 16, 100, 239, 240, 241, 255, 256, 257, 495, 496, 497, 752, 753, 802, 1100 };
    enum { MOST = 1100 };
    static byte plain[MOST + 16], sealed[MOST], space[MOST + 64];
    static const byte key[32] = { 9 };
    byte iv[12], aad[5] = { 23, 3, 3, 1, 2 }, tag[16], got[16];
    Aes aes;

    for (int i = 0; i < MOST + 16; i++) {
        plain[i] = (byte)(i * 7 + 1);
    }
    memset(iv, 0x5C, sizeof(iv)); // not what any plaintext here starts with
    for (int bits = 128; bits <= 256; bits += 128) {
        CHECK(wc_AesInit(&aes, NULL, WOLF_ECC_DEVID) == 0 && wc_AesGcmSetKey(&aes, key, bits / 8) == 0, "key");
        for (unsigned l = 0; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
            int n = lengths[l], ret;
            CHECK(wc_AesGcmEncrypt(&aes, sealed, plain, n, iv, 12, tag, 16, aad, 5) == 0, "seal %d", n);

            // nonce || ciphertext || tag, opened onto its own start
            memcpy(space, iv, 12);
            memcpy(space + 12, sealed, n);
            memcpy(space + 12 + n, tag, 16);
            ret = wc_AesGcmDecrypt(&aes, space, space + 12, n, space, 12, space + 12 + n, 16, aad, 5);
            CHECK(ret == 0 && !memcmp(space, plain, n), "AES-%d: nonce inside out, decrypt %d: %d", bits, n, ret);

            // nonce || plaintext, sealed onto its own start
            memcpy(space, iv, 12);
            memcpy(space + 12, plain, n);
            ret = wc_AesGcmEncrypt(&aes, space, space + 12, n, space, 12, got, 16, aad, 5);
            CHECK(ret == 0 && !memcmp(space, sealed, n) && !memcmp(got, tag, 16),
                  "AES-%d: nonce inside out, encrypt %d: %d", bits, n, ret);

            // in place, the plaintext starting with its nonce
            static byte own[MOST + 16], own_sealed[MOST];
            byte own_tag[16];
            memcpy(own, plain, n + 12);
            memcpy(own, iv, 12);
            CHECK(wc_AesGcmEncrypt(&aes, own_sealed, own, n, iv, 12, own_tag, 16, aad, 5) == 0, "seal %d", n);
            memcpy(space, own, n + 12);
            ret = wc_AesGcmEncrypt(&aes, space, space, n, space, 12, got, 16, aad, 5);
            CHECK(ret == 0 && !memcmp(space, own_sealed, n) && !memcmp(got, own_tag, 16),
                  "AES-%d: nonce inside out, in place %d: %d", bits, n, ret);

            // tag || ciphertext. The library's own path compares the tag after
            // it has written
#ifdef WC_AES_BITSLICED
            memcpy(space, tag, 16);
            memcpy(space + 16, sealed, n);
            ret = wc_AesGcmDecrypt(&aes, space, space + 16, n, iv, 12, space, 16, aad, 5);
            CHECK(ret == 0 && !memcmp(space, plain, n), "AES-%d: tag inside out, decrypt %d: %d", bits, n, ret);
#endif

            // additional data || ciphertext
            memcpy(space, aad, 5);
            memcpy(space + 5, sealed, n);
            ret = wc_AesGcmDecrypt(&aes, space, space + 5, n, iv, 12, tag, 16, space, 5);
            CHECK(ret == 0 && !memcmp(space, plain, n), "AES-%d: aad inside out, decrypt %d: %d", bits, n, ret);

            // additional data next to the output, before it and after it
            memcpy(space, aad, 5);
            memcpy(space + 5, plain, n);
            ret = wc_AesGcmEncrypt(&aes, space + 5, space + 5, n, iv, 12, got, 16, space, 5);
            CHECK(ret == 0 && !memcmp(space + 5, sealed, n) && !memcmp(got, tag, 16),
                  "AES-%d: aad before out, encrypt %d: %d", bits, n, ret);
            memcpy(space, plain, n);
            memcpy(space + n, aad, 5);
            ret = wc_AesGcmEncrypt(&aes, space, space, n, iv, 12, got, 16, space + n, 5);
            CHECK(ret == 0 && !memcmp(space, sealed, n) && !memcmp(got, tag, 16),
                  "AES-%d: aad after out, encrypt %d: %d", bits, n, ret);

#ifdef WC_AES_BITSLICED
            // Additional data that an encryption would overwrite before it has
            // read it: refused. The first and the last byte of the output
            byte *out = space + 16;
            for (int at = -4; at < n; at += n + 3) {
                memcpy(out, plain, n);
                ret = wc_AesGcmEncrypt(&aes, out, out, n, iv, 12, got, 16, out + at, 5);
                CHECK(ret == BAD_FUNC_ARG && !memcmp(out, plain, n), "AES-%d: aad at %d of out, encrypt %d: %d",
                      bits, at, n, ret);
            }

            // an output that starts where the input ends
            memcpy(space, sealed, n);
            ret = wc_AesGcmDecrypt(&aes, space + n / 2, space, n / 2, iv, 12, tag, 16, aad, 5);
            CHECK(ret == AES_GCM_AUTH_E, "AES-%d: out touching in, a short %d: %d", bits, n, ret);
            static byte twice[2 * MOST];
            memcpy(twice, sealed, n);
            ret = wc_AesGcmDecrypt(&aes, twice + n, twice, n, iv, 12, tag, 16, aad, 5);
            CHECK(ret == 0 && !memcmp(twice + n, plain, n), "AES-%d: out touching in, decrypt %d: %d", bits, n,
                  ret);
#endif
        }
        wc_AesFree(&aes);
    }
}

// wolf_gcm_cipher() is in a header: a caller who is not the library gets no
// decryption against a tag too short to mean anything, or too long
static void gcm_tag_sizes(void)
{
#ifdef WC_AES_BITSLICED
    static const byte key[16] = { 4 }, iv[12] = { 5 }, sealed[32] = { 6 };
    static const int sizes[] = { 0, 1, WOLFSSL_MIN_AUTH_TAG_SZ - 1, 17 };
    byte out[32], tag[32] = { 0 };
    static wc_CryptoInfo info;
    Aes aes;

    CHECK(wc_AesInit(&aes, NULL, WOLF_ECC_DEVID) == 0 && wc_AesGcmSetKey(&aes, key, 16) == 0, "key");
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        memset(&info, 0, sizeof(info));
        info.algo_type = WC_ALGO_TYPE_CIPHER;
        info.cipher.type = WC_CIPHER_AES_GCM;
        info.cipher.aesgcm_dec.aes = &aes;
        info.cipher.aesgcm_dec.out = out;
        info.cipher.aesgcm_dec.in = sealed;
        info.cipher.aesgcm_dec.sz = sizeof(out);
        info.cipher.aesgcm_dec.iv = iv;
        info.cipher.aesgcm_dec.ivSz = sizeof(iv);
        info.cipher.aesgcm_dec.authTag = tag;
        info.cipher.aesgcm_dec.authTagSz = (word32)sizes[i];
        memset(out, 0xEE, sizeof(out));
        int ret = wolf_gcm_cipher(&info);
        CHECK(ret == CRYPTOCB_UNAVAILABLE && out[0] == 0xEE && out[31] == 0xEE, "a tag of %d bytes: %d", sizes[i],
              ret);
    }
    wc_AesFree(&aes);
#endif
}

// What the device does with a call that it does not complete or does not take,
// and what it counts
static void gcm_refusals(void)
{
    static const int nonces[] = { 1, 8, 11, 13, 16, 32 };
    static byte plain[300], ours[300], theirs[300], nonce[32];
    static const byte key[16] = { 8 }, aad[5] = { 2 };
    byte tag[16], their_tag[16];
    const wolf_ecc_stats_t *s = wolf_ecc_stats();
    Aes aes, library;

    memset(nonce, 0x3A, sizeof(nonce));
    CHECK(wc_AesInit(&aes, NULL, WOLF_ECC_DEVID) == 0 && wc_AesInit(&library, NULL, INVALID_DEVID) == 0, "init");
#ifdef WC_AES_BITSLICED
    CHECK(wc_AesGcmEncrypt(&aes, ours, plain, sizeof(plain), nonce, 12, tag, 16, aad, 5) == MISSING_KEY, "no key");
    wolf_ecc_stats_clear();
#endif
    CHECK(wc_AesGcmSetKey(&aes, key, 16) == 0 && wc_AesGcmSetKey(&library, key, 16) == 0, "key");

    // A nonce of another length is the library's: the same as without a device
    for (unsigned i = 0; i < sizeof(nonces) / sizeof(nonces[0]); i++) {
        wolf_ecc_stats_clear();
        int a = wc_AesGcmEncrypt(&aes, ours, plain, sizeof(plain), nonce, nonces[i], tag, 16, aad, 5);
        int b = wc_AesGcmEncrypt(&library, theirs, plain, sizeof(plain), nonce, nonces[i], their_tag, 16, aad, 5);
        CHECK(a == 0 && b == 0 && !memcmp(ours, theirs, sizeof(ours)) && !memcmp(tag, their_tag, 16) &&
                  s->aes_gcm == 0, "a nonce of %d bytes: %d %d", nonces[i], a, b);
    }

#ifdef WC_AES_BITSLICED
    // A tag that does not match is an operation completed, a refusal is one failed
    wolf_ecc_stats_clear();
    CHECK(wc_AesGcmEncrypt(&aes, ours, plain, sizeof(plain), nonce, 12, tag, 16, aad, 5) == 0, "seal");
    tag[0] ^= 1;
    CHECK(wc_AesGcmDecrypt(&aes, theirs, ours, sizeof(ours), nonce, 12, tag, 16, aad, 5) == AES_GCM_AUTH_E, "tag");
    CHECK(s->aes_gcm == 2 && s->failed == 0 && s->error == 0, "counted %u, failed %u, error %d",
          (unsigned)s->aes_gcm, (unsigned)s->failed, s->error);
    CHECK(wc_AesGcmEncrypt(&aes, ours + 1, ours, 100, nonce, 12, tag, 16, aad, 5) == BAD_FUNC_ARG, "overlap");
    CHECK(s->aes_gcm == 2 && s->failed == 1 && s->error == BAD_FUNC_ARG, "counted %u, failed %u, error %d",
          (unsigned)s->aes_gcm, (unsigned)s->failed, s->error);
#endif
    wc_AesFree(&aes);
    wc_AesFree(&library);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: kat_test p256 p384 x25519\n");
        return 2;
    }
    fem_init(32, 4);
    CHECK(wolfSSL_SetAllocators(test_malloc, test_free, realloc) == 0, "allocators");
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

    device_edges(argv[1]);
    der_strictness(argv[1]);
    memory_edges();
    CHECK(contexts_live == 0, "%d working contexts were not freed", contexts_live);
    seed_edges();
    rsa_rule();
    // In the library, and through the device as the connections do it
    gcm_published(INVALID_DEVID);
    gcm_lengths(INVALID_DEVID);
    uint32_t gcm_before = wolf_ecc_stats()->aes_gcm;
    gcm_published(WOLF_ECC_DEVID);
    gcm_lengths(WOLF_ECC_DEVID);
    gcm_every_length();
    gcm_overlap();
    gcm_packets();
    gcm_tag_sizes();
#ifdef WC_AES_BITSLICED
    CHECK(wolf_ecc_stats()->aes_gcm > gcm_before + 1000, "AES-GCM did not go through the device");
#else
    CHECK(wolf_ecc_stats()->aes_gcm == gcm_before, "the device took AES-GCM");
#endif

    gcm_refusals(); // last: it clears the counters

    wc_FreeRng(&vector_rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("kat_test");
}
