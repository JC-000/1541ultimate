/*
 * Known answers for every operation the device takes, asked for through the
 * wolfCrypt API, with the vector files of the engine code. A refusal has to come
 * back as an error (or, for a signature, as "not verified").
 *
 *   kat_test <p256 vectors> <p384 vectors> <x25519 vectors>
 */
#include "glue_test.h"
#include "trng_mbedtls.h"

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
    info.algo_type = WC_ALGO_TYPE_HASH;
    CHECK(wolf_ecc_cb(WOLF_ECC_DEVID, &info, NULL) == CRYPTOCB_UNAVAILABLE, "hash");

    wc_ecc_free(&key);
    wc_ecc_free(&p256);
    wc_ecc_free(&p384);
    wc_ecc_free(&by_size);
    wc_curve25519_free(&x1);
    wc_curve25519_free(&x2);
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
    memset(seed, 0, sizeof(seed));
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == 0, "seed");
    // Every part of a long seed gets bytes of both sources
    CHECK(source_calls == 3 && source_longest == 128, "%d fetches of up to %d", source_calls, source_longest);
    for (int i = 260; i < 300; i++) {
        any |= seed[i];
    }
    CHECK(any, "the end of the seed was not written");
    trng_mbedtls_set_second_source(NULL);

    // The TRNG dies after the first 128 bytes: nothing of the seed remains
    memset(seed, 0xAA, sizeof(seed));
    trng_dies_at = trng_reads + 300;
    CHECK(wolf_glue_seed(seed, sizeof(seed)) == WC_HW_E, "seed with a TRNG that died");
    any = 0;
    for (unsigned i = 0; i < sizeof(seed); i++) {
        any |= seed[i];
    }
    CHECK(!any, "bytes of a failed seed are left");
    trng_dies_at = 0;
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

    device_edges(argv[1]);
    seed_edges();

    wc_FreeRng(&vector_rng);
    wolf_ecc_unregister();
    wolfCrypt_Cleanup();
    return report("kat_test");
}
