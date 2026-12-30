/*
 * ecc_psa_driver_test.c
 *
 * Tests of software/system/ecc_psa_driver.c on the model of the field engine,
 * with key attributes built by hand. Only the headers of TF-PSA-Crypto are
 * needed, not the library (psa/run.sh tests the driver inside it). The arguments
 * are the vector files of P-256, P-384 and X25519, run through the PSA key and
 * signature formats.
 *
 * The model's two access functions are renamed by the build, so that every access
 * can be checked to happen under the driver's lock.
 */
#include "psa/crypto.h"
#include "ecc_psa_driver.h"
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "test_util.h"

uint32_t model_io_read(uint32_t offset);
void model_io_write(uint32_t offset, uint32_t value);

static field_engine_t fe;
static ecc_fe_t enable_work;
static int in_driver;
static int lock_depth;
static unsigned long locks;

void ecc_psa_driver_lock(void)
{
    CHECK(lock_depth == 0, "driver lock taken twice");
    lock_depth++;
    locks++;
}

void ecc_psa_driver_unlock(void)
{
    CHECK(lock_depth == 1, "driver unlock without lock");
    lock_depth--;
}

uint32_t field_engine_io_read(uint32_t offset)
{
    if (in_driver && lock_depth != 1) {
        CHECK(0, "engine read without the driver lock");
    }
    return model_io_read(offset);
}

void field_engine_io_write(uint32_t offset, uint32_t value)
{
    if (in_driver && lock_depth != 1) {
        CHECK(0, "engine write without the driver lock");
    }
    model_io_write(offset, value);
}

// The generator of the library: a stub that can be told what to give
static uint8_t drawn[4][48];
static int draws_scripted, draws;
static psa_status_t draw_status;

psa_status_t psa_generate_random(uint8_t *output, size_t size)
{
    static uint8_t next = 1;
    for (size_t i = 0; i < size; i++) {
        output[i] = draws < draws_scripted ? drawn[draws % 4][i] : (uint8_t)(next++ | 1);
    }
    draws++;
    return draw_status;
}

static void fresh_engine(int w)
{
    fem_init(w, w == 32 ? 4 : 5);
    CHECK(ecc_engine_enable(&fe, 1, &enable_work) == ECC_FE_OK, "engine enable");
    ecc_psa_driver_attach(&fe);
}

#define KEY_PAIR   PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)
#define PUBLIC_KEY PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)
#define ECDSA      PSA_ALG_ECDSA(PSA_ALG_SHA_256)

#define NOT_SUPPORTED PSA_ERROR_NOT_SUPPORTED
#define BAD_ARGUMENT  PSA_ERROR_INVALID_ARGUMENT
#define BAD_SIGNATURE PSA_ERROR_INVALID_SIGNATURE
#define TOO_SMALL     PSA_ERROR_BUFFER_TOO_SMALL
#define NOT_PERMITTED PSA_ERROR_NOT_PERMITTED
#define HARDWARE      PSA_ERROR_HARDWARE_FAILURE

typedef struct {
    psa_ecc_family_t family;
    size_t bits, bytes, public_bytes;
    const char *order;
} curve_t;

static const curve_t p256 = { PSA_ECC_FAMILY_SECP_R1, 256, 32, 65,
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551" };
static const curve_t p384 = { PSA_ECC_FAMILY_SECP_R1, 384, 48, 97,
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973" };
static const curve_t x25519 = { PSA_ECC_FAMILY_MONTGOMERY, 255, 32, 32, NULL };

#define UNTOUCHED 0xAA
#define NO_LENGTH 12345u

static psa_key_attributes_t attributes(psa_key_type_t type, size_t bits, psa_key_usage_t usage,
                                       psa_algorithm_t alg)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, type);
    psa_set_key_bits(&a, bits);
    psa_set_key_usage_flags(&a, usage);
    psa_set_key_algorithm(&a, alg);
    return a;
}

static int filled(const uint8_t *p, size_t n, uint8_t value)
{
    while (n--) {
        if (*p++ != value) {
            return 0;
        }
    }
    return 1;
}

#define CALL(expression) (in_driver = 1, status = (expression), in_driver = 0)

// One export_public_key call; the output must be as the status says
static psa_status_t export_key(const psa_key_attributes_t *a, const uint8_t *key, size_t key_size,
                               uint8_t *out, size_t out_size, const char *what)
{
    size_t length = NO_LENGTH;
    size_t full = psa_get_key_bits(a) == 384 ? 97 : psa_get_key_bits(a) == 255 ? 32 : 65;
    psa_status_t status;
    memset(out, UNTOUCHED, 128);
    CALL(u1541_ecc_transparent_export_public_key(a, key, key_size, out, out_size, &length));
    if (status == PSA_SUCCESS) {
        CHECK(length == full && filled(out + full, 128 - full, UNTOUCHED), "%s: export output", what);
    } else {
        CHECK(length == (status == NOT_SUPPORTED ? NO_LENGTH : 0), "%s: export length", what);
        CHECK(filled(out, 128, UNTOUCHED), "%s: export output written", what);
    }
    CHECK(lock_depth == 0, "%s: lock held", what);
    return status;
}

static psa_status_t agree(const psa_key_attributes_t *a, const uint8_t *key, size_t key_size,
                          psa_algorithm_t alg, const uint8_t *peer, size_t peer_size,
                          uint8_t *out, size_t out_size, const char *what)
{
    size_t length = NO_LENGTH;
    size_t full = psa_get_key_bits(a) == 384 ? 48 : 32;
    psa_status_t status;
    memset(out, UNTOUCHED, 64);
    CALL(u1541_ecc_transparent_key_agreement(a, key, key_size, alg, peer, peer_size, out, out_size,
                                             &length));
    if (status == PSA_SUCCESS) {
        CHECK(length == full && filled(out + full, 64 - full, UNTOUCHED), "%s: agreement output", what);
    } else if (status == NOT_SUPPORTED) {
        CHECK(length == NO_LENGTH && filled(out, 64, UNTOUCHED), "%s: output touched", what);
    } else {
        CHECK(length == 0 && filled(out, out_size, 0) && filled(out + out_size, 64 - out_size, UNTOUCHED),
              "%s: output after an error", what);
    }
    CHECK(lock_depth == 0, "%s: lock held", what);
    return status;
}

static psa_status_t verify(const psa_key_attributes_t *a, const uint8_t *key, size_t key_size,
                           psa_algorithm_t alg, const uint8_t *hash, size_t hash_size,
                           const uint8_t *signature, size_t signature_size)
{
    psa_status_t status;
    CALL(u1541_ecc_transparent_verify_hash(a, key, key_size, alg, hash, hash_size, signature,
                                           signature_size));
    CHECK(lock_depth == 0, "verify: lock held");
    return status;
}

static psa_status_t import(const psa_key_attributes_t *a, const uint8_t *data, size_t data_size,
                           uint8_t *out, size_t out_size, size_t *bits, const char *what)
{
    size_t length = NO_LENGTH;
    psa_status_t status;
    memset(out, UNTOUCHED, 128);
    *bits = NO_LENGTH;
    CALL(u1541_ecc_transparent_import_key(a, data, data_size, out, out_size, &length, bits));
    if (status == PSA_SUCCESS) {
        CHECK(length == data_size && filled(out + length, 128 - length, UNTOUCHED), "%s: import output", what);
    } else {
        CHECK(length == (status == NOT_SUPPORTED ? NO_LENGTH : 0), "%s: import length", what);
        CHECK(filled(out, 128, UNTOUCHED) && *bits == NO_LENGTH, "%s: import output written", what);
    }
    CHECK(lock_depth == 0, "%s: lock held", what);
    return status;
}

static psa_status_t generate(const psa_key_attributes_t *a, uint8_t *out, size_t out_size,
                             const char *what)
{
    size_t length = NO_LENGTH;
    size_t full = psa_get_key_bits(a) == 384 ? 48 : 32;
    psa_status_t status;
    memset(out, UNTOUCHED, 64);
    CALL(u1541_ecc_transparent_generate_key(a, out, out_size, &length));
    if (status == PSA_SUCCESS) {
        CHECK(length == full && filled(out + full, 64 - full, UNTOUCHED), "%s: generated", what);
    } else if (status == NOT_SUPPORTED) {
        CHECK(length == NO_LENGTH && filled(out, 64, UNTOUCHED), "%s: output touched", what);
    } else {
        CHECK(length == 0, "%s: length after an error", what);
    }
    return status;
}

// Status the driver owes for a result code of the vector file (ecc_fe_result_t)
static psa_status_t expected_status(int result)
{
    switch (result) {
    case 0:
        return PSA_SUCCESS;
    case -2:
    case -3:
        return BAD_ARGUMENT;
    case -4:
        return BAD_SIGNATURE;
    default:
        return PSA_ERROR_GENERIC_ERROR;
    }
}

static unsigned long kinds[3][4];

static void run_vectors(const curve_t *c, unsigned long *kind_count, const char *name)
{
    FILE *f = open_vectors(name);
    static char text[2048];
    unsigned long line = 0;
    size_t n = c->bytes;
    int montgomery = c->family == PSA_ECC_FAMILY_MONTGOMERY;
    psa_key_attributes_t pair = attributes(PSA_KEY_TYPE_ECC_KEY_PAIR(c->family), c->bits,
                                           PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PSA_KEY_TYPE_ECC_PUBLIC_KEY(c->family), c->bits,
                                          PSA_KEY_USAGE_VERIFY_HASH, ECDSA);

    while (fgets(text, sizeof(text), f)) {
        char kind[8], a[5][200], what[32];
        int result;
        uint8_t d[48], point[97], z[48], out[128], hash[64], signature[96];
        size_t bits;

        line++;
        if (text[0] == '#' || !strncmp(text, "CURVE", 5) || !strncmp(text, "ITER", 4)) {
            continue;
        }
        int fields = sscanf(text, "%7s %d %199s %199s %199s %199s %199s", kind, &result,
                            a[0], a[1], a[2], a[3], a[4]);
        psa_status_t expected = expected_status(result), status;
        snprintf(what, sizeof(what), "P%u line %lu", (unsigned)c->bits, line);
        point[0] = 4;
        if (montgomery && !strcmp(kind, "DH") && fields == 5) {
            kind_count[2]++;
            hex_to_bytes(a[0], d, n);
            hex_to_bytes(a[1], point, n);
            hex_to_bytes(a[2], z, n);
            status = agree(&pair, d, n, PSA_ALG_ECDH, point, n, out, n, what);
            CHECK(status == expected, "%s: agreement status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, z, n), "%s: shared secret", what);
            }
        } else if (montgomery && !strcmp(kind, "PUB") && fields == 4) {
            kind_count[0]++;
            hex_to_bytes(a[0], d, n);
            hex_to_bytes(a[1], z, n);
            status = export_key(&pair, d, n, out, n, what);
            CHECK(status == expected, "%s: export status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, z, n), "%s: public key", what);
            }
        } else if (!strcmp(kind, "KEY") && fields == 5) {
            kind_count[0]++;
            hex_to_bytes(a[0], d, n);
            hex_to_bytes(a[1], point + 1, n);
            hex_to_bytes(a[2], point + 1 + n, n);
            status = export_key(&pair, d, n, out, c->public_bytes, what);
            CHECK(status == expected, "%s: export status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, point, c->public_bytes), "%s: public key", what);
            }
        } else if (!strcmp(kind, "PUB") && fields == 4) {
            // a public key on its own: at import, as the peer and for a verify
            kind_count[1]++;
            hex_to_bytes(a[0], point + 1, n);
            hex_to_bytes(a[1], point + 1 + n, n);
            status = import(&pub, point, c->public_bytes, out, 128, &bits, what);
            CHECK(status == expected, "%s: import status %d", what, (int)status);
            memset(d, 0, n);
            d[n - 1] = 1;
            status = agree(&pair, d, n, PSA_ALG_ECDH, point, c->public_bytes, out, n, what);
            CHECK(status == expected, "%s: agreement status %d", what, (int)status);
            memset(signature, 0, 2 * n); // r = 0: the key is still looked at first
            status = verify(&pub, point, c->public_bytes, ECDSA, d, n, signature, 2 * n);
            CHECK(status == (expected == PSA_SUCCESS ? BAD_SIGNATURE : expected), "%s: verify %d", what, (int)status);
            status = verify(&pub, point, c->public_bytes, ECDSA, d, n, signature, 2 * n - 1);
            CHECK(status == (expected == PSA_SUCCESS ? BAD_SIGNATURE : expected), "%s: short %d", what, (int)status);
        } else if (!strcmp(kind, "DH") && fields == 6) {
            kind_count[2]++;
            hex_to_bytes(a[0], d, n);
            hex_to_bytes(a[1], point + 1, n);
            hex_to_bytes(a[2], point + 1 + n, n);
            hex_to_bytes(a[3], z, n);
            status = agree(&pair, d, n, PSA_ALG_ECDH, point, c->public_bytes, out, n, what);
            CHECK(status == expected, "%s: agreement status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, z, n), "%s: shared secret", what);
            }
        } else if (!strcmp(kind, "VER") && fields == 7) {
            kind_count[3]++;
            size_t length = strcmp(a[2], "-") ? strlen(a[2]) / 2 : 0;
            CHECK(length <= sizeof(hash), "%s: hash too long", what);
            hex_to_bytes(a[0], point + 1, n);
            hex_to_bytes(a[1], point + 1 + n, n);
            hex_to_bytes(a[2], hash, length);
            hex_to_bytes(a[3], signature, n);
            hex_to_bytes(a[4], signature + n, n);
            status = verify(&pub, point, c->public_bytes, ECDSA, hash, length, signature, 2 * n);
            CHECK(status == expected, "%s: verify status %d, result %d", what, (int)status, result);
        } else {
            CHECK(0, "%s: bad line", what);
        }
    }
    fclose(f);
}

// A valid key, its public key and a signature, filled in from the vector file
typedef struct {
    uint8_t d[32], pub[65], hash[32], signer[65], signature[64], n[32];
} samples_t;

static samples_t s;

static void load_samples(const char *name)
{
    FILE *f = open_vectors(name);
    static char text[1024];
    int have_key = 0, have_signature = 0;

    while (fgets(text, sizeof(text), f) && !(have_key && have_signature)) {
        char kind[8], a[6][100];
        int result;
        int n = sscanf(text, "%7s %d %99s %99s %99s %99s %99s", kind, &result, a[0], a[1], a[2], a[3], a[4]);
        if (n >= 5 && !result && !have_key && !strcmp(kind, "KEY")) {
            hex_to_bytes(a[0], s.d, 32);
            s.pub[0] = 4;
            hex_to_bytes(a[1], s.pub + 1, 32);
            hex_to_bytes(a[2], s.pub + 33, 32);
            have_key = 1;
        } else if (n == 7 && !result && !have_signature && !strcmp(kind, "VER") && strlen(a[2]) == 64) {
            s.signer[0] = 4;
            hex_to_bytes(a[0], s.signer + 1, 32);
            hex_to_bytes(a[1], s.signer + 33, 32);
            hex_to_bytes(a[2], s.hash, 32);
            hex_to_bytes(a[3], s.signature, 32);
            hex_to_bytes(a[4], s.signature + 32, 32);
            have_signature = 1;
        }
    }
    fclose(f);
    CHECK(have_key && have_signature, "no samples");
    hex_to_bytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", s.n, 32);
}

// The three entry points with good input, all of which must answer 'expected'
static void all_three(const psa_key_attributes_t *pair, const psa_key_attributes_t *pub,
                      psa_status_t expected, const char *what)
{
    uint8_t out[128];
    CHECK(export_key(pair, s.d, 32, out, 65, what) == expected, "%s: export", what);
    CHECK(agree(pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, what) == expected, "%s: agreement", what);
    CHECK(verify(pub, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64) == expected, "%s: verify", what);
}

// Attaching takes the lock; this test counts the locks of the operations
static void attach_uncounted(field_engine_t *fe_)
{
    ecc_psa_driver_attach(fe_);
    locks--;
}

// No engine: NOT_SUPPORTED whatever the input, and not one engine access
static void test_absent(void)
{
    static field_engine_t none;
    draws = 0;
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    psa_key_attributes_t no_usage = attributes(PUBLIC_KEY, 256, 0, ECDSA);
    uint8_t out[128], junk[65] = { 0 };

    fem_init(32, 4);
    fem_stats_clear();
    locks = 0;
    all_three(&pair, &pub, NOT_SUPPORTED, "never attached");
    attach_uncounted(NULL);
    all_three(&pair, &pub, NOT_SUPPORTED, "attached NULL");
    field_engine_init(&none, 0);
    attach_uncounted(&none);
    all_three(&pair, &pub, NOT_SUPPORTED, "not available");
    CHECK(export_key(&pair, junk, 1, out, 0, "absent") == NOT_SUPPORTED, "bad input, absent");
    CHECK(agree(&pair, junk, 1, PSA_ALG_ECDH, junk, 3, out, 0, "absent") == NOT_SUPPORTED, "bad input, absent");
    CHECK(verify(&no_usage, junk, 2, ECDSA, junk, 0, junk, 1) == NOT_SUPPORTED, "bad input, absent");
    size_t bits;
    CHECK(import(&pair, junk, 32, out, 128, &bits, "absent") == NOT_SUPPORTED, "import, absent");
    CHECK(import(&pub, s.pub, 65, out, 128, &bits, "absent") == NOT_SUPPORTED, "import, absent");
    CHECK(generate(&pair, out, 32, "absent") == NOT_SUPPORTED, "generate, absent");
    // an engine that was set up but has not passed ecc_engine_enable()
    static field_engine_t untested;
    field_engine_init(&untested, 1);
    attach_uncounted(&untested);
    fem_stats_clear();
    all_three(&pair, &pub, NOT_SUPPORTED, "not enabled");
    CHECK(generate(&pair, out, 32, "not enabled") == NOT_SUPPORTED, "generate, not enabled");
    CHECK(fem_stats()->trace_length == 0, "engine accessed without an engine");
    CHECK(locks == 0, "lock taken without an engine");
}

static void test_rejections(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    psa_key_attributes_t signer = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    uint8_t out[128], key[66], sig[65], zero[32] = { 0 }, own[128];
    size_t i;

    all_three(&pair, &pub, PSA_SUCCESS, "good input");

    // not our curve or kind of key: the built-in code decides
    static const struct {
        psa_key_type_t type;
        size_t bits;
    } other[] = {
        { KEY_PAIR, 255 }, { KEY_PAIR, 521 }, { KEY_PAIR, 224 }, { KEY_PAIR, 0 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_BRAINPOOL_P_R1), 256 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1), 256 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 448 },
        { PSA_KEY_TYPE_RSA_KEY_PAIR, 256 }, { PSA_KEY_TYPE_AES, 256 },
    };
    for (i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        psa_key_attributes_t a = attributes(other[i].type, other[i].bits,
                                            PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_VERIFY_HASH, PSA_ALG_ECDH);
        fem_stats_clear();
        all_three(&a, &a, NOT_SUPPORTED, "other curve or type");
        size_t bits;
        CHECK(generate(&a, out, 64, "other") == NOT_SUPPORTED, "generate, other curve");
        if (other[i].bits) {
            CHECK(import(&a, s.d, 32, out, 128, &bits, "other") == NOT_SUPPORTED, "import, other curve");
        }
        CHECK(fem_stats()->trace_length == 0, "engine accessed for another curve");
    }

    // export_public_key
    CHECK(export_key(&pub, s.pub, 65, out, 65, "public") == NOT_SUPPORTED, "public to public");
    CHECK(export_key(&pair, s.d, 31, out, 65, "short key") == BAD_ARGUMENT, "short private key");
    CHECK(export_key(&pair, s.d, 33, out, 65, "long key") == BAD_ARGUMENT, "long private key");
    CHECK(export_key(&pair, zero, 32, out, 65, "zero") == BAD_ARGUMENT, "private key 0");
    CHECK(export_key(&pair, s.n, 32, out, 65, "n") == BAD_ARGUMENT, "private key n");
    CHECK(export_key(&pair, s.d, 32, out, 64, "buffer") == TOO_SMALL, "buffer 64");
    CHECK(export_key(&pair, s.d, 32, out, 0, "buffer") == TOO_SMALL, "buffer 0");
    CHECK(export_key(&pair, zero, 32, out, 0, "both") == BAD_ARGUMENT, "bad key and small buffer");
    CHECK(export_key(&pair, s.d, 32, out, 128, "big") == PSA_SUCCESS && !memcmp(out, s.pub, 65), "large buffer");

    // key_agreement
    CHECK(agree(&pub, s.pub, 65, PSA_ALG_ECDH, s.pub, 65, out, 32, "public") == NOT_SUPPORTED, "public key");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_FFDH, s.pub, 65, out, 32, "ffdh") == NOT_SUPPORTED, "other algorithm");
    CHECK(agree(&signer, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "usage") == NOT_PERMITTED, "no DERIVE");
    CHECK(agree(&pair, s.d, 31, PSA_ALG_ECDH, s.pub, 65, out, 32, "short") == BAD_ARGUMENT, "short private key");
    CHECK(agree(&pair, zero, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "zero") == BAD_ARGUMENT, "private key 0");
    CHECK(agree(&pair, s.n, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "n") == BAD_ARGUMENT, "private key n");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 64, out, 32, "64") == BAD_ARGUMENT, "peer 64");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 33, out, 32, "33") == BAD_ARGUMENT, "peer 33");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 0, out, 32, "0") == BAD_ARGUMENT, "peer empty");
    memcpy(key, s.pub, 65);
    key[65] = 0;
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, key, 66, out, 32, "66") == BAD_ARGUMENT, "peer 66");
    for (i = 0; i < 4; i++) {
        key[0] = (uint8_t)(i == 3 ? 6 : i == 2 ? 3 : i == 1 ? 2 : 0);
        CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, key, 65, out, 32, "prefix") == BAD_ARGUMENT, "peer prefix");
        CHECK(verify(&pub, key, 65, ECDSA, s.hash, 32, s.signature, 64) == BAD_ARGUMENT, "signer prefix");
    }
    key[0] = 4;
    key[64] ^= 1;
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, key, 65, out, 32, "off") == BAD_ARGUMENT, "peer off the curve");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, key, 65, out, 31, "both") == BAD_ARGUMENT, "bad peer, small buffer");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 31, "buffer") == TOO_SMALL, "buffer 31");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 0, "buffer") == TOO_SMALL, "buffer 0");

    // verify_hash
    CHECK(verify(&pub, s.signer, 65, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), s.hash, 32, s.signature, 64)
          == NOT_SUPPORTED, "other algorithm");
    CHECK(verify(&pair, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64) == NOT_PERMITTED, "no verify usage");
    {
        psa_key_attributes_t a = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_MESSAGE, ECDSA);
        CHECK(verify(&a, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64) == PSA_SUCCESS, "message usage");
        CHECK(verify(&pub, s.signer, 65, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256), s.hash, 32,
                     s.signature, 64) == PSA_SUCCESS, "deterministic ECDSA");
        CHECK(verify(&pub, s.signer, 65, PSA_ALG_ECDSA_ANY, s.hash, 32, s.signature, 64) == PSA_SUCCESS, "any");
    }
    CHECK(verify(&pub, s.signer, 64, ECDSA, s.hash, 32, s.signature, 64) == BAD_ARGUMENT, "signer 64");
    memcpy(sig, s.signature, 64);
    sig[64] = 0;
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, sig, 63) == BAD_SIGNATURE, "signature 63");
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, sig, 65) == BAD_SIGNATURE, "signature 65");
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, sig, 0) == BAD_SIGNATURE, "signature empty");
    sig[63] ^= 1;
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, sig, 64) == BAD_SIGNATURE, "wrong s");
    memcpy(sig, s.n, 32);
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, sig, 64) == BAD_SIGNATURE, "r = n");

    // verify with a key pair: the library allows it
    {
        psa_key_attributes_t a = signer;
        CHECK(verify(&a, zero, 32, ECDSA, s.hash, 32, s.signature, 64) == BAD_ARGUMENT, "pair 0");
        CHECK(verify(&a, s.d, 31, ECDSA, s.hash, 32, s.signature, 64) == BAD_ARGUMENT, "pair short");
        CHECK(verify(&a, s.d, 32, ECDSA, s.hash, 32, s.signature, 64) == BAD_SIGNATURE, "pair, other signature");
    }
    // private key 1 has the generator as public key: sign with it by hand, k = 1:
    // r = Gx, s = z + r (mod n); with z = 0, s = r
    {
        uint8_t one[32] = { 0 };
        one[31] = 1;
        CHECK(export_key(&pair, one, 32, own, 65, "G") == PSA_SUCCESS, "generator");
        memcpy(sig, own + 1, 32);
        memcpy(sig + 32, own + 1, 32);
        CHECK(verify(&signer, one, 32, ECDSA, zero, 32, sig, 64) == PSA_SUCCESS, "verify with a key pair");
        CHECK(verify(&signer, one, 32, ECDSA, NULL, 0, sig, 64) == PSA_SUCCESS, "empty hash");
    }
}

static void test_import(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    uint8_t out[128], zero[48] = { 0 }, d[48], n[48], key[98];
    size_t bits;

    CHECK(import(&pair, s.d, 32, out, 32, &bits, "pair") == PSA_SUCCESS && bits == 256 &&
          !memcmp(out, s.d, 32), "import a private key");
    CHECK(import(&pub, s.pub, 65, out, 65, &bits, "public") == PSA_SUCCESS && bits == 256 &&
          !memcmp(out, s.pub, 65), "import a public key");
    CHECK(import(&pair, s.d, 32, out, 31, &bits, "small") == TOO_SMALL, "private key, small slot");
    CHECK(import(&pub, s.pub, 65, out, 64, &bits, "small") == TOO_SMALL, "public key, small slot");
    CHECK(import(&pair, s.d, 31, out, 128, &bits, "short") == BAD_ARGUMENT, "private key, 31 bytes");
    CHECK(import(&pub, s.pub, 64, out, 128, &bits, "short") == BAD_ARGUMENT, "public key, 64 bytes");
    memset(key, 0, sizeof(key));
    memcpy(key, s.d, 32);
    CHECK(import(&pair, key, 33, out, 128, &bits, "long") == BAD_ARGUMENT, "private key, 33 bytes");
    memcpy(key, s.pub, 65);
    CHECK(import(&pub, key, 66, out, 128, &bits, "long") == BAD_ARGUMENT, "public key, 66 bytes");
    memcpy(key, s.pub, 65);
    key[0] = 2;
    CHECK(import(&pub, key, 65, out, 128, &bits, "prefix") == BAD_ARGUMENT, "public key, prefix");

    // the range of a private key, at both ends and for both sizes
    for (int i = 0; i < 2; i++) {
        const curve_t *c = i ? &p384 : &p256;
        psa_key_attributes_t a = attributes(KEY_PAIR, c->bits, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
        hex_to_bytes(c->order, n, c->bytes);
        CHECK(import(&a, zero, c->bytes, out, 128, &bits, "0") == BAD_ARGUMENT, "private 0");
        CHECK(import(&a, n, c->bytes, out, 128, &bits, "n") == BAD_ARGUMENT, "private n");
        memcpy(d, n, c->bytes);
        d[c->bytes - 1] -= 1;
        CHECK(import(&a, d, c->bytes, out, 128, &bits, "n-1") == PSA_SUCCESS, "private n-1");
        d[c->bytes - 1] += 2;
        CHECK(import(&a, d, c->bytes, out, 128, &bits, "n+1") == BAD_ARGUMENT, "private n+1");
        memset(d, 0xFF, c->bytes);
        CHECK(import(&a, d, c->bytes, out, 128, &bits, "max") == BAD_ARGUMENT, "private all ones");
        memset(d, 0, c->bytes);
        d[c->bytes - 1] = 1;
        CHECK(import(&a, d, c->bytes, out, 128, &bits, "1") == PSA_SUCCESS, "private 1");
        d[c->bytes - 1] = 0;
        d[0] = 1;
        CHECK(import(&a, d, c->bytes, out, 128, &bits, "high") == PSA_SUCCESS, "private, top byte only");
    }

    // the size left out: the length tells it
    psa_key_attributes_t any_pair = attributes(KEY_PAIR, 0, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t any_pub = attributes(PUBLIC_KEY, 0, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    CHECK(import(&any_pair, s.d, 32, out, 128, &bits, "any") == PSA_SUCCESS && bits == 256, "bits of 32");
    memset(d, 1, 48);
    CHECK(import(&any_pair, d, 48, out, 128, &bits, "any") == PSA_SUCCESS && bits == 384, "bits of 48");
    CHECK(import(&any_pub, s.pub, 65, out, 128, &bits, "any") == PSA_SUCCESS && bits == 256, "bits of 65");
    CHECK(import(&any_pair, d, 40, out, 128, &bits, "any") == NOT_SUPPORTED, "bits of 40");

    // X25519: a private key is clamped as it comes in; a public key is left to software
    psa_key_attributes_t mont = attributes(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255,
                                           PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t mont_pub = attributes(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY), 255,
                                               0, PSA_ALG_ECDH);
    for (int ones = 0; ones < 2; ones++) {
        memset(d, ones ? 0xFF : 0, 32);
        CHECK(import(&mont, d, 32, out, 32, &bits, "x") == PSA_SUCCESS && bits == 255, "X25519 import");
        CHECK(out[0] == (ones ? 0xF8 : 0) && out[31] == (ones ? 0x7F : 0x40), "X25519 clamp");
    }
    CHECK(import(&mont_pub, d, 32, out, 128, &bits, "x public") == NOT_SUPPORTED, "X25519 public key");
    // X25519 has no signatures
    psa_key_attributes_t mont_signer = attributes(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY),
                                                  255, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    CHECK(verify(&mont_signer, d, 32, ECDSA, d, 32, out, 64) == NOT_SUPPORTED, "X25519 verify");
}

static void test_generate(void)
{
    uint8_t out[64], n[48], zero[48] = { 0 };

    for (int i = 0; i < 2; i++) {
        const curve_t *c = i ? &p384 : &p256;
        psa_key_attributes_t a = attributes(KEY_PAIR, c->bits, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
        hex_to_bytes(c->order, n, c->bytes);
        // 0 and n are drawn again
        memcpy(drawn[0], zero, 48);
        memcpy(drawn[1], n, c->bytes);
        memset(drawn[2], 7, 48);
        draws = 0;
        draws_scripted = 3;
        CHECK(generate(&a, out, c->bytes, "redraw") == PSA_SUCCESS && draws == 3 &&
              !memcmp(out, drawn[2], c->bytes), "redraw");
        draws = draws_scripted = 0;
        CHECK(generate(&a, out, c->bytes - 1, "small") == TOO_SMALL && draws == 0, "small buffer");
        draw_status = PSA_ERROR_INSUFFICIENT_ENTROPY;
        CHECK(generate(&a, out, 64, "no entropy") == PSA_ERROR_INSUFFICIENT_ENTROPY && filled(out, 64, 0),
              "generator failed");
        draw_status = PSA_SUCCESS;
        // a generator that only gives numbers outside the range is given up on,
        // and nothing is left of them
        for (int k = 0; k < 4; k++) {
            memset(drawn[k], 0xFF, 48);
        }
        draws = 0;
        draws_scripted = 1000;
        CHECK(generate(&a, out, 64, "stuck") == PSA_ERROR_INSUFFICIENT_ENTROPY && draws == 8 &&
              filled(out, 64, 0), "stuck generator: %d draws", draws);
        draws = draws_scripted = 0;
    }
    psa_key_attributes_t mont = attributes(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255,
                                           PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    for (int ones = 0; ones < 2; ones++) {
        memset(drawn[0], ones ? 0xFF : 0, 48);
        draws = 0;
        draws_scripted = 1;
        CHECK(generate(&mont, out, 32, "x") == PSA_SUCCESS && draws == 1, "X25519 generate");
        CHECK(out[0] == (ones ? 0xF8 : 0) && out[31] == (ones ? 0x7F : 0x40), "X25519 clamp");
    }
    draws = draws_scripted = 0;
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, 0, ECDSA);
    CHECK(generate(&pub, out, 64, "public") == BAD_ARGUMENT, "generate a public key");
}

// An engine that fails is an error at every entry, never NOT_SUPPORTED, without
// output; it stays an error until the engine is enabled again
static void test_engine_error(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    uint8_t out[128];
    size_t bits;

    for (int which = 0; which < 4; which++) {
        fresh_engine(32);
        unsigned before = ecc_psa_driver_engine_errors();
        fem_force_status(0xFFFFFFFFu);
        psa_status_t status =
            which == 0 ? export_key(&pair, s.d, 32, out, 65, "fault")
            : which == 1 ? agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "fault")
            : which == 2 ? verify(&pub, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64)
                         : import(&pub, s.pub, 65, out, 128, &bits, "fault");
        CHECK(status == HARDWARE, "fault %d: status %d", which, (int)status);
        CHECK(ecc_psa_driver_engine_errors() == before + 1, "fault %d: not counted", which);
        fem_force_status(0);
        fem_stats_clear();
        before = ecc_psa_driver_engine_errors();
        all_three(&pair, &pub, HARDWARE, "after a fault");
        CHECK(ecc_psa_driver_engine_errors() == before + 3, "fault %d: refusals not counted", which);
        CHECK(import(&pub, s.pub, 65, out, 128, &bits, "after") == HARDWARE, "import after a fault");
        CHECK(import(&pair, s.d, 32, out, 128, &bits, "after") == HARDWARE, "import after a fault");
        CHECK(generate(&pair, out, 32, "after") == HARDWARE, "generate after a fault");
        CHECK(fem_stats()->trace_length == 0, "engine accessed after a fault");
    }
    // wrong arithmetic with a good status register: a check of the core refuses
    fresh_engine(32);
    fem_repeat_commands(65536, 1);
    CHECK(export_key(&pair, s.d, 32, out, 65, "repeats") == HARDWARE, "wrong public key");
    CHECK(agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "repeats") != PSA_SUCCESS, "wrong secret");
    CHECK(verify(&pub, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64) != PSA_SUCCESS, "wrong verify");
    fem_repeat_commands(0, 1);
    fresh_engine(32);
    all_three(&pair, &pub, PSA_SUCCESS, "enabled again");
}

// What every routed operation must answer in each state of the engine
static void state(const char *name, psa_status_t expected)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    uint8_t out[128];
    size_t bits;

    printf("  state: %-40s -> %d\n", name, (int)expected);
    all_three(&pair, &pub, expected, name);
    CHECK(import(&pub, s.pub, 65, out, 128, &bits, name) == expected, "%s: import public", name);
    CHECK(import(&pair, s.d, 32, out, 128, &bits, name) == expected, "%s: import pair", name);
    CHECK(generate(&pair, out, 32, name) == expected, "%s: generate", name);
}

static ecc_fe_result_t enable_failing(void)
{
    fem_repeat_commands(65536, 1); // the known answer test cannot pass
    ecc_fe_result_t result = ecc_engine_enable(&fe, 1, &enable_work);
    fem_repeat_commands(0, 1);
    return result;
}

// Once the driver has had an engine, no state of it may end in software
static void test_states(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    uint8_t out[128];

    draws = draws_scripted = 0;
    fresh_engine(32);
    state("attached", PSA_SUCCESS);
    fem_force_status(0xFFFFFFFFu);
    CHECK(export_key(&pair, s.d, 32, out, 65, "fault") == HARDWARE, "fault");
    fem_force_status(0);
    state("faulted", HARDWARE);
    CHECK(enable_failing() != ECC_FE_OK, "re-enable passed with a bad engine");
    state("re-enable failed", HARDWARE);
    CHECK(enable_failing() != ECC_FE_OK, "re-enable passed with a bad engine");
    state("re-enable failed twice", HARDWARE);
    CHECK(ecc_engine_enable(&fe, 1, &enable_work) == ECC_FE_OK, "re-enable");
    state("re-enable succeeded", PSA_SUCCESS);
    CHECK(ecc_engine_enable(&fe, 0, &enable_work) != ECC_FE_OK, "enabled an absent engine");
    state("re-enabled as absent", HARDWARE);
    ecc_psa_driver_attach(NULL);
    state("taken away", HARDWARE);
    fresh_engine(32);
    state("given again", PSA_SUCCESS);
}

// What the start-up check and the platform file use
static void test_refused_and_counts(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    uint8_t out[128];

    ecc_psa_driver_test_reset();
    CHECK(!ecc_psa_driver_ready(), "ready without an engine");
    unsigned passed = ecc_psa_driver_passed_on();
    state("never had an engine", NOT_SUPPORTED);
    // three in all_three(), two imports and one generate
    CHECK(ecc_psa_driver_passed_on() == passed + 6, "passed on: %u", ecc_psa_driver_passed_on() - passed);
    ecc_psa_driver_refuse(1);
    state("refused, never had an engine", HARDWARE);
    CHECK(ecc_psa_driver_passed_on() == passed + 6, "a refusal counted as passed on");
    ecc_psa_driver_test_reset();
    state("reset", NOT_SUPPORTED);

    draws = draws_scripted = 0;
    fresh_engine(32);
    CHECK(ecc_psa_driver_ready(), "not ready with an engine");
    passed = ecc_psa_driver_passed_on();
    state("given", PSA_SUCCESS);
    CHECK(ecc_psa_driver_passed_on() == passed, "an operation on the engine counted as passed on");
    ecc_psa_driver_refuse(1);
    state("refused", HARDWARE);
    ecc_psa_driver_refuse(0);
    state("no longer refused", PSA_SUCCESS);
    fem_force_status(0xFFFFFFFFu);
    CHECK(export_key(&pair, s.d, 32, out, 65, "fault") == HARDWARE, "fault");
    fem_force_status(0);
    CHECK(!ecc_psa_driver_ready(), "ready after a fault");
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        printf("usage: %s p256_vectors p384_vectors x25519_vectors\n", argv[0]);
        return 2;
    }
    load_samples(argv[1]);
    test_absent();
    for (int w = 32; w >= 16; w -= 16) {
        fresh_engine(w);
        run_vectors(&p256, kinds[0], argv[1]);
        run_vectors(&p384, kinds[1], argv[2]);
        run_vectors(&x25519, kinds[2], argv[3]);
        test_rejections();
        test_import();
        test_generate();
    }
    test_engine_error();
    test_states();
    test_refused_and_counts();
    for (int i = 0; i < 3; i++) {
        printf("vector lines run (both widths), %s: KEY %lu, PUB %lu, DH %lu, VER %lu\n",
               i == 0 ? "P-256" : i == 1 ? "P-384" : "X25519",
               kinds[i][0], kinds[i][1], kinds[i][2], kinds[i][3]);
    }
    return test_report("ecc_psa_driver");
}
