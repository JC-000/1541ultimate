/*
 * ecc_psa_driver_test.c
 *
 * Tests of software/system/ecc_psa_driver.c on the model of the field engine,
 * with key attributes built by hand. Only the headers of TF-PSA-Crypto are
 * needed, not the library. The argument is ecc_fe_vectors.txt, run through the
 * PSA key and signature formats.
 */
#include "psa/crypto.h"
#include "ecc_psa_driver.h"
#include "field_engine_model.h"
#include "test_util.h"

static field_engine_t fe;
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

#define KEY_PAIR   PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)
#define PUBLIC_KEY PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)
#define ECDSA      PSA_ALG_ECDSA(PSA_ALG_SHA_256)

#define NOT_SUPPORTED PSA_ERROR_NOT_SUPPORTED
#define BAD_ARGUMENT  PSA_ERROR_INVALID_ARGUMENT
#define BAD_SIGNATURE PSA_ERROR_INVALID_SIGNATURE
#define TOO_SMALL     PSA_ERROR_BUFFER_TOO_SMALL
#define NOT_PERMITTED PSA_ERROR_NOT_PERMITTED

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

// One export_public_key call; the output must be as the status says
static psa_status_t export_key(const psa_key_attributes_t *a, const uint8_t *key, size_t key_size,
                               uint8_t *out, size_t out_size, const char *what)
{
    size_t length = NO_LENGTH;
    memset(out, UNTOUCHED, 128);
    psa_status_t status = u1541_ecc_transparent_export_public_key(a, key, key_size, out, out_size,
                                                                  &length);
    if (status == PSA_SUCCESS) {
        CHECK(length == 65 && out[0] == 4 && filled(out + 65, 63, UNTOUCHED), "%s: export output", what);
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
    memset(out, UNTOUCHED, 64);
    psa_status_t status = u1541_ecc_transparent_key_agreement(a, key, key_size, alg, peer, peer_size,
                                                              out, out_size, &length);
    if (status == PSA_SUCCESS) {
        CHECK(length == 32 && filled(out + 32, 32, UNTOUCHED), "%s: agreement output", what);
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
    psa_status_t status = u1541_ecc_transparent_verify_hash(a, key, key_size, alg, hash, hash_size,
                                                            signature, signature_size);
    CHECK(lock_depth == 0, "verify: lock held");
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

static unsigned long kinds[4];

static void run_vectors(const char *name)
{
    FILE *f = open_vectors(name);
    static char text[1024];
    unsigned long line = 0;
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);

    while (fgets(text, sizeof(text), f)) {
        char kind[8], a[6][100], what[32];
        int result;
        uint8_t d[32], point[65], z[32], out[128], hash[64], signature[64];

        line++;
        if (text[0] == '#') {
            continue;
        }
        int n = sscanf(text, "%7s %d %99s %99s %99s %99s %99s", kind, &result, a[0], a[1], a[2], a[3], a[4]);
        psa_status_t expected = expected_status(result), status;
        snprintf(what, sizeof(what), "line %lu", line);
        point[0] = 4;
        if (!strcmp(kind, "KEY") && n == 5) {
            kinds[0]++;
            hex_to_bytes(a[0], d, 32);
            hex_to_bytes(a[1], point + 1, 32);
            hex_to_bytes(a[2], point + 33, 32);
            status = export_key(&pair, d, 32, out, 65, what);
            CHECK(status == expected, "%s: export status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, point, 65), "%s: public key", what);
            }
        } else if (!strcmp(kind, "PUB") && n == 4) {
            // a public key on its own: as the peer of an agreement and for a verify
            kinds[1]++;
            hex_to_bytes(a[0], point + 1, 32);
            hex_to_bytes(a[1], point + 33, 32);
            memset(d, 0, 32);
            d[31] = 1;
            status = agree(&pair, d, 32, PSA_ALG_ECDH, point, 65, out, 32, what);
            CHECK(status == expected, "%s: agreement status %d", what, (int)status);
            memset(signature, 0, 64); // r = 0: the key is still looked at first
            status = verify(&pub, point, 65, ECDSA, d, 32, signature, 64);
            CHECK(status == (expected == PSA_SUCCESS ? BAD_SIGNATURE : expected), "%s: verify %d", what, (int)status);
            status = verify(&pub, point, 65, ECDSA, d, 32, signature, 63);
            CHECK(status == (expected == PSA_SUCCESS ? BAD_SIGNATURE : expected), "%s: short %d", what, (int)status);
        } else if (!strcmp(kind, "DH") && n == 6) {
            kinds[2]++;
            hex_to_bytes(a[0], d, 32);
            hex_to_bytes(a[1], point + 1, 32);
            hex_to_bytes(a[2], point + 33, 32);
            hex_to_bytes(a[3], z, 32);
            status = agree(&pair, d, 32, PSA_ALG_ECDH, point, 65, out, 32, what);
            CHECK(status == expected, "%s: agreement status %d", what, (int)status);
            if (expected == PSA_SUCCESS) {
                CHECK(!memcmp(out, z, 32), "%s: shared secret", what);
            }
        } else if (!strcmp(kind, "VER") && n == 7) {
            kinds[3]++;
            size_t length = strcmp(a[2], "-") ? strlen(a[2]) / 2 : 0;
            CHECK(length <= sizeof(hash), "%s: hash too long", what);
            hex_to_bytes(a[0], point + 1, 32);
            hex_to_bytes(a[1], point + 33, 32);
            hex_to_bytes(a[2], hash, length);
            hex_to_bytes(a[3], signature, 32);
            hex_to_bytes(a[4], signature + 32, 32);
            status = verify(&pub, point, 65, ECDSA, hash, length, signature, 64);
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

// No engine: NOT_SUPPORTED whatever the input, and not one engine access
static void test_absent(void)
{
    static field_engine_t none;
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    psa_key_attributes_t no_usage = attributes(PUBLIC_KEY, 256, 0, ECDSA);
    uint8_t out[128], junk[65] = { 0 };

    fem_init(32, 4);
    fem_stats_clear();
    locks = 0;
    all_three(&pair, &pub, NOT_SUPPORTED, "never attached");
    ecc_psa_driver_attach(NULL);
    all_three(&pair, &pub, NOT_SUPPORTED, "attached NULL");
    field_engine_init(&none, 0);
    ecc_psa_driver_attach(&none);
    all_three(&pair, &pub, NOT_SUPPORTED, "not available");
    CHECK(export_key(&pair, junk, 1, out, 0, "absent") == NOT_SUPPORTED, "bad input, absent");
    CHECK(agree(&pair, junk, 1, PSA_ALG_ECDH, junk, 3, out, 0, "absent") == NOT_SUPPORTED, "bad input, absent");
    CHECK(verify(&no_usage, junk, 2, ECDSA, junk, 0, junk, 1) == NOT_SUPPORTED, "bad input, absent");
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
        { KEY_PAIR, 384 }, { KEY_PAIR, 521 }, { KEY_PAIR, 224 }, { KEY_PAIR, 0 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_BRAINPOOL_P_R1), 256 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1), 256 },
        { PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255 },
        { PSA_KEY_TYPE_RSA_KEY_PAIR, 256 }, { PSA_KEY_TYPE_AES, 256 },
    };
    for (i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        psa_key_attributes_t a = attributes(other[i].type, other[i].bits,
                                            PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_VERIFY_HASH, PSA_ALG_ECDH);
        fem_stats_clear();
        all_three(&a, &a, NOT_SUPPORTED, "other curve or type");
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

// A bad status read hands the operation back to software, without output
static void test_engine_error(void)
{
    psa_key_attributes_t pair = attributes(KEY_PAIR, 256, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    psa_key_attributes_t pub = attributes(PUBLIC_KEY, 256, PSA_KEY_USAGE_VERIFY_HASH, ECDSA);
    uint8_t out[128];

    for (int which = 0; which < 3; which++) {
        fem_init(32, 4);
        CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK, "init");
        ecc_psa_driver_attach(&fe);
        unsigned before = ecc_psa_driver_engine_errors();
        fem_force_status(0xFFFFFFFFu);
        psa_status_t status =
            which == 0 ? export_key(&pair, s.d, 32, out, 65, "fault")
            : which == 1 ? agree(&pair, s.d, 32, PSA_ALG_ECDH, s.pub, 65, out, 32, "fault")
                         : verify(&pub, s.signer, 65, ECDSA, s.hash, 32, s.signature, 64);
        CHECK(status == NOT_SUPPORTED, "fault %d: status %d", which, (int)status);
        CHECK(ecc_psa_driver_engine_errors() > before, "fault %d: not counted", which);
        fem_force_status(0);
        fem_stats_clear();
        all_three(&pair, &pub, NOT_SUPPORTED, "after a fault");
        CHECK(fem_stats()->trace_length == 0, "engine accessed after a fault");
    }
}

int main(int argc, char **argv)
{
    static const int widths[2][2] = { { 32, 4 }, { 16, 5 } };

    if (argc != 2) {
        printf("usage: %s ecc_fe_vectors.txt\n", argv[0]);
        return 2;
    }
    load_samples(argv[1]);
    test_absent();
    for (int w = 0; w < 2; w++) {
        fem_init(widths[w][0], widths[w][1]);
        CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK, "init");
        ecc_psa_driver_attach(&fe);
        run_vectors(argv[1]);
        test_rejections();
    }
    test_engine_error();
    printf("vector lines run (both widths): KEY %lu, PUB %lu, DH %lu, VER %lu\n",
           kinds[0], kinds[1], kinds[2], kinds[3]);
    return test_report("ecc_psa_driver");
}
