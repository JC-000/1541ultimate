/*
 * Known answers through the public PSA API of the built library: the vector files
 * of the core (NIST CAVP, RFC, Wycheproof, hand made; invalid signatures and points
 * off the curve among them), key generation, and which side did the arithmetic.
 *   kat_test <P-256 vectors> <P-384 vectors> <X25519 vectors>
 */
#include "support.h"

#define UNAVAILABLE_HERE PSA_ERROR_NOT_SUPPORTED

typedef struct {
    psa_ecc_family_t family;
    size_t bits, bytes, public_bytes;
    const char *name;
} curve_t;

static const curve_t p256 = { PSA_ECC_FAMILY_SECP_R1, 256, 32, 65, "P-256" };
static const curve_t p384 = { PSA_ECC_FAMILY_SECP_R1, 384, 48, 97, "P-384" };
static const curve_t x25519 = { PSA_ECC_FAMILY_MONTGOMERY, 255, 32, 32, "X25519" };

static unsigned long cases;

static psa_status_t import_private(const curve_t *c, const uint8_t *d, psa_key_usage_t usage,
                                   psa_algorithm_t alg, mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(c->family));
    psa_set_key_bits(&a, c->bits);
    psa_set_key_usage_flags(&a, usage);
    psa_set_key_algorithm(&a, alg);
    return psa_import_key(&a, d, c->bytes, key);
}

static psa_status_t import_public(const curve_t *c, const uint8_t *point, mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(c->family));
    psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&a, PSA_ALG_ECDSA_ANY);
    return psa_import_key(&a, point, c->public_bytes, key);
}

static psa_status_t expected_status(int result)
{
    return result == 0 ? PSA_SUCCESS : result == -4 ? PSA_ERROR_INVALID_SIGNATURE : PSA_ERROR_INVALID_ARGUMENT;
}

static void public_key_case(const curve_t *c, const uint8_t *d, const uint8_t *expected, int result,
                            const char *what)
{
    mbedtls_svc_key_id_t key;
    uint8_t out[97];
    size_t length = 0;
    psa_status_t status = import_private(c, d, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, &key);
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(key, out, sizeof(out), &length);
        psa_destroy_key(key);
    }
    CHECK(status == expected_status(result), "%s: public key status %d", what, (int)status);
    if (status == PSA_SUCCESS && !result) {
        CHECK(length == c->public_bytes && !memcmp(out, expected, length), "%s: public key", what);
    }
}

static void agreement_case(const curve_t *c, const uint8_t *d, const uint8_t *peer, const uint8_t *z,
                           int result, const char *what)
{
    mbedtls_svc_key_id_t key;
    uint8_t out[48];
    size_t length = 0;
    psa_status_t status = import_private(c, d, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, &key);
    if (status == PSA_SUCCESS) {
        status = psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, c->public_bytes, out, sizeof(out), &length);
        psa_destroy_key(key);
    }
    CHECK(status == expected_status(result), "%s: agreement status %d", what, (int)status);
    if (status == PSA_SUCCESS && !result) {
        CHECK(length == c->bytes && !memcmp(out, z, length), "%s: shared secret", what);
    }
}

static void verify_case(const curve_t *c, const uint8_t *point, const uint8_t *hash, size_t hash_length,
                        const uint8_t *signature, int result, const char *what)
{
    mbedtls_svc_key_id_t key;
    psa_status_t status = import_public(c, point, &key);
    if (status == PSA_SUCCESS) {
        status = psa_verify_hash(key, PSA_ALG_ECDSA_ANY, hash, hash_length, signature, 2 * c->bytes);
        psa_destroy_key(key);
    }
    // the library refuses an empty hash itself
    if (!hash_length && status == PSA_ERROR_INVALID_ARGUMENT) {
        return;
    }
    CHECK(status == expected_status(result), "%s: verify status %d, result %d", what, (int)status, result);
}

static size_t field(const char *text, uint8_t *out, size_t max, const char *what)
{
    size_t length = strcmp(text, "-") ? strlen(text) / 2 : 0;
    CHECK(length <= max, "%s: field too long", what);
    hex_to_bytes(text, out, length <= max ? length : 0);
    return length;
}

static void run_vectors(const curve_t *c, const char *name)
{
    FILE *f = open_vectors(name);
    static char text[2048];
    unsigned long line = 0;
    size_t n = c->bytes;

    while (fgets(text, sizeof(text), f)) {
        char kind[8], a[5][200], what[48];
        int result;
        uint8_t d[64], point[97], z[64], hash[64], signature[96];

        line++;
        if (text[0] == '#' || !strncmp(text, "CURVE", 5) || !strncmp(text, "ITER", 4)) {
            continue;
        }
        int fields = sscanf(text, "%7s %d %199s %199s %199s %199s %199s", kind, &result,
                            a[0], a[1], a[2], a[3], a[4]);
        snprintf(what, sizeof(what), "%s line %lu", c->name, line);
        point[0] = 4;
        cases++;
        if (c->family == PSA_ECC_FAMILY_MONTGOMERY && !strcmp(kind, "DH") && fields == 5) {
            field(a[0], d, n, what);
            field(a[1], point, n, what);
            field(a[2], z, n, what);
            agreement_case(c, d, point, z, result, what);
        } else if (c->family == PSA_ECC_FAMILY_MONTGOMERY && !strcmp(kind, "PUB") && fields == 4) {
            field(a[0], d, n, what);
            field(a[1], z, n, what);
            public_key_case(c, d, z, result, what);
        } else if (!strcmp(kind, "KEY") && fields == 5) {
            field(a[0], d, n, what);
            field(a[1], point + 1, n, what);
            field(a[2], point + 1 + n, n, what);
            public_key_case(c, d, point, result, what);
        } else if (!strcmp(kind, "PUB") && fields == 4) {
            mbedtls_svc_key_id_t key;
            field(a[0], point + 1, n, what);
            field(a[1], point + 1 + n, n, what);
            psa_status_t status = import_public(c, point, &key);
            CHECK(status == expected_status(result), "%s: import status %d", what, (int)status);
            if (status == PSA_SUCCESS) {
                psa_destroy_key(key);
            }
        } else if (!strcmp(kind, "DH") && fields == 6) {
            field(a[0], d, n, what);
            field(a[1], point + 1, n, what);
            field(a[2], point + 1 + n, n, what);
            field(a[3], z, n, what);
            agreement_case(c, d, point, z, result, what);
        } else if (!strcmp(kind, "VER") && fields == 7) {
            field(a[0], point + 1, n, what);
            field(a[1], point + 1 + n, n, what);
            size_t hash_length = field(a[2], hash, sizeof(hash), what);
            field(a[3], signature, n, what);
            field(a[4], signature + n, n, what);
            verify_case(c, point, hash, hash_length, signature, result, what);
        } else {
            CHECK(0, "%s: bad line", what);
        }
    }
    fclose(f);
}

// Generated keys: two sides must agree, and the private keys must differ
static void generation(const curve_t *c)
{
    uint8_t previous[48] = { 0 };

    for (int i = 0; i < 16; i++) {
        psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
        mbedtls_svc_key_id_t key[2];
        uint8_t pub[2][97], z[2][48], d[48];
        size_t length[2], z_length[2], d_length;

        cases++;
        psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(c->family));
        psa_set_key_bits(&a, c->bits);
        psa_set_key_usage_flags(&a, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
        psa_set_key_algorithm(&a, PSA_ALG_ECDH);
        for (int s = 0; s < 2; s++) {
            CHECK(psa_generate_key(&a, &key[s]) == PSA_SUCCESS, "%s: generate", c->name);
            CHECK(psa_export_public_key(key[s], pub[s], sizeof(pub[s]), &length[s]) == PSA_SUCCESS
                  && length[s] == c->public_bytes, "%s: export", c->name);
        }
        for (int s = 0; s < 2; s++) {
            CHECK(psa_raw_key_agreement(PSA_ALG_ECDH, key[s], pub[!s], length[!s], z[s], sizeof(z[s]),
                                        &z_length[s]) == PSA_SUCCESS, "%s: agreement", c->name);
        }
        CHECK(z_length[0] == c->bytes && z_length[1] == c->bytes && !memcmp(z[0], z[1], c->bytes),
              "%s: the two secrets differ", c->name);
        CHECK(psa_export_key(key[0], d, sizeof(d), &d_length) == PSA_SUCCESS && d_length == c->bytes,
              "%s: export private", c->name);
        CHECK(memcmp(d, previous, c->bytes), "%s: private key repeated", c->name);
        if (c->family == PSA_ECC_FAMILY_MONTGOMERY) {
            CHECK((d[0] & 7) == 0 && (d[31] & 0xC0) == 0x40, "%s: not clamped", c->name);
        }
        memcpy(previous, d, c->bytes);
        psa_destroy_key(key[0]);
        psa_destroy_key(key[1]);
    }
}

static void run_all(char **argv)
{
    run_vectors(&p256, argv[1]);
    run_vectors(&p384, argv[2]);
    run_vectors(&x25519, argv[3]);
    generation(&p256);
    generation(&p384);
    generation(&x25519);
}

int main(int argc, char **argv)
{
    counts_t before, delta;

    if (argc != 4) {
        printf("usage: %s p256_vectors p384_vectors x25519_vectors\n", argv[0]);
        return 2;
    }
    platform_setup();

    for (int w = 32; w >= 16; w -= 16) {
        engine_up(w, w == 32 ? 4 : 5);
        before = counted;
        run_all(argv);
        delta = counts_since(&before);
        counts_print(w == 32 ? "engine w32" : "engine w16", &delta);
        CHECK(counts_software(&delta) == 0, "software ECC ran with the engine attached");
        for (int i = HW_PUBLIC_KEY; i < COUNTERS; i++) {
            CHECK(delta.n[i] > 0, "%s never reached", counter_names[i]);
        }
    }

    engine_absent();
    before = counted;
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
    // the same cases with the built-in code give the same answers
    run_all(argv);
    delta = counts_since(&before);
    counts_print("no engine", &delta);
    CHECK(counts_engine(&delta) == 0, "engine code ran without an engine");
    CHECK(counts_software(&delta) > 0, "nothing counted in software: the hooks are dead");
#else
    {
        uint8_t d[32] = { 1 };
        mbedtls_svc_key_id_t key;
        psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
        CHECK(import_private(&p256, d, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, &key) == UNAVAILABLE_HERE,
              "import without engine or software");
        psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
        psa_set_key_bits(&a, 256);
        CHECK(psa_generate_key(&a, &key) == UNAVAILABLE_HERE, "generate without engine or software");
        delta = counts_since(&before);
        CHECK(counts_engine(&delta) == 0, "engine code ran without an engine");
    }
#endif
    printf("cases run: %lu\n", cases);
    return test_report("psa_kat");
}
