/*
 * ecc_fe_test.c
 *
 * Tests of software/system/ecc_fe.c on the model of the field engine: the vector
 * files given as arguments (gen_ecc_vectors.py, gen_ecc_random_vectors.py), the
 * error paths, that the engine accesses do not depend on a private key, and the
 * cost of each operation.
 */
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "test_util.h"
#include "fault_campaign.h"

static ecc_fe_t ecc;
static field_engine_t fe;
static const ecc_fe_curve_t *curve = &ecc_fe_p256;
#define BYTES (curve->bytes)

static void setup(int word_bits, int stride_bits)
{
    fem_init(word_bits, stride_bits);
    CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_OK, "enable");
    ecc_fe_init(&ecc, &fe, curve);
}

static void use_curve(const ecc_fe_curve_t *c)
{
    curve = c;
    ecc_fe_init(&ecc, &fe, curve);
}

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t any = 0;
    while (n--) {
        any |= *p++;
    }
    return any == 0;
}

static int registers_clear(void)
{
    uint32_t any = 0;
    for (int r = 0; r < 63; r++) {
        for (int j = 0; j < fe.words; j++) {
            any |= fem_peek(r, j);
        }
    }
    return any == 0;
}

static unsigned long run_file(const char *name)
{
    FILE *f = open_vectors(name);
    static char text[2048];
    unsigned long line = 0, cases = 0;

    use_curve(&ecc_fe_p256);
    while (fgets(text, sizeof(text), f)) {
        char kind[8], a[6][200];
        int expected;
        uint8_t d[48], point[96], z[48], out[96], hash[64], r[48], s[48];

        line++;
        if (text[0] == '#') {
            continue;
        }
        if (!strncmp(text, "CURVE ", 6)) {
            use_curve(strncmp(text + 6, "P-384", 5) ? &ecc_fe_p256 : &ecc_fe_p384);
            continue;
        }
        int n = sscanf(text, "%7s %d %199s %199s %199s %199s %199s", kind, &expected, a[0], a[1], a[2], a[3], a[4]);
        cases++;
        if (!strcmp(kind, "KEY") && n == 5) {
            hex_to_bytes(a[0], d, BYTES);
            hex_to_bytes(a[1], point, BYTES);
            hex_to_bytes(a[2], point + BYTES, BYTES);
            memset(out, 0xAA, sizeof(out));
            int result = ecc_fe_public_key(&ecc, d, out);
            CHECK(result == expected, "%s:%lu: public key result %d", name, line, result);
            CHECK(!memcmp(out, point, 2 * BYTES), "%s:%lu: public key", name, line);
            if (expected == ECC_FE_OK) {
                CHECK(registers_clear(), "%s:%lu: registers not wiped", name, line);
                CHECK(ecc_fe_validate_public_key(&ecc, out) == ECC_FE_OK, "%s:%lu: own key", name, line);
            }
        } else if (!strcmp(kind, "PUB") && n == 4) {
            hex_to_bytes(a[0], point, BYTES);
            hex_to_bytes(a[1], point + BYTES, BYTES);
            int result = ecc_fe_validate_public_key(&ecc, point);
            CHECK(result == expected, "%s:%lu: validation result %d", name, line, result);
        } else if (!strcmp(kind, "DH") && n == 6) {
            hex_to_bytes(a[0], d, BYTES);
            hex_to_bytes(a[1], point, BYTES);
            hex_to_bytes(a[2], point + BYTES, BYTES);
            hex_to_bytes(a[3], z, BYTES);
            memset(out, 0xAA, sizeof(out));
            int result = ecc_fe_ecdh(&ecc, d, point, out);
            CHECK(result == expected, "%s:%lu: ECDH result %d", name, line, result);
            CHECK(!memcmp(out, z, BYTES), "%s:%lu: shared secret", name, line);
        } else if (!strcmp(kind, "VER") && n == 7) {
            size_t length = strcmp(a[2], "-") ? strlen(a[2]) / 2 : 0;
            CHECK(length <= sizeof(hash), "%s:%lu: hash too long", name, line);
            hex_to_bytes(a[0], point, BYTES);
            hex_to_bytes(a[1], point + BYTES, BYTES);
            hex_to_bytes(a[2], hash, length);
            hex_to_bytes(a[3], r, BYTES);
            hex_to_bytes(a[4], s, BYTES);
            int result = ecc_fe_ecdsa_verify(&ecc, point, hash, length, r, s);
            CHECK(result == expected, "%s:%lu: verify result %d, not %d", name, line, result, expected);
        } else {
            CHECK(0, "%s:%lu: bad line", name, line);
        }
    }
    fclose(f);
    CHECK(cases > 0, "%s: empty", name);
    return cases;
}

// A small pseudo random sequence for keys
static void fill(uint8_t *p, size_t n, uint32_t *state)
{
    while (n--) {
        *state = *state * 1664525u + 1013904223u;
        *p++ = (uint8_t)(*state >> 24);
    }
}

typedef struct {
    fem_stats_t stats;
    uint64_t elapsed;
} run_t;

static run_t measure_ecdh(const uint8_t *d, const uint8_t *peer)
{
    uint8_t out[48];
    run_t run;
    fem_stats_clear();
    CHECK(ecc_fe_ecdh(&ecc, d, peer, out) == ECC_FE_OK, "ECDH");
    run.stats = *fem_stats();
    run.elapsed = fem_elapsed_cycles();
    return run;
}

// The engine accesses with a private key must be the same for every key
static void test_constant_trace(void)
{
    uint8_t d[48], peer[96], other[96];
    uint32_t state = 7;

    memset(d, 0, sizeof(d));
    d[BYTES - 1] = 1;
    CHECK(ecc_fe_public_key(&ecc, d, peer) == ECC_FE_OK, "key"); // also prepares the field
    d[BYTES - 1] = 2;
    CHECK(ecc_fe_public_key(&ecc, d, other) == ECC_FE_OK, "key");

    memset(d, 0, sizeof(d));
    d[BYTES - 1] = 1;
    run_t reference = measure_ecdh(d, peer);
    int data_differs = 0;
    for (int i = 0; i < 40; i++) {
        switch (i) {
        case 0:  memcpy(d, curve->n, BYTES); d[BYTES - 1] -= 1; break; // n - 1
        case 1:  memset(d, 0, BYTES); d[0] = 0x80; break;
        case 2:  memset(d, 0x11, BYTES); break;
        case 3:  memset(d, 0xFF, BYTES); d[0] = 0x7F; break;
        default: fill(d, BYTES, &state); d[0] &= 0x7F; d[BYTES - 1] |= 1; break;
        }
        run_t run = measure_ecdh(d, (i & 1) ? other : peer); // the peer key is public
        CHECK(run.stats.trace_length == reference.stats.trace_length &&
              run.stats.trace_hash == reference.stats.trace_hash, "key %d: different accesses", i);
        CHECK(run.stats.engine_cycles == reference.stats.engine_cycles && run.elapsed == reference.elapsed,
              "key %d: different time", i);
        data_differs += run.stats.data_hash != reference.stats.data_hash;
    }
    CHECK(data_differs == 40, "the data written should differ");

    // and for key generation
    uint8_t out[96];
    d[BYTES - 1] = 5;
    fem_stats_clear();
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "key");
    uint64_t hash = fem_stats()->trace_hash;
    for (int i = 0; i < 10; i++) {
        fill(d, BYTES, &state);
        d[0] &= 0x7F;
        fem_stats_clear();
        CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "key");
        CHECK(fem_stats()->trace_hash == hash, "key generation %d: different accesses", i);
    }
}

static void test_errors(void)
{
    uint8_t d[32] = { 0 }, point[64] = { 0 }, out[64], r[32] = { 0 };
    field_engine_t none;

    fem_init(32, 4);
    CHECK(field_engine_init(&none, 0) == FIELD_ENGINE_UNAVAILABLE, "no engine");
    ecc_fe_init(&ecc, &none, &ecc_fe_p256);
    d[31] = 1;
    r[31] = 1;
    memset(out, 0xAA, sizeof(out));
    CHECK(ecc_fe_validate_public_key(&ecc, point) == ECC_FE_UNAVAILABLE, "validate");
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_UNAVAILABLE && all_zero(out, 64), "public key");
    memset(out, 0xAA, sizeof(out));
    CHECK(ecc_fe_ecdh(&ecc, d, point, out) == ECC_FE_UNAVAILABLE && all_zero(out, 32), "ECDH");
    CHECK(ecc_fe_ecdsa_verify(&ecc, point, d, 32, r, r) == ECC_FE_UNAVAILABLE, "verify");
    CHECK(fem_stats()->trace_length == 0, "access without an engine");

    // the engine stops answering as expected
    setup(32, 4);
    memcpy(point, ecc_fe_p256.gx, 32);
    memcpy(point + 32, ecc_fe_p256.gy, 32);
    CHECK(ecc_fe_validate_public_key(&ecc, point) == ECC_FE_OK, "generator");
    fem_force_status(0xFFFFFFFFu);
    memset(out, 0xAA, sizeof(out));
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_ENGINE_ERROR && all_zero(out, 64), "faulty engine");
    CHECK(ecc_fe_ecdsa_verify(&ecc, point, d, 32, r, r) == ECC_FE_ENGINE_ERROR, "faulty engine, verify");
    CHECK(ecc_fe_validate_public_key(&ecc, point) == ECC_FE_ENGINE_ERROR, "faulty engine, validate");
    fem_force_status(0);
}

// An engine that executes some commands twice, with nothing wrong in its status:
// a result is right or an error, never wrong with OK. The rates give from about one
// repeated command per operation to hundreds.
static void test_repeated_commands(void)
{
    static const uint32_t rates[] = { 1, 4, 64, 1024 }; // of 65536 commands
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t d[48], good[96], out[96], shared[48], z[48];
    unsigned long errors = 0, right = 0;

    for (int c = 0; c < 2; c++) {
        for (int r = 0; r < 4; r++) {
            for (int i = 0; i < repeat_keys(25); i++) {
                setup(configs[c][0], configs[c][1]);
                memset(d, 0, sizeof(d));
                d[0] = (uint8_t)i;
                d[BYTES - 1] = 7;
                CHECK(ecc_fe_public_key(&ecc, d, good) == ECC_FE_OK, "key");
                CHECK(ecc_fe_ecdh(&ecc, d, good, z) == ECC_FE_OK, "ECDH");

                fem_repeat_commands(rates[r], 1000u + (uint32_t)i);
                int result = ecc_fe_public_key(&ecc, d, out);
                CHECK(result == ECC_FE_OK ? !memcmp(out, good, 2 * BYTES)
                                          : result == ECC_FE_ENGINE_ERROR && all_zero(out, 2 * BYTES),
                      "rate %u, key %d: wrong public key, result %d", (unsigned)rates[r], i, result);
                errors += result != ECC_FE_OK;
                right += result == ECC_FE_OK;

                fem_repeat_commands(rates[r], 9000u + (uint32_t)i);
                result = ecc_fe_ecdh(&ecc, d, good, shared);
                CHECK(result == ECC_FE_OK ? !memcmp(shared, z, BYTES) : all_zero(shared, BYTES),
                      "rate %u, key %d: wrong shared secret, result %d", (unsigned)rates[r], i, result);
                fem_repeat_commands(0, 0);
            }
        }
    }
    CHECK(errors > 100 && right > 20, "the injection had no effect: %lu errors, %lu right", errors, right);
}

// Single faults on the way of a result out of the engine: the last commands lost or
// wrong in one bit, and every read of the last ones. A result is right or an error
// with a cleared output, never wrong with OK.
static void test_single_faults(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const fem_fault_t kinds[] = { FEM_FAULT_LOSE, FEM_FAULT_RESULT, FEM_FAULT_READ };
    uint8_t d[48], peer[96], good[2][96], out[96];

    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        const uint32_t w = (uint32_t)configs[c][0];
        for (int i = 0; i < BYTES; i++) {
            d[i] = (uint8_t)(7 * i + 3);
        }
        d[0] &= 0x7F;
        CHECK(ecc_fe_public_key(&ecc, d, peer) == ECC_FE_OK, "key");
        for (int dh = 0; dh < 2; dh++) {
            const size_t length = dh ? BYTES : 2u * BYTES;
            unsigned long wrong = 0;
            uint64_t commands = 0;

            fem_stats_clear();
            CHECK((dh ? ecc_fe_ecdh(&ecc, d, peer, good[dh])
                      : ecc_fe_public_key(&ecc, d, good[dh])) == ECC_FE_OK, "result");
            const fem_stats_t stats = *fem_stats();
            for (int i = 0; i < FEM_OPS; i++) {
                commands += stats.commands[i];
            }
            for (int k = 0; k < 3; k++) {
                uint64_t last = kinds[k] == FEM_FAULT_READ ? stats.data_reads : commands;
                for (uint32_t bit = 0; bit < w; bit += w - 3) {
                    int cached = 0;
                    for (uint64_t n = last - 48; n < last; n++) {
                        if (!cached) { // an error drops the constants of the field: compute them again
                            fe.fault = 0; // sticky after a damaged status read
                            CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "good engine");
                        }
                        fem_fault(kinds[k], n, bit);
                        ecc_fe_result_t result = dh ? ecc_fe_ecdh(&ecc, d, peer, out)
                                                    : ecc_fe_public_key(&ecc, d, out);
                        fem_fault(FEM_FAULT_NONE, 0, 0);
                        cached = result == ECC_FE_OK;
                        int bad = result == ECC_FE_OK ? memcmp(out, good[dh], length) != 0 : !all_zero(out, length);
                        CHECK(!bad, "P-%d, fault %d at %llu, bit %u: wrong value, result %d", 8 * BYTES,
                              (int)kinds[k], (unsigned long long)n, (unsigned)bit, (int)result);
                        wrong += bad;
                    }
                }
            }
            printf("P-%d, %d bit words, %s: single faults, %lu wrong\n", 8 * BYTES, configs[c][0],
                   dh ? "ECDH" : "public key", wrong);
        }
    }
}

// Additions with a point at infinity, which the curve equation of the result does not
// cover: every command of the start of a multiplication lost. The scalar begins with
// the digits 0, b, 3, 0: a leading zero, the addition that leaves infinity, and a
// zero digit after it.
static void test_lost_command_at_infinity(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t d[48], peer[96], good[96], out[96];

    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        for (int i = 0; i < BYTES; i++) {
            d[i] = (uint8_t)(7 * i + 3);
        }
        d[0] &= 0x7F;
        CHECK(ecc_fe_public_key(&ecc, d, peer) == ECC_FE_OK, "key");
        d[0] = 0x0b;
        d[1] = 0x30;
        for (int dh = 0; dh < 2; dh++) {
            const size_t length = dh ? BYTES : 2u * BYTES;
            unsigned long wrong = 0;
            int cached = 0;

            CHECK((dh ? ecc_fe_ecdh(&ecc, d, peer, good) : ecc_fe_public_key(&ecc, d, good)) == ECC_FE_OK,
                  "result");
            for (uint64_t n = 0; n < 1600; n++) {
                if (!cached) { // an error drops the constants of the field: compute them again
                    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "good engine");
                }
                fem_fault(FEM_FAULT_LOSE, n, 0);
                ecc_fe_result_t result = dh ? ecc_fe_ecdh(&ecc, d, peer, out) : ecc_fe_public_key(&ecc, d, out);
                fem_fault(FEM_FAULT_NONE, 0, 0);
                cached = result == ECC_FE_OK;
                int bad = result == ECC_FE_OK ? memcmp(out, good, length) != 0 : !all_zero(out, length);
                CHECK(!bad, "P-%d, command %llu lost: wrong value, result %d", 8 * BYTES, (unsigned long long)n,
                      (int)result);
                wrong += bad;
            }
            printf("P-%d, %d bit words, %s: lost commands at the start, %lu wrong\n", 8 * BYTES, configs[c][0],
                   dh ? "ECDH" : "public key", wrong);
        }
    }
}

static int refused(void)
{
    uint8_t d[32] = { 0 }, point[64] = { 0 }, out[64], r[32] = { 0 };
    d[31] = 1;
    r[31] = 1;
    memcpy(point, ecc_fe_p256.gx, 32);
    memcpy(point + 32, ecc_fe_p256.gy, 32);
    ecc_fe_init(&ecc, &fe, &ecc_fe_p256);
    fem_stats_clear();
    return ecc_fe_validate_public_key(&ecc, point) == ECC_FE_UNAVAILABLE &&
           ecc_fe_public_key(&ecc, d, out) == ECC_FE_UNAVAILABLE && all_zero(out, 64) &&
           ecc_fe_ecdh(&ecc, d, point, out) == ECC_FE_UNAVAILABLE &&
           ecc_fe_ecdsa_verify(&ecc, point, d, 32, r, r) == ECC_FE_UNAVAILABLE &&
           fem_stats()->trace_length == 0;
}

// The known answer test: passes on a good engine, keeps a broken one disabled, and
// nothing works without it
static void test_enable(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int c = 0; c < 2; c++) {
        uint32_t widths = ((uint32_t)configs[c][0] << 8) | ((uint32_t)configs[c][1] << 16);

        fem_init(configs[c][0], configs[c][1]);
        CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK && refused(), "used without the test");
        CHECK(ecc_engine_enable(&fe, 0, &ecc) == ECC_FE_UNAVAILABLE && refused(), "no engine");

        for (uint32_t seed = 0; seed < 20; seed++) {
            fem_init(configs[c][0], configs[c][1]);
            fem_repeat_commands(64, seed);
            CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_ENGINE_ERROR, "repeated commands, seed %u", (unsigned)seed);
            CHECK(refused(), "enabled with repeated commands");
        }

        // a zero flag stuck at either value
        for (uint32_t zero = 0; zero < 2; zero++) {
            fem_init(configs[c][0], configs[c][1]);
            fem_force_status(widths | zero);
            CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_ENGINE_ERROR && refused(), "zero flag stuck at %u", (unsigned)zero);
            fem_force_status(0);
        }

        // wrong for one modulus only: the field of 2^255 - 19, the P-256 order, the
        // P-384 order (which only the P-384 signature uses)
        static const uint32_t moduli[] = { 0xffffffedu, 0xfc632551u, 0xccc52973u };
        for (int i = 0; i < 3; i++) {
            fem_init(configs[c][0], configs[c][1]);
            fem_break_modulus(moduli[i]);
            CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_ENGINE_ERROR && refused(), "wrong for modulus %08x",
                  (unsigned)moduli[i]);
            fem_break_modulus(0);
        }

        // and recovery: a good engine can be enabled afterwards
        CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_OK && !fe.fault, "enable again");
        field_engine_init(&fe, 1);
        CHECK(refused(), "field_engine_init() must clear the test result");
    }
}

// A result bit stuck in a word that only P-384 computes (P-256 and X25519 use the
// low 256 bits): the known answer test must see it
static void test_enable_wide_words(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int c = 0; c < 2; c++) {
        const int w = configs[c][0];
        unsigned long enabled = 0, cases = 0;

        for (int word = 256 / w; word < 384 / w; word++) {
            for (int bit = 0; bit < w; bit += w - 1) {
                for (int value = 0; value < 2; value++) {
                    fem_init(w, configs[c][1]);
                    fem_stick_bit(word, bit, value);
                    ecc_fe_result_t result = ecc_engine_enable(&fe, 1, &ecc);
                    fem_stick_bit(0, 0, -1);
                    CHECK(result == ECC_FE_ENGINE_ERROR && refused(), "%d bit words: word %d bit %d stuck at %d",
                          w, word, bit, value);
                    enabled += result == ECC_FE_OK;
                    cases++;
                }
            }
        }
        printf("%d bit words: stuck bit in the upper words, %lu of %lu enabled\n", w, enabled, cases);
    }
}

// A wrong status read disables the engine until it is enabled again
static void test_sticky_fault(void)
{
    uint8_t d[32] = { 0 }, out[64];
    d[31] = 3;
    setup(32, 4);
    fem_force_status(0xFFFFFFFFu);
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_ENGINE_ERROR, "faulty status");
    fem_force_status(0);
    CHECK(fe.fault && ecc_fe_public_key(&ecc, d, out) == ECC_FE_ENGINE_ERROR, "the fault must stay");
    CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_OK, "enable again");
    ecc_fe_init(&ecc, &fe, &ecc_fe_p256);
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "after enabling again");
}

// Field constants computed while the engine was wrong are not kept
static void test_constants_recomputed(void)
{
    uint8_t d[32] = { 0 }, out[64];
    d[31] = 3;
    for (uint32_t seed = 0; seed < 10; seed++) {
        setup(32, 4);
        fem_repeat_commands(1024, seed);
        CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_ENGINE_ERROR, "repeated commands");
        fem_repeat_commands(0, 0);
        CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "good engine again, seed %u", (unsigned)seed);
    }
}

// Registers of 256 bits (a build of the engine with narrow ones) are too small
// for P-384: it is unavailable there, and P-256 works
static void test_narrow_engine(void)
{
    uint8_t d[48] = { 0 }, out[96];

    curve = &ecc_fe_p256;
    setup(16, 4);
    d[31] = 1;
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "P-256 on a narrow engine");
    use_curve(&ecc_fe_p384);
    d[31] = 0;
    d[47] = 1;
    fem_stats_clear();
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_UNAVAILABLE && all_zero(out, 96), "P-384 on a narrow engine");
    CHECK(fem_stats()->trace_length == 0, "access");
    use_curve(&ecc_fe_p256);
}

static void report(const char *name, run_t run)
{
    const uint64_t *c = run.stats.commands;
    printf("  %-12s MUL %5llu ADD %5llu SUB %5llu CPY %4llu ZERO %2llu | engine %8llu cycles | "
           "CPU reads %5llu writes %5llu | estimate %8llu cycles = %5.1f ms at 100 MHz\n",
           name, (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2],
           (unsigned long long)c[3], (unsigned long long)c[4], (unsigned long long)run.stats.engine_cycles,
           (unsigned long long)run.stats.data_reads, (unsigned long long)run.stats.data_writes,
           (unsigned long long)run.elapsed, (double)run.elapsed / 1e5);
}

// Costs once the field constants are cached. The estimate assumes 10 cycles for the
// CPU to issue a command and 6 per data access, and nothing for its other work.
static void report_cost(void)
{
    uint8_t d[48], e[48], peer[96], out[96], hash[48], r[48], s[48];
    uint32_t state = 99;
    run_t run;

    fill(d, BYTES, &state);
    d[0] &= 0x7F;
    fill(e, BYTES, &state);
    e[0] &= 0x7F;
    fill(hash, BYTES, &state);
    fill(r, BYTES, &state);
    r[0] &= 0x7F;
    fill(s, BYTES, &state);
    s[0] &= 0x7F;
    CHECK(ecc_fe_public_key(&ecc, e, peer) == ECC_FE_OK, "key");
    ecc_fe_ecdsa_verify(&ecc, peer, hash, BYTES, r, s); // prepares the second modulus

    printf("P-%d, %d bit words:\n", 8 * BYTES, fe.word_bits);
    fem_stats_clear();
    CHECK(ecc_fe_public_key(&ecc, d, out) == ECC_FE_OK, "key");
    run.stats = *fem_stats();
    run.elapsed = fem_elapsed_cycles();
    report("public key", run);
    report("ECDH", measure_ecdh(d, peer));
    fem_stats_clear();
    CHECK(ecc_fe_ecdsa_verify(&ecc, peer, hash, BYTES, r, s) == ECC_FE_BAD_SIGNATURE, "verify");
    run.stats = *fem_stats();
    run.elapsed = fem_elapsed_cycles();
    report("ECDSA verify", run);
    ecc_fe_init(&ecc, &fe, curve);
    fem_stats_clear();
    CHECK(ecc_fe_validate_public_key(&ecc, peer) == ECC_FE_OK, "validate");
    run.stats = *fem_stats();
    run.elapsed = fem_elapsed_cycles();
    report("first use", run);
}

static uint8_t campaign_d[48], campaign_peer[96];

static int campaign_public_key(uint8_t *out, int first_use)
{
    ecc.have_p &= !first_use;
    return ecc_fe_public_key(&ecc, campaign_d, out) == ECC_FE_OK;
}

static int campaign_ecdh(uint8_t *out, int first_use)
{
    ecc.have_p &= !first_use;
    return ecc_fe_ecdh(&ecc, campaign_d, campaign_peer, out) == ECC_FE_OK;
}

typedef struct {
    uint8_t point[96], hash[48], r[48], s[48];
} signature_t;

// The first valid signature of the curve in a vector file
static int find_signature(int argc, char **argv, signature_t *sig)
{
    static char text[2048];

    for (int i = 1; i < argc; i++) {
        FILE *f = open_vectors(argv[i]);
        int ours = curve == &ecc_fe_p256;
        while (fgets(text, sizeof(text), f)) {
            char a[5][200];
            int expected;
            if (!strncmp(text, "CURVE ", 6)) {
                ours = strncmp(text + 6, "P-384", 5) ? curve == &ecc_fe_p256 : curve == &ecc_fe_p384;
            } else if (ours &&
                       sscanf(text, "VER %d %199s %199s %199s %199s %199s", &expected, a[0], a[1], a[2], a[3], a[4]) == 6 &&
                       expected == ECC_FE_OK && strlen(a[2]) == 2u * BYTES) {
                hex_to_bytes(a[0], sig->point, BYTES);
                hex_to_bytes(a[1], sig->point + BYTES, BYTES);
                hex_to_bytes(a[2], sig->hash, BYTES);
                hex_to_bytes(a[3], sig->r, BYTES);
                hex_to_bytes(a[4], sig->s, BYTES);
                fclose(f);
                return 1;
            }
        }
        fclose(f);
    }
    return 0;
}

static ecc_fe_result_t verify(const signature_t *sig)
{
    return ecc_fe_ecdsa_verify(&ecc, sig->point, sig->hash, BYTES, sig->r, sig->s);
}

// An input that must be refused: a signature for ecdsa_verify, or (validate) a
// public key for validate_public_key
static ecc_fe_result_t refused_input(const signature_t *sig, int validate)
{
    return validate ? ecc_fe_validate_public_key(&ecc, sig->point) : verify(sig);
}

// One flipped or stuck zero flag must not turn a refusal into OK: every command
// result and status read near the end of a verification, where the accept decisions
// are (the whole operation for a public key). Also bit 0 of a written word there,
// which for the key is the bit in which it is wrong: a key loaded once must not
// decide alone. NOT covered: the writes of the hash and s at the start of a
// verification.
static void accept_faults(const char *name, const signature_t *good, const signature_t *bad, int validate,
                          int word_bits)
{
    static const char *const names[] = { "flipped result", "flipped read", "flag stuck at 0", "flag stuck at 1",
                                         "flipped write" };
    unsigned long accepted[5] = { 0 };
    uint64_t first[5] = { 0 };

    fe.fault = 0;
    CHECK(verify(good) == ECC_FE_OK, "%s: valid signature", name);
    fem_save();
    fem_stats_clear();
    CHECK(refused_input(bad, validate) == (validate ? ECC_FE_BAD_PUBLIC_KEY : ECC_FE_BAD_SIGNATURE),
          "%s: without a fault", name);
    const fem_stats_t stats = *fem_stats();
    uint64_t commands = 0;
    for (int i = 0; i < FEM_OPS; i++) {
        commands += stats.commands[i];
    }

    for (int kind = 0; kind < 5; kind++) {
        const uint64_t count = kind == 0 ? commands : kind == 4 ? stats.data_writes : stats.data_reads;
        const uint64_t start = (validate || count < 64) ? 0 : count - 64;
        // a flag stuck from the start on as well
        for (uint64_t i = start ? start - 1 : 0; i < count; i++) {
            const uint64_t n = (start && i == start - 1) ? 0 : i;
            fem_restore();
            fe.fault = 0;
            ecc.have_p = ecc.have_n = 1; // a refusal drops them, which would move the indices
            if (kind == 4) {
                fem_fault(FEM_FAULT_WRITE, n, 0);
            } else if (kind < 2) {
                fem_fault(kind ? FEM_FAULT_READ : FEM_FAULT_RESULT, n, kind ? 0 : (uint32_t)word_bits - 1);
            } else {
                fem_stick_flag(n, kind - 2);
            }
            const ecc_fe_result_t result = refused_input(bad, validate);
            fem_fault(FEM_FAULT_NONE, 0, 0);
            if (result == ECC_FE_OK && !accepted[kind]++) {
                first[kind] = n;
            }
        }
    }
    fem_restore(); // no stuck flag any more
    for (int kind = 0; kind < 5; kind++) {
        CHECK(!accepted[kind], "%s: %s: accepted %lu times, first at index %llu", name, names[kind],
              accepted[kind], (unsigned long long)first[kind]);
    }
}

static void test_single_fault_accept(int argc, char **argv)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const char *const cases[] = { "wrong message", "altered r", "altered s", "point at infinity",
                                         "key off the curve" };
    signature_t good;

    CHECK(find_signature(argc, argv, &good), "no valid signature in the vector files");
    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        for (int k = 0; k < 5; k++) {
            signature_t sig = good;
            char name[80];
            if (k == 0) {
                sig.hash[BYTES - 1] ^= 1;
            } else if (k == 1) {
                sig.r[BYTES - 1] ^= 1;
            } else if (k == 2) {
                sig.s[BYTES - 1] ^= 1;
            } else if (k == 3) {
                // private key 1 and hash n - r: u1 G + u2 P is at infinity
                memcpy(sig.point, curve->gx, BYTES);
                memcpy(sig.point + BYTES, curve->gy, BYTES);
                int borrow = 0;
                for (int i = BYTES - 1; i >= 0; i--) {
                    int v = (int)curve->n[i] - sig.r[i] - borrow;
                    borrow = v < 0;
                    sig.hash[i] = (uint8_t)v;
                }
            } else {
                sig.point[2 * BYTES - 1] ^= 1;
            }
            snprintf(name, sizeof(name), "P-%d w%d %s", 8 * BYTES, configs[c][0], cases[k]);
            accept_faults(name, &good, &sig, k == 4, configs[c][0]);
        }
    }
}

// Every single fault at every index of one verification, each run started from the
// engine as a verification of the valid signature left it: stale registers then
// hold the values that lead to "valid". With first_use the field constants are
// computed in the run (first 1000 indices).
static void verify_campaign(const char *name, const signature_t *good, const signature_t *sig, int first_use,
                            int word_bits)
{
    static const char *const names[] = { "", "repeat", "lose", "result", "read", "write" };
    const ecc_fe_result_t expected = sig == good ? ECC_FE_OK : ECC_FE_BAD_SIGNATURE;
    unsigned long total = 0, accepted = 0, rejected = 0, errors = 0, dangerous = 0;

    fe.fault = 0;
    CHECK(verify(good) == ECC_FE_OK, "%s: valid signature", name);
    fem_save();
    ecc.have_p = ecc.have_n = !first_use;
    fem_stats_clear();
    CHECK(verify(sig) == expected, "%s: without a fault", name);
    const fem_stats_t stats = *fem_stats();
    uint64_t commands = 0;
    for (int i = 0; i < FEM_OPS; i++) {
        commands += stats.commands[i];
    }

    for (int kind = FEM_FAULT_REPEAT; kind <= FEM_FAULT_WRITE; kind++) {
        uint64_t count = kind == FEM_FAULT_REPEAT ? stats.own_source :
                         kind == FEM_FAULT_READ ? stats.data_reads :
                         kind == FEM_FAULT_WRITE ? stats.data_writes : commands;
        if (first_use && count > 1000) {
            count = 1000;
        }
        const int passes = kind == FEM_FAULT_READ ? 2 : 1;
        unsigned long shown = 0, wrong = 0;

        for (int pass = 0; pass < passes; pass++) {
            for (uint64_t n = 0; n < count; n++) {
                uint32_t bit = kind == FEM_FAULT_READ ? (pass ? (uint32_t)word_bits - 3 : 0)
                                                      : (uint32_t)(7 * n + 3) % (uint32_t)word_bits;
                fem_restore();
                fe.fault = 0;
                ecc.have_p = ecc.have_n = !first_use;
                fem_fault((fem_fault_t)kind, n, bit);
                ecc_fe_result_t result = verify(sig);
                fem_fault(FEM_FAULT_NONE, 0, 0);
                total++;
                accepted += result == ECC_FE_OK;
                rejected += result == ECC_FE_BAD_SIGNATURE;
                errors += result != ECC_FE_OK && result != ECC_FE_BAD_SIGNATURE;
                if (result == ECC_FE_OK && expected != ECC_FE_OK) {
                    dangerous++;
                    wrong++;
                    if (shown++ < 20) {
                        printf("  %s: ACCEPTED: %s at index %llu, bit %u, hit 0x%08x\n", name, names[kind],
                               (unsigned long long)n, (unsigned)bit, (unsigned)fem_hit());
                    }
                }
            }
        }
        if (wrong) {
            printf("  %s: %s: %lu accepted of %llu\n", name, names[kind], wrong, (unsigned long long)count * passes);
        }
    }
    printf("%s: %lu injections, valid %lu, invalid %lu, error %lu, INVALID ACCEPTED %lu (commands %llu, reads %llu, "
           "writes %llu)\n", name, total, accepted, rejected, errors, dangerous, (unsigned long long)commands,
           (unsigned long long)stats.data_reads, (unsigned long long)stats.data_writes);
    fflush(stdout);
}

// FAULT_CAMPAIGN=verify-P-256 or verify-P-384
static void run_verify_campaign(const char *which, int argc, char **argv)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const char *const cases[] = { "valid", "wrong message", "altered r", "altered s" };
    signature_t good;

    curve = strcmp(which, "verify-P-384") ? &ecc_fe_p256 : &ecc_fe_p384;
    CHECK(find_signature(argc, argv, &good), "no valid signature in the vector files");
    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        for (int first_use = 0; first_use < 2; first_use++) {
            for (int k = 0; k < 4; k++) {
                signature_t sig = good;
                char name[80];
                uint8_t *changed = k == 1 ? sig.hash : k == 2 ? sig.r : sig.s;
                if (k) {
                    changed[BYTES - 1] ^= 1;
                }
                snprintf(name, sizeof(name), "%s w%d %s%s", which, configs[c][0], cases[k],
                         first_use ? " first use" : "");
                verify_campaign(name, &good, k ? &sig : &good, first_use, configs[c][0]);
            }
        }
    }
}

// FAULT_CAMPAIGN=P-256 or P-384
static void run_campaign(const char *which)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint32_t state = 5;

    curve = strcmp(which, "P-384") ? &ecc_fe_p256 : &ecc_fe_p384;
    for (int c = 0; c < 2; c++) {
        for (int first_use = 0; first_use < 2; first_use++) {
            char name[80];
            setup(configs[c][0], configs[c][1]);
            fill(campaign_d, BYTES, &state);
            campaign_d[0] &= 0x7F;
            CHECK(ecc_fe_public_key(&ecc, campaign_d, campaign_peer) == ECC_FE_OK, "peer");
            fill(campaign_d, BYTES, &state);
            campaign_d[0] &= 0x7F;
            snprintf(name, sizeof(name), "%s w%d public key%s", which, configs[c][0], first_use ? " first use" : "");
            campaign(name, campaign_public_key, 2 * BYTES, configs[c][0], &fe, first_use);
            snprintf(name, sizeof(name), "%s w%d ECDH%s", which, configs[c][0], first_use ? " first use" : "");
            campaign(name, campaign_ecdh, BYTES, configs[c][0], &fe, first_use);
        }
    }
}

int main(int argc, char **argv)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const ecc_fe_curve_t *const curves[] = { &ecc_fe_p256, &ecc_fe_p384 };

    if (argc < 2) {
        printf("usage: %s vectors...\n", argv[0]);
        return 2;
    }
    if (getenv("FAULT_CAMPAIGN")) {
        if (!strncmp(getenv("FAULT_CAMPAIGN"), "verify-", 7)) {
            run_verify_campaign(getenv("FAULT_CAMPAIGN"), argc, argv);
        } else {
            run_campaign(getenv("FAULT_CAMPAIGN"));
        }
        return test_report("ecc_fe_test");
    }
    for (int i = 0; i < 2; i++) {
        unsigned long cases = 0;
        setup(configs[i][0], configs[i][1]);
        for (int a = 1; a < argc; a++) {
            cases += run_file(argv[a]);
        }
        printf("%d bit words: %lu cases\n", configs[i][0], cases);
        for (int c = 0; c < 2; c++) {
            use_curve(curves[c]);
            test_constant_trace();
            report_cost();
        }
        CHECK(fem_stats()->undefined == 0, "unpredictable operations");
    }
    curve = &ecc_fe_p256;
    test_errors();
    for (int c = 0; c < 2; c++) {
        curve = curves[c];
        test_repeated_commands();
        test_single_faults();
        test_lost_command_at_infinity();
        test_single_fault_accept(argc, argv);
    }
    curve = &ecc_fe_p256;
    test_enable();
    test_enable_wide_words();
    test_sticky_fault();
    test_constants_recomputed();
    test_narrow_engine();
    return test_report("ecc_fe_test");
}
