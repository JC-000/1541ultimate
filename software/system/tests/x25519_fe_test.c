/*
 * x25519_fe_test.c
 *
 * Tests of software/system/x25519_fe.c on the model of the field engine: the vector
 * files given as arguments (gen_x25519_vectors.py), the error paths, repeated
 * engine commands, that the engine accesses do not depend on a private key, and the
 * cost of each operation.
 *
 * With ATTACK_PEERS=<file of gen_x25519_vectors.py --attack> it runs the faults with
 * peer values chosen to fit them instead; with SHARDS and SHARD also set, the full
 * campaign with those peers (slow).
 */
#include "ecc_engine.h"
#include "x25519_fe.h"
#include "field_engine_model.h"
#include "test_util.h"
#include "fault_campaign.h"

static x25519_fe_t x25519;
static field_engine_t fe;
static ecc_fe_t work;

static void setup(int word_bits, int stride_bits)
{
    fem_init(word_bits, stride_bits);
    CHECK(ecc_engine_enable(&fe, 1, &work) == ECC_FE_OK, "enable");
    x25519_fe_init(&x25519, &fe);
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

// Hexadecimal text to 32 bytes, in the order written
static void bytes_of(const char *hex, uint8_t *out)
{
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        if (strlen(hex) != 64 || sscanf(hex + 2 * i, "%2x", &v) != 1) {
            printf("bad byte string: %s\n", hex);
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
}

static void iterate(int count, const uint8_t *expected)
{
    uint8_t k[32] = { 9 }, u[32] = { 9 }, out[32];

    for (int i = 0; i < count; i++) {
        CHECK(x25519_fe_shared_secret(&x25519, k, u, out) == ECC_FE_OK, "iteration %d", i);
        memcpy(u, k, 32);
        memcpy(k, out, 32);
    }
    CHECK(!memcmp(k, expected, 32), "after %d iterations", count);
}

static unsigned long run_file(const char *name)
{
    FILE *f = open_vectors(name);
    static char text[512];
    unsigned long line = 0, cases = 0;

    while (fgets(text, sizeof(text), f)) {
        char kind[8], a[3][100];
        int expected;
        uint8_t d[32], u[32], value[32], out[32];

        line++;
        if (text[0] == '#') {
            continue;
        }
        cases++;
        if (sscanf(text, "ITER %d %99s", &expected, a[0]) == 2) {
            bytes_of(a[0], value);
            iterate(expected, value);
            continue;
        }
        int n = sscanf(text, "%7s %d %99s %99s %99s", kind, &expected, a[0], a[1], a[2]);
        memset(out, 0xAA, sizeof(out));
        if (!strcmp(kind, "PUB") && n == 4) {
            bytes_of(a[0], d);
            bytes_of(a[1], value);
            int result = x25519_fe_public_key(&x25519, d, out);
            CHECK(result == expected, "%s:%lu: public key result %d", name, line, result);
        } else if (!strcmp(kind, "DH") && n == 5) {
            bytes_of(a[0], d);
            bytes_of(a[1], u);
            bytes_of(a[2], value);
            int result = x25519_fe_shared_secret(&x25519, d, u, out);
            CHECK(result == expected, "%s:%lu: shared secret result %d", name, line, result);
        } else {
            CHECK(0, "%s:%lu: bad line", name, line);
            continue;
        }
        CHECK(!memcmp(out, value, 32), "%s:%lu: value", name, line);
        CHECK(registers_clear(), "%s:%lu: registers not wiped", name, line);
    }
    fclose(f);
    CHECK(cases > 0, "%s: empty", name);
    return cases;
}

static void fill(uint8_t *p, size_t n, uint32_t *state)
{
    while (n--) {
        *state = *state * 1664525u + 1013904223u;
        *p++ = (uint8_t)(*state >> 24);
    }
}

// The engine accesses with a private key must be the same for every key
static void test_constant_trace(void)
{
    uint8_t d[32] = { 0 }, peer[32], out[32];
    uint32_t state = 11;

    CHECK(x25519_fe_public_key(&x25519, d, peer) == ECC_FE_OK, "key");
    for (int dh = 0; dh < 2; dh++) {
        uint64_t hash = 0, length = 0, cycles = 0, elapsed = 0, data = 0;
        int data_differs = 0;
        for (int i = 0; i < 40; i++) {
            memset(d, i == 1 ? 0xFF : 0, 32);
            if (i > 1) {
                fill(d, 32, &state);
            }
            fem_stats_clear();
            ecc_fe_result_t r = dh ? x25519_fe_shared_secret(&x25519, d, peer, out)
                                   : x25519_fe_public_key(&x25519, d, out);
            CHECK(r == ECC_FE_OK, "result");
            if (i == 0) {
                hash = fem_stats()->trace_hash;
                length = fem_stats()->trace_length;
                cycles = fem_stats()->engine_cycles;
                elapsed = fem_elapsed_cycles();
                data = fem_stats()->data_hash;
            }
            CHECK(fem_stats()->trace_hash == hash && fem_stats()->trace_length == length, "key %d: different accesses", i);
            CHECK(fem_stats()->engine_cycles == cycles && fem_elapsed_cycles() == elapsed, "key %d: different time", i);
            data_differs += fem_stats()->data_hash != data;
        }
        CHECK(data_differs > 30, "the data written should differ");
    }
}

static void test_errors(void)
{
    uint8_t d[32] = { 1 }, u[32] = { 9 }, out[32];
    field_engine_t none;

    fem_init(32, 4);
    CHECK(field_engine_init(&none, 0) == FIELD_ENGINE_UNAVAILABLE, "no engine");
    for (int i = 0; i < 2; i++) {
        x25519_fe_init(&x25519, &none);
        if (i) { // an engine that has not passed the known answer test
            CHECK(field_engine_init(&none, 1) == FIELD_ENGINE_OK, "init");
        }
        fem_stats_clear();
        memset(out, 0xAA, 32);
        CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_UNAVAILABLE && all_zero(out, 32), "public key");
        memset(out, 0xAA, 32);
        CHECK(x25519_fe_shared_secret(&x25519, d, u, out) == ECC_FE_UNAVAILABLE && all_zero(out, 32), "shared");
        CHECK(fem_stats()->trace_length == 0, "access without a usable engine");
    }

    setup(32, 4);
    fem_force_status(0xFFFFFFFFu);
    memset(out, 0xAA, 32);
    CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_ENGINE_ERROR && all_zero(out, 32), "faulty engine");
    fem_force_status(0);

    setup(16, 4); // 256 bit registers are wide enough
    CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_OK, "narrow engine");
}

// Commands executed twice: a result is right or an error, never wrong with OK
static void test_repeated_commands(void)
{
    static const uint32_t rates[] = { 1, 4, 64, 1024 }; // of 65536 commands
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t d[32], peer[32], good[32], z[32], out[32];
    unsigned long errors = 0, right = 0;
    uint32_t state = 23;

    for (int c = 0; c < 2; c++) {
        for (int r = 0; r < 4; r++) {
            for (int i = 0; i < repeat_keys(40); i++) {
                setup(configs[c][0], configs[c][1]);
                fill(d, 32, &state);
                fill(peer, 32, &state);
                CHECK(x25519_fe_public_key(&x25519, d, good) == ECC_FE_OK, "key");
                CHECK(x25519_fe_shared_secret(&x25519, d, peer, z) == ECC_FE_OK, "shared");

                for (int dh = 0; dh < 2; dh++) {
                    fem_repeat_commands(rates[r], (uint32_t)(1000 * dh + i));
                    int result = dh ? x25519_fe_shared_secret(&x25519, d, peer, out)
                                    : x25519_fe_public_key(&x25519, d, out);
                    fem_repeat_commands(0, 0);
                    CHECK(result == ECC_FE_OK ? !memcmp(out, dh ? z : good, 32) : all_zero(out, 32),
                          "rate %u, case %d: wrong value, result %d", (unsigned)rates[r], i, result);
                    errors += result != ECC_FE_OK;
                    right += result == ECC_FE_OK;
                }
            }
        }
    }
    printf("repeated commands: %lu errors, %lu right\n", errors, right);
    CHECK(errors > 100 && right > 50, "the injection had no effect");
}

// One fault of 'kind' at each index in first .. last-1, in turn. A result is right or
// an error with a cleared output, never wrong with OK. Returns the number of the
// latter.
static unsigned long one_fault_each(fem_fault_t kind, uint64_t first, uint64_t last, uint32_t bit, int dh,
                                    const uint8_t *d, const uint8_t *peer, const uint8_t *good)
{
    uint8_t out[32];
    unsigned long wrong = 0;
    int cached = 0;

    for (uint64_t n = first; n < last; n++) {
        if (!cached) { // an error drops the constants of the field: compute them again
            fe.fault = 0; // sticky after a damaged status read
            CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_OK, "good engine");
        }
        fem_fault(kind, n, bit);
        ecc_fe_result_t result = dh ? x25519_fe_shared_secret(&x25519, d, peer, out)
                                    : x25519_fe_public_key(&x25519, d, out);
        fem_fault(FEM_FAULT_NONE, 0, 0);
        cached = result == ECC_FE_OK;
        int bad = result == ECC_FE_OK ? memcmp(out, good, 32) != 0 : !all_zero(out, 32);
        CHECK(!bad, "fault %d at %llu, bit %u, %s: wrong value, result %d", (int)kind, (unsigned long long)n,
              (unsigned)bit, dh ? "shared secret" : "public key", (int)result);
        wrong += bad;
    }
    return wrong;
}

// The keys of the single fault tests, their results, and how many events of each
// kind one operation has
typedef struct {
    uint8_t d[32], peer[32], good[2][32];
    fem_stats_t stats[2];
} fault_case_t;

static void fault_case(fault_case_t *f)
{
    for (int i = 0; i < 32; i++) {
        f->d[i] = (uint8_t)(7 * i + 3);
        f->peer[i] = (uint8_t)(11 * i + 5);
    }
    CHECK(x25519_fe_public_key(&x25519, f->d, f->good[0]) == ECC_FE_OK, "key");
    for (int dh = 0; dh < 2; dh++) {
        fem_stats_clear();
        CHECK((dh ? x25519_fe_shared_secret(&x25519, f->d, f->peer, f->good[1])
                  : x25519_fe_public_key(&x25519, f->d, f->good[0])) == ECC_FE_OK, "result");
        f->stats[dh] = *fem_stats();
    }
}

// Every command of an operation that changes anything when repeated, repeated once
static void test_each_command_repeated(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    fault_case_t f;

    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        fault_case(&f);
        for (int dh = 0; dh < 2; dh++) {
            unsigned long wrong = one_fault_each(FEM_FAULT_REPEAT, 0, f.stats[dh].own_source, 0, dh,
                                                 f.d, f.peer, f.good[dh]);
            printf("%d bit words, %s: %llu single repeats, %lu wrong\n", configs[c][0],
                   dh ? "shared secret" : "public key", (unsigned long long)f.stats[dh].own_source, wrong);
        }
    }
}

// Single faults on the way of the result out of the engine (the last commands and
// every read) and of the peer value into it (the writes before the ladder: modulus,
// u and constants)
static void test_single_faults(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    fault_case_t f;

    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        fault_case(&f);
        const uint32_t w = (uint32_t)configs[c][0];
        for (int dh = 0; dh < 2; dh++) {
            uint64_t commands = 0, reads = f.stats[dh].data_reads;
            for (int i = 0; i < FEM_OPS; i++) {
                commands += f.stats[dh].commands[i];
            }
            unsigned long wrong = 0;
            for (uint32_t bit = 0; bit < w; bit += w - 3) {
                wrong += one_fault_each(FEM_FAULT_LOSE, commands - 80, commands, bit, dh, f.d, f.peer, f.good[dh]);
                wrong += one_fault_each(FEM_FAULT_RESULT, commands - 80, commands, bit, dh, f.d, f.peer, f.good[dh]);
                wrong += one_fault_each(FEM_FAULT_READ, 0, reads, bit, dh, f.d, f.peer, f.good[dh]);
                // modulus, m', word count, R^2, u, 121665, 2 * 486662, the number 1
                wrong += one_fault_each(FEM_FAULT_WRITE, 0, 6 * (256 / w) + 2, bit, dh, f.d, f.peer, f.good[dh]);
            }
            printf("%d bit words, %s: single faults, %lu wrong\n", configs[c][0],
                   dh ? "shared secret" : "public key", wrong);
        }
    }
}

// The start of the ladder, which its relation does not cover: every command up to
// past the first step lost, and every bit of the writes up to past the first swap word
static void test_first_step_faults(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    fault_case_t f;

    for (int c = 0; c < 2; c++) {
        setup(configs[c][0], configs[c][1]);
        fault_case(&f);
        const uint32_t w = (uint32_t)configs[c][0];
        for (int dh = 0; dh < 2; dh++) {
            unsigned long wrong = one_fault_each(FEM_FAULT_LOSE, 0, 80, 0, dh, f.d, f.peer, f.good[dh]);
            for (uint32_t bit = 0; bit < w; bit++) {
                wrong += one_fault_each(FEM_FAULT_WRITE, 0, 8 * (256 / w) + 8, bit, dh, f.d, f.peer, f.good[dh]);
            }
            printf("%d bit words, %s: faults at the start of the ladder, %lu wrong\n", configs[c][0],
                   dh ? "shared secret" : "public key", wrong);
        }
    }
}

// Field constants computed while the engine was wrong are not kept
static void test_constants_recomputed(void)
{
    uint8_t d[32] = { 3 }, out[32];
    for (uint32_t seed = 0; seed < 10; seed++) {
        setup(32, 4);
        fem_repeat_commands(1024, seed);
        CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_ENGINE_ERROR, "repeated commands");
        fem_repeat_commands(0, 0);
        CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_OK, "good engine again, seed %u", (unsigned)seed);
    }
}

static void report(const char *name)
{
    const fem_stats_t *s = fem_stats();
    uint64_t elapsed = fem_elapsed_cycles();
    printf("  %-13s MUL %5llu ADD %5llu SUB %5llu CPY %4llu ZERO %2llu | engine %8llu cycles | "
           "CPU reads %5llu writes %5llu | estimate %8llu cycles = %5.1f ms at 100 MHz\n",
           name, (unsigned long long)s->commands[0], (unsigned long long)s->commands[1],
           (unsigned long long)s->commands[2], (unsigned long long)s->commands[3],
           (unsigned long long)s->commands[4], (unsigned long long)s->engine_cycles,
           (unsigned long long)s->data_reads, (unsigned long long)s->data_writes,
           (unsigned long long)elapsed, (double)elapsed / 1e5);
}

static void report_cost(void)
{
    uint8_t d[32], e[32], peer[32], out[32];
    uint32_t state = 99;

    fill(d, 32, &state);
    fill(e, 32, &state);
    CHECK(x25519_fe_public_key(&x25519, e, peer) == ECC_FE_OK, "key");
    printf("X25519, %d bit words:\n", fe.word_bits);
    fem_stats_clear();
    CHECK(x25519_fe_public_key(&x25519, d, out) == ECC_FE_OK, "key");
    report("public key");
    fem_stats_clear();
    CHECK(x25519_fe_shared_secret(&x25519, d, peer, out) == ECC_FE_OK, "shared");
    report("shared secret");
}

typedef struct {
    int bit; // flipped in a24 = 121665; -1: its conversion is lost, so a24 = 0
    uint8_t u[32];
} attack_peer_t;

static attack_peer_t attack_peers[64];
static int num_attack_peers;

static void load_attack_peers(const char *name)
{
    FILE *f = open_vectors(name);
    char text[128], hex[100];

    while (fgets(text, sizeof(text), f)) {
        attack_peer_t *p = &attack_peers[num_attack_peers];
        CHECK(num_attack_peers < 64 && sscanf(text, "A24 %d %99s", &p->bit, hex) == 2, "%s: bad line", name);
        bytes_of(hex, p->u);
        num_attack_peers++;
    }
    fclose(f);
    CHECK(num_attack_peers >= 8, "%s: too few peers", name);
}

// One key for each value of the clamped key modulo 3, which is what a peer of
// order 3 can learn. 256 = 1 modulo 3, so it is the sum of the bytes.
static void keys_by_residue(uint8_t keys[3][32])
{
    uint32_t state = 77;
    unsigned found = 0;

    while (found != 7) {
        uint8_t d[32], k[32];
        unsigned residue = 0;

        fill(d, 32, &state);
        memcpy(k, d, 32);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        for (int i = 0; i < 32; i++) {
            residue += k[i];
        }
        memcpy(keys[residue % 3], d, 32);
        found |= 1u << (residue % 3);
    }
}

// The data read in which faulted() also flips the zero flag, none by default
static uint64_t flipped_read = UINT64_MAX;

// The shared secret of 'd' and 'u' with one fault, from the saved engine state
static ecc_fe_result_t faulted(const uint8_t *d, const uint8_t *u, fem_fault_t kind, uint64_t n, uint32_t bit,
                               uint8_t *out)
{
    fem_restore();
    fe.fault = 0;
    x25519.have_p = 1;
    fem_fault(kind, n, bit);
    fem_flip_flag(flipped_read); // after fem_restore(), which would disarm it
    const ecc_fe_result_t result = x25519_fe_shared_secret(&x25519, d, u, out);
    fem_fault(FEM_FAULT_NONE, 0, 0);
    return result;
}

// The place of the fault the peer was built for: the second write of the word of U0
// (register 20) with the bit, a24 after u; or the conversion of a24,
// MUL(15, 20, R^2). UINT64_MAX when the driver has changed.
static uint64_t a24_fault_place(const uint8_t *d, const attack_peer_t *peer, uint32_t w)
{
    const uint32_t stride = w == 32 ? 4 : 5; // as in the configurations
    const uint32_t wanted = peer->bit < 0
                                ? FIELD_ENGINE_CMD(FIELD_ENGINE_OP_MUL, 15, 20, FIELD_ENGINE_REG_R2)
                                : (20u << (stride + 2)) + 4 * ((uint32_t)peer->bit / w);
    const fem_fault_t kind = peer->bit < 0 ? FEM_FAULT_LOSE : FEM_FAULT_WRITE;
    uint8_t out[32];
    int left = peer->bit < 0 ? 1 : 2;

    for (uint64_t n = 0; n < 200; n++) {
        faulted(d, peer->u, kind, n, 0, out);
        if (fem_hit() == wanted && !--left) {
            return n;
        }
    }
    return UINT64_MAX;
}

// The fault of a24 and, as a second fault, any one zero flag flipped: the check of
// a24 decides on two differences computed apart, so this gives no wrong value either
static void test_a24_fault_and_flag(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t keys[3][32], good[32], out[32];

    keys_by_residue(keys);
    for (int c = 0; c < 2; c++) {
        const uint32_t w = (uint32_t)configs[c][0];
        unsigned long faults = 0, wrong = 0;

        setup(configs[c][0], configs[c][1]);
        CHECK(x25519_fe_public_key(&x25519, keys[0], out) == ECC_FE_OK, "key");
        fem_save();
        for (int p = 0; p < num_attack_peers; p++) {
            const attack_peer_t *peer = &attack_peers[p];
            const fem_fault_t kind = peer->bit < 0 ? FEM_FAULT_LOSE : FEM_FAULT_WRITE;
            const uint32_t bit = peer->bit < 0 ? 0 : (uint32_t)peer->bit % w;
            const uint64_t place = a24_fault_place(keys[0], peer, w);

            CHECK(place != UINT64_MAX, "w%u, peer %d: place of the fault not found", (unsigned)w, p);
            for (int i = 0; i < 3; i++) {
                const ecc_fe_result_t clean = faulted(keys[i], peer->u, FEM_FAULT_NONE, 0, 0, good);
                fem_restore(); // the counts too
                const uint64_t before = fem_stats()->data_reads;
                faulted(keys[i], peer->u, kind, place, bit, out);
                const uint64_t reads = fem_stats()->data_reads - before + 16; // more when a check passes
                for (uint64_t n = 0; n < reads; n++) {
                    flipped_read = n;
                    const ecc_fe_result_t result = faulted(keys[i], peer->u, kind, place, bit, out);
                    flipped_read = UINT64_MAX;
                    wrong += result == ECC_FE_OK && (clean != ECC_FE_OK || memcmp(out, good, 32) != 0);
                    faults++;
                }
            }
        }
        printf("%u bit words: %lu faults of a24 with a flipped zero flag, %lu wrong\n", (unsigned)w, faults, wrong);
        CHECK(!wrong, "w%u: a24 fault and a flipped flag: wrong value reported OK %lu times", (unsigned)w, wrong);
    }
}

// A fault of a24 (or of anything else before the ladder) with a peer of small order
// on the curve that fault makes: no wrong value with OK, and no result that differs
// between keys
static void test_a24_faults(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t keys[3][32], good[3][32], out[32];
    ecc_fe_result_t clean[3];

    keys_by_residue(keys);
    for (int c = 0; c < 2; c++) {
        const uint32_t w = (uint32_t)configs[c][0];
        unsigned long faults = 0, wrong = 0, differ = 0;

        setup(configs[c][0], configs[c][1]);
        CHECK(x25519_fe_public_key(&x25519, keys[0], out) == ECC_FE_OK, "key"); // prepares p, wipes
        fem_save();
        for (int p = 0; p < num_attack_peers; p++) {
            const attack_peer_t *peer = &attack_peers[p];
            const fem_fault_t kind = peer->bit < 0 ? FEM_FAULT_LOSE : FEM_FAULT_WRITE;
            const uint32_t bit = peer->bit < 0 ? 0 : (uint32_t)peer->bit % w;
            // every write, or command, before the ladder and in its first step, which is
            // the same for every key (bit 254). Later steps are not: see FAULT_CAMPAIGN.
            const uint64_t places = peer->bit < 0 ? 33 : 8 * (256 / w) + 8;

            for (int i = 0; i < 3; i++) {
                clean[i] = faulted(keys[i], peer->u, FEM_FAULT_NONE, 0, 0, good[i]);
            }
            for (uint64_t n = 0; n < places; n++) {
                ecc_fe_result_t result[3];
                for (int i = 0; i < 3; i++) {
                    result[i] = faulted(keys[i], peer->u, kind, n, bit, out);
                    const int bad = result[i] == ECC_FE_OK
                                        ? clean[i] != ECC_FE_OK || memcmp(out, good[i], 32) != 0
                                        : !all_zero(out, 32);
                    wrong += bad;
                    faults++;
                }
                if ((result[0] != result[1] || result[0] != result[2]) && differ++ < 20) {
                    printf("  peer %d (a24 bit %d), %s %llu: results %d %d %d\n", p, peer->bit,
                           kind == FEM_FAULT_LOSE ? "command" : "write", (unsigned long long)n, (int)result[0],
                           (int)result[1], (int)result[2]);
                }
            }
        }
        printf("%u bit words: %lu faults with a chosen peer, %lu wrong, %lu places where the result tells the key\n",
               (unsigned)w, faults, wrong, differ);
        CHECK(!wrong, "w%u: wrong value reported OK %lu times", (unsigned)w, wrong);
        CHECK(!differ, "w%u: the result depends on the key at %lu places", (unsigned)w, differ);
    }
}

// u = 0, 1, p - 1, p, p + 1 and the two points of order 8: small order on the curve
// itself and its twist
static const char *const small_order[] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
};

// A peer of small order, also with bit 255 set, is refused without a use of the
// engine, so that no fault in the ladder or in the quotient can turn the all zero
// secret into another one. And the faults that did: one wrong result among the last
// commands of an operation.
static void test_small_order_peers(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint8_t keys[3][32], peer[32], u[32], out[32];

    keys_by_residue(keys);
    memset(peer, 9, sizeof(peer));
    for (int c = 0; c < 2; c++) {
        unsigned long wrong = 0, faults = 0;
        uint64_t commands = 0;

        setup(configs[c][0], configs[c][1]);
        CHECK(x25519_fe_public_key(&x25519, keys[0], out) == ECC_FE_OK, "key"); // prepares p
        fem_stats_clear();
        CHECK(x25519_fe_shared_secret(&x25519, keys[0], peer, out) == ECC_FE_OK, "shared");
        for (int i = 0; i < FEM_OPS; i++) {
            commands += fem_stats()->commands[i];
        }
        fem_save();
        for (int p = 0; p < 2 * (int)(sizeof(small_order) / sizeof(small_order[0])); p++) {
            bytes_of(small_order[p / 2], u);
            u[31] |= (uint8_t)((p & 1) << 7);
            fem_stats_clear();
            memset(out, 0xAA, sizeof(out));
            CHECK(x25519_fe_shared_secret(&x25519, keys[0], u, out) == ECC_FE_BAD_PUBLIC_KEY && all_zero(out, 32),
                  "small order peer %d not refused", p);
            CHECK(fem_stats()->trace_length == 0, "small order peer %d reached the engine", p);
            for (int i = 0; i < 3; i++) {
                for (uint64_t n = commands - 100; n < commands; n++) {
                    const ecc_fe_result_t result = faulted(keys[i], u, FEM_FAULT_RESULT, n, 11, out);
                    wrong += result == ECC_FE_OK || !all_zero(out, 32);
                    faults++;
                }
            }
        }
        printf("%d bit words: %lu faults with a small order peer, %lu wrong\n", configs[c][0], faults, wrong);
        CHECK(!wrong, "w%d: small order peer and one fault: OK or output %lu times", configs[c][0], wrong);
    }
}

// Every fault of the model at every index, for the peers of the attack vectors and
// those above, each with the three keys. Every bit of the writes before the ladder
// (modulus, m', word count, the number 1, R^2, u, the constants), which also
// covers a wrong value of each of those. SHARD=i with SHARDS=n splits the peers.
static void peer_campaign(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const char *const names[] = { "", "repeat", "lose", "result", "read", "write" };
    const int shard = atoi(getenv("SHARD")), shards = atoi(getenv("SHARDS"));
    const int small = (int)(sizeof(small_order) / sizeof(small_order[0]));
    uint8_t keys[3][32], good[32], out[32], u[32];
    unsigned long total = 0, total_wrong = 0;

    keys_by_residue(keys);
    for (int c = 0; c < 2; c++) {
        const uint32_t w = (uint32_t)configs[c][0];
        setup(configs[c][0], configs[c][1]);
        CHECK(x25519_fe_public_key(&x25519, keys[0], out) == ECC_FE_OK, "key");
        fem_save();
        for (int p = shard; p < num_attack_peers + small; p += shards) {
            if (p < num_attack_peers) {
                memcpy(u, attack_peers[p].u, 32);
            } else {
                bytes_of(small_order[p - num_attack_peers], u);
            }
            for (int i = 0; i < 3; i++) {
                for (int first_use = 0; first_use < 2; first_use++) {
                    fem_restore();
                    fe.fault = 0;
                    x25519.have_p = !first_use;
                    const fem_stats_t before = *fem_stats();
                    const ecc_fe_result_t clean = x25519_fe_shared_secret(&x25519, keys[i], u, good);
                    const fem_stats_t after = *fem_stats();
                    uint64_t commands = 0;
                    for (int op = 0; op < FEM_OPS; op++) {
                        commands += after.commands[op] - before.commands[op];
                    }
                    const uint64_t counts[] = { 0, after.own_source - before.own_source, commands, commands,
                                                after.data_reads - before.data_reads,
                                                after.data_writes - before.data_writes };
                    for (int kind = FEM_FAULT_REPEAT; kind <= FEM_FAULT_WRITE; kind++) {
                        uint64_t count = counts[kind];
                        if (first_use && count > 600) {
                            count = 600;
                        }
                        for (uint64_t n = 0; n < count; n++) {
                            const uint32_t moving = (uint32_t)(7 * n + 3) % w;
                            const int every = kind == FEM_FAULT_WRITE && n < 8 * (256 / w) + 8 && !first_use;
                            const uint32_t passes = every ? w : kind == FEM_FAULT_READ ? 2 : 1;
                            for (uint32_t pass = 0; pass < passes; pass++) {
                                const uint32_t bit = every ? pass : kind == FEM_FAULT_READ ? pass * (w - 3) : moving;
                                fem_restore();
                                fe.fault = 0;
                                x25519.have_p = !first_use;
                                fem_fault((fem_fault_t)kind, n, bit);
                                const ecc_fe_result_t result = x25519_fe_shared_secret(&x25519, keys[i], u, out);
                                fem_fault(FEM_FAULT_NONE, 0, 0);
                                total++;
                                if (result == ECC_FE_OK ? clean != ECC_FE_OK || memcmp(out, good, 32) != 0
                                                        : !all_zero(out, 32)) {
                                    if (total_wrong++ < 40) {
                                        printf("  WRONG: w%u peer %d key %d first use %d: %s at %llu of %llu, bit %u, "
                                               "hit 0x%08x, result %d, without the fault %d\n", (unsigned)w, p, i,
                                               first_use, names[kind], (unsigned long long)n,
                                               (unsigned long long)count, (unsigned)bit, (unsigned)fem_hit(),
                                               (int)result, (int)clean);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            printf("w%u peer %d done: %lu faults so far, %lu wrong\n", (unsigned)w, p, total, total_wrong);
            fflush(stdout);
        }
    }
    printf("shard %d of %d: %lu single faults with a chosen peer, %lu wrong with OK or output\n", shard, shards,
           total, total_wrong);
    CHECK(!total_wrong, "%lu wrong", total_wrong);
}

static uint8_t campaign_d[32], campaign_peer[32];

static int campaign_public_key(uint8_t *out, int first_use)
{
    x25519.have_p &= !first_use;
    return x25519_fe_public_key(&x25519, campaign_d, out) == ECC_FE_OK;
}

static int campaign_shared(uint8_t *out, int first_use)
{
    x25519.have_p &= !first_use;
    return x25519_fe_shared_secret(&x25519, campaign_d, campaign_peer, out) == ECC_FE_OK;
}

static void run_campaign(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    uint32_t state = 5;

    fill(campaign_d, 32, &state);
    fill(campaign_peer, 32, &state);
    for (int c = 0; c < 2; c++) {
        for (int first_use = 0; first_use < 2; first_use++) {
            char name[80];
            setup(configs[c][0], configs[c][1]);
            snprintf(name, sizeof(name), "X25519 w%d public key%s", configs[c][0], first_use ? " first use" : "");
            campaign(name, campaign_public_key, 32, configs[c][0], &fe, first_use);
            snprintf(name, sizeof(name), "X25519 w%d shared%s", configs[c][0], first_use ? " first use" : "");
            campaign(name, campaign_shared, 32, configs[c][0], &fe, first_use);
        }
    }
}

int main(int argc, char **argv)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    if (getenv("ATTACK_PEERS")) {
        load_attack_peers(getenv("ATTACK_PEERS"));
        if (getenv("SHARDS")) {
            peer_campaign();
            return test_report("x25519_fe_test");
        }
        test_a24_faults();
        test_a24_fault_and_flag();
        test_small_order_peers();
        return test_report("x25519_fe_test");
    }
    if (argc < 2) {
        printf("usage: %s vectors...\n", argv[0]);
        return 2;
    }
    if (getenv("FAULT_CAMPAIGN")) {
        run_campaign();
        return test_report("x25519_fe_test");
    }
    for (int i = 0; i < 2; i++) {
        unsigned long cases = 0;
        setup(configs[i][0], configs[i][1]);
        for (int a = 1; a < argc; a++) {
            cases += run_file(argv[a]);
        }
        printf("%d bit words: %lu cases\n", configs[i][0], cases);
        test_constant_trace();
        report_cost();
        CHECK(fem_stats()->undefined == 0, "unpredictable operations");
    }
    test_errors();
    test_repeated_commands();
    test_each_command_repeated();
    test_single_faults();
    test_first_step_faults();
    test_constants_recomputed();
    return test_report("x25519_fe_test");
}
