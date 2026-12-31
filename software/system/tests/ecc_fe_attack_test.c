/*
 * ecc_fe_attack_test.c
 *
 * Single engine faults against inputs that were chosen to fit them
 * (gen_ecc_attack_vectors.py): forged signatures and points off the curve. None of
 * them may give OK, with any fault. The other fault campaigns use fixed inputs,
 * which a damaged engine refuses by chance.
 *
 * Without ATTACK_CAMPAIGN only the fault each input was built for is injected; with
 * ATTACK_CAMPAIGN=P-256 or P-384, every fault of the model at every place.
 */
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "test_util.h"

#define MAX_FORGES 16
#define MAX_POINTS 800

typedef struct {
    char kind[8];
    int bit;
    uint8_t point[96], hash[48], r[48], s[48];
} input_t;

static ecc_fe_t ecc;
static field_engine_t fe;
static const ecc_fe_curve_t *curve;
#define BYTES ((size_t)curve->bytes)

static input_t valid, forges[MAX_FORGES], points[MAX_POINTS];
static input_t shared_q; // hash = a, s = b of the "Q" line
static int num_forges, num_points;
static uint8_t private_key[48];

static void load(const char *file, const ecc_fe_curve_t *c)
{
    static char line[2048];
    FILE *f = open_vectors(file);
    int ours = 0;

    curve = c;
    num_forges = num_points = 0;
    memset(&valid, 0, sizeof(valid));
    while (fgets(line, sizeof(line), f)) {
        char tag[8], kind[8], a[5][200];
        int bit;
        input_t in;
        memset(&in, 0, sizeof(in));
        if (!strncmp(line, "CURVE ", 6)) {
            ours = strncmp(line + 6, "P-384", 5) ? c == &ecc_fe_p256 : c == &ecc_fe_p384;
        } else if (!ours) {
            continue;
        } else if (sscanf(line, "VALID %199s %199s %199s %199s %199s", a[0], a[1], a[2], a[3], a[4]) == 5) {
            hex_to_bytes(a[0], valid.point, BYTES);
            hex_to_bytes(a[1], valid.point + BYTES, BYTES);
            hex_to_bytes(a[2], valid.hash, BYTES);
            hex_to_bytes(a[3], valid.r, BYTES);
            hex_to_bytes(a[4], valid.s, BYTES);
        } else if (sscanf(line, "Q %199s %199s %199s %199s", a[0], a[1], a[2], a[3]) == 4) {
            hex_to_bytes(a[0], shared_q.point, BYTES);
            hex_to_bytes(a[1], shared_q.point + BYTES, BYTES);
            hex_to_bytes(a[2], shared_q.hash, BYTES);
            hex_to_bytes(a[3], shared_q.s, BYTES);
        } else if (sscanf(line, "FORGE %7s %d %199s %199s %199s %199s %199s", kind, &bit, a[0], a[1], a[2], a[3],
                          a[4]) == 7 && num_forges < MAX_FORGES) {
            strcpy(in.kind, kind);
            in.bit = bit;
            hex_to_bytes(a[0], in.point, BYTES);
            hex_to_bytes(a[1], in.point + BYTES, BYTES);
            hex_to_bytes(a[2], in.hash, BYTES);
            hex_to_bytes(a[3], in.r, BYTES);
            hex_to_bytes(a[4], in.s, BYTES);
            forges[num_forges++] = in;
        } else if (sscanf(line, "%7s %7s %d %199s %199s", tag, kind, &bit, a[0], a[1]) == 5 && !strcmp(tag, "PT") &&
                   num_points < MAX_POINTS) {
            strcpy(in.kind, kind);
            in.bit = bit;
            hex_to_bytes(a[0], in.point, BYTES);
            hex_to_bytes(a[1], in.point + BYTES, BYTES);
            points[num_points++] = in;
        }
    }
    fclose(f);
    CHECK(num_forges >= 2 && num_points > 2 * 8 * (int)BYTES, "%s: inputs missing", file);
    for (size_t i = 0; i < BYTES; i++) {
        private_key[i] = (uint8_t)(7 * i + 3);
    }
    private_key[0] &= 0x7F;
}

// An operation on an attacker's input. OK is what must not happen.
enum { VERIFY, VALIDATE, ECDH };
static const char *const op_names[] = { "verify", "validate", "ECDH" };

static int left_output; // an ECDH that was not OK left bytes in its output

static ecc_fe_result_t run(int op, const input_t *in)
{
    uint8_t out[48];

    if (op == VERIFY) {
        return ecc_fe_ecdsa_verify(&ecc, in->point, in->hash, BYTES, in->r, in->s);
    }
    if (op == VALIDATE) {
        return ecc_fe_validate_public_key(&ecc, in->point);
    }
    memset(out, 0x5a, sizeof(out));
    ecc_fe_result_t result = ecc_fe_ecdh(&ecc, private_key, in->point, out);
    for (size_t i = 0; result != ECC_FE_OK && i < BYTES; i++) {
        left_output |= out[i] != 0;
    }
    return result;
}

static void start(int word_bits, int stride_bits)
{
    fem_init(word_bits, stride_bits);
    CHECK(ecc_engine_enable(&fe, 1, &ecc) == ECC_FE_OK, "enable");
    ecc_fe_init(&ecc, &fe, curve);
}

// The engine as a verification of the good signature left it (stale registers then
// hold what leads to "valid"), or as a private key operation left it (wiped)
static void prepare(int wiped)
{
    uint8_t own[96];

    fe.fault = 0;
    CHECK(run(VERIFY, &valid) == ECC_FE_OK, "good signature");
    if (wiped) {
        CHECK(ecc_fe_public_key(&ecc, private_key, own) == ECC_FE_OK, "own key");
    }
    fem_save();
}

typedef struct {
    uint64_t commands, own_source, reads, writes;
} counts_t;

// Without a fault the input is refused. Returns the number of events in that run.
static counts_t refused(int op, const input_t *in, const char *what)
{
    fem_restore();
    fe.fault = 0;
    ecc.have_p = ecc.have_n = 1;
    fem_stats_clear();
    const ecc_fe_result_t result = run(op, in);
    CHECK(result == (op == VERIFY ? ECC_FE_BAD_SIGNATURE : ECC_FE_BAD_PUBLIC_KEY),
          "P-%d %s %s %d, %s: without a fault: %d", 8 * (int)BYTES, what, in->kind, in->bit, op_names[op], (int)result);
    const fem_stats_t *stats = fem_stats();
    counts_t counts = { 0, stats->own_source, stats->data_reads, stats->data_writes };
    for (int i = 0; i < FEM_OPS; i++) {
        counts.commands += stats->commands[i];
    }
    return counts;
}

static ecc_fe_result_t last_result; // of inject()
static uint64_t flipped_read = UINT64_MAX; // the data read in which inject() also flips the zero flag

// 1 when the operation reported OK with this fault
static int inject(int op, const input_t *in, fem_fault_t kind, uint64_t n, uint32_t bit)
{
    fem_restore();
    fe.fault = 0;
    ecc.have_p = ecc.have_n = 1; // a refusal drops them, which would move the indices
    fem_fault(kind, n, bit);
    fem_flip_flag(flipped_read); // after fem_restore(), which would disarm it
    last_result = run(op, in);
    fem_fault(FEM_FAULT_NONE, 0, 0);
    return last_result == ECC_FE_OK;
}

typedef struct {
    unsigned long injections, accepted;
} tally_t;

// The place after n of the default test run: every one of the first 1000 and of the
// last 600, and every 7th between (all of them in the campaign)
static uint64_t next_place(uint64_t n, uint64_t places)
{
    if (n < 1000 || n + 600 >= places || getenv("ATTACK_CAMPAIGN")) {
        return n + 1;
    }
    return n + 7 < places - 600 ? n + 7 : places - 600;
}

// The fault the input was built for, at every place where it can happen
static void fitted(int op, const input_t *in, int word_bits, tally_t *tally)
{
    const counts_t counts = refused(op, in, "input");
    // the lost commands: the MUL of u1 or u2, or the conversion of b at the start of
    // a key check (within the first 200). A verification is tried to its end.
    const int lose = in->kind[0] == 'F' || !strcmp(in->kind, "Z");
    const uint64_t all = lose ? counts.commands : counts.writes;
    const uint64_t limit = op == VERIFY ? all : lose ? 200 : 1500;
    const uint64_t places = all < limit ? all : limit;

    for (uint64_t n = 0; n < places; n = next_place(n, places)) {
        tally->accepted += inject(op, in, lose ? FEM_FAULT_LOSE : FEM_FAULT_WRITE, n,
                                  (uint32_t)(in->bit % word_bits));
        tally->injections++;
    }
}

static void report(const char *what, int word_bits, const tally_t *tally)
{
    printf("P-%d, %d bit words, %s: %lu faults, %lu accepted\n", 8 * (int)BYTES, word_bits, what,
           tally->injections, tally->accepted);
    CHECK(!tally->accepted, "P-%d w%d %s: accepted %lu times", 8 * (int)BYTES, word_bits, what, tally->accepted);
    fflush(stdout);
}

static void test_fitted_faults(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int c = 0; c < 2; c++) {
        const int w = configs[c][0];
        start(w, configs[c][1]);
        for (int k = 0; k < num_forges; k++) {
            // F0 counts on registers a private key operation has wiped, the others
            // on what a verification left
            prepare(!strcmp(forges[k].kind, "F0"));
            if (k && !strcmp(forges[k].kind, forges[k - 1].kind)) {
                continue; // one input of each kind; they differ in the bit
            }
            tally_t tally = { 0, 0 };
            char what[64];
            fitted(VERIFY, &forges[k], w, &tally);
            snprintf(what, sizeof(what), "forged signature %.7s %d", forges[k].kind, forges[k].bit);
            report(what, w, &tally);
        }
        prepare(1);
        static const char *const kinds[] = { "Z", "B", "R2", "P" };
        for (int k = 0; k < 4; k++) {
            for (int op = VALIDATE; op <= ECDH; op++) {
                tally_t tally = { 0, 0 };
                char what[64];
                left_output = 0;
                for (int i = 0; i < num_points; i++) {
                    if (!strcmp(points[i].kind, kinds[k])) {
                        fitted(op, &points[i], w, &tally);
                    }
                }
                snprintf(what, sizeof(what), "points off the curve %s, %s", kinds[k], op_names[op]);
                report(what, w, &tally);
                CHECK(!left_output, "%s: output not cleared", what);
            }
        }
    }
}

// The commands that make u1 and u2 in verify, MUL(T3, T0, T2), T0, T2 and T3 being
// the registers 9, 11 and 12. 'place' gets their indices for LOSE and RESULT faults.
static void find_products(const input_t *in, uint64_t place[2])
{
    const uint32_t product = FIELD_ENGINE_CMD(FIELD_ENGINE_OP_MUL, 12, 9, 11);
    int found = 0;

    // well past the point where u1 and u2 are made
    for (uint64_t n = 0; n < 1500; n++) {
        inject(VERIFY, in, FEM_FAULT_LOSE, n, 0);
        if (fem_hit() == product) {
            if (found < 2) {
                place[found] = n;
            }
            found++;
        }
    }
    CHECK(found == 2, "%d products of u1 and u2 found", found);
}

// A fault in u1 or u2 must be reported by the check of that product, whatever the
// signature: no input here depends on what is left in a register. The second part
// adds a second fault, one flipped zero flag anywhere: each product is checked on
// two differences computed apart.
static void test_wrong_products(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };
    static const char *const names[] = { "u1", "u2" };

    for (int c = 0; c < 2; c++) {
        const int w = configs[c][0];
        const struct {
            fem_fault_t kind;
            uint32_t bit;
        } faults[] = { { FEM_FAULT_LOSE, 0 }, { FEM_FAULT_RESULT, 0 }, { FEM_FAULT_RESULT, (uint32_t)w - 1 } };
        uint64_t place[2] = { 0, 0 };
        unsigned long reported = 0, pairs = 0;

        start(w, configs[c][1]);
        prepare(0);
        find_products(&valid, place);
        for (int wiped = 0; wiped < 2; wiped++) {
            prepare(wiped);
            const char *last = "";
            for (int k = -1; k < num_forges; k++) {
                if (k >= 0 && !strcmp(forges[k].kind, last)) {
                    continue;
                }
                const input_t *in = k < 0 ? &valid : &forges[k];
                const char *name = k < 0 ? "VALID" : in->kind;
                last = name;
                for (int u = 0; u < 2; u++) {
                    for (int i = 0; i < 3; i++) {
                        fem_restore();
                        fe.fault = 0;
                        ecc.have_p = ecc.have_n = 1;
                        fem_fault(faults[i].kind, place[u], faults[i].bit);
                        const ecc_fe_result_t result = run(VERIFY, in);
                        fem_fault(FEM_FAULT_NONE, 0, 0);
                        CHECK(result == ECC_FE_ENGINE_ERROR, "P-%d w%d %s%s, wrong %s (kind %d, bit %u): result %d",
                              8 * (int)BYTES, w, name, wiped ? ", wiped" : "", names[u], (int)faults[i].kind,
                              (unsigned)faults[i].bit, (int)result);
                        reported += result == ECC_FE_ENGINE_ERROR;
                    }

                    unsigned long gone_on = 0;
                    fem_restore(); // the counts too
                    const uint64_t before = fem_stats()->data_reads;
                    inject(VERIFY, in, FEM_FAULT_LOSE, place[u], 0);
                    const uint64_t reads = fem_stats()->data_reads - before;
                    for (uint64_t n = 0; n < reads; n++) {
                        flipped_read = n;
                        inject(VERIFY, in, FEM_FAULT_LOSE, place[u], 0);
                        flipped_read = UINT64_MAX;
                        const ecc_fe_result_t result = last_result;
                        // BAD_PUBLIC_KEY: the flipped flag was that of the first key check
                        gone_on += result != ECC_FE_ENGINE_ERROR && result != ECC_FE_BAD_PUBLIC_KEY;
                        pairs++;
                    }
                    CHECK(!gone_on, "P-%d w%d %s%s, lost %s and a flipped flag: %lu not reported", 8 * (int)BYTES,
                          w, name, wiped ? ", wiped" : "", names[u], gone_on);
                }
            }
        }
        printf("P-%d, %d bit words: %lu wrong u1 or u2 reported; %lu more with a flipped zero flag\n",
               8 * (int)BYTES, w, reported, pairs);
    }
}

// out = a b modulo the group order, computed with the engine (and no fault)
static void times_mod_n(const uint8_t *a, const uint8_t *b, uint8_t *out)
{
    uint32_t limbs[FIELD_ENGINE_MAX_LIMBS];

    CHECK(field_engine_select(&fe, &ecc.n) == FIELD_ENGINE_OK, "select n");
    field_engine_bytes_to_limbs(limbs, a, BYTES);
    field_engine_write_limbs(&fe, 40, limbs);
    field_engine_to_mont(41, 40);
    field_engine_bytes_to_limbs(limbs, b, BYTES);
    field_engine_write_limbs(&fe, 42, limbs);
    field_engine_mul(43, 41, 42);
    field_engine_read_limbs(&fe, 43, limbs);
    field_engine_limbs_to_bytes(out, limbs, BYTES);
}

// x(Q) modulo n of what the last verification left in registers QX = 0 and QZ = 2
static void x_of_q(uint8_t *out)
{
    uint32_t exponent[FIELD_ENGINE_MAX_LIMBS], limbs[FIELD_ENGINE_MAX_LIMBS];
    uint8_t x[96] = { 0 }, one[96] = { 0 };

    fe.fault = 0;
    CHECK(field_engine_select(&fe, &ecc.p) == FIELD_ENGINE_OK, "select p");
    memcpy(exponent, ecc.p.n, sizeof(exponent));
    exponent[0] -= 2;
    field_engine_pow(&fe, 40, 2, exponent); // 1/Z, 0 for Z = 0
    field_engine_mul(41, 0, 40);
    field_engine_from_mont(42, 41);
    field_engine_read_limbs(&fe, 42, limbs);
    field_engine_limbs_to_bytes(x, limbs, BYTES);
    one[BYTES - 1] = 1;
    times_mod_n(x, one, out);
}

// r = x(Q) of a run with one fault, and s and z such that u1 and u2 stay what
// they were in that run, so that the same fault leaves the same Q again
static void fit_to(const uint8_t *x, input_t *in)
{
    *in = shared_q;
    memcpy(in->r, x, BYTES);
    times_mod_n(x, shared_q.hash, in->hash);
    times_mod_n(x, shared_q.s, in->s);
}

// A signature fitted to the Q that a fault leaves: put the fault into a
// verification, find that Q, then present its x as r with the same fault. A command
// lost at each place in turn; in the campaign every kind of fault at every place.
static void test_faulted_q(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int c = 0; c < 2; c++) {
        const int w = configs[c][0];
        uint8_t one[96] = { 0 }, x[96];
        input_t probe, fitted_in;
        unsigned long tried = 0, accepted = 0;
        uint64_t first = 0;
        int first_kind = 0;

        start(w, configs[c][1]);
        prepare(0); // also prepares both moduli
        fem_restore();
        one[BYTES - 1] = 1;
        fit_to(one, &probe);

        // without a fault the fitted tuple is a good signature: the arithmetic here is right
        CHECK(run(VERIFY, &probe) != ECC_FE_OK, "r = 1");
        x_of_q(x);
        fit_to(x, &fitted_in);
        uint8_t good[96];
        memcpy(good, x, sizeof(good));
        fem_restore();
        CHECK(run(VERIFY, &fitted_in) == ECC_FE_OK, "P-%d w%d: the fitted signature without a fault",
              8 * (int)BYTES, w);

        fem_restore();
        const fem_stats_t at_start = *fem_stats();
        run(VERIFY, &probe);
        const fem_stats_t *stats = fem_stats();
        uint64_t commands = 0;
        for (int i = 0; i < FEM_OPS; i++) {
            commands += stats->commands[i] - at_start.commands[i];
        }
        const uint64_t own_source = stats->own_source - at_start.own_source;
        const uint64_t reads = stats->data_reads - at_start.data_reads;
        const uint64_t writes = stats->data_writes - at_start.data_writes;
        const int all = getenv("ATTACK_CAMPAIGN") != NULL;

        for (int kind = all ? FEM_FAULT_REPEAT : FEM_FAULT_LOSE; kind <= (all ? FEM_FAULT_WRITE : FEM_FAULT_LOSE);
             kind++) {
            const uint64_t count = kind == FEM_FAULT_REPEAT ? own_source :
                                   kind == FEM_FAULT_READ ? reads :
                                   kind == FEM_FAULT_WRITE ? writes : commands;
            for (uint64_t n = 0; n < count; n = next_place(n, count)) {
                const uint32_t bit = (uint32_t)(37 * n + 3);
                inject(VERIFY, &probe, (fem_fault_t)kind, n, bit);
                x_of_q(x);
                if (!memcmp(x, good, BYTES)) {
                    continue; // Q is right, or was not reached: the tuple is a good signature
                }
                fit_to(x, &fitted_in);
                if (inject(VERIFY, &fitted_in, (fem_fault_t)kind, n, bit)) {
                    if (!accepted++) {
                        first = n;
                        first_kind = kind;
                    }
                }
                tried++;
            }
        }
        printf("P-%d, %d bit words, r fitted to Q: %lu faults that change Q, %lu accepted\n", 8 * (int)BYTES, w, tried,
               accepted);
        CHECK(!accepted, "P-%d w%d: fitted signature accepted %lu times, first with fault kind %d at %llu",
              8 * (int)BYTES, w, accepted, first_kind, (unsigned long long)first);
        fflush(stdout);
    }
}

// Every fault of the model at every index of one refused operation
static void every_fault(int op, const input_t *in, int word_bits, tally_t tally[6])
{
    const counts_t counts = refused(op, in, "campaign");

    for (int kind = FEM_FAULT_REPEAT; kind <= FEM_FAULT_WRITE; kind++) {
        const uint64_t count = kind == FEM_FAULT_REPEAT ? counts.own_source :
                               kind == FEM_FAULT_READ ? counts.reads :
                               kind == FEM_FAULT_WRITE ? counts.writes : counts.commands;
        const int passes = kind == FEM_FAULT_READ || kind == FEM_FAULT_WRITE ? 2 : 1;
        for (int pass = 0; pass < passes; pass++) {
            for (uint64_t n = 0; n < count; n++) {
                uint32_t bit = (uint32_t)(37 * n + 3); // the model takes it modulo the register
                if (kind == FEM_FAULT_READ) {
                    bit = pass ? (uint32_t)word_bits - 3 : 0; // bit 0 is the zero flag
                } else if (kind == FEM_FAULT_WRITE) {
                    bit = pass ? (uint32_t)(7 * n + 3) % (uint32_t)word_bits : (uint32_t)(in->bit % word_bits);
                }
                const int accepted = inject(op, in, (fem_fault_t)kind, n, bit);
                if (accepted && tally[kind].accepted < 5) {
                    printf("  ACCEPTED: %s %d, %s, kind %d at %llu, bit %u, hit 0x%08x\n", in->kind, in->bit,
                           op_names[op], kind, (unsigned long long)n, (unsigned)bit, (unsigned)fem_hit());
                }
                tally[kind].accepted += accepted;
                tally[kind].injections++;
            }
        }
    }
}

static void print_campaign(const char *what, int word_bits, const tally_t tally[6])
{
    static const char *const names[] = { "", "repeat", "lose", "result", "read", "write" };
    unsigned long injections = 0, accepted = 0;

    for (int kind = FEM_FAULT_REPEAT; kind <= FEM_FAULT_WRITE; kind++) {
        injections += tally[kind].injections;
        accepted += tally[kind].accepted;
        if (tally[kind].accepted) {
            printf("  %s: %lu accepted of %lu\n", names[kind], tally[kind].accepted, tally[kind].injections);
        }
    }
    printf("P-%d w%d %s: %lu single faults, INVALID ACCEPTED %lu\n", 8 * (int)BYTES, word_bits, what, injections,
           accepted);
    CHECK(!accepted, "P-%d w%d %s: accepted %lu times", 8 * (int)BYTES, word_bits, what, accepted);
    fflush(stdout);
}

static void campaign(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int c = 0; c < 2; c++) {
        const int w = configs[c][0];
        start(w, configs[c][1]);
        for (int wiped = 0; wiped < 2; wiped++) {
            prepare(wiped);
            for (int op = VALIDATE; op <= ECDH; op++) {
                tally_t tally[6] = { { 0, 0 } };
                char what[64];
                left_output = 0;
                for (int i = 0; i < num_points; i++) {
                    every_fault(op, &points[i], w, tally);
                }
                snprintf(what, sizeof(what), "%d points off the curve, %s%s", num_points, op_names[op],
                         wiped ? ", wiped engine" : "");
                print_campaign(what, w, tally);
                CHECK(!left_output, "%s: output not cleared", what);
            }
            const char *last = "";
            for (int k = 0; k < num_forges; k++) {
                // one input of each kind: the others differ only in the bit of the flipped write
                if (!strcmp(forges[k].kind, last)) {
                    continue;
                }
                last = forges[k].kind;
                tally_t tally[6] = { { 0, 0 } };
                char what[64];
                every_fault(VERIFY, &forges[k], w, tally);
                snprintf(what, sizeof(what), "forged signature %.7s %d%s", forges[k].kind, forges[k].bit,
                         wiped ? ", wiped engine" : "");
                print_campaign(what, w, tally);
            }
        }
    }
}

int main(int argc, char **argv)
{
    static const ecc_fe_curve_t *const curves[] = { &ecc_fe_p256, &ecc_fe_p384 };
    const char *which = getenv("ATTACK_CAMPAIGN");

    if (argc < 2) {
        printf("usage: %s attack-vectors\n", argv[0]);
        return 2;
    }
    for (int i = 0; i < 2; i++) {
        if (which && strcmp(which, i ? "P-384" : "P-256")) {
            continue;
        }
        load(argv[1], curves[i]);
        if (which) {
            test_faulted_q();
            campaign();
        } else {
            test_fitted_faults();
            test_wrong_products();
            test_faulted_q();
        }
    }
    return test_report("ecc_fe_attack_test");
}
