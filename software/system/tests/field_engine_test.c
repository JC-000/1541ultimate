/*
 * field_engine_test.c
 *
 * Tests of software/system/field_engine.c on the host model.
 */
#include "field_engine.h"
#include "field_engine_model.h"
#include "test_util.h"

static void run_vectors(field_engine_t *fe)
{
    FILE *f = open_vectors("field_engine_driver_vectors.txt");
    static char t[7][200];
    int bits, line = 0, used = 0;

    while (fscanf(f, "%d %199s %199s %199s %199s %199s %199s %199s", &bits, t[0], t[1], t[2], t[3], t[4], t[5], t[6]) == 8) {
        size_t bytes = (size_t)bits / 8;
        uint8_t num[7][64], out[64];
        uint32_t limbs[FIELD_ENGINE_MAX_LIMBS], exponent[FIELD_ENGINE_MAX_LIMBS];
        field_engine_modulus_t mod;

        line++;
        if (8 * (int)bytes / fe->word_bits > (1 << fe->stride_bits) || 8 * (int)bytes / fe->word_bits < 3) {
            continue;
        }
        used++;
        for (int i = 0; i < 7; i++) {
            hex_to_bytes(t[i], num[i], bytes);
        }
        CHECK(field_engine_modulus_prepare(fe, &mod, num[0], bytes) == FIELD_ENGINE_OK, "line %d: prepare", line);
        field_engine_limbs_to_bytes(out, mod.r2, bytes);
        CHECK(!memcmp(out, num[6], bytes), "line %d: R^2", line);

        field_engine_bytes_to_limbs(limbs, num[1], bytes);
        field_engine_write_limbs(fe, 0, limbs);
        field_engine_bytes_to_limbs(limbs, num[2], bytes);
        field_engine_write_limbs(fe, 1, limbs);
        field_engine_to_mont(2, 0);
        field_engine_to_mont(3, 1);
        field_engine_mul(4, 2, 3);
        field_engine_from_mont(5, 4);
        field_engine_read_limbs(fe, 5, limbs);
        field_engine_limbs_to_bytes(out, limbs, bytes);
        CHECK(!memcmp(out, num[4], bytes), "line %d: a * b", line);

        field_engine_bytes_to_limbs(exponent, num[3], bytes);
        field_engine_pow(fe, 6, 2, exponent);
        field_engine_from_mont(6, 6);
        field_engine_read_limbs(fe, 6, limbs);
        field_engine_limbs_to_bytes(out, limbs, bytes);
        CHECK(!memcmp(out, num[5], bytes), "line %d: a ^ e", line);

        field_engine_sub(7, 0, 0);
        CHECK(field_engine_is_zero(fe, 7) == 1, "line %d: zero", line);
        CHECK(field_engine_is_zero(fe, FIELD_ENGINE_REG_ONE) == 0, "line %d: not zero", line);
        CHECK(field_engine_sync(fe) == FIELD_ENGINE_OK, "line %d: sync", line);

        CHECK(field_engine_wipe(fe) == FIELD_ENGINE_OK, "line %d: wipe", line);
        uint32_t left = 0;
        for (int r = 0; r < 63; r++) {
            for (int j = 0; j < fe->words; j++) {
                left |= fem_peek(r, j);
            }
        }
        CHECK(!left, "line %d: registers left after wipe", line);
    }
    CHECK(feof(f) && used > 15, "vectors: %d of %d lines used", used, line);
    CHECK(fem_stats()->undefined == 0, "unpredictable operations");
    fclose(f);
}

static void run_errors(void)
{
    field_engine_t fe;
    field_engine_modulus_t mod;
    uint8_t number[64];

    // no engine: nothing may be accessed
    fem_init(32, 4);
    CHECK(field_engine_init(&fe, 0) == FIELD_ENGINE_UNAVAILABLE, "init without engine");
    memset(number, 0xFF, sizeof(number));
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 32) == FIELD_ENGINE_UNAVAILABLE, "prepare");
    mod.bytes = 32;
    CHECK(field_engine_select(&fe, &mod) == FIELD_ENGINE_UNAVAILABLE, "select");
    CHECK(field_engine_sync(&fe) == FIELD_ENGINE_UNAVAILABLE, "sync");
    CHECK(field_engine_wipe(&fe) == FIELD_ENGINE_UNAVAILABLE, "wipe");
    CHECK(fem_stats()->trace_length == 0, "access without an engine");

    // memory where the engine should be
    static const uint32_t junk[] = { 0xFFFFFFFFu, 0x12345678u, 0x00082000u + 1, 0x00040800u, 0x00062000u };
    for (unsigned i = 0; i < sizeof(junk) / sizeof(junk[0]); i++) {
        fem_force_status(junk[i]);
        CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_CONFIG, "status %08x accepted", (unsigned)junk[i]);
        fem_force_status(0);
    }

    // a status that changes later is an error, after a bounded number of reads
    CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK, "init");
    fem_force_status(0x00040000);
    fem_stats_clear();
    CHECK(field_engine_sync(&fe) == FIELD_ENGINE_ERROR, "sync with a wrong status");
    CHECK(fem_stats()->data_reads <= 16, "unbounded polling");
    fem_force_status(0);
    CHECK(field_engine_sync(&fe) == FIELD_ENGINE_ERROR && fe.fault, "fault is kept");

    CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK, "init again");
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 0) == FIELD_ENGINE_ARGUMENT, "no bytes");
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 31) == FIELD_ENGINE_ARGUMENT, "31 bytes");
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 68) == FIELD_ENGINE_ARGUMENT, "68 bytes");
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 8) == FIELD_ENGINE_ARGUMENT, "two words");
    number[31] = 0xFE;
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 32) == FIELD_ENGINE_ARGUMENT, "even modulus");
    memset(number, 0, sizeof(number));
    number[31] = 1;
    CHECK(field_engine_modulus_prepare(&fe, &mod, number, 32) == FIELD_ENGINE_ARGUMENT, "modulus 1");
}

int main(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int i = 0; i < 2; i++) {
        field_engine_t fe;
        fem_init(configs[i][0], configs[i][1]);
        CHECK(field_engine_init(&fe, 1) == FIELD_ENGINE_OK, "init");
        CHECK(fe.word_bits == configs[i][0] && fe.stride_bits == configs[i][1], "configuration");
        field_engine_lock();
        run_vectors(&fe);
        field_engine_unlock();
    }
    run_errors();
    return test_report("field_engine_test");
}
