/*
 * field_engine_model_test.c
 *
 * Checks the host model of the field engine against field_engine_vectors.txt, in
 * both word widths the FPGA builds use. cosim/field_engine_cosim_gen.c and
 * cosim/tb_field_engine.vhd compare the same model with the VHDL itself.
 */
#include "field_engine_model.h"
#include "test_util.h"

#define OFF_MODULUS 0x2000
#define OFF_COMMAND 0x4000
#define OFF_MPRIME  0x4004
#define OFF_WORDS   0x4008

static int word_bits, stride_bits;

static void command(int op, int d, int a, int b)
{
    field_engine_io_write(OFF_COMMAND, (uint32_t)(op | (d << 8) | (a << 16) | (b << 24)));
}

// numbers are big endian bytes; words are sent least significant first
static uint32_t get_word(const uint8_t *number, int bytes, int j)
{
    uint32_t v = 0;
    for (int k = 0; k < word_bits / 8; k++) {
        v |= (uint32_t)number[bytes - 1 - j * (word_bits / 8) - k] << (8 * k);
    }
    return v;
}

static void write_reg(int r, const uint8_t *number, int bytes)
{
    for (int j = 0; j < bytes * 8 / word_bits; j++) {
        field_engine_io_write(4u * (uint32_t)((r << stride_bits) + j), get_word(number, bytes, j));
    }
}

static int reg_equals(int r, const uint8_t *number, int bytes)
{
    int equal = 1;
    for (int j = 0; j < bytes * 8 / word_bits; j++) {
        equal &= field_engine_io_read(4u * (uint32_t)((r << stride_bits) + j)) == get_word(number, bytes, j);
    }
    return equal;
}

static void load_modulus(const uint8_t *p, int bytes)
{
    int s = bytes * 8 / word_bits;
    uint32_t p0 = get_word(p, bytes, 0);
    uint32_t inverse = 1;
    for (int i = 0; i < 5; i++) {
        inverse *= 2 - p0 * inverse;
    }
    field_engine_io_write(OFF_WORDS, (uint32_t)s);
    field_engine_io_write(OFF_MPRIME, 0u - inverse);
    for (int j = 0; j < s; j++) {
        field_engine_io_write(OFF_MODULUS + 4u * (uint32_t)j, get_word(p, bytes, j));
    }
}

static int zero_flag(int r)
{
    command(4, 0, r, 0);
    return (int)(field_engine_io_read(OFF_COMMAND) & 1);
}

static void run_vectors(void)
{
    FILE *f = open_vectors("field_engine_vectors.txt");
    static char p[200], a[200], b[200], mul[200], add[200], sub[200];
    uint8_t np[64], na[64], nb[64], nm[64], nd[64], ns[64], zero[64] = { 0 };
    int bits, line = 0;

    while (fscanf(f, "%d %199s %199s %199s %199s %199s %199s", &bits, p, a, b, mul, add, sub) == 7) {
        int bytes = bits / 8;
        line++;
        hex_to_bytes(p, np, (size_t)bytes);
        hex_to_bytes(a, na, (size_t)bytes);
        hex_to_bytes(b, nb, (size_t)bytes);
        hex_to_bytes(mul, nm, (size_t)bytes);
        hex_to_bytes(add, nd, (size_t)bytes);
        hex_to_bytes(sub, ns, (size_t)bytes);

        load_modulus(np, bytes);
        write_reg(1, na, bytes);
        write_reg(2, nb, bytes);
        command(0, 3, 1, 2);
        command(1, 4, 1, 2);
        command(2, 5, 1, 2);
        command(3, 6, 1, 0);
        CHECK(reg_equals(3, nm, bytes), "line %d: MUL", line);
        CHECK(reg_equals(4, nd, bytes), "line %d: ADD", line);
        CHECK(reg_equals(5, ns, bytes), "line %d: SUB", line);
        CHECK(reg_equals(6, na, bytes), "line %d: CPY", line);
        CHECK(reg_equals(1, na, bytes) && reg_equals(2, nb, bytes), "line %d: operands kept", line);
        CHECK(zero_flag(1) == !memcmp(na, zero, (size_t)bytes), "line %d: ZERO test", line);

        // the destination may be an operand
        command(0, 1, 1, 2);
        CHECK(reg_equals(1, nm, bytes), "line %d: MUL in place of a", line);
        write_reg(1, na, bytes);
        command(0, 2, 1, 2);
        CHECK(reg_equals(2, nm, bytes), "line %d: MUL in place of b", line);
        write_reg(2, nb, bytes);
        command(1, 1, 1, 2);
        CHECK(reg_equals(1, nd, bytes), "line %d: ADD in place of a", line);
        write_reg(1, na, bytes);
        command(2, 2, 1, 2);
        CHECK(reg_equals(2, ns, bytes), "line %d: SUB in place of b", line);
    }
    CHECK(feof(f) && line > 500, "vector file not read to the end (%d lines)", line);
    fclose(f);
}

static void run_timing(void)
{
    // words per operand for 256 bits
    int s = 256 / word_bits;
    uint64_t expected[5] = { 2u * s * s + 6u * s + 1, 3u * s + 1, 3u * s + 1, s + 1u, s + 1u };

    field_engine_io_write(OFF_WORDS, (uint32_t)s);
    for (int op = 0; op < 5; op++) {
        fem_stats_clear();
        command(op, 1, 2, 3);
        CHECK(fem_stats()->engine_cycles == expected[op], "cycles of operation %d", op);
    }
    // a status read waits for the queue; the store of the fifth command waits
    fem_stats_clear();
    fem_set_cpu_cost(1, 1);
    for (int i = 0; i < 6; i++) {
        command(0, 1, 2, 3);
    }
    field_engine_io_read(OFF_COMMAND);
    CHECK(fem_elapsed_cycles() == 6 * expected[0] + 4, "elapsed %llu", (unsigned long long)fem_elapsed_cycles());
    CHECK(fem_stats()->undefined == 0, "unpredictable operations");
}

int main(void)
{
    static const int configs[][2] = { { 32, 4 }, { 16, 5 } };

    for (int i = 0; i < 2; i++) {
        word_bits = configs[i][0];
        stride_bits = configs[i][1];
        fem_init(word_bits, stride_bits);
        CHECK(field_engine_io_read(OFF_COMMAND) == (uint32_t)((word_bits << 8) | (stride_bits << 16)), "status");
        run_vectors();
        run_timing();
    }
    return test_report("field_engine_model_test");
}
