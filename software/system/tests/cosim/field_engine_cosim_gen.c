/*
 * field_engine_cosim_gen.c
 *
 * Writes a script of random register accesses, with the values the host model
 * returns, for tb_field_engine.vhd to replay on the VHDL.
 *
 * usage: field_engine_cosim_gen <word bits> <stride bits> <seed> > script.txt
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "../field_engine_model.h"

#define OFF_RAM     0x0000
#define OFF_MODULUS 0x2000
#define OFF_COMMAND 0x4000
#define OFF_MPRIME  0x4004
#define OFF_WORDS   0x4008

static uint64_t rng_state;

static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

static void wr(uint32_t offset, uint32_t value)
{
    field_engine_io_write(offset, value);
    printf("0 %08x %08x\n", 0x20000000u + offset, value);
}

static void rd(int kind, uint32_t offset)
{
    uint32_t value = field_engine_io_read(offset);
    printf("%d %08x %08x\n", kind, 0x20000000u + offset, value);
}

// words of the registers used: a handful, the scratch register and the modulus
static const int regs[] = { 0, 1, 2, 3, 17, 61, 62, 63 };
#define NREGS ((int)(sizeof(regs) / sizeof(regs[0])))

static uint32_t word_value(uint32_t mask)
{
    switch (rnd() % 4) {
    case 0:  return 0;
    case 1:  return mask;
    default: return rnd() & mask;
    }
}

static uint32_t inverse(uint32_t m0, uint32_t mask)
{
    uint32_t x = 1;
    for (int i = 0; i < 5; i++) {
        x *= 2 - m0 * x;
    }
    return (0u - x) & mask;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s word_bits stride_bits seed\n", argv[0]);
        return 2;
    }
    int w = atoi(argv[1]);
    int sb = atoi(argv[2]);
    rng_state = 0x9e3779b97f4a7c15ull * (uint64_t)(atoi(argv[3]) + 1);
    uint32_t mask = (w == 32) ? 0xffffffffu : ((1u << w) - 1);
    int stride = 1 << sb;

    fem_init(w, sb);
    fem_set_cpu_cost(1, 1);
    rd(1, OFF_COMMAND); // status after reset

    for (int round = 0; round < 60; round++) {
        // operand widths of 256, 384 and 512 bits, and short ones
        int sizes[] = { 256 / w, 384 / w, 512 / w, 3, stride };
        int s = sizes[round % 5];
        if (s > stride) {
            s = stride;
        }
        wr(OFF_WORDS, (uint32_t)s);
        uint32_t modulus0 = (rnd() & mask) | 1;
        for (int j = 0; j < stride; j++) {
            uint32_t v = (j == 0) ? modulus0 : ((round & 1) ? mask : rnd() & mask);
            wr(OFF_MODULUS + 4 * j, v);
        }
        // mostly the right m', sometimes a wrong one
        wr(OFF_MPRIME, (round % 7 == 6) ? (rnd() & mask) : inverse(modulus0, mask));
        for (int r = 0; r < NREGS; r++) {
            if (regs[r] == 63) {
                continue;
            }
            for (int j = 0; j < stride; j++) {
                uint32_t v = word_value(mask);
                // reduced operands in every other round, any value otherwise
                if ((round & 2) && j == s - 1) {
                    v = 0;
                }
                wr(OFF_RAM + 4 * (regs[r] * stride + j), v);
            }
        }

        for (int batch = 0; batch < 6; batch++) {
            int count = 1 + rnd() % 9;
            fem_stats_clear();
            for (int c = 0; c < count; c++) {
                uint32_t op = rnd() % 8;              // 5..7 act as the zero test
                if (op > 4 && (rnd() & 1)) {
                    op = rnd() % 3;
                }
                uint32_t d = regs[rnd() % 6];         // not the scratch or modulus
                uint32_t a = regs[rnd() % NREGS];
                uint32_t b = regs[rnd() % NREGS];
                if (s < 4 && (a == 62 || b == 62)) {  // not predictable when short
                    a = 0;
                    b = 1;
                }
                if (op == 0 && a == 62) {
                    a = 2;
                }
                wr(OFF_COMMAND, op | (d << 8) | (a << 16) | (b << 24));
            }
            uint64_t busy = fem_stats()->engine_cycles + 2;
            rd(2, OFF_COMMAND);
            printf("3 00000000 %08x\n", (unsigned)busy);
            int r = rnd() % 6;
            for (int j = 0; j < stride; j++) {
                rd(1, OFF_RAM + 4 * (regs[r] * stride + j));
            }
        }
        for (int r = 0; r < NREGS; r++) {
            for (int j = 0; j < stride; j++) {
                rd(1, OFF_RAM + 4 * (regs[r] * stride + j));
            }
        }
    }
    if (fem_stats()->undefined) {
        fprintf(stderr, "script uses unpredictable operations\n");
        return 1;
    }
    return 0;
}
