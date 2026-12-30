/*
 * ct_emu.c
 *
 * Runs the RiscV binary of the curve code with a private key that is marked as
 * secret, on a small RV32IM interpreter that follows the mark through registers,
 * memory and the registers of the field engine (the host model).
 *
 * For each curve, key generation and ECDH must, for every private key:
 *   - execute the same instructions and make the same memory and engine accesses;
 *   - never use a secret as a memory address, jump target, shift amount or engine
 *     command;
 *   - leave no secret behind: no non zero marked byte in memory other than the key
 *     and the result, and no marked engine register.
 * Branches on marked values are allowed (they are listed): the first rule shows
 * that they go the same way for every key tried.
 *
 * usage: ct_emu <image.bin> <symbols> <word bits> <stride bits>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "field_engine_model.h"

#define MEM_SIZE    (1u << 20)
#define ENGINE      0x20000000u
#define IMAGE_AT    0x1000u
#define KEY_AT      0x90000u
#define PEER_AT     0x90200u
#define OUT_AT      0x90400u
#define BUFFER      0x200u
#define RETURN_AT   0xFFFFFFF0u
#define KEYS        24

static uint8_t mem[MEM_SIZE], mem_secret[MEM_SIZE];
static uint32_t x[32], pc;
static uint8_t x_secret[32], engine_secret[64], zero_secret;
static int stride_bits;
static uint64_t hash, instructions;

// Uses of a secret: kind and instruction address
static struct { uint32_t pc; char kind; } uses[64];
static int use_count;

static void note(char kind)
{
    for (int i = 0; i < use_count; i++) {
        if (uses[i].pc == pc && uses[i].kind == kind) {
            return;
        }
    }
    if (use_count < 64) {
        uses[use_count].pc = pc;
        uses[use_count++].kind = kind;
    }
}

static void mix(uint32_t value)
{
    hash = (hash ^ value) * 0x100000001b3ull;
}

static void die(const char *what, uint32_t value)
{
    printf("emulator: %s %08x at pc %08x\n", what, value, pc);
    exit(2);
}

static uint32_t load(uint32_t address, int bytes, uint8_t *secret)
{
    *secret = 0;
    if ((address >> 28) == 2) {
        uint32_t offset = address - ENGINE;
        uint32_t value = field_engine_io_read(offset);
        *secret = (offset < 0x2000) ? engine_secret[(offset >> (2 + stride_bits)) & 63] : zero_secret;
        return value;
    }
    if (address + bytes > MEM_SIZE) {
        die("load from", address);
    }
    uint32_t value = 0;
    for (int i = 0; i < bytes; i++) {
        value |= (uint32_t)mem[address + i] << (8 * i);
        *secret |= mem_secret[address + i];
    }
    return value;
}

static void engine_store(uint32_t offset, uint32_t value, uint8_t secret)
{
    field_engine_io_write(offset, value);
    if (offset < 0x2000) {
        unsigned r = (offset >> (2 + stride_bits)) & 63;
        unsigned word = (offset >> 2) & ((1u << stride_bits) - 1);
        engine_secret[r] = word ? (uint8_t)(engine_secret[r] | secret) : secret;
    } else if (offset == 0x4000) {
        unsigned op = value & 7, d = (value >> 8) & 63, a = (value >> 16) & 63, b = (value >> 24) & 63;
        if (secret) {
            note('C');
        }
        mix(value);
        if (op == 0) {
            engine_secret[d] = engine_secret[62] = engine_secret[a] | engine_secret[b];
        } else if (op < 3) {
            engine_secret[d] = engine_secret[a] | engine_secret[b];
        } else if (op == 3) {
            engine_secret[d] = engine_secret[a];
        } else {
            zero_secret = engine_secret[a];
        }
    }
}

static void store(uint32_t address, int bytes, uint32_t value, uint8_t secret)
{
    if ((address >> 28) == 2) {
        engine_store(address - ENGINE, value, secret);
        return;
    }
    if (address + bytes > MEM_SIZE) {
        die("store to", address);
    }
    for (int i = 0; i < bytes; i++) {
        mem[address + i] = (uint8_t)(value >> (8 * i));
        mem_secret[address + i] = secret;
    }
}

static uint32_t call(uint32_t function, uint32_t a0, uint32_t a1, uint32_t a2)
{
    memset(x, 0, sizeof(x));
    memset(x_secret, 0, sizeof(x_secret));
    x[1] = RETURN_AT;
    x[2] = MEM_SIZE - 16;
    x[10] = a0;
    x[11] = a1;
    x[12] = a2;
    pc = function;
    hash = 0xcbf29ce484222325ull;
    instructions = 0;

    while (pc != RETURN_AT) {
        uint32_t in, next = pc + 4, value = 0;
        if (pc + 4 > MEM_SIZE || ++instructions > 100000000u) {
            die("runaway", pc);
        }
        memcpy(&in, mem + pc, 4);
        mix(pc);

        unsigned opcode = in & 127, rd = (in >> 7) & 31, f3 = (in >> 12) & 7;
        unsigned rs1 = (in >> 15) & 31, rs2 = (in >> 20) & 31, f7 = in >> 25;
        int32_t imm_i = (int32_t)in >> 20;
        uint32_t a = x[rs1], b = x[rs2];
        uint8_t secret = 0;
        int write = 1;

        switch (opcode) {
        case 0x37:
            value = in & 0xFFFFF000u;
            break;
        case 0x17:
            value = pc + (in & 0xFFFFF000u);
            break;
        case 0x6F: {
            uint32_t offset = (uint32_t)((int32_t)(in & 0x80000000u) >> 11) | (in & 0xFF000u) |
                              ((in >> 9) & 0x800u) | ((in >> 20) & 0x7FEu);
            value = next;
            next = pc + offset;
            break;
        }
        case 0x67:
            value = next;
            next = (a + (uint32_t)imm_i) & ~1u;
            if (x_secret[rs1]) {
                note('J');
            }
            break;
        case 0x63: {
            uint32_t offset = (uint32_t)((int32_t)(in & 0x80000000u) >> 19) | ((in & 0x80u) << 4) |
                              ((in >> 20) & 0x7E0u) | ((in >> 7) & 0x1Eu);
            int taken = 0;
            switch (f3) {
            case 0: taken = a == b; break;
            case 1: taken = a != b; break;
            case 4: taken = (int32_t)a < (int32_t)b; break;
            case 5: taken = (int32_t)a >= (int32_t)b; break;
            case 6: taken = a < b; break;
            case 7: taken = a >= b; break;
            default: die("branch", in);
            }
            if (x_secret[rs1] | x_secret[rs2]) {
                note('B');
            }
            if (taken) {
                next = pc + offset;
            }
            write = 0;
            break;
        }
        case 0x03: {
            uint32_t address = a + (uint32_t)imm_i;
            if (x_secret[rs1]) {
                note('L');
            }
            mix(address);
            value = load(address, 1 << (f3 & 3), &secret);
            if (f3 == 0) {
                value = (uint32_t)(int32_t)(int8_t)value;
            } else if (f3 == 1) {
                value = (uint32_t)(int32_t)(int16_t)value;
            }
            break;
        }
        case 0x23: {
            uint32_t address = a + (uint32_t)((((int32_t)in >> 25) * 32) | (int32_t)rd);
            if (x_secret[rs1]) {
                note('S');
            }
            mix(address);
            store(address, 1 << f3, b, x_secret[rs2]);
            write = 0;
            break;
        }
        case 0x13:
        case 0x33: {
            int reg = opcode == 0x33;
            uint32_t c = reg ? b : (uint32_t)imm_i;
            secret = x_secret[rs1] | (reg ? x_secret[rs2] : 0);
            if (reg && f7 == 1) {
                uint64_t uu = (uint64_t)a * b;
                int64_t ss = (int64_t)(int32_t)a * (int32_t)b;
                if (f3 == 0) {
                    value = (uint32_t)uu;
                } else if (f3 == 1) {
                    value = (uint32_t)((uint64_t)ss >> 32);
                } else if (f3 == 3) {
                    value = (uint32_t)(uu >> 32);
                } else {
                    die("divide or mulhsu", in);
                }
                break;
            }
            int alternate = reg ? f7 == 0x20 : (f3 == 5 && (f7 & 0x20));
            if (reg && (f3 == 1 || f3 == 5) && x_secret[rs2]) {
                note('H');
            }
            switch (f3) {
            case 0: value = alternate ? a - c : a + c; break;
            case 1: value = a << (c & 31); break;
            case 2: value = (int32_t)a < (int32_t)c; break;
            case 3: value = a < c; break;
            case 4: value = a ^ c; break;
            case 5: value = alternate ? (uint32_t)((int32_t)a >> (c & 31)) : a >> (c & 31); break;
            case 6: value = a | c; break;
            default: value = a & c; break;
            }
            // results that do not depend on the operands
            if ((reg && rs1 == rs2 && (f3 == 4 || (f3 == 0 && alternate))) || (f3 == 7 && value == 0 &&
                 ((!reg && c == 0) || (reg && (!rs1 || !rs2))))) {
                secret = 0;
            }
            break;
        }
        case 0x0F:
            write = 0;
            break;
        default:
            die("instruction", in);
        }
        if (write && rd) {
            x[rd] = value;
            x_secret[rd] = secret;
        }
        pc = next;
    }
    return x[10];
}

static uint32_t symbol(const char *file, const char *name)
{
    FILE *f = fopen(file, "r");
    char line[256], found[200], type;
    unsigned address;

    while (f && fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%x %c %199s", &address, &type, found) == 3 && !strcmp(found, name)) {
            fclose(f);
            return address;
        }
    }
    printf("no symbol %s\n", name);
    exit(2);
}

static void random_bytes(uint8_t *p, size_t n, uint32_t *state)
{
    while (n--) {
        *state = *state * 1664525u + 1013904223u;
        *p++ = (uint8_t)(*state >> 24);
    }
}

typedef struct {
    const char *name;
    int key_bytes, public_bytes;
} curve_t;

int main(int argc, char **argv)
{
    static const curve_t curves[] = { { "P-256", 32, 64 }, { "P-384", 48, 96 },
                                      { "X25519", 32, 32 } };
    int failures = 0;

    if (argc != 5) {
        printf("usage: %s image symbols word_bits stride_bits\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f || !fread(mem + IMAGE_AT, 1, KEY_AT - IMAGE_AT, f)) {
        printf("cannot read %s\n", argv[1]);
        return 2;
    }
    fclose(f);
    int word_bits = atoi(argv[3]);
    stride_bits = atoi(argv[4]);
    fem_init(word_bits, stride_bits);

    uint32_t enable = symbol(argv[2], "ct_enable"), select = symbol(argv[2], "ct_select");
    uint32_t public_key = symbol(argv[2], "ct_public_key"), ecdh = symbol(argv[2], "ct_ecdh");
    if (call(enable, 0, 0, 0)) {
        printf("the known answer test failed in the emulator\n");
        return 2;
    }

    for (unsigned c = 0; c < sizeof(curves) / sizeof(curves[0]); c++) {
        const curve_t *curve = &curves[c];
        uint32_t state = 5;
        if (call(select, c, 0, 0)) {
            return 2;
        }
        // the peer: the public key of an arbitrary private key
        memset(mem + KEY_AT, 0, BUFFER);
        mem[KEY_AT + curve->key_bytes - 1] = 9;
        if (call(public_key, KEY_AT, PEER_AT, 0)) {
            return 2;
        }
        for (int dh = 0; dh < 2; dh++) {
            const char *op = dh ? "ECDH" : "public key";
            uint64_t first_hash = 0;
            int different = 0, bad_use = 0, residue = 0, registers = 0;

            for (int k = 0; k < KEYS; k++) {
                uint8_t *key = mem + KEY_AT;
                memset(mem + KEY_AT, 0, BUFFER);
                if (k == 0) {
                    key[curve->key_bytes - 1] = 1;
                } else {
                    if (k == 1) {
                        memset(key, 0xFF, curve->key_bytes);
                    } else if (k == 2) {
                        memset(key, 0x11, curve->key_bytes);
                    } else {
                        random_bytes(key, curve->key_bytes, &state);
                    }
                    key[0] &= 0x7F; // below every group order here
                    key[curve->key_bytes - 1] |= 1;
                }
                memset(mem_secret, 0, sizeof(mem_secret));
                memset(mem_secret + KEY_AT, 1, curve->key_bytes);
                memset(engine_secret, 0, sizeof(engine_secret));
                zero_secret = 0;
                memset(mem + MEM_SIZE - 0x10000, 0, 0x10000 - 16); // stack
                use_count = 0;

                uint32_t result = dh ? call(ecdh, KEY_AT, PEER_AT, OUT_AT) : call(public_key, KEY_AT, OUT_AT, 0);
                if (result) {
                    printf("%s %s: result %d\n", curve->name, op, (int)result);
                    return 2;
                }
                if (k == 0) {
                    first_hash = hash;
                }
                different += hash != first_hash;
                for (int i = 0; i < use_count; i++) {
                    if (uses[i].kind != 'B') {
                        if (!bad_use++) {
                            printf("  secret used as '%c' at pc %08x\n", uses[i].kind, uses[i].pc);
                        }
                    } else if (k == 0) {
                        printf("  branch on a secret at pc %08x\n", uses[i].pc);
                    }
                }
                for (uint32_t i = 0; i < MEM_SIZE; i++) {
                    if (mem_secret[i] && mem[i] && !(i >= KEY_AT && i < KEY_AT + BUFFER) &&
                        !(i >= OUT_AT && i < OUT_AT + BUFFER)) {
                        if (!residue++) {
                            printf("  secret left at %08x (key %d)\n", i, k);
                        }
                    }
                }
                for (int r = 0; r < 64; r++) {
                    int any = 0;
                    for (int w = 0; w < (1 << stride_bits); w++) {
                        any |= fem_peek(r, w) != 0;
                    }
                    registers += engine_secret[r] && any;
                }
            }
            int bad = different || bad_use || residue || registers;
            failures += bad;
            printf("%-4s %-6s %-10s w=%d: %d keys, %llu instructions; different traces %d, secret uses %d, "
                   "secret bytes left %d, engine registers left %d\n",
                   bad ? "FAIL" : "ok", curve->name, op, word_bits, KEYS, (unsigned long long)instructions,
                   different, bad_use, residue, registers);
        }
    }
    return failures != 0;
}
