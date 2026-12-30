/*
 * field_engine_model.c
 *
 * See field_engine_model.h. Names follow field_engine.vhd.
 */
#include <string.h>
#include "field_engine_model.h"

#define MAX_STRIDE_BITS 5
#define MAX_WORDS       (1 << MAX_STRIDE_BITS)
#define REG_SCRATCH     62
#define REG_MODULUS     63
#define FIFO_DEPTH      4

enum { OP_MUL = 0, OP_ADD = 1, OP_SUB = 2, OP_CPY = 3, OP_ZT = 4 };

static struct {
    int      w, sb;
    uint32_t mask;              // one word
    uint32_t oram[64 * MAX_WORDS];
    uint32_t tram[2 * MAX_WORDS];
    uint32_t mp;
    unsigned smax;              // words per operand - 1
    int      zf;
    uint32_t forced_status;
    uint32_t repeat_rate;       // of 65536 commands
    uint32_t repeat_random;
    uint64_t repeats;
    uint32_t broken_modulus;    // low word of the modulus MUL is wrong for
    fem_fault_t fault;          // the single fault
    uint64_t fault_left;        // events of its kind still to pass
    uint32_t fault_bit;
    int      stuck_word, stuck_bit, stuck_value;
    int      flip_armed;        // fem_flip_flag()
    uint64_t flip_left;
    int      flag_stuck, flag_value;
    uint64_t flag_left;         // data reads still to pass
    // timing
    unsigned cost_command, cost_access;
    uint64_t cpu_time, engine_free, engine_idle;
    uint64_t pop_time[FIFO_DEPTH];
    unsigned pop_index;
    fem_stats_t stats;
} m, saved;

static uint32_t hit;

uint32_t fem_hit(void)
{
    return hit;
}

void fem_save(void)
{
    saved = m;
}

void fem_restore(void)
{
    m = saved;
}

void fem_stats_clear(void)
{
    memset(&m.stats, 0, sizeof(m.stats));
    m.stats.trace_hash = 0xcbf29ce484222325ull;
    m.stats.data_hash = 0xcbf29ce484222325ull;
    m.cpu_time = 0;
    m.engine_free = 0;
    m.engine_idle = 0;
    memset(m.pop_time, 0, sizeof(m.pop_time));
    m.pop_index = 0;
}

void fem_init(int word_bits, int stride_bits)
{
    memset(&m, 0, sizeof(m));
    m.w = word_bits;
    m.sb = stride_bits;
    m.mask = (word_bits == 32) ? 0xffffffffu : ((1u << word_bits) - 1);
    m.smax = (1u << stride_bits) - 1; // reset value of smax: all ones
    m.cost_command = 10;
    m.cost_access = 6;
    m.stuck_value = -1;
    fem_stats_clear();
}

const fem_stats_t *fem_stats(void)
{
    return &m.stats;
}

void fem_set_cpu_cost(unsigned command_store, unsigned other_access)
{
    m.cost_command = command_store;
    m.cost_access = other_access;
}

uint64_t fem_elapsed_cycles(void)
{
    return (m.cpu_time > m.engine_idle) ? m.cpu_time : m.engine_idle;
}

void fem_repeat_commands(uint32_t per_65536, uint32_t seed)
{
    m.repeat_rate = per_65536;
    m.repeat_random = seed;
    m.repeats = 0;
}

uint64_t fem_repeats(void)
{
    return m.repeats;
}

void fem_break_modulus(uint32_t low_word)
{
    m.broken_modulus = low_word;
}

void fem_fault(fem_fault_t kind, uint64_t n, uint32_t bit)
{
    m.fault = kind;
    m.fault_left = n;
    m.fault_bit = bit;
}

void fem_stick_bit(int word, int bit, int value)
{
    m.stuck_word = word;
    m.stuck_bit = bit;
    m.stuck_value = value;
}

void fem_stick_flag(uint64_t n, int value)
{
    m.flag_stuck = 1;
    m.flag_left = n;
    m.flag_value = value;
}

void fem_flip_flag(uint64_t n)
{
    m.flip_armed = 1;
    m.flip_left = n;
}

// 1 when the fault of 'kind' is due now
static int fault_due(fem_fault_t kind)
{
    if (m.fault != kind || m.fault_left--) {
        return 0;
    }
    m.fault = FEM_FAULT_NONE;
    return 1;
}

void fem_force_status(uint32_t status)
{
    m.forced_status = status;
}

uint32_t fem_peek(int reg, int word)
{
    return m.oram[(reg << m.sb) + word];
}

static void hash(uint64_t *h, uint32_t value)
{
    for (int i = 0; i < 4; i++) {
        *h = (*h ^ ((value >> (8 * i)) & 0xff)) * 0x100000001b3ull;
    }
}

static void trace(uint32_t offset, int write, uint32_t command)
{
    m.stats.trace_length++;
    hash(&m.stats.trace_hash, (offset << 1) | (write ? 1 : 0));
    hash(&m.stats.trace_hash, command);
}

static uint32_t *reg(unsigned r)
{
    return &m.oram[r << m.sb];
}

// Phases p_b, p_l1, p_t1, p_m, p_l2, p_t2 for each word of b, then p_f1 and p_f2
static void op_mul(unsigned d, unsigned a, unsigned b)
{
    const int w = m.w;
    uint32_t *t = m.tram;
    uint32_t ts = 0;
    unsigned th = 0;
    uint64_t acc;

    for (unsigned i = 0; i <= m.smax; i++) {
        uint32_t mult_b = reg(b)[i];
        uint32_t carry = 0;
        for (unsigned j = 0; j <= m.smax; j++) {
            acc = (uint64_t)reg(a)[j] * mult_b + (i == 0 ? 0 : t[j]) + carry;
            t[j] = (uint32_t)acc & m.mask;
            carry = (uint32_t)(acc >> w) & m.mask;
            if (j == 0) {
                reg(REG_SCRATCH)[0] = t[0];
            }
        }
        acc = (uint64_t)(i == 0 ? 0 : ts) + carry;
        ts = (uint32_t)acc & m.mask;
        th = (unsigned)(acc >> w) & 1;

        uint32_t mm = (uint32_t)((uint64_t)reg(REG_SCRATCH)[0] * m.mp) & m.mask;
        carry = 0;
        for (unsigned j = 0; j <= m.smax; j++) {
            acc = (uint64_t)reg(REG_MODULUS)[j] * mm + t[j] + carry;
            if (j != 0) {
                t[j - 1] = (uint32_t)acc & m.mask;
            }
            carry = (uint32_t)(acc >> w) & m.mask;
        }
        acc = (uint64_t)ts + carry;
        t[m.smax] = (uint32_t)acc & m.mask;
        ts = th + ((unsigned)(acc >> w) & 1);
        th = 0;
    }

    unsigned bw = 0;
    for (unsigned j = 0; j <= m.smax; j++) {
        uint64_t diff = (uint64_t)t[j] - reg(REG_MODULUS)[j] - bw;
        reg(d)[j] = (uint32_t)diff & m.mask;
        bw = (unsigned)(diff >> w) & 1;
    }
    for (unsigned j = 0; j <= m.smax; j++) {
        if (ts == 0 && bw) {
            reg(d)[j] = t[j];
        }
    }
}

// Phases p_aa / p_ab per word: y = a +- b into d, z = y -+ p into t; then p_a2 selects
static void op_addsub(unsigned d, unsigned a, unsigned b, int sub)
{
    const int w = m.w;
    const uint32_t *modulus = &m.tram[1 << m.sb]; // copy in the t RAM
    unsigned c1 = 0, c2 = 0;

    for (unsigned j = 0; j <= m.smax; j++) {
        uint64_t y = sub ? (uint64_t)reg(a)[j] - reg(b)[j] - c1
                         : (uint64_t)reg(a)[j] + reg(b)[j] + c1;
        uint32_t ylow = (uint32_t)y & m.mask;
        uint64_t z = sub ? (uint64_t)ylow + modulus[j] + c2
                         : (uint64_t)ylow - modulus[j] - c2;
        reg(d)[j] = ylow;
        m.tram[j] = (uint32_t)z & m.mask;
        c1 = (unsigned)(y >> w) & 1;
        c2 = (unsigned)(z >> w) & 1;
    }
    int use_z = sub ? (int)c1 : (c1 || !c2);
    for (unsigned j = 0; j <= m.smax; j++) {
        if (use_z) {
            reg(d)[j] = m.tram[j];
        }
    }
}

// Executes a command and returns the number of steps the sequencer issues
static unsigned execute(uint32_t command)
{
    unsigned op = command & 7;
    unsigned d = (command >> 8) & 63;
    unsigned a = (command >> 16) & 63;
    unsigned b = (command >> 24) & 63;
    unsigned s = m.smax + 1;

    switch (op) {
    case OP_MUL:
        m.stats.commands[OP_MUL]++;
        if (s < 3) {
            m.stats.undefined++;
        }
        op_mul(d, a, b);
        if (m.broken_modulus && reg(REG_MODULUS)[0] == (m.broken_modulus & m.mask)) {
            reg(d)[0] ^= 1;
        }
        return 2 * s * s + 6 * s;
    case OP_ADD:
    case OP_SUB:
        m.stats.commands[op]++;
        if (s < 3) {
            m.stats.undefined++;
        }
        op_addsub(d, a, b, op == OP_SUB);
        return 3 * s;
    case OP_CPY:
        m.stats.commands[OP_CPY]++;
        for (unsigned j = 0; j <= m.smax; j++) {
            reg(d)[j] = reg(a)[j];
        }
        return s;
    default: // 4..7 are all the zero test
        m.stats.commands[OP_ZT]++;
        for (unsigned j = 0; j <= m.smax; j++) {
            if (reg(a)[j] != 0) {
                m.zf = 0;
            } else if (j == 0) {
                m.zf = 1;
            }
        }
        return s;
    }
}

static int has_own_source(uint32_t command)
{
    unsigned op = command & 7;
    unsigned d = (command >> 8) & 63;

    return op <= OP_CPY && (d == ((command >> 16) & 63) || (op != OP_CPY && d == ((command >> 24) & 63)));
}

static void damage_result(uint32_t command)
{
    unsigned op = command & 7;
    uint32_t *d = reg((command >> 8) & 63);

    if (op <= OP_CPY && m.stuck_value >= 0 && (unsigned)m.stuck_word <= m.smax) {
        d[m.stuck_word] = (d[m.stuck_word] & ~(1u << m.stuck_bit)) | ((uint32_t)m.stuck_value << m.stuck_bit);
    }
    if (fault_due(FEM_FAULT_RESULT)) {
        hit = command;
        if (op <= OP_CPY) {
            unsigned bit = m.fault_bit % ((m.smax + 1) * (unsigned)m.w);
            d[bit / (unsigned)m.w] ^= 1u << (bit % (unsigned)m.w);
        } else {
            m.zf ^= 1;
        }
    }
}

static void issue_command(uint32_t command)
{
    int own = has_own_source(command);
    m.stats.own_source += own;
    unsigned steps;
    if (fault_due(FEM_FAULT_LOSE)) {
        hit = command;
        steps = 1;
    } else {
        steps = execute(command);
        if (own && fault_due(FEM_FAULT_REPEAT)) {
            hit = command;
            execute(command);
        }
        damage_result(command);
    }
    if (m.repeat_rate) {
        m.repeat_random = m.repeat_random * 1664525u + 1013904223u;
        if ((m.repeat_random >> 16) < m.repeat_rate) {
            execute(command);
            m.repeats++;
        }
    }

    // The store waits while four commands are in the FIFO
    uint64_t oldest = m.pop_time[m.pop_index];
    if (oldest > m.cpu_time) {
        m.cpu_time = oldest;
    }
    uint64_t pop = m.cpu_time + 1;
    if (pop < m.engine_free) {
        pop = m.engine_free;
    }
    m.engine_free = pop + steps + 1;
    m.engine_idle = pop + steps + 3; // two more cycles to drain the pipeline
    m.pop_time[m.pop_index] = pop;
    m.pop_index = (m.pop_index + 1) % FIFO_DEPTH;
    m.cpu_time += m.cost_command;
    m.stats.engine_cycles += steps + 1;
}

// Every access that is not a command store waits until the engine is idle
static void wait_idle(void)
{
    if (m.cpu_time < m.engine_idle) {
        m.cpu_time = m.engine_idle;
    }
    m.cpu_time += m.cost_access;
}

void field_engine_io_write(uint32_t offset, uint32_t value)
{
    unsigned region = (offset >> 13) & 3;
    unsigned word = offset >> 2;

    if (region == 2 && ((offset >> 2) & 3) == 0) {
        trace(offset, 1, value);
        issue_command(value);
        return;
    }
    wait_idle();
    trace(offset, 1, 0);
    m.stats.data_writes++;
    hash(&m.stats.data_hash, value);
    if (fault_due(FEM_FAULT_WRITE)) {
        hit = offset;
        value ^= 1u << (m.fault_bit % (unsigned)m.w);
    }

    if (region == 0) {
        m.oram[word & ((64u << m.sb) - 1)] = value & m.mask;
    } else if (region == 1) {
        unsigned j = word & ((1u << m.sb) - 1);
        reg(REG_MODULUS)[j] = value & m.mask;
        m.tram[(1u << m.sb) + j] = value & m.mask;
    } else if (region == 2) {
        if (((offset >> 2) & 3) == 1) {
            m.mp = value & m.mask;
        } else if (((offset >> 2) & 3) == 2) {
            // resize(unsigned(r_dat(SB downto 0)) - 1, SB)
            m.smax = ((value & ((2u << m.sb) - 1)) - 1) & ((1u << m.sb) - 1);
        }
    }
}

static uint32_t read_word(uint32_t offset)
{
    unsigned region = (offset >> 13) & 3;

    wait_idle();
    trace(offset, 0, 0);
    m.stats.data_reads++;
    const int stuck = m.flag_stuck && !m.flag_left;
    if (m.flag_stuck && m.flag_left) {
        m.flag_left--;
    }
    const int flip = m.flip_armed && !m.flip_left--;
    if (flip) {
        m.flip_armed = 0;
    }

    if (region == 0) {
        return m.oram[(offset >> 2) & ((64u << m.sb) - 1)];
    }
    if (region == 2) {
        if (m.forced_status) {
            return m.forced_status;
        }
        uint32_t flag = (uint32_t)(stuck ? m.flag_value : m.zf) ^ (uint32_t)flip;
        return flag | ((uint32_t)m.w << 8) | ((uint32_t)m.sb << 16);
    }
    return 0;
}

uint32_t field_engine_io_read(uint32_t offset)
{
    uint32_t value = read_word(offset);
    if (fault_due(FEM_FAULT_READ)) {
        hit = offset;
        value ^= 1u << (m.fault_bit % (unsigned)m.w);
    }
    return value;
}
