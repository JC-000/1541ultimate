/*
 * field_engine_model.h
 *
 * Host model of fpga/cpu_unit/rvlite/vhdl_source/field_engine.vhd. It provides the
 * two register accessors of software/system/field_engine_io.h, so the driver runs
 * unchanged on the host.
 *
 * Arithmetic is done word by word in the order of the VHDL sequencer, so results
 * are the same for any input, reduced or not. Not modelled: what an operation does
 * when the hardware would read and write one RAM address in the same cycle. That
 * needs operands of less than three words; the model counts it in 'undefined'.
 */
#ifndef FIELD_ENGINE_MODEL_H
#define FIELD_ENGINE_MODEL_H

#include <stdint.h>

#define FEM_OPS 5 // MUL, ADD, SUB, CPY, ZERO test

typedef struct {
    uint64_t commands[FEM_OPS];
    uint64_t engine_cycles;  // cycles in which the sequencer is busy
    uint64_t data_reads;     // operand and status reads by the CPU
    uint64_t data_writes;    // operand, modulus and parameter writes
    uint64_t trace_length;   // number of accesses, commands included
    uint64_t trace_hash;     // over offset, direction and command word, not data
    uint64_t data_hash;      // over the written data words; differs with the data
    uint64_t undefined;      // operations the model cannot predict
    uint64_t own_source;     // commands whose destination is also a source
} fem_stats_t;

// word_bits 16 or 32, stride_bits 0..5; as after a reset of the FPGA
void fem_init(int word_bits, int stride_bits);
void fem_stats_clear(void);
const fem_stats_t *fem_stats(void);

// Estimate of the elapsed CPU clock cycles since fem_stats_clear(), following the
// command FIFO of the VHDL. The cost of a CPU access is an assumption.
void fem_set_cpu_cost(unsigned command_store, unsigned other_access);
uint64_t fem_elapsed_cycles(void);

// Fault injection: status reads return this value while it is not zero
void fem_force_status(uint32_t status);

// Fault injection: execute about 'per_65536' of 65536 commands twice, as an FPGA
// without the fix for accesses repeated when engine and data port overlap does.
// Off (0) after fem_init(). The status register shows nothing of it.
void fem_repeat_commands(uint32_t per_65536, uint32_t seed);
uint64_t fem_repeats(void); // commands executed twice since then

// Fault injection: one fault, at the n-th (from 0) event of its kind after the call.
// REPEAT counts only commands whose destination is also a source (repeating any
// other one changes nothing) and LOSE and RESULT count all commands. 'bit' is the
// bit flipped, of the result (the zero flag for a zero test) or of the word read or
// written. FEM_FAULT_NONE disarms.
typedef enum {
    FEM_FAULT_NONE,
    FEM_FAULT_REPEAT, // executed twice
    FEM_FAULT_LOSE,   // not executed
    FEM_FAULT_RESULT, // one bit of the result is wrong
    FEM_FAULT_READ,   // one bit of a CPU read is wrong
    FEM_FAULT_WRITE,  // one bit of a CPU write is wrong
} fem_fault_t;
void fem_fault(fem_fault_t kind, uint64_t n, uint32_t bit);

// Fault injection: from the n-th (from 0) data read after the call on, the zero flag
// of every status read is 'value' (0 or 1). Off after fem_init().
void fem_stick_flag(uint64_t n, int value);

// A second fault, independent of the one above: the zero flag is flipped in the n-th
// (from 0) data read after the call, if that is a status read. Off after fem_init().
void fem_flip_flag(uint64_t n);

// What the last fault of fem_fault() hit: the command word, or the offset of the
// read or write
uint32_t fem_hit(void);

// The whole state of the engine, to start several runs from the same one
void fem_save(void);
void fem_restore(void);

// Fault injection: bit 'bit' of word 'word' of every result is stuck at 'value'
// (0 or 1); a negative value ends it. Off after fem_init().
void fem_stick_bit(int word, int bit, int value);

// Fault injection: every MUL is wrong in one bit while the lowest word of the
// modulus is 'low_word' (taken at the word width). Off (0) after fem_init().
void fem_break_modulus(uint32_t low_word);

// Direct access to the operand memory, for tests only (no stall, no trace)
uint32_t fem_peek(int reg, int word);

uint32_t field_engine_io_read(uint32_t offset);
void field_engine_io_write(uint32_t offset, uint32_t value);

#endif
