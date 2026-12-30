/*
 * field_engine.h
 *
 * Driver for the field engine of the rvlite CPU: modular MUL (Montgomery), ADD, SUB,
 * copy and zero test on 62 registers, for any odd modulus of up to 512 bits.
 *
 * Presence: the engine has no presence bit. In an FPGA without it, 0x20000000 is
 * DRAM, so probing would read and write memory. The caller of field_engine_init()
 * must know that the engine is there (core version or build option).
 *
 * Ownership: registers, modulus and word count are global to the machine. There is
 * one owner at a time; take field_engine_lock() before selecting a modulus and hold
 * it until the registers have been read and wiped.
 *
 * Timing: every operation takes a fixed number of cycles. A command store waits
 * while four commands are queued; every other access waits until all are done. A
 * waiting load or store cannot be interrupted, for up to five multiplications.
 */
#ifndef FIELD_ENGINE_H
#define FIELD_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "field_engine_io.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FIELD_ENGINE_MAX_BYTES  64
#define FIELD_ENGINE_MAX_LIMBS  (FIELD_ENGINE_MAX_BYTES / 4)

// Registers 62 (scratch) and 63 (modulus) belong to the engine; the driver keeps
// two more, so the caller has 0 .. FIELD_ENGINE_USER_REGS - 1
#define FIELD_ENGINE_USER_REGS  60
#define FIELD_ENGINE_REG_ONE    60 // the plain number 1
#define FIELD_ENGINE_REG_R2     61 // R^2 mod modulus, R = 2^(8 * bytes)

typedef enum {
    FIELD_ENGINE_OK = 0,
    FIELD_ENGINE_UNAVAILABLE = -1, // the caller said there is no engine
    FIELD_ENGINE_CONFIG = -2,      // the status register does not describe a usable engine
    FIELD_ENGINE_ERROR = -3,       // the status register changed since init
    FIELD_ENGINE_ARGUMENT = -4,
} field_engine_result_t;

typedef struct {
    uint8_t available;
    uint8_t word_bits;   // 16 or 32
    uint8_t stride_bits;
    uint8_t words;       // of the selected modulus
    uint8_t limbs;       // 32 bit limbs of the selected modulus
    uint8_t fault;       // set when the status register was wrong, see below
    uint8_t tested;      // set by ecc_engine_enable() when the known answers matched
} field_engine_t;

// Numbers are kept as 32 bit limbs, least significant first
typedef struct {
    uint16_t bytes;
    uint32_t mprime;                       // for the word width of the engine
    uint32_t n[FIELD_ENGINE_MAX_LIMBS];
    uint32_t r2[FIELD_ENGINE_MAX_LIMBS];
} field_engine_modulus_t;

// The fault flag stays set: field_engine_sync() fails from then on, and the field
// functions with it, until the engine is set up again (field_engine_init(), for the
// curve code ecc_engine_enable()). field_engine_select() does not clear it.

// The single owner lock, to be filled in when the engine gets a second user. It must
// be a mutex with priority inheritance: the owner holds it for a whole curve
// operation (tens of ms), so without inheritance a middle priority task can keep a
// high priority one waiting for as long as it likes. No task that may not block for
// that long (the UCI server) may call into the curve code.
void field_engine_lock(void);
void field_engine_unlock(void);

// 'available' must only be non zero when the FPGA has the engine
field_engine_result_t field_engine_init(field_engine_t *fe, int available);

// The following need the lock.

// Takes an odd modulus > 1 of 'bytes' big endian bytes, a multiple of 4, computes
// its Montgomery constants and leaves it selected. Overwrites registers 0 and 1.
field_engine_result_t field_engine_modulus_prepare(field_engine_t *fe, field_engine_modulus_t *mod,
                                                   const uint8_t *number, size_t bytes);
field_engine_result_t field_engine_select(field_engine_t *fe, const field_engine_modulus_t *mod);

// Plain numbers of the size of the selected modulus. field_engine_mul(), _add() and
// _sub() require operands below the modulus for a reduced result.
void field_engine_write_limbs(field_engine_t *fe, int reg, const uint32_t *limbs);
void field_engine_read_limbs(field_engine_t *fe, int reg, uint32_t *limbs);

static inline void field_engine_command(uint32_t command)
{
    field_engine_io_write(FIELD_ENGINE_COMMAND, command);
}
// Runs a list of FIELD_ENGINE_CMD() words
void field_engine_run(const uint32_t *commands, size_t count);

// Montgomery product a * b / R
static inline void field_engine_mul(int d, int a, int b) { field_engine_command(FIELD_ENGINE_CMD(FIELD_ENGINE_OP_MUL, d, a, b)); }
static inline void field_engine_add(int d, int a, int b) { field_engine_command(FIELD_ENGINE_CMD(FIELD_ENGINE_OP_ADD, d, a, b)); }
static inline void field_engine_sub(int d, int a, int b) { field_engine_command(FIELD_ENGINE_CMD(FIELD_ENGINE_OP_SUB, d, a, b)); }
static inline void field_engine_cpy(int d, int a)        { field_engine_command(FIELD_ENGINE_CMD(FIELD_ENGINE_OP_CPY, d, a, 0)); }
// Into and out of Montgomery form
static inline void field_engine_to_mont(int d, int a)    { field_engine_mul(d, a, FIELD_ENGINE_REG_R2); }
static inline void field_engine_from_mont(int d, int a)  { field_engine_mul(d, a, FIELD_ENGINE_REG_ONE); }

// 1 when register a is zero, 0 when it is not or when the engine is faulty
int field_engine_is_zero(field_engine_t *fe, int a);

// Waits until all commands are done. The wait itself is a stall in hardware; the
// status is read a bounded number of times until it matches the one seen at init.
field_engine_result_t field_engine_sync(field_engine_t *fe);

// d = base ^ exponent, base and d in Montgomery form. The sequence of operations
// depends on the exponent, which must be public. d must differ from base.
void field_engine_pow(field_engine_t *fe, int d, int base, const uint32_t *exponent);

// Clears all registers and the engine's scratch memory, at the selected width
field_engine_result_t field_engine_wipe(field_engine_t *fe);

// Number conversion and clearing of secrets
void field_engine_bytes_to_limbs(uint32_t *limbs, const uint8_t *number, size_t bytes);
void field_engine_limbs_to_bytes(uint8_t *number, const uint32_t *limbs, size_t bytes);
void field_engine_cleanse(void *buffer, size_t length);

// Overwrites the stack below the caller, after work with a private key: the
// compiler keeps words of secrets in spill slots, which cleansing the named buffers
// does not reach (seen with -O3). Call it from the frame that called the function
// that did the work, which must not be inlined.
void field_engine_wipe_stack(void);

#ifdef __cplusplus
}
#endif

#endif
