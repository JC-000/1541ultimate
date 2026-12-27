/*
 * field_engine_io.h
 *
 * Register map of the field engine (fpga/cpu_unit/rvlite/vhdl_source/field_engine.vhd)
 * and the two accessors the driver uses. The engine sits on the data port of the
 * RiscV core at 0x2xxxxxxx, outside of the D-cache. A host build (RUNS_ON_PC) links
 * the accessors of the model in software/system/tests instead.
 */
#ifndef FIELD_ENGINE_IO_H
#define FIELD_ENGINE_IO_H

#include <stdint.h>

#define FIELD_ENGINE_BASE        0x20000000u

#define FIELD_ENGINE_OPERANDS    0x0000u // word j of register r at 4 * ((r << stride) + j)
#define FIELD_ENGINE_MODULUS     0x2000u // word j at 4 * j, write only
#define FIELD_ENGINE_COMMAND     0x4000u // write: command FIFO
#define FIELD_ENGINE_STATUS      0x4000u // read
#define FIELD_ENGINE_MPRIME      0x4004u // -modulus^-1 mod 2^w
#define FIELD_ENGINE_WORDS       0x4008u // words per operand

#define FIELD_ENGINE_STATUS_ZERO 0x00000001u
#define FIELD_ENGINE_STATUS_WIDTHS 0x00FFFF00u // word width and stride bits

#define FIELD_ENGINE_OP_MUL      0
#define FIELD_ENGINE_OP_ADD      1
#define FIELD_ENGINE_OP_SUB      2
#define FIELD_ENGINE_OP_CPY      3
#define FIELD_ENGINE_OP_ZERO     4

// d = a op b
#define FIELD_ENGINE_CMD(op, d, a, b) \
    ((uint32_t)(op) | ((uint32_t)(d) << 8) | ((uint32_t)(a) << 16) | ((uint32_t)(b) << 24))

#ifdef RUNS_ON_PC
uint32_t field_engine_io_read(uint32_t offset);
void field_engine_io_write(uint32_t offset, uint32_t value);
#else
static inline uint32_t field_engine_io_read(uint32_t offset)
{
    return *(volatile uint32_t *)(uintptr_t)(FIELD_ENGINE_BASE + offset);
}

static inline void field_engine_io_write(uint32_t offset, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)(FIELD_ENGINE_BASE + offset) = value;
}
#endif

#endif
