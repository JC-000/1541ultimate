/*
 * field_engine.c
 *
 * See field_engine.h.
 */
#include <string.h>
#include "field_engine.h"

// Status reads before the engine is declared faulty. On working hardware the first
// one stalls until the engine is idle and is correct.
#define SYNC_MAX_POLLS 16

// Empty where there is one user; a firmware with TLS in software links the mutex
// of tls_platform.c instead
#ifndef FIELD_ENGINE_EXTERNAL_LOCK
void field_engine_lock(void) { }
void field_engine_unlock(void) { }
#endif

field_engine_result_t field_engine_init(field_engine_t *fe, int available)
{
    memset(fe, 0, sizeof(*fe));
    if (!available) {
        return FIELD_ENGINE_UNAVAILABLE;
    }
    uint32_t status = field_engine_io_read(FIELD_ENGINE_STATUS);
    uint32_t word_bits = (status >> 8) & 0xFF;
    uint32_t stride_bits = (status >> 16) & 0xFF;
    // The operand window has room for 32 words per register, and operands of
    // less than three words are not safe in the engine
    if ((status & ~(FIELD_ENGINE_STATUS_WIDTHS | FIELD_ENGINE_STATUS_ZERO)) ||
        (word_bits != 16 && word_bits != 32) || stride_bits < 2 || stride_bits > 5) {
        return FIELD_ENGINE_CONFIG;
    }
    fe->word_bits = (uint8_t)word_bits;
    fe->stride_bits = (uint8_t)stride_bits;
    fe->available = 1;
    return FIELD_ENGINE_OK;
}

field_engine_result_t field_engine_sync(field_engine_t *fe)
{
    uint32_t expected = ((uint32_t)fe->word_bits << 8) | ((uint32_t)fe->stride_bits << 16);

    if (!fe->available) {
        return FIELD_ENGINE_UNAVAILABLE;
    }
    for (int i = 0; i < SYNC_MAX_POLLS && !fe->fault; i++) {
        uint32_t status = field_engine_io_read(FIELD_ENGINE_STATUS);
        if ((status & ~FIELD_ENGINE_STATUS_ZERO) == expected) {
            return FIELD_ENGINE_OK;
        }
    }
    fe->fault = 1;
    return FIELD_ENGINE_ERROR;
}

int field_engine_is_zero(field_engine_t *fe, int a)
{
    field_engine_command(FIELD_ENGINE_CMD(FIELD_ENGINE_OP_ZERO, 0, a, 0));
    uint32_t expected = ((uint32_t)fe->word_bits << 8) | ((uint32_t)fe->stride_bits << 16);
    uint32_t status = field_engine_io_read(FIELD_ENGINE_STATUS);
    if ((status & ~FIELD_ENGINE_STATUS_ZERO) != expected) {
        fe->fault = 1;
        return 0;
    }
    return (int)(status & FIELD_ENGINE_STATUS_ZERO);
}

void field_engine_write_limbs(field_engine_t *fe, int reg, const uint32_t *limbs)
{
    uint32_t address = FIELD_ENGINE_OPERANDS + ((uint32_t)reg << (fe->stride_bits + 2));

    if (fe->word_bits == 32) {
        for (int i = 0; i < fe->limbs; i++, address += 4) {
            field_engine_io_write(address, limbs[i]);
        }
    } else {
        for (int i = 0; i < fe->limbs; i++, address += 8) {
            field_engine_io_write(address, limbs[i] & 0xFFFF);
            field_engine_io_write(address + 4, limbs[i] >> 16);
        }
    }
}

void field_engine_read_limbs(field_engine_t *fe, int reg, uint32_t *limbs)
{
    uint32_t address = FIELD_ENGINE_OPERANDS + ((uint32_t)reg << (fe->stride_bits + 2));

    if (fe->word_bits == 32) {
        for (int i = 0; i < fe->limbs; i++, address += 4) {
            limbs[i] = field_engine_io_read(address);
        }
    } else {
        for (int i = 0; i < fe->limbs; i++, address += 8) {
            uint32_t low = field_engine_io_read(address) & 0xFFFF;
            limbs[i] = low | (field_engine_io_read(address + 4) << 16);
        }
    }
}

void field_engine_run(const uint32_t *commands, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        field_engine_command(commands[i]);
    }
}

field_engine_result_t field_engine_select(field_engine_t *fe, const field_engine_modulus_t *mod)
{
    uint32_t words = (fe->word_bits == 16) ? mod->bytes / 2u : mod->bytes / 4u;

    if (!fe->available) {
        return FIELD_ENGINE_UNAVAILABLE;
    }
    if (mod->bytes == 0 || words < 3 || words > (1u << fe->stride_bits)) {
        return FIELD_ENGINE_ARGUMENT;
    }
    fe->words = (uint8_t)words;
    fe->limbs = (uint8_t)(mod->bytes / 4);

    field_engine_io_write(FIELD_ENGINE_WORDS, words);
    field_engine_io_write(FIELD_ENGINE_MPRIME, mod->mprime);
    // The modulus must go through its own window: ADD and SUB use a second copy
    for (uint32_t i = 0; i < words; i++) {
        uint32_t word = (fe->word_bits == 32) ? mod->n[i] : (mod->n[i / 2] >> (16 * (i & 1))) & 0xFFFF;
        field_engine_io_write(FIELD_ENGINE_MODULUS + 4 * i, word);
    }

    uint32_t one[FIELD_ENGINE_MAX_LIMBS] = { 1 };
    field_engine_write_limbs(fe, FIELD_ENGINE_REG_ONE, one);
    field_engine_write_limbs(fe, FIELD_ENGINE_REG_R2, mod->r2);
    return field_engine_sync(fe);
}

void field_engine_pow(field_engine_t *fe, int d, int base, const uint32_t *exponent)
{
    // R mod modulus, the number 1 in Montgomery form
    field_engine_mul(d, FIELD_ENGINE_REG_R2, FIELD_ENGINE_REG_ONE);
    for (int i = 32 * fe->limbs - 1; i >= 0; i--) {
        field_engine_mul(d, d, d);
        if ((exponent[i / 32] >> (i % 32)) & 1) {
            field_engine_mul(d, d, base);
        }
    }
}

field_engine_result_t field_engine_modulus_prepare(field_engine_t *fe, field_engine_modulus_t *mod,
                                                   const uint8_t *number, size_t bytes)
{
    if (!fe->available) {
        return FIELD_ENGINE_UNAVAILABLE;
    }
    if (bytes == 0 || bytes > FIELD_ENGINE_MAX_BYTES || (bytes & 3) || !(number[bytes - 1] & 1)) {
        return FIELD_ENGINE_ARGUMENT;
    }
    memset(mod, 0, sizeof(*mod));
    mod->bytes = (uint16_t)bytes;
    field_engine_bytes_to_limbs(mod->n, number, bytes);
    uint32_t top = mod->n[0] ^ 1;
    for (size_t i = 1; i < bytes / 4; i++) {
        top |= mod->n[i];
    }
    if (!top) {
        return FIELD_ENGINE_ARGUMENT; // modulus 1
    }
    // Newton iteration: each step doubles the number of correct bits of 1/n[0]
    uint32_t inverse = 1;
    for (int i = 0; i < 5; i++) {
        inverse *= 2 - mod->n[0] * inverse;
    }
    mod->mprime = (0u - inverse) & (fe->word_bits == 16 ? 0xFFFFu : 0xFFFFFFFFu);

    field_engine_result_t result = field_engine_select(fe, mod); // R2 still zero
    if (result != FIELD_ENGINE_OK) {
        return result;
    }
    // R^2 = Mont(R) for R = 2^bits. Get Mont(2) = 2^(bits+1) by doubling 1, then
    // raise it to the power 'bits'.
    const uint32_t bits = 8u * (uint32_t)bytes;
    field_engine_cpy(0, FIELD_ENGINE_REG_ONE);
    for (uint32_t i = 0; i <= bits; i++) {
        field_engine_add(0, 0, 0);
    }
    field_engine_cpy(1, 0);
    int top_bit = 31;
    while (!(bits >> top_bit)) {
        top_bit--;
    }
    for (int i = top_bit - 1; i >= 0; i--) {
        field_engine_mul(1, 1, 1);
        if ((bits >> i) & 1) {
            field_engine_mul(1, 1, 0);
        }
    }
    field_engine_read_limbs(fe, 1, mod->r2);
    field_engine_write_limbs(fe, FIELD_ENGINE_REG_R2, mod->r2);
    return field_engine_sync(fe);
}

field_engine_result_t field_engine_wipe(field_engine_t *fe)
{
    static const uint32_t zero[FIELD_ENGINE_MAX_LIMBS] = { 0 };

    if (!fe->available) {
        return FIELD_ENGINE_UNAVAILABLE;
    }
    field_engine_write_limbs(fe, 0, zero);
    for (int r = 1; r < 63; r++) {
        field_engine_cpy(r, 0);
    }
    field_engine_mul(0, 0, 0); // overwrites the intermediate result of the last MUL
    return field_engine_sync(fe);
}

void field_engine_bytes_to_limbs(uint32_t *limbs, const uint8_t *number, size_t bytes)
{
    for (size_t i = 0; i < bytes / 4; i++) {
        const uint8_t *p = number + bytes - 4 - 4 * i;
        limbs[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    }
}

void field_engine_limbs_to_bytes(uint8_t *number, const uint32_t *limbs, size_t bytes)
{
    for (size_t i = 0; i < bytes / 4; i++) {
        uint8_t *p = number + bytes - 4 - 4 * i;
        p[0] = (uint8_t)(limbs[i] >> 24);
        p[1] = (uint8_t)(limbs[i] >> 16);
        p[2] = (uint8_t)(limbs[i] >> 8);
        p[3] = (uint8_t)limbs[i];
    }
}

void field_engine_cleanse(void *buffer, size_t length)
{
    volatile uint8_t *p = (volatile uint8_t *)buffer;
    while (length--) {
        *p++ = 0;
    }
}

// Bytes overwritten; 0 is for the test of the cleansing of the named buffers
#ifndef FIELD_ENGINE_STACK_WIPE
#define FIELD_ENGINE_STACK_WIPE 1024
#endif

__attribute__((noinline)) void field_engine_wipe_stack(void)
{
#if FIELD_ENGINE_STACK_WIPE
    uint8_t area[FIELD_ENGINE_STACK_WIPE];
    field_engine_cleanse(area, sizeof(area));
#endif
}
