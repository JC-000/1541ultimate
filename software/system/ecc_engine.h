/*
 * ecc_engine.h
 *
 * The one way to enable the elliptic curve code: initialises the field engine driver
 * and runs a known answer test on the engine. Until that has passed, every curve
 * function returns ECC_FE_UNAVAILABLE and does not touch the engine.
 *
 * The status register of the engine cannot show wrong arithmetic, so this is what
 * keeps an FPGA with a broken engine out of use. Faults that only happen now and
 * then are for the checks on each result (see ecc_fe.c and x25519_fe.c).
 */
#ifndef ECC_ENGINE_H
#define ECC_ENGINE_H

#include "ecc_fe.h"

#ifdef __cplusplus
extern "C" {
#endif

// 'available' must only be non zero when the FPGA has the engine. 'work' is scratch
// memory for the test; call ecc_fe_init() on it before using it for anything else.
// ECC_FE_OK: enabled. ECC_FE_UNAVAILABLE: no engine, or one the driver cannot use.
// ECC_FE_ENGINE_ERROR: an answer was wrong; 'fe' stays disabled.
// Takes field_engine_lock() as the curve functions do.
ecc_fe_result_t ecc_engine_enable(field_engine_t *fe, int available, ecc_fe_t *work);

#ifdef __cplusplus
}
#endif

#endif
