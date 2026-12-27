/*
 * ecc_psa_driver.h
 *
 * PSA transparent driver for elliptic curve operations on the field engine
 * (ecc_fe.h), for TF-PSA-Crypto 1.1. The library calls these entry points from
 * its generated driver wrappers (see tfpsa_patch/README.md) and falls back to
 * its built-in code when one returns PSA_ERROR_NOT_SUPPORTED.
 *
 * NOT_SUPPORTED, with no output touched, is returned when there is no engine,
 * when the curve, key type or algorithm is not one of ours, and when the engine
 * reports an error. The built-in software ECC must therefore stay compiled in
 * (define no MBEDTLS_PSA_ACCEL_* macro).
 *
 * Keys are in PSA export format: a private key is the big endian scalar, a
 * public key 0x04 || X || Y, a signature r || s, the shared secret X.
 */
#ifndef ECC_PSA_DRIVER_H
#define ECC_PSA_DRIVER_H

/* The library's dispatch code is compiled only when a driver says it is there */
#if defined(U1541_ECC_DRIVER_ENABLED) && !defined(PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT)
#define PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#endif

#include "psa/crypto_types.h"
#include "field_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Supplied by the integration (there is no default, so that leaving them out does
 * not link). They give the caller sole use of the driver's working memory, and
 * through it of the engine, for a whole operation: tens of milliseconds. It must
 * be a mutex with priority inheritance. field_engine_lock() nests inside it.
 * Never call the entry points from the UCI Server task.
 */
void ecc_psa_driver_lock(void);
void ecc_psa_driver_unlock(void);

/*
 * Gives the driver the engine, or takes it away with NULL. 'fe' has been set up
 * by field_engine_init() (and enabled, where the curve code asks for that) and
 * stays valid. Until this is called every entry point returns NOT_SUPPORTED. No
 * engine access; call before the first use of the library, not concurrently.
 */
void ecc_psa_driver_attach(field_engine_t *fe);

/* How many operations were handed back to software because of an engine error */
unsigned ecc_psa_driver_engine_errors(void);

psa_status_t u1541_ecc_transparent_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length);

psa_status_t u1541_ecc_transparent_key_agreement(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *peer_key, size_t peer_key_length,
    uint8_t *shared_secret, size_t shared_secret_size, size_t *shared_secret_length);

psa_status_t u1541_ecc_transparent_verify_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *hash, size_t hash_length,
    const uint8_t *signature, size_t signature_length);

#ifdef __cplusplus
}
#endif

#endif
