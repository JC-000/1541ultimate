/*
 * ecc_psa_driver.h
 *
 * PSA transparent driver for elliptic curve operations on the field engine
 * (ecc_fe.h, x25519_fe.h), for TF-PSA-Crypto 1.1: P-256 and P-384 key
 * generation, import, public key, ECDH and ECDSA verification; X25519 key
 * generation, import of a private key, public key and shared secret. There is no
 * ECDSA signing: a TLS client without a client certificate does not sign. The
 * library calls these entry points from its generated driver wrappers (see
 * tfpsa_patch/README.md) and goes on to its built-in code when one returns
 * PSA_ERROR_NOT_SUPPORTED.
 *
 * NOT_SUPPORTED, with no output touched, is returned when the driver has never
 * had a usable engine, when the curve, key type or algorithm is not one of ours,
 * and for P-384 on an engine whose registers are too narrow for it. Whether
 * software then does the work is a build option of the crypto configuration
 * (U1541_ECC_NO_SOFTWARE_FALLBACK): without the built-in code the caller gets
 * the NOT_SUPPORTED. Once there was an engine, anything that keeps it from being
 * used (a fault, a failed self test, being taken away) is an error,
 * PSA_ERROR_HARDWARE_FAILURE, never handed to software.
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
 * Gives the driver an engine that ecc_engine_enable() has accepted, or takes it
 * away with NULL. 'fe' stays valid. An engine that is not enabled is not taken.
 * Until a usable one has been given every entry point returns NOT_SUPPORTED;
 * from then on, without a usable one, PSA_ERROR_HARDWARE_FAILURE. No engine
 * access; call before the first use of the library, not concurrently.
 */
void ecc_psa_driver_attach(field_engine_t *fe);

#ifdef ECC_PSA_DRIVER_TESTING
/* Host tests only: forgets that there ever was an engine */
void ecc_psa_driver_test_reset(void);
#endif

/* How many operations were failed because of an engine error */
unsigned ecc_psa_driver_engine_errors(void);

psa_status_t u1541_ecc_transparent_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size,
    size_t *key_buffer_length, size_t *bits);

psa_status_t u1541_ecc_transparent_generate_key(
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length);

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
