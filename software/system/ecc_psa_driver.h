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
 * and for P-384 on an engine whose registers are too narrow for it (also after
 * there was a wider one; the one exception to the rule below). Whether
 * software then does the work is a build option of the crypto configuration
 * (U1541_ECC_NO_SOFTWARE_FALLBACK): without the built-in code the caller gets
 * the NOT_SUPPORTED. Once there was an engine, anything that keeps it from being
 * used (a fault, a failed self test, being taken away) is an error,
 * PSA_ERROR_HARDWARE_FAILURE, never handed to software. The same after a failed
 * ecc_psa_driver_check_wiring().
 *
 * In the default build two things run in software with the engine present: that
 * P-384 case, and the square root of a compressed point in a certificate (the
 * driver interface has no entry point for it). Importing an X25519 public key is
 * left to the built-in code too.
 *
 * What the platform file of a firmware has to do (none is written yet):
 *   1. supply the lock below, then psa_crypto_init();
 *   2. with an FPGA that has the engine, call ecc_psa_driver_enable() and report
 *      its result;
 *   3. only after ECC_FE_OK, call ecc_psa_driver_check_wiring(), once, before
 *      any other task uses the library;
 *   4. serve no TLS when either of the two failed. The driver refuses its own
 *      operations after a failed check, but not after a failed first enable
 *      with no check, and it cannot stop a library that does not call it;
 *   5. log for every handshake how much ecc_psa_driver_calls() of each entry
 *      point, ecc_psa_driver_passed_on() and ecc_psa_driver_engine_errors()
 *      rose. Software operations that do not come through the driver cannot be
 *      counted in a product build.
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
#include "ecc_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Supplied by the integration (there is no default, so that leaving them out does
 * not link). They give the caller sole use of the driver's working memory and
 * state, and through it of the engine, for a whole operation or enable. An enable
 * runs the known answer test and holds the lock for an estimated 0.13 s (FPGA at
 * 100 MHz, 32 bit engine words), 0.43 s (16 bit words) or 0.85 s (U2+L): engine
 * time only, summed by review from the model table of the ECC core, not measured.
 * A single P-384 verification on U2+L is about 0.25 s. Other TLS tasks wait that
 * long. It must be a mutex with priority inheritance, set up before the
 * first call below; it need not be recursive. field_engine_lock() nests inside
 * it, and nothing else is locked or waited for while it is held.
 * Never call the entry points from the UCI Server task.
 */
void ecc_psa_driver_lock(void);
void ecc_psa_driver_unlock(void);

/*
 * Enables the engine (ecc_engine_enable(), which runs the known answer test) and
 * gives it to the driver, all under the driver's lock, so that it is safe while
 * other tasks use the library. This is the way to enable the engine at start-up
 * and again after a fault: calling ecc_engine_enable() on an engine that the
 * driver has is not. 'available' must only be non zero when the FPGA has the
 * engine. ECC_FE_OK: the driver uses it. Anything else: it does not, and if it
 * had one before, every operation now fails until an enable succeeds.
 */
ecc_fe_result_t ecc_psa_driver_enable(field_engine_t *fe, int available);

/*
 * Gives the driver an engine that ecc_engine_enable() has accepted, or takes it
 * away with NULL. 'fe' stays valid. An engine that is not enabled is not taken.
 * Until a usable one has been given every entry point returns NOT_SUPPORTED;
 * from then on, without a usable one, PSA_ERROR_HARDWARE_FAILURE. Takes the
 * driver's lock. No engine access.
 */
void ecc_psa_driver_attach(field_engine_t *fe);

#ifdef ECC_PSA_DRIVER_TESTING
/* Host tests only: forgets that there ever was an engine */
void ecc_psa_driver_test_reset(void);
#endif

/* The entry points, for ecc_psa_driver_calls() */
typedef enum {
    ECC_PSA_IMPORT_KEY, ECC_PSA_GENERATE_KEY, ECC_PSA_EXPORT_PUBLIC_KEY, ECC_PSA_KEY_AGREEMENT,
    ECC_PSA_VERIFY_HASH, ECC_PSA_ENTRIES
} ecc_psa_entry_t;

/* How often the library has called an entry point, whatever it answered */
unsigned ecc_psa_driver_calls(ecc_psa_entry_t entry);

/*
 * How many operations on our curves the driver did not take and answered
 * NOT_SUPPORTED because there is no engine for them (none ever, or too narrow):
 * software does them in the default build.
 */
unsigned ecc_psa_driver_passed_on(void);

/* Non zero when the driver has a usable engine now. Takes the driver's lock. */
int ecc_psa_driver_ready(void);

/* For ecc_psa_driver_check_wiring(): non zero makes every operation on our curves
 * fail with PSA_ERROR_HARDWARE_FAILURE */
void ecc_psa_driver_refuse(int refuse);

/*
 * In ecc_psa_wiring.c, which needs the built library. Fails unless an enable has
 * succeeded and the engine is usable now. Runs on P-256 one operation of each
 * kind through the PSA API, and one signature verification the way TLS verifies a
 * certificate and the handshake signature (mbedtls_pk_parse_public_key(),
 * mbedtls_pk_verify_ext()), and checks that each entry point was called exactly
 * as often as this takes: a library that does not call the driver does the work
 * in software without a word. Call after psa_crypto_init() and a successful
 * ecc_psa_driver_enable(), before other tasks use the library (the counts are
 * exact). On failure the driver refuses every operation on our curves, and so
 * every TLS 1.3 handshake, until a later call succeeds.
 * PSA_ERROR_BAD_STATE: no usable engine. PSA_ERROR_GENERIC_ERROR: the counts are
 * not as expected, or the verification failed.
 */
psa_status_t ecc_psa_driver_check_wiring(void);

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
