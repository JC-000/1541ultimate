/*
 * ecc_psa_driver.c
 *
 * See ecc_psa_driver.h. Status codes follow what the built-in code of
 * TF-PSA-Crypto 1.1.2 returns for the same input, so that a caller sees no
 * difference between an FPGA with and without the engine.
 */
#include <string.h>
#include "psa/crypto.h"
#include "ecc_psa_driver.h"
#include "ecc_fe.h"

/*
 * DECISION POINT: the status of an operation during which the engine reported an
 * error. NOT_SUPPORTED makes the library redo it in software, so a connection
 * survives a bad engine (the fault flag of the driver is sticky, so failing
 * instead would end all elliptic curve work until restart). The other choice is
 * PSA_ERROR_HARDWARE_FAILURE.
 */
#define ECC_PSA_ENGINE_ERROR_STATUS PSA_ERROR_NOT_SUPPORTED

#define MAX_BYTES  ECC_FE_MAX_BYTES
#define MAX_PUBLIC (2 * MAX_BYTES)

struct curve;

// Public keys and peers are without the leading byte of the PSA format
typedef struct {
    void (*attach)(const struct curve *c, field_engine_t *fe);
    ecc_fe_result_t (*public_key)(const struct curve *c, const uint8_t *priv, uint8_t *pub);
    ecc_fe_result_t (*ecdh)(const struct curve *c, const uint8_t *priv, const uint8_t *peer,
                            uint8_t *shared);
    // NULL for a curve without ECDSA
    ecc_fe_result_t (*validate)(const struct curve *c, const uint8_t *pub);
    ecc_fe_result_t (*verify)(const struct curve *c, const uint8_t *pub, const uint8_t *hash,
                              size_t hash_length, const uint8_t *r, const uint8_t *s);
} curve_ops_t;

typedef struct curve {
    psa_ecc_family_t family;
    uint16_t bits;        // as in the key attributes
    uint8_t bytes;        // of a private key, a coordinate and a shared secret
    uint8_t uncompressed; // public key is 0x04 || X || Y; otherwise 'bytes' raw bytes
    const curve_ops_t *ops;
    const ecc_fe_curve_t *weierstrass;
    void *work;           // of the type the ops expect
} curve_t;

static void weierstrass_attach(const curve_t *c, field_engine_t *fe)
{
    ecc_fe_init((ecc_fe_t *)c->work, fe, c->weierstrass);
}

static ecc_fe_result_t weierstrass_public_key(const curve_t *c, const uint8_t *priv, uint8_t *pub)
{
    return ecc_fe_public_key((ecc_fe_t *)c->work, priv, pub);
}

static ecc_fe_result_t weierstrass_ecdh(const curve_t *c, const uint8_t *priv, const uint8_t *peer,
                                        uint8_t *shared)
{
    return ecc_fe_ecdh((ecc_fe_t *)c->work, priv, peer, shared);
}

static ecc_fe_result_t weierstrass_validate(const curve_t *c, const uint8_t *pub)
{
    return ecc_fe_validate_public_key((ecc_fe_t *)c->work, pub);
}

static ecc_fe_result_t weierstrass_verify(const curve_t *c, const uint8_t *pub, const uint8_t *hash,
                                          size_t hash_length, const uint8_t *r, const uint8_t *s)
{
    return ecc_fe_ecdsa_verify((ecc_fe_t *)c->work, pub, hash, hash_length, r, s);
}

static const curve_ops_t weierstrass_ops = {
    weierstrass_attach, weierstrass_public_key, weierstrass_ecdh, weierstrass_validate,
    weierstrass_verify
};

static ecc_fe_t work_p256;

// P-384 is a row of weierstrass_ops; X25519 a row with its own ops (no ECDSA)
static const curve_t curves[] = {
    { PSA_ECC_FAMILY_SECP_R1, 256, 32, 1, &weierstrass_ops, &ecc_fe_p256, &work_p256 },
};

static field_engine_t *engine;
static unsigned engine_errors;

void ecc_psa_driver_attach(field_engine_t *fe)
{
    engine = fe;
    if (fe) {
        for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
            curves[i].ops->attach(&curves[i], fe);
        }
    }
}

unsigned ecc_psa_driver_engine_errors(void)
{
    return engine_errors;
}

// The curve of a key this driver can work with now, or NULL. No engine access.
static const curve_t *our_curve(const psa_key_attributes_t *attributes)
{
    psa_key_type_t type = psa_get_key_type(attributes);

    if (!engine || !engine->available || engine->fault || !PSA_KEY_TYPE_IS_ECC(type)) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
        if (PSA_KEY_TYPE_ECC_GET_FAMILY(type) == curves[i].family &&
            psa_get_key_bits(attributes) == curves[i].bits) {
            return &curves[i];
        }
    }
    return NULL;
}

static psa_status_t status_of(ecc_fe_result_t result)
{
    switch (result) {
    case ECC_FE_OK:
        return PSA_SUCCESS;
    case ECC_FE_UNAVAILABLE:
        return PSA_ERROR_NOT_SUPPORTED;
    case ECC_FE_BAD_PUBLIC_KEY:
    case ECC_FE_BAD_PRIVATE_KEY:
        return PSA_ERROR_INVALID_ARGUMENT;
    case ECC_FE_BAD_SIGNATURE:
        return PSA_ERROR_INVALID_SIGNATURE;
    case ECC_FE_ENGINE_ERROR:
        engine_errors++; // called with the lock held
        return ECC_PSA_ENGINE_ERROR_STATUS;
    default:
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
}

static size_t public_length(const curve_t *c)
{
    return c->uncompressed ? 2u * c->bytes + 1 : c->bytes;
}

// The coordinates within a public key in PSA format, or NULL when it is malformed
static const uint8_t *public_body(const curve_t *c, const uint8_t *key, size_t length)
{
    if (length != public_length(c)) {
        return NULL;
    }
    if (!c->uncompressed) {
        return key;
    }
    return (key[0] == 0x04) ? key + 1 : NULL;
}

// NOT_SUPPORTED leaves the outputs alone; every other error gives length 0

psa_status_t u1541_ecc_transparent_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length)
{
    const curve_t *c = our_curve(attributes);
    uint8_t public_key[MAX_PUBLIC];
    psa_status_t status;

    // of a public key the library only copies the bytes
    if (!c || !PSA_KEY_TYPE_IS_ECC_KEY_PAIR(psa_get_key_type(attributes))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (key_buffer_size != c->bytes) {
        *data_length = 0;
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    ecc_psa_driver_lock();
    status = status_of(c->ops->public_key(c, key_buffer, public_key));
    ecc_psa_driver_unlock();

    if (status == PSA_SUCCESS && data_size < public_length(c)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (status == PSA_SUCCESS) {
        if (c->uncompressed) {
            *data++ = 0x04;
            memcpy(data, public_key, 2u * c->bytes);
        } else {
            memcpy(data, public_key, c->bytes);
        }
    }
    if (status != PSA_ERROR_NOT_SUPPORTED) {
        *data_length = (status == PSA_SUCCESS) ? public_length(c) : 0;
    }
    return status;
}

psa_status_t u1541_ecc_transparent_key_agreement(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *peer_key, size_t peer_key_length,
    uint8_t *shared_secret, size_t shared_secret_size, size_t *shared_secret_length)
{
    const curve_t *c = our_curve(attributes);
    uint8_t secret[MAX_BYTES];
    const uint8_t *peer;
    psa_status_t status;

    if (!c || !PSA_KEY_TYPE_IS_ECC_KEY_PAIR(psa_get_key_type(attributes)) || alg != PSA_ALG_ECDH) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    peer = public_body(c, peer_key, peer_key_length);
    if (!(psa_get_key_usage_flags(attributes) & PSA_KEY_USAGE_DERIVE)) {
        status = PSA_ERROR_NOT_PERMITTED;
    } else if (key_buffer_size != c->bytes || !peer) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        // checks the private key and the peer point, and refuses a zero secret
        ecc_psa_driver_lock();
        status = status_of(c->ops->ecdh(c, key_buffer, peer, secret));
        ecc_psa_driver_unlock();
    }

    // after the keys, as the built-in code does
    if (status == PSA_SUCCESS && shared_secret_size < c->bytes) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (status == PSA_SUCCESS) {
        memcpy(shared_secret, secret, c->bytes);
        *shared_secret_length = c->bytes;
    } else if (status != PSA_ERROR_NOT_SUPPORTED) {
        field_engine_cleanse(shared_secret, shared_secret_size);
        *shared_secret_length = 0;
    }
    field_engine_cleanse(secret, sizeof(secret));
    return status;
}

// Called with the lock held, for a key of the right size and a curve with ECDSA.
// The order of the checks is that of the built-in code: key, then signature.
static psa_status_t verify_locked(const curve_t *c, int key_pair, const uint8_t *key,
                                  const uint8_t *hash, size_t hash_length,
                                  const uint8_t *signature, size_t signature_length)
{
    uint8_t derived[MAX_PUBLIC];
    const uint8_t *public_key;
    int good_length = (signature_length == 2u * c->bytes);
    psa_status_t status;

    if (key_pair) {
        status = status_of(c->ops->public_key(c, key, derived));
        if (status != PSA_SUCCESS) {
            return status;
        }
        public_key = derived;
    } else {
        public_key = key;
    }

    if (good_length) {
        status = status_of(c->ops->verify(c, public_key, hash, hash_length, signature,
                                          signature + c->bytes));
        if (status != PSA_ERROR_INVALID_SIGNATURE) {
            return status;
        }
    }
    // A bad signature can be reported before the key was looked at
    status = status_of(c->ops->validate(c, public_key));
    return (status == PSA_SUCCESS) ? PSA_ERROR_INVALID_SIGNATURE : status;
}

psa_status_t u1541_ecc_transparent_verify_hash(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *hash, size_t hash_length,
    const uint8_t *signature, size_t signature_length)
{
    const curve_t *c = our_curve(attributes);
    psa_key_type_t type = psa_get_key_type(attributes);
    int key_pair = PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type);
    const uint8_t *key = key_buffer;
    psa_status_t status;

    if (!c || !c->ops->verify || !PSA_ALG_IS_ECDSA(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    // psa_verify_message() gets here with the message usage only
    if (!(psa_get_key_usage_flags(attributes) &
          (PSA_KEY_USAGE_VERIFY_HASH | PSA_KEY_USAGE_VERIFY_MESSAGE))) {
        return PSA_ERROR_NOT_PERMITTED;
    }
    if (key_pair) {
        if (key_buffer_size != c->bytes) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    } else {
        key = public_body(c, key_buffer, key_buffer_size);
        if (!key) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    ecc_psa_driver_lock();
    status = verify_locked(c, key_pair, key, hash, hash_length, signature, signature_length);
    ecc_psa_driver_unlock();
    return status;
}
