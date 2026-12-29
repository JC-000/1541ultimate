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
#include "ecc_engine.h"
#include "x25519_fe.h"

/*
 * The status of an operation that the engine could not do right: its status
 * register was wrong, or a check of a result failed. It is an error to the
 * caller, never handed to the built-in code, so that a bad engine is seen. A
 * wrong status register also leaves the fault flag set.
 *
 * Once the driver has had a usable engine, every state in which it has none (a
 * fault, a failed or refused enable, the engine taken away) answers every
 * operation on our curves with this, until an enable succeeds. So does a failed
 * start-up check, until one succeeds. Software does the work only when there never
 * was an engine, and for P-384 on an engine too narrow for it.
 */
#define ENGINE_ERROR_STATUS PSA_ERROR_HARDWARE_FAILURE

// Draws of a private key that may fall outside 1 .. n-1. One in 2^32 does, for
// P-256, so this many in a row mean that the generator is broken.
#define KEY_DRAWS 8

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

static void montgomery_attach(const curve_t *c, field_engine_t *fe)
{
    x25519_fe_init((x25519_fe_t *)c->work, fe);
}

static ecc_fe_result_t montgomery_public_key(const curve_t *c, const uint8_t *priv, uint8_t *pub)
{
    return x25519_fe_public_key((x25519_fe_t *)c->work, priv, pub);
}

static ecc_fe_result_t montgomery_ecdh(const curve_t *c, const uint8_t *priv, const uint8_t *peer,
                                       uint8_t *shared)
{
    return x25519_fe_shared_secret((x25519_fe_t *)c->work, priv, peer, shared);
}

static const curve_ops_t montgomery_ops = {
    montgomery_attach, montgomery_public_key, montgomery_ecdh, NULL, NULL
};

static ecc_fe_t work_p256, work_p384;
static x25519_fe_t work_x25519;

static const curve_t curves[] = {
    { PSA_ECC_FAMILY_SECP_R1, 256, 32, 1, &weierstrass_ops, &ecc_fe_p256, &work_p256 },
    { PSA_ECC_FAMILY_SECP_R1, 384, 48, 1, &weierstrass_ops, &ecc_fe_p384, &work_p384 },
    { PSA_ECC_FAMILY_MONTGOMERY, 255, 32, 0, &montgomery_ops, NULL, &work_x25519 },
};
#define CURVES (sizeof(curves) / sizeof(curves[0]))

// Under the driver's lock. The two words below are also read without it.
static field_engine_t *engine;
static int had_engine; // a usable one has been taken; never cleared
static unsigned engine_errors;
static unsigned calls[ECC_PSA_ENTRIES];
static int refused; // the start-up check failed; also read without the lock
static unsigned passed_on;

// Plain loads and stores, which every target has: only the lock holder writes
#define LOAD(x)     __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define STORE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)

static int usable(const field_engine_t *fe)
{
    return fe && fe->available && fe->tested && !fe->fault;
}

// With the lock held
static void take(field_engine_t *fe)
{
    engine = usable(fe) ? fe : NULL;
    if (engine) {
        STORE(had_engine, 1);
        for (size_t i = 0; i < CURVES; i++) {
            curves[i].ops->attach(&curves[i], fe);
        }
    }
}

void ecc_psa_driver_attach(field_engine_t *fe)
{
    ecc_psa_driver_lock();
    take(fe);
    ecc_psa_driver_unlock();
}

ecc_fe_result_t ecc_psa_driver_enable(field_engine_t *fe, int available)
{
    ecc_fe_result_t result;

    ecc_psa_driver_lock();
    // the known answer test works in the memory of the first curve, which
    // take() sets up again
    result = ecc_engine_enable(fe, available, &work_p256);
    take(result == ECC_FE_OK ? fe : NULL);
    ecc_psa_driver_unlock();
    return result;
}

#ifdef ECC_PSA_DRIVER_TESTING
void ecc_psa_driver_test_reset(void)
{
    engine = NULL;
    had_engine = 0;
    refused = 0;
}
#endif

void ecc_psa_driver_refuse(int refuse)
{
    STORE(refused, refuse);
}

int ecc_psa_driver_ready(void)
{
    ecc_psa_driver_lock();
    int ready = usable(engine);
    ecc_psa_driver_unlock();
    return ready;
}

unsigned ecc_psa_driver_passed_on(void)
{
    return LOAD(passed_on);
}

unsigned ecc_psa_driver_engine_errors(void)
{
    return LOAD(engine_errors);
}

unsigned ecc_psa_driver_calls(ecc_psa_entry_t entry)
{
    return LOAD(calls[entry]);
}

// Without the lock: an increment may be lost between tasks, which does not matter
// to the start-up check that reads these
static void entered(ecc_psa_entry_t entry)
{
    STORE(calls[entry], LOAD(calls[entry]) + 1);
}

// Without the lock, as entered()
static void count_passed_on(void)
{
    STORE(passed_on, LOAD(passed_on) + 1);
}

// With the lock held
static void count_engine_error(void)
{
    STORE(engine_errors, engine_errors + 1);
}

// The curve of a key of this type and size, or NULL when it is not ours
static const curve_t *curve_of(psa_key_type_t type, size_t bits)
{
    if (PSA_KEY_TYPE_IS_ECC(type)) {
        for (size_t i = 0; i < CURVES; i++) {
            if (PSA_KEY_TYPE_ECC_GET_FAMILY(type) == curves[i].family && bits == curves[i].bits) {
                return &curves[i];
            }
        }
    }
    return NULL;
}

/*
 * Takes the lock for an operation on 'c'. PSA_SUCCESS: the lock is held and the
 * engine is usable until it is given back. Otherwise the lock is not held:
 * NOT_SUPPORTED, not our curve or there never was an engine (then without
 * taking the lock); HARDWARE_FAILURE, there was one and it cannot be used now,
 * or the start-up check failed. No engine access.
 */
static psa_status_t acquire(const curve_t *c)
{
    if (!c) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (LOAD(refused)) {
        return ENGINE_ERROR_STATUS;
    }
    if (!LOAD(had_engine)) {
        count_passed_on();
        return PSA_ERROR_NOT_SUPPORTED;
    }
    ecc_psa_driver_lock();
    if (!usable(engine)) {
        count_engine_error();
        ecc_psa_driver_unlock();
        return ENGINE_ERROR_STATUS;
    }
    return PSA_SUCCESS;
}

// For what needs no engine access, but must answer as the engine's state says
static psa_status_t route(const curve_t *c)
{
    psa_status_t status = acquire(c);
    if (status == PSA_SUCCESS) {
        ecc_psa_driver_unlock();
    }
    return status;
}

static psa_status_t status_of(ecc_fe_result_t result)
{
    switch (result) {
    case ECC_FE_OK:
        return PSA_SUCCESS;
    case ECC_FE_UNAVAILABLE: // P-384 on an engine too narrow for it
        count_passed_on();
        return PSA_ERROR_NOT_SUPPORTED;
    case ECC_FE_BAD_PUBLIC_KEY:
    case ECC_FE_BAD_PRIVATE_KEY:
        return PSA_ERROR_INVALID_ARGUMENT;
    case ECC_FE_BAD_SIGNATURE:
        return PSA_ERROR_INVALID_SIGNATURE;
    case ECC_FE_ENGINE_ERROR:
        count_engine_error(); // called with the lock held
        return ENGINE_ERROR_STATUS;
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

// 1 <= d < n, in the same time for every d
static int private_in_range(const curve_t *c, const uint8_t *d)
{
    const uint8_t *n = c->weierstrass->n;
    unsigned borrow = 0, any = 0;

    for (int i = c->bytes - 1; i >= 0; i--) {
        borrow = ((unsigned)d[i] - n[i] - borrow) >> (8 * sizeof(unsigned) - 1);
        any |= d[i];
    }
    return (int)(borrow & ((0u - any) >> (8 * sizeof(unsigned) - 1)));
}

// What RFC 7748 does to a private key, and the built-in code on import
static void clamp(uint8_t *d)
{
    d[0] &= 0xF8;
    d[31] = (uint8_t)((d[31] & 0x7F) | 0x40);
}

// NOT_SUPPORTED leaves the outputs alone; every other error gives length 0

psa_status_t u1541_ecc_transparent_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size,
    size_t *key_buffer_length, size_t *bits)
{
    entered(ECC_PSA_IMPORT_KEY);
    psa_key_type_t type = psa_get_key_type(attributes);
    int key_pair = PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type);
    size_t size = psa_get_key_bits(attributes);
    const curve_t *c;
    psa_status_t status;
    int engine_needed = 0;

    // the size may be left out, then the length of the data tells it
    if (!size && PSA_KEY_TYPE_IS_ECC(type)) {
        for (size_t i = 0; i < CURVES; i++) {
            if (PSA_KEY_TYPE_ECC_GET_FAMILY(type) == curves[i].family &&
                data_length == (key_pair ? curves[i].bytes : public_length(&curves[i]))) {
                size = curves[i].bits;
            }
        }
    }
    c = curve_of(type, size);
    status = route(c);
    if (status == PSA_SUCCESS && !key_pair && !c->ops->validate) {
        // an X25519 public key is for another side to use; the built-in code
        // takes it, and a low order point is refused by the agreement
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (status != PSA_SUCCESS) {
        if (status != PSA_ERROR_NOT_SUPPORTED) {
            *key_buffer_length = 0;
        }
        return status;
    }

    if (data_length != (key_pair ? c->bytes : public_length(c))) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else if (key_buffer_size < data_length) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    } else if (key_pair) {
        if (c->ops->validate && !private_in_range(c, data)) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    } else if (data[0] != 0x04) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        engine_needed = 1;
    }
    if (engine_needed) {
        status = acquire(c); // again: the engine may have changed since route()
        if (status == PSA_SUCCESS) {
            status = status_of(c->ops->validate(c, data + 1));
            ecc_psa_driver_unlock();
        }
    }

    if (status == PSA_SUCCESS) {
        memcpy(key_buffer, data, data_length);
        if (key_pair && !c->ops->validate) {
            clamp(key_buffer);
        }
        *bits = c->bits;
    }
    if (status != PSA_ERROR_NOT_SUPPORTED) {
        *key_buffer_length = (status == PSA_SUCCESS) ? data_length : 0;
    }
    return status;
}

// Random bytes only: no arithmetic on the curve, so no engine access
psa_status_t u1541_ecc_transparent_generate_key(
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length)
{
    entered(ECC_PSA_GENERATE_KEY);
    psa_key_type_t type = psa_get_key_type(attributes);
    const curve_t *c = curve_of(type, psa_get_key_bits(attributes));
    // the lock is not held over the library's generator, which has its own
    psa_status_t status = route(c);

    if (status == PSA_SUCCESS && !PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type)) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    if (status == PSA_SUCCESS && key_buffer_size < c->bytes) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (status == PSA_SUCCESS) {
        int draws = 0;
        do {
            status = (draws++ < KEY_DRAWS) ? psa_generate_random(key_buffer, c->bytes)
                                           : PSA_ERROR_INSUFFICIENT_ENTROPY;
        } while (status == PSA_SUCCESS && c->ops->validate && !private_in_range(c, key_buffer));
        if (status != PSA_SUCCESS) {
            field_engine_cleanse(key_buffer, key_buffer_size);
        } else if (!c->ops->validate) {
            clamp(key_buffer);
        }
    }
    if (status != PSA_ERROR_NOT_SUPPORTED) {
        *key_buffer_length = (status == PSA_SUCCESS) ? c->bytes : 0;
    }
    return status;
}

psa_status_t u1541_ecc_transparent_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length)
{
    entered(ECC_PSA_EXPORT_PUBLIC_KEY);
    psa_key_type_t type = psa_get_key_type(attributes);
    const curve_t *c;
    uint8_t public_key[MAX_PUBLIC];
    psa_status_t status;

    // of a public key the library only copies the bytes
    if (!PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    c = curve_of(type, psa_get_key_bits(attributes));
    status = acquire(c);
    if (status != PSA_SUCCESS) {
        if (status != PSA_ERROR_NOT_SUPPORTED) {
            *data_length = 0;
        }
        return status;
    }
    if (key_buffer_size != c->bytes) {
        ecc_psa_driver_unlock();
        *data_length = 0;
        return PSA_ERROR_INVALID_ARGUMENT;
    }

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
    entered(ECC_PSA_KEY_AGREEMENT);
    psa_key_type_t type = psa_get_key_type(attributes);
    const curve_t *c;
    uint8_t secret[MAX_BYTES];
    const uint8_t *peer;
    psa_status_t status;

    if (!PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type) || alg != PSA_ALG_ECDH) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    c = curve_of(type, psa_get_key_bits(attributes));
    status = acquire(c);
    if (status != PSA_SUCCESS) {
        if (status != PSA_ERROR_NOT_SUPPORTED) {
            field_engine_cleanse(shared_secret, shared_secret_size);
            *shared_secret_length = 0;
        }
        return status;
    }

    peer = public_body(c, peer_key, peer_key_length);
    if (!(psa_get_key_usage_flags(attributes) & PSA_KEY_USAGE_DERIVE)) {
        status = PSA_ERROR_NOT_PERMITTED;
    } else if (key_buffer_size != c->bytes || !peer) {
        status = PSA_ERROR_INVALID_ARGUMENT;
    } else {
        // checks the private key and the peer point, and refuses a zero secret
        status = status_of(c->ops->ecdh(c, key_buffer, peer, secret));
    }
    ecc_psa_driver_unlock();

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
    entered(ECC_PSA_VERIFY_HASH);
    const curve_t *c;
    psa_key_type_t type = psa_get_key_type(attributes);
    int key_pair = PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type);
    const uint8_t *key = key_buffer;
    psa_status_t status;

    if (!PSA_ALG_IS_ECDSA(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    c = curve_of(type, psa_get_key_bits(attributes));
    status = route(c);
    if (status != PSA_SUCCESS) {
        return status;
    }
    if (!c->ops->verify) {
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

    status = acquire(c); // again: the engine may have changed since route()
    if (status == PSA_SUCCESS) {
        status = verify_locked(c, key_pair, key, hash, hash_length, signature, signature_length);
        ecc_psa_driver_unlock();
    }
    return status;
}
