/*
 * wolf_ecc_cb.c
 *
 * See wolf_ecc_cb.h.
 */
#include <stddef.h>
#include <string.h>
#define WOLF_ECC_ALLOW_DIRECT_CALLS // the wrappers are here
#include "wolf_ecc_cb.h"
#include <wolfssl/wolfcrypt/random.h>
#include "trng.h"
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/internal.h> // GetCA(), private to the library
#include "ecc_engine.h"
#include "x25519_fe.h"
#include "wolf_gcm.h"
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/rsa.h>
#endif

// keep_path_only() cuts the certificate list inside the library's private state, and this file leans on how the
// library parses and verifies: which checks come without a device id (self_check()), what is decoded before the chain
// callback, where tls13.c reads the list. All of it was read in one version.
#include <wolfssl/version.h>
#if LIBWOLFSSL_VERSION_HEX != 0x05009006
#error "wolfSSL is not 5.9.6 (e45c9bb894c6): re-verify wolf_ecc_cb.c against the new version before moving this pin (CARRY-wolfssl.md, 'The certificate list and the private state')"
#endif
// The fields of ProcPeerCertArgs that are read and written: certs[], exts[] beside it, totalCerts and count
#define ARGS_AT(field) offsetof(ProcPeerCertArgs, field)
#define ARGS_IS(field, type) __builtin_types_compatible_p(__typeof__(((ProcPeerCertArgs *)0)->field), type)
#define LAYOUT "ProcPeerCertArgs has changed: re-verify keep_path_only() (CARRY-wolfssl.md)"
_Static_assert(ARGS_AT(certs) == 0 && ARGS_IS(certs, buffer *), LAYOUT);
#ifdef WOLFSSL_TLS13
_Static_assert(ARGS_AT(exts) == sizeof(buffer *) && ARGS_IS(exts, buffer *), LAYOUT);
#endif
_Static_assert(ARGS_AT(totalCerts) == ARGS_AT(begin) + sizeof(word32) && ARGS_IS(totalCerts, int), LAYOUT);
_Static_assert(ARGS_AT(count) == ARGS_AT(totalCerts) + sizeof(int) && ARGS_IS(count, int), LAYOUT);
_Static_assert(ARGS_AT(certIdx) == ARGS_AT(count) + sizeof(int), LAYOUT);

#if !defined(WOLF_CRYPTO_CB_ONLY_ECC) || !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
#error "with software ECC a failure of this device would be hidden by a fallback"
#endif

static field_engine_t engine;
static wolf_ecc_stats_t stats;
static int registering;   // wolf_ecc_register() has been called
static int registered;    // and the device is registered
static int engine_there;  // its argument

// An operation this device took and did not complete. The first one is kept
static int failed(int ret)
{
    stats.failed++;
    if (!stats.error) {
        stats.error = ret;
    }
    return ret;
}

// CRYPTOCB_UNAVAILABLE is only for what this device does not implement. An engine
// that is missing or disabled is a failure like any other.
static int result_of(ecc_fe_result_t r)
{
    switch (r) {
    case ECC_FE_OK:              return 0;
    case ECC_FE_BAD_PUBLIC_KEY:  return ECC_BAD_ARG_E;
    case ECC_FE_BAD_PRIVATE_KEY: return ECC_PRIV_KEY_E;
    default:                     return WC_HW_E;
    }
}

static const ecc_fe_curve_t *curve_of_id(int id, int *index)
{
    if (id == ECC_SECP256R1) {
        *index = WOLF_ECC_P256;
        return &ecc_fe_p256;
    }
    if (id == ECC_SECP384R1) {
        *index = WOLF_ECC_P384;
        return &ecc_fe_p384;
    }
    return NULL;
}

static const ecc_fe_curve_t *curve_of_key(const ecc_key *key, int *index)
{
    return (key && key->dp) ? curve_of_id(key->dp->id, index) : NULL;
}

// The working memory of one operation, about 5 KB, from the heap
static ecc_fe_t *context_new(const ecc_fe_curve_t *curve)
{
    ecc_fe_t *ecc = (ecc_fe_t *)XMALLOC(sizeof(ecc_fe_t), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ecc) {
        ecc_fe_init(ecc, &engine, curve);
    }
    return ecc;
}

static void context_free(ecc_fe_t *ecc)
{
    XFREE(ecc, NULL, DYNAMIC_TYPE_TMP_BUFFER);
}

// X || Y, curve->bytes each
static int export_public(ecc_key *key, byte *out, word32 n)
{
    word32 xl = n, yl = n;
    int ret = wc_ecc_export_public_raw(key, out, &xl, out + n, &yl);
    if (ret == 0 && (xl != n || yl != n)) {
        ret = ECC_BAD_ARG_E;
    }
    return ret;
}

static int ec_keygen(WC_RNG *rng, ecc_key *key, int size, int curve_id)
{
    byte d[ECC_FE_MAX_BYTES], q[2 * ECC_FE_MAX_BYTES];
    const ecc_fe_curve_t *curve;
    ecc_fe_t *ecc;
    ecc_fe_result_t r = ECC_FE_BAD_PRIVATE_KEY;
    int index, ret = 0;

    if (curve_id <= 0) {
        curve_id = (size == 48) ? ECC_SECP384R1 : (size == 32) ? ECC_SECP256R1 : 0;
    }
    curve = curve_of_id(curve_id, &index);
    if (!curve) {
        return CRYPTOCB_UNAVAILABLE;
    }
    ecc = context_new(curve);
    if (!ecc) {
        return failed(MEMORY_E);
    }
    // A scalar outside 1 .. n-1 is drawn again
    for (int tries = 0; tries < 8 && r == ECC_FE_BAD_PRIVATE_KEY && ret == 0; tries++) {
        ret = wc_RNG_GenerateBlock(rng, d, curve->bytes);
        if (ret == 0) {
            r = ecc_fe_public_key(ecc, d, q);
        }
    }
    if (ret == 0) {
        ret = result_of(r);
    }
    if (ret == 0) {
        ret = wc_ecc_import_unsigned(key, q, q + curve->bytes, d, curve_id);
    }
    wc_ForceZero(d, sizeof(d));
    context_free(ecc);
    if (ret == 0) {
        stats.ec_keygen[index]++;
    } else {
        failed(ret);
    }
    return ret;
}

static int ec_ecdh(ecc_key *private_key, ecc_key *public_key, byte *out, word32 *outlen)
{
    byte d[ECC_FE_MAX_BYTES], q[2 * ECC_FE_MAX_BYTES];
    const ecc_fe_curve_t *curve;
    ecc_fe_t *ecc;
    word32 n, length;
    int index, peer_index, ret = 0;

    curve = curve_of_key(private_key, &index);
    if (!curve) {
        return CRYPTOCB_UNAVAILABLE;
    }
    n = curve->bytes;
    if (curve_of_key(public_key, &peer_index) != curve) {
        ret = ECC_BAD_ARG_E;
    } else if (!out || !outlen || *outlen < n) {
        ret = BUFFER_E;
    }
    ecc = (ret == 0) ? context_new(curve) : NULL;
    if (ret == 0 && !ecc) {
        ret = MEMORY_E;
    }
    if (ret == 0) {
        length = n;
        ret = wc_ecc_export_private_only(private_key, d, &length);
        if (ret == 0 && length != n) {
            ret = ECC_PRIV_KEY_E;
        }
    }
    if (ret == 0) {
        ret = export_public(public_key, q, n);
    }
    if (ret == 0) {
        ret = result_of(ecc_fe_ecdh(ecc, d, q, out));
    }
    wc_ForceZero(d, sizeof(d));
    context_free(ecc);
    if (ret == 0) {
        *outlen = n;
        stats.ecdh[index]++;
    } else {
        failed(ret);
    }
    return ret;
}

// r and s of a signature that is DER, and only then. The decoder that
// wc_ecc_sig_to_rs() ends in takes bytes after the SEQUENCE and negative
// INTEGERs; the strict one the software code uses (DecodeECC_DSA_Sig_Ex) is
// private to the library. DER has one encoding for a pair of numbers, so what was
// decoded is encoded again and has to give the signature back, byte for byte.
static int decode_signature(const byte *sig, word32 siglen, byte *r, word32 *rl, byte *s, word32 *sl)
{
    byte again[ECC_MAX_SIG_SIZE];
    word32 length = sizeof(again);
    int ret = wc_ecc_sig_to_rs(sig, siglen, r, rl, s, sl);

    if (ret == 0) {
        ret = wc_ecc_rs_raw_to_sig(r, *rl, s, *sl, again, &length);
    }
    if (ret != 0 || length != siglen || XMEMCMP(again, sig, siglen) != 0) {
        return ASN_ECC_KEY_E;
    }
    return 0;
}

// A DER integer as n bytes, big endian
static void pad_left(byte *out, word32 n, const byte *number, word32 length)
{
    XMEMSET(out, 0, n - length);
    XMEMCPY(out + n - length, number, length);
}

// *res is 1 only after the engine code has accepted the signature
static int ec_verify(const byte *sig, word32 siglen, const byte *hash, word32 hashlen,
                     int *res, ecc_key *key)
{
    byte r[ECC_FE_MAX_BYTES], s[ECC_FE_MAX_BYTES], q[2 * ECC_FE_MAX_BYTES];
    byte rd[ECC_FE_MAX_BYTES + 1], sd[ECC_FE_MAX_BYTES + 1];
    word32 rl = sizeof(rd), sl = sizeof(sd), n;
    const ecc_fe_curve_t *curve;
    ecc_fe_t *ecc = NULL;
    ecc_fe_result_t v = ECC_FE_BAD_SIGNATURE;
    int index, ret;

    *res = 0;
    curve = curve_of_key(key, &index);
    if (!curve) {
        return CRYPTOCB_UNAVAILABLE;
    }
    n = curve->bytes;
    ret = decode_signature(sig, siglen, rd, &rl, sd, &sl);
    if (ret == 0) {
        ret = export_public(key, q, n);
    }
    // r or s longer than the group order: the signature is wrong
    if (ret == 0 && rl <= n && sl <= n) {
        pad_left(r, n, rd, rl);
        pad_left(s, n, sd, sl);
        ecc = context_new(curve);
        if (!ecc) {
            ret = MEMORY_E;
        } else {
            v = ecc_fe_ecdsa_verify(ecc, q, hash, hashlen, r, s);
            if (v != ECC_FE_BAD_SIGNATURE) {
                ret = result_of(v);
            }
        }
    }
    context_free(ecc);
    if (ret != 0) {
        return failed(ret);
    }
    if (v == ECC_FE_OK) {
        *res = 1;
    }
    stats.verify[index]++;
    return 0;
}

// The drawn bytes are clamped (RFC 7748 section 5) twice, both times not here:
// x25519_fe for the arithmetic, and the import below for what is stored
static int x_keygen(WC_RNG *rng, curve25519_key *key, int size)
{
    byte k[X25519_FE_BYTES], u[X25519_FE_BYTES];
    x25519_fe_t x25519;
    int ret;

    if (size != X25519_FE_BYTES) {
        return CRYPTOCB_UNAVAILABLE;
    }
    x25519_fe_init(&x25519, &engine);
    ret = wc_RNG_GenerateBlock(rng, k, sizeof(k));
    if (ret == 0) {
        ret = result_of(x25519_fe_public_key(&x25519, k, u));
    }
    if (ret == 0) {
        ret = wc_curve25519_import_private_raw_ex(k, sizeof(k), u, sizeof(u), key, EC25519_LITTLE_ENDIAN);
    }
    wc_ForceZero(k, sizeof(k));
    if (ret == 0) {
        stats.x25519_keygen++;
    } else {
        failed(ret);
    }
    return ret;
}

static int x_shared(curve25519_key *private_key, curve25519_key *public_key, byte *out, word32 *outlen,
                    int endian)
{
    byte k[X25519_FE_BYTES], u[X25519_FE_BYTES], shared[X25519_FE_BYTES];
    word32 kl = sizeof(k), ul = sizeof(u);
    x25519_fe_t x25519;
    int ret = 0;

    x25519_fe_init(&x25519, &engine);
    if (!out || !outlen || *outlen < X25519_FE_BYTES) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
        ret = wc_curve25519_export_private_raw_ex(private_key, k, &kl, EC25519_LITTLE_ENDIAN);
    }
    if (ret == 0) {
        ret = wc_curve25519_export_public_ex(public_key, u, &ul, EC25519_LITTLE_ENDIAN);
    }
    if (ret == 0) {
        ret = result_of(x25519_fe_shared_secret(&x25519, k, u, shared)); // refuses all zero
    }
    if (ret == 0) {
        for (int i = 0; i < X25519_FE_BYTES; i++) {
            out[i] = shared[(endian == EC25519_BIG_ENDIAN) ? X25519_FE_BYTES - 1 - i : i];
        }
        *outlen = X25519_FE_BYTES;
    }
    wc_ForceZero(k, sizeof(k));
    wc_ForceZero(shared, sizeof(shared));
    if (ret == 0) {
        stats.x25519_shared++;
    } else {
        failed(ret);
    }
    return ret;
}

#ifndef NO_RSA
// The rule of wolf_ecc_cb.h. The library's own minimum is on the DER length of a
// CA key, which a long exponent fills up, and it does not bound the exponent.
// The maximum is what the estimates of the budget below are for: an operation
// costs by the length of the exponent as much as by the modulus. The same limits
// as the Mbed TLS engine's (TLS_VERIFY_MAX_RSA_EXPONENT)
static int rsa_key_allowed(RsaKey *key)
{
    int n = mp_count_bits(&key->n);

    return n >= WOLFSSL_MIN_RSA_BITS && n <= WOLF_ECC_RSA_MAX_BITS && mp_count_bits(&key->e) >= 2 &&
           mp_isodd(&key->e) && mp_cmp_d(&key->e, WOLF_ECC_RSA_MAX_EXPONENT) != MP_GT;
}
#endif

// A connection's generator is seeded once, when the object is made, and would go on from that seed when the TRNG has
// stopped. So the first draw of the handshake after that reseeds it, and every later draw checks that the TRNG still
// gives words; a draw fails when its check or reseed does. The library sends each draw here first; unavailable: the
// generator then makes the bytes itself
#define RESEED_BYTES 32
#define RESEEDS_OWED 8 // more than the connections a client of this device holds; a full list drops the oldest
static const WC_RNG *reseed_owed[RESEEDS_OWED];
static unsigned reseed_next;

static void owe_reseed(const WC_RNG *rng)
{
    for (int i = 0; i < RESEEDS_OWED; i++) {
        if (reseed_owed[i] == rng) {
            return; // of a connection that is gone, at this address
        }
    }
    reseed_owed[reseed_next] = rng;
    reseed_next = (reseed_next + 1) % RESEEDS_OWED;
}

static int check_before_draw(WC_RNG *rng)
{
    byte seed[RESEED_BYTES];
    int owed = -1;

    for (int i = 0; i < RESEEDS_OWED; i++) {
        if (reseed_owed[i] == rng) {
            owed = i;
        }
    }
    // The health check: one word of the TRNG, the second source is not asked. Without one the reseed below is tried,
    // which fails and is counted as a refusal of the entropy source
    if (owed < 0 && trng_read(seed, 2) == TRNG_OK) {
        wc_ForceZero(seed, sizeof(seed));
        return CRYPTOCB_UNAVAILABLE;
    }
    int ret = wolf_glue_seed(seed, sizeof(seed));
    if (ret == 0) {
        ret = wc_RNG_DRBG_Reseed(rng, seed, sizeof(seed));
    }
    wc_ForceZero(seed, sizeof(seed));
    if (ret == 0 && owed >= 0) {
        reseed_owed[owed] = NULL;
    }
    return (ret == 0) ? CRYPTOCB_UNAVAILABLE : RNG_FAILURE_E;
}

static wolf_ecc_budget_t *budget;

// The library checks the own signature of a certificate that issued its own name whenever it parses one (a root, or a
// CA with a renewed key, signed with the old one). The outcome only notes whether the certificate is self-signed, and a
// failure is no error: no trust hangs on it, and no certificate is accepted for it. Such a check is made without a
// device id, unlike every check of a path or of a handshake, so while a server's certificates are being handled (in a
// handshake, or read by this file) a check without one is answered "does not hold", not computed and not counted.
// wolf_ecc_signed_by() asks for the one verification without a device id that is wanted.
static int quiet;          // >0: see above
static int asked;          // wolf_ecc_signed_by()
static int without_device; // the public key operation under way was asked for without one

static int self_check(void)
{
    return without_device && quiet && !asked;
}

void wolf_ecc_set_budget(wolf_ecc_budget_t *b)
{
    budget = b;
}

// Takes a verification of this cost from the budget. 0: it is used up
static int spend(unsigned cost_ms)
{
    if (!budget) {
        return 1;
    }
    if (budget->verifications >= WOLF_ECC_VERIFY_MAX_COUNT ||
        budget->cost_ms + cost_ms > WOLF_ECC_VERIFY_MAX_COST_MS) {
        budget->refused = 1;
        return 0;
    }
    budget->verifications++;
    budget->cost_ms += (uint16_t)cost_ms;
    return 1;
}

int wolf_ecc_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    (void)devId;
    (void)ctx;
    // AES-GCM of a connection: in software, in batches (wolf_gcm.h)
    if (info->algo_type == WC_ALGO_TYPE_CIPHER && info->cipher.type == WC_CIPHER_AES_GCM) {
        int ret = wolf_gcm_cipher(info);
        if (ret == 0 || ret == AES_GCM_AUTH_E) {
            stats.aes_gcm++;
        } else if (ret != CRYPTOCB_UNAVAILABLE) {
            failed(ret);
        }
        return ret;
    }
    if (info->algo_type == WC_ALGO_TYPE_RNG) {
        return check_before_draw(info->rng.rng);
    }
    if (info->algo_type != WC_ALGO_TYPE_PK) {
        return CRYPTOCB_UNAVAILABLE; // hashes, other ciphers and the seed stay in software
    }
    switch (info->pk.type) {
    case WC_PK_TYPE_EC_KEYGEN:
        return ec_keygen(info->pk.eckg.rng, info->pk.eckg.key, info->pk.eckg.size, info->pk.eckg.curveId);
    case WC_PK_TYPE_ECDH:
        return ec_ecdh(info->pk.ecdh.private_key, info->pk.ecdh.public_key, info->pk.ecdh.out,
                       info->pk.ecdh.outlen);
    case WC_PK_TYPE_ECDSA_VERIFY:
        if (self_check()) {
            return SIG_VERIFY_E;
        }
        // Estimates for this device, upper figures, the same as for the Mbed TLS engine
        if (!spend((info->pk.eccverify.key->dp && info->pk.eccverify.key->dp->size > 32) ? 100 : 50)) {
            return SIG_VERIFY_E;
        }
        return ec_verify(info->pk.eccverify.sig, info->pk.eccverify.siglen, info->pk.eccverify.hash,
                         info->pk.eccverify.hashlen, info->pk.eccverify.res, info->pk.eccverify.key);
    case WC_PK_TYPE_CURVE25519_KEYGEN:
        return x_keygen(info->pk.curve25519kg.rng, info->pk.curve25519kg.key, info->pk.curve25519kg.size);
    case WC_PK_TYPE_CURVE25519:
        return x_shared(info->pk.curve25519.private_key, info->pk.curve25519.public_key,
                        info->pk.curve25519.out, info->pk.curve25519.outlen, info->pk.curve25519.endian);
#ifndef NO_RSA
    case WC_PK_TYPE_RSA:
        // Every RSA operation of the library comes by here before the software
        // does it. A key that is not allowed gets no further
        if (info->pk.rsa.type == RSA_PUBLIC_DECRYPT && self_check()) {
            return SIG_VERIFY_E;
        }
        if (!rsa_key_allowed(info->pk.rsa.key)) {
            return failed(RSA_KEY_SIZE_E);
        }
        if (info->pk.rsa.type == RSA_PUBLIC_DECRYPT || info->pk.rsa.type == RSA_PUBLIC_ENCRYPT) {
            int bits = mp_count_bits(&info->pk.rsa.key->n);
            if (!spend((bits <= 2048) ? 220 : (bits <= 3072) ? 480 : 850)) {
                return SIG_VERIFY_E;
            }
        }
        return CRYPTOCB_UNAVAILABLE;
#endif
    default:
        return CRYPTOCB_UNAVAILABLE; // ML-KEM, ML-DSA: software
    }
}

#ifdef WOLF_CRYPTO_CB_FIND
// Some calls in the library carry no device id. Public key operations among them
// are sent here too.
static int find_device(int devId, int algoType)
{
    if (algoType == WC_ALGO_TYPE_PK) {
        without_device = (devId == INVALID_DEVID); // the call that follows is this one (self_check)
    }
    if (devId == INVALID_DEVID && algoType == WC_ALGO_TYPE_PK) {
        stats.routed++;
        return WOLF_ECC_DEVID;
    }
    return devId;
}
#endif

int wolf_ecc_register(int available)
{
    ecc_fe_t *work = (ecc_fe_t *)XMALLOC(sizeof(ecc_fe_t), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ecc_fe_result_t r;

    registering = 1;
    engine_there = available;
    wolf_ecc_unregister();
    if (!work) {
        return MEMORY_E;
    }
    r = ecc_engine_enable(&engine, available, work);
    context_free(work);
    if (r != ECC_FE_OK) {
        return WC_HW_E;
    }
    int ret = wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, wolf_ecc_cb, NULL);
    registered = (ret == 0);
#ifdef WOLF_CRYPTO_CB_FIND
    if (ret == 0) {
        wc_CryptoCb_SetDeviceFindCb(find_device);
    }
#endif
    return ret;
}

int wolf_ecc_recover(void)
{
    return registering ? wolf_ecc_register(engine_there) : BAD_STATE_E;
}

int wolf_ecc_usable(void)
{
    return registered && engine.available && engine.tested && !engine.fault;
}

void wolf_ecc_unregister(void)
{
    registered = 0;
#ifdef WOLF_CRYPTO_CB_FIND
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
    wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
}

// wc_ParseCert() of a certificate that nothing is verified about
static int parse_only(DecodedCert *cert)
{
    int ret;

    quiet++;
    ret = wc_ParseCert(cert, CA_TYPE, NO_VERIFY, NULL);
    quiet--;
    return ret;
}

// The fields of a DER certificate, checked against nothing. NULL if it is none
static DecodedCert *certificate_new(const byte *der, word32 size)
{
    DecodedCert *cert = (DecodedCert *)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);

    if (cert) {
        wc_InitDecodedCert(cert, der, size, NULL);
        if (parse_only(cert) != 0) {
            wc_FreeDecodedCert(cert);
            XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
            cert = NULL;
        }
    }
    return cert;
}

static void certificate_free(DecodedCert *cert)
{
    wc_FreeDecodedCert(cert);
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
}

// 0 when the key of the certificate is not RSA or is an allowed RSA key
static int check_rsa_key_of(const DecodedCert *cert)
{
    int ret = 0;
#ifndef NO_RSA
    if (cert->keyOID == RSAk || cert->keyOID == RSAPSSk) {
        RsaKey *key = (RsaKey *)XMALLOC(sizeof(RsaKey), NULL, DYNAMIC_TYPE_RSA);
        word32 index = 0;

        if (!key) {
            return MEMORY_E;
        }
        ret = wc_InitRsaKey(key, NULL);
        if (ret == 0) {
            ret = wc_RsaPublicKeyDecode(cert->publicKey, &index, key, cert->pubKeySize);
            if (ret == 0 && !rsa_key_allowed(key)) {
                ret = RSA_KEY_SIZE_E;
            }
            wc_FreeRsaKey(key);
        }
        XFREE(key, NULL, DYNAMIC_TYPE_RSA);
    }
#else
    (void)cert;
#endif
    return ret;
}

// The RSA rule, then the library's load. 0, or an error
static int load_anchor(WOLFSSL_CTX *ctx, const unsigned char *der, long size, int forget)
{
    DecodedCert *cert = certificate_new(der, (word32)size);
    int ret;

    if (!cert) {
        return ASN_PARSE_E;
    }
    ret = check_rsa_key_of(cert);
    certificate_free(cert);
    // A key that a server has sent is in the table already, and the library then
    // adds nothing for it and reports success. It would be gone with that entry
    if (ret == 0 && forget) {
        ret = wolfSSL_CTX_UnloadIntermediateCerts(ctx);
        if (ret == WOLFSSL_SUCCESS) {
            ret = 0;
        }
    }
    if (ret == 0) {
        quiet++;
        ret = wolfSSL_CTX_load_verify_buffer(ctx, der, size, WOLFSSL_FILETYPE_ASN1);
        quiet--;
        if (ret == WOLFSSL_SUCCESS) {
            ret = 0;
        } else if (ret >= 0) {
            ret = WOLFSSL_FATAL_ERROR;
        }
    }
    return ret;
}

int wolf_ecc_load_root(WOLFSSL_CTX *ctx, const unsigned char *der, long size)
{
    return load_anchor(ctx, der, size, 1);
}

// Set only while a choose() runs
static WOLFSSL_CTX *choosing;
static int note_limit(const unsigned char *der, long size);

int wolf_ecc_add_anchor(const unsigned char *der, long size)
{
    // Nothing to forget: wolf_ecc_connection_new() has done that, and the connection
    // has not verified a certificate yet
    if (!choosing) {
        return BAD_STATE_E;
    }
    // The library takes any certificate as an anchor, a server's own included
    int ca = wolf_ecc_ca_check(der, (unsigned int)size);
    if (ca != WOLF_ECC_CA_OK) {
        return (ca < 0) ? ca : ASN_PARSE_E;
    }
    int ret = load_anchor(choosing, der, size, 0);
    // An anchor whose path length limit cannot be noted refuses the handshake (anchors_then_verify)
    return ret ? ret : note_limit(der, size);
}

// ---- which certificates the library is given ----
//
// The library verifies every certificate that the server sends, and ends the
// handshake over one that nothing needs: an expired one beside the good one, last
// year's server certificate. So the list is cut down to the way from the server's
// certificate to its issuers, before the library has verified anything. What is
// left is judged as ever, by the library, so no certificate is accepted that was
// not: leaving one out can only take a signer away. The selection fails closed:
// whatever it cannot find out refuses the handshake.

// What selection reads of one certificate
typedef struct {
    byte subject[KEYID_SIZE];
    byte issuer[KEYID_SIZE];
    byte skid[KEYID_SIZE];
    byte akid[KEYID_SIZE];
    unsigned char has_skid, has_akid;
    unsigned char usable; // nothing about it would keep it off a path
    unsigned char kept;
    unsigned char has_path_length;
    uint16_t path_length;
    unsigned char no_dns_name; // alternative names, none of them a DNS name
    unsigned char bad_date;
    unsigned char ca_without_san; // says CA:TRUE and has no alternative names
} node_t;

static int date_holds(const byte *date, int which);

// Whether a certificate date (a tag, a length of one byte, YYMMDDHHMMSSZ or
// YYYYMMDDHHMMSSZ) names a time that there is. The library reads it without looking
static int date_formed(const byte *date)
{
    static const byte low[5] = { 1, 1, 0, 0, 0 };
    static const byte high[5] = { 12, 31, 23, 59, 60 }; // month, day, hour, minute, second
    const byte *d;
    unsigned year;

    if (!date) {
        return 0;
    }
    year = (date[0] == ASN_UTC_TIME) ? 2 : 4;
    if ((date[0] != ASN_UTC_TIME && date[0] != ASN_GENERALIZED_TIME) || date[1] != year + 11 ||
        date[2 + year + 10] != 'Z') {
        return 0;
    }
    d = date + 2;
    for (unsigned i = 0; i < year + 10; i++) {
        if (d[i] < '0' || d[i] > '9') {
            return 0;
        }
    }
    d += year;
    for (int i = 0; i < 5; i++, d += 2) {
        int value = (d[0] - '0') * 10 + (d[1] - '0');
        if (value < low[i] || value > high[i]) {
            return 0;
        }
    }
    return 1;
}

// Whether a certificate could stand on a path: a CA for this purpose, within its
// dates, with a key and a signature this client takes. 1, 0, or an error
static int usable_issuer(const DecodedCert *cert)
{
    int ret;

    if ((cert->version >= 2 && !cert->isCA) ||
        (cert->extKeyUsageSet && !(cert->extKeyUsage & KEYUSE_KEY_CERT_SIGN)) ||
        (cert->extExtKeyUsageSet && !(cert->extExtKeyUsage & (EXTKEYUSE_ANY | EXTKEYUSE_SERVER_AUTH))) ||
        !date_formed(cert->afterDate) || !date_formed(cert->beforeDate) ||
        !date_holds(cert->afterDate, ASN_AFTER) || !date_holds(cert->beforeDate, ASN_BEFORE) ||
        cert->signatureOID == CTC_SHAwRSA || cert->signatureOID == CTC_SHAwECDSA ||
        cert->signatureOID == CTC_MD5wRSA) {
        return 0;
    }
    // A key that is not allowed, or that does not decode, makes the certificate
    // no issuer: left out where another serves, else the library says why
    ret = check_rsa_key_of(cert);
    if (ret == MEMORY_E) {
        return ret;
    }
    return ret ? 0 : 1;
}

// The library has decoded every certificate before the callback runs, so a
// failure here is one of ours (no memory), save for the two findings it leaves
// to the verification
static int read_node(const WOLFSSL_BUFFER_INFO *der, node_t *node)
{
    DecodedCert *cert = (DecodedCert *)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    int ret;

    if (!cert) {
        return MEMORY_E;
    }
    wc_InitDecodedCert(cert, der->buffer, der->length, NULL);
    ret = parse_only(cert);
    if (ret == 0 || ret == ASN_CRIT_EXT_E || ret == KEYUSAGE_E) {
        int usable = 0;
        if (ret == 0) {
            usable = usable_issuer(cert);
            node->bad_date = !date_formed(cert->beforeDate) || !date_formed(cert->afterDate);
        }
        XMEMCPY(node->subject, cert->subjectHash, KEYID_SIZE);
        XMEMCPY(node->issuer, cert->issuerHash, KEYID_SIZE);
        XMEMCPY(node->skid, cert->extSubjKeyId, KEYID_SIZE);
        XMEMCPY(node->akid, cert->extAuthKeyId, KEYID_SIZE);
        node->has_skid = cert->extSubjKeyIdSet;
        node->has_akid = cert->extAuthKeyIdSet;
        node->usable = (usable == 1);
        node->has_path_length = cert->pathLengthSet;
        node->path_length = cert->pathLength;
        node->ca_without_san = cert->isCA && !cert->extSubjAltNameSet;
        if (cert->extSubjAltNameSet) {
            const DNS_entry *name = cert->altNames;
            while (name && name->type != ASN_DNS_TYPE) {
                name = name->next;
            }
            node->no_dns_name = !name;
        }
        ret = (usable < 0) ? usable : 0;
    }
    wc_FreeDecodedCert(cert);
    XFREE(cert, NULL, DYNAMIC_TYPE_DCERT);
    return ret;
}

static int same_certificate(const WOLFSSL_BUFFER_INFO *a, const WOLFSSL_BUFFER_INFO *b)
{
    return a->length == b->length && XMEMCMP(a->buffer, b->buffer, a->length) == 0;
}

// Whether i can be the issuer of child, by name and, where child says which key
// signed it and i says which it has, by that. The library takes no issuer whose
// key identifier is another, so such a certificate is on no path, whether or not
// the one that signed was sent (a trusted root need not be)
static int names_as_issuer(const node_t *child, const node_t *i)
{
    return XMEMCMP(child->issuer, i->subject, KEYID_SIZE) == 0 &&
           (!child->has_akid || !i->has_skid || XMEMCMP(child->akid, i->skid, KEYID_SIZE) == 0);
}

// Marks the certificates that are on a way up from the server's own (certs[0]).
// Of the certificates that can be the issuer of one on it, those that are usable;
// where none is, all of them, for the library to say what is wrong
static void mark_path(const WOLFSSL_BUFFER_INFO *certs, int count, node_t *nodes)
{
    int queue[MAX_CHAIN_DEPTH];
    int n = 1;

    queue[0] = 0;
    nodes[0].kept = 1;
    for (int q = 0; q < n; q++) {
        const node_t *child = &nodes[queue[q]];
        int usable = 0;

        // A certificate that issued its own name (a root, a renewed key) is one of its issuers
        for (int i = 1; i < count; i++) {
            usable |= nodes[i].usable && names_as_issuer(child, &nodes[i]);
        }
        for (int i = 1; i < count; i++) {
            int again = 0;
            if (nodes[i].kept || !names_as_issuer(child, &nodes[i]) || (usable && !nodes[i].usable)) {
                continue;
            }
            for (int k = 0; k < n; k++) {
                again |= same_certificate(&certs[i], &certs[queue[k]]);
            }
            if (!again) {
                nodes[i].kept = 1;
                queue[n++] = i;
            }
        }
    }
}

static int self_issued(const node_t *node)
{
    return XMEMCMP(node->subject, node->issuer, KEYID_SIZE) == 0;
}

// The trust anchors of this handshake that carry a path length limit, of the table or uploaded: what choose() gave
// the library, and the one the caller named. The shipped table has two such roots
#define ANCHOR_LIMITS 8
static node_t limits[ANCHOR_LIMITS];
static int n_limits;
static int limits_lost; // one that did not fit, or was not read

static int note_limit(const unsigned char *der, long size)
{
    WOLFSSL_BUFFER_INFO info = { (unsigned char *)der, (unsigned int)size };
    node_t node;
    int ret;

    XMEMSET(&node, 0, sizeof(node));
    ret = read_node(&info, &node);
    if (ret == 0 && node.has_path_length) {
        if (n_limits < ANCHOR_LIMITS) {
            limits[n_limits++] = node;
        } else {
            ret = BUFFER_E;
        }
    }
    limits_lost |= (ret != 0);
    return ret;
}

// Whether a way up from the certificate 'at', by names (and key identifiers, where both say) and over kept
// certificates, goes through a CA that allows fewer CAs below it than there are: one of the server's list or a trust
// anchor. 'below' counts those, the server's own certificate and self-issued ones not (RFC 5280 6.1.4). on: the
// certificates of the way so far
static int too_deep(const node_t *nodes, int count, int at, unsigned on, int below)
{
    for (int i = 0; i < n_limits; i++) {
        if (below > limits[i].path_length && names_as_issuer(&nodes[at], &limits[i])) {
            return 1;
        }
    }
    for (int i = 1; i < count; i++) {
        if (!(on & (1u << i)) && names_as_issuer(&nodes[at], &nodes[i]) &&
            ((nodes[i].has_path_length && below > nodes[i].path_length) ||
             too_deep(nodes, count, i, on | (1u << i), below + !self_issued(&nodes[i])))) {
            return 1;
        }
    }
    return 0;
}

// The library applies a path length limit to what a CA itself signed, and reads a self-issued CA below it without that
// limit: the certificates under a renewed key are then not counted, a trust anchor's limit no more than another. Only
// a list with such a certificate is checked here (certs: the path, as keep_path_only() left it), and more strictly
// than the library checks: every way by name. 0, WOLF_ECC_CHAIN_PATH_LENGTH or an error
static int check_path_lengths(const WOLFSSL_BUFFER_INFO *certs, int count)
{
    node_t *nodes;
    int renewed = 0;
    int ret = 0;

    nodes = (node_t *)XMALLOC(sizeof(node_t) * count, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (!nodes) {
        return MEMORY_E;
    }
    XMEMSET(nodes, 0, sizeof(node_t) * count);
    for (int i = 0; i < count && ret == 0; i++) {
        ret = read_node(&certs[i], &nodes[i]);
        renewed |= (i > 0) && self_issued(&nodes[i]);
    }
    if (ret == 0 && renewed && too_deep(nodes, count, 0, 1u, 0)) {
        ret = WOLF_ECC_CHAIN_PATH_LENGTH;
    }
    XFREE(nodes, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

// The walk of a Certificate message: the same as the Mbed TLS engine's (tls_cert_list_too_long in
// tls_verify_guard.c), entry by entry as the library's parser goes, stopping where it stops. An entry that does not
// fit is one it never parses; framing that is wrong in any other way is left for it to refuse
static size_t u24(const unsigned char *p)
{
    return ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | p[2];
}

int wolf_ecc_cert_list_too_long(const unsigned char *p, size_t len, int tls13)
{
    size_t bytes = 0;
    int n = 0;

    if (tls13) { // certificate_request_context<0..255>
        if (len < 1 || len - 1 < p[0]) {
            return 0;
        }
        len -= 1 + (size_t)p[0];
        p += 1 + (size_t)p[0];
    }
    if (len < 3) {
        return 0;
    }
    size_t list = u24(p);
    p += 3;
    len -= 3;
    if (tls13 && list < len) {
        len = list;
    }
    while (len >= 3) {
        size_t cert = u24(p);
        p += 3;
        len -= 3;
        if (cert > len) {
            break;
        }
        bytes += cert;
        if (++n > WOLF_ECC_CHAIN_MAX_CERTS || bytes > WOLF_ECC_CHAIN_MAX_BYTES) {
            return 1;
        }
        p += cert;
        len -= cert;
        if (tls13) { // extensions<0..2^16-1>
            if (len < 2) {
                break;
            }
            size_t extensions = ((size_t)p[0] << 8) | p[1];
            if (extensions > len - 2) {
                break;
            }
            p += 2 + extensions;
            len -= 2 + extensions;
        }
    }
    return 0;
}

// What the walk over records waits for
enum {
    WALK_RECORD,  // the 5 bytes of a record header
    WALK_MESSAGE, // the 4 bytes of a handshake message header
    WALK_LIST,    // the 3 bytes of the list length
    WALK_ENTRY,   // the 3 bytes of a certificate length
    WALK_SKIP     // the rest of a certificate, or of a message
};

// One byte of handshake messages. 1: the list is over a limit
static int walk_byte(wolf_ecc_list_walk_t *w, unsigned char b)
{
    if (w->state == WALK_SKIP) {
        w->skip--;
        w->message--;
    } else {
        w->head[w->got++] = b;
        if (w->state != WALK_MESSAGE) {
            w->message--;
        }
        if (w->got < ((w->state == WALK_MESSAGE) ? 4 : 3)) {
            // not whole yet
        } else if (w->state == WALK_MESSAGE) {
            w->type = w->head[0];
            w->message = (uint32_t)u24(w->head + 1);
            w->got = 0;
            w->count = 0;
            w->bytes = 0;
            w->state = (w->type == 11 && w->message >= 3) ? WALK_LIST : WALK_SKIP;
            w->listed |= (w->type == 11);
            w->skip = w->message;
        } else if (w->state == WALK_LIST) {
            w->got = 0;
            w->state = WALK_ENTRY;
        } else {
            uint32_t cert = (uint32_t)u24(w->head);
            w->got = 0;
            if (cert > w->message) { // the parser stops here, and so does this
                w->state = WALK_SKIP;
                w->skip = w->message;
            } else {
                w->bytes += cert;
                if (++w->count > WOLF_ECC_CHAIN_MAX_CERTS || w->bytes > WOLF_ECC_CHAIN_MAX_BYTES) {
                    return 1;
                }
                w->state = WALK_SKIP;
                w->skip = cert;
            }
        }
    }
    // What ends here
    if (w->state == WALK_SKIP && w->skip == 0) {
        w->state = (w->type == 11 && w->message >= 3) ? WALK_ENTRY : WALK_SKIP;
        w->skip = w->message; // less than an entry is left over, or nothing
    }
    if (w->state != WALK_MESSAGE && w->message == 0) {
        w->got = 0; // of an entry that the message ends in the middle of
        if (w->type == 14) { // ServerHelloDone: the messages that follow are encrypted
            w->done = 1;
        }
        w->state = WALK_MESSAGE;
    }
    return 0;
}

int wolf_ecc_list_walk(wolf_ecc_list_walk_t *w, const unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len && !w->over && !w->done; i++) {
        if (w->record == 0) {
            w->rec[w->rec_got++] = data[i];
            if (w->rec_got == 5) {
                w->rec_got = 0;
                w->rec_type = w->rec[0];
                w->record = ((uint32_t)w->rec[3] << 8) | w->rec[4];
            }
            continue;
        }
        w->record--;
        // Handshake records only: an alert or a ChangeCipherSpec between them carries none of a message, and an
        // encrypted TLS 1.3 record says application data
        if (w->rec_type == 22) {
            if (w->state == WALK_RECORD) {
                w->state = WALK_MESSAGE;
            }
            w->over = (uint8_t)walk_byte(w, data[i]);
        }
    }
    return w->over;
}

// TLS 1.3, where the message is encrypted on the way: tls13.c calls this in place of the library's
// ProcessPeerCerts() (compiled with -DProcessPeerCerts=wolf_ecc_process_peer_certs, the build scripts check the
// object). The message is whole, decrypted and not looked at yet
static int list_seen;

int wolf_ecc_process_peer_certs(WOLFSSL *ssl, byte *input, word32 *inOutIdx, word32 size)
{
    list_seen = 1;
    if (ssl->options.side == WOLFSSL_CLIENT_END &&
        wolf_ecc_cert_list_too_long(input + *inOutIdx, size, 1)) {
        SendAlert(ssl, alert_fatal, bad_certificate);
        return MAX_CHAIN_ERROR;
    }
    return ProcessPeerCerts(ssl, input, inOutIdx, size);
}

int wolf_ecc_list_seen(void)
{
    int seen = list_seen;
    list_seen = 0;
    return seen;
}

static int chain_too_long(const WOLFSSL_BUFFER_INFO *certs, int count)
{
    uint32_t bytes = 0;

    for (int i = 0; i < count && i < WOLF_ECC_CHAIN_MAX_CERTS; i++) {
        bytes += certs[i].length;
    }
    return count > WOLF_ECC_CHAIN_MAX_CERTS || bytes > WOLF_ECC_CHAIN_MAX_BYTES;
}

// Cuts the certificate list that the library holds down to the path, in the
// order sent. It is the library's own state, reached through its private header:
// anything not as expected fails the handshake
static int keep_path_only(WOLFSSL *ssl, const wolf_ecc_anchors_t *anchors, const WOLFSSL_BUFFER_INFO *certs,
                          int count)
{
    ProcPeerCertArgs *args = ssl->async ? (ProcPeerCertArgs *)ssl->async->args : NULL;
    node_t *nodes;
    int ret = 0;

    if (!args || (const void *)args->certs != (const void *)certs || args->totalCerts != count ||
        args->count != count || count < 1 || count > MAX_CHAIN_DEPTH) {
        return BAD_STATE_E;
    }
    nodes = (node_t *)XMALLOC(sizeof(node_t) * count, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (!nodes) {
        return MEMORY_E;
    }
    XMEMSET(nodes, 0, sizeof(node_t) * count);
    for (int i = 0; i < count && ret == 0; i++) {
        ret = read_node(&certs[i], &nodes[i]);
    }
    if (ret == 0) {
        mark_path(certs, count, nodes);
        for (int i = 0; i < count; i++) {
            if (nodes[i].kept && nodes[i].bad_date) {
                ret = WOLF_ECC_CHAIN_BAD_DATE;
            }
        }
        if (ret == 0 && anchors->name_checked && nodes[0].no_dns_name) {
            ret = WOLF_ECC_CHAIN_NO_DNS_NAME;
        }
        // The library holds the common name of a CA against no name constraints, and matches the host with it. Only
        // the trusted CA itself, shown as the server's own, has nothing above it to break
        if (ret == 0 && anchors->name_checked && nodes[0].ca_without_san &&
            !(anchors->anchor && anchors->anchor_len == certs[0].length &&
              XMEMCMP(anchors->anchor, certs[0].buffer, certs[0].length) == 0)) {
            ret = WOLF_ECC_CHAIN_CA_AS_SERVER;
        }
    }
    if (ret == 0) {
        int n = 0;
        for (int i = 0; i < count; i++) {
            if (nodes[i].kept) {
                args->certs[n] = args->certs[i];
#ifdef WOLFSSL_TLS13
                if (args->exts) {
                    args->exts[n] = args->exts[i];
                }
#endif
                n++;
            }
        }
        args->totalCerts = args->count = n;
    }
    XFREE(nodes, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

// The one chain verify callback of this client. It gives no verdict: it has two
// ways out, and 0, which would accept the chain unverified, is not one of them.
// It suspends only once it is gone, so that the handshake resumes with the
// library's own verification
static int anchors_then_verify(WOLFSSL *ssl, const WOLFSSL_BUFFER_INFO *certs, int count, void *ctx)
{
    wolf_ecc_anchors_t *anchors = (wolf_ecc_anchors_t *)ctx;
    int ret;

    if (!anchors) {
        return CHAIN_VERIFY_CB_E;
    }
    if (chain_too_long(certs, count)) {
        anchors->refused = WOLF_ECC_CHAIN_TOO_LONG;
        return CHAIN_VERIFY_CB_E;
    }
    ret = keep_path_only(ssl, anchors, certs, count);
    if (ret != 0) {
        anchors->refused = (ret > 0) ? ret : 0;
        return CHAIN_VERIFY_CB_E;
    }
    // certs[] is the path now, and shorter
    int left = ((ProcPeerCertArgs *)ssl->async->args)->totalCerts;
    n_limits = limits_lost = 0;
    if (anchors->anchor && note_limit(anchors->anchor, (long)anchors->anchor_len) != 0) {
        return CHAIN_VERIFY_CB_E;
    }
    if (anchors->choose) {
        choosing = anchors->ctx;
        ret = anchors->choose(anchors->arg, certs, left);
        choosing = NULL;
    }
    // With the anchors known: their limits count too
    if (ret == 0) {
        ret = limits_lost ? BUFFER_E : check_path_lengths(certs, left);
        if (ret > 0) {
            anchors->refused = ret;
        }
    }
    if (ret != 0 || wolfSSL_SetChainVerifyCb(ssl, NULL) != WOLFSSL_SUCCESS) {
        return CHAIN_VERIFY_CB_E;
    }
    return CHAIN_VERIFY_WANT_E;
}

int wolf_ecc_connection_anchors(WOLFSSL_CTX *ctx, WOLFSSL *ssl, wolf_ecc_anchors_t *anchors)
{
    int ret;

    if (!ctx || !ssl || !anchors) {
        return BAD_FUNC_ARG;
    }
    anchors->ctx = ctx;
    wolfSSL_SetChainVerifyCtx(ssl, anchors);
    ret = wolfSSL_SetChainVerifyCb(ssl, anchors_then_verify);
    return (ret == WOLFSSL_SUCCESS) ? 0 : ret;
}

// Whether the context trusts a CA with the name and the key of this certificate
static int trusted_anyway(WOLFSSL_CERT_MANAGER *cm, const WOLFSSL_BUFFER_INFO *der)
{
    DecodedCert *cert = certificate_new(der->buffer, der->length);
    Signer *ca;
    int same;

    if (!cert) {
        return 0;
    }
    ca = GetCA(cm, cert->extSubjKeyId); // by subject key id
    same = ca && ca->pubKeySize == cert->pubKeySize &&
           XMEMCMP(ca->publicKey, cert->publicKey, cert->pubKeySize) == 0 &&
           XMEMCMP(ca->subjectNameHash, cert->subjectHash, sizeof(ca->subjectNameHash)) == 0;
    certificate_free(cert);
    return same;
}

// Called by the library for a certificate it is about to refuse. The one that is
// passed over: a CA certificate of the server's chain, expired or badly signed,
// whose name and key are trusted without it, as with the cross certificate of a
// root that is itself loaded. It vouches for nothing that is not vouched for
// already. The certificate of the server (depth 0) is never passed over.
static int chain_accepts(int preverify, WOLFSSL_X509_STORE_CTX *store)
{
    int depth = store->error_depth;

    if (preverify) {
        return 1;
    }
    return depth > 0 && depth < store->totalCerts &&
           (store->error == ASN_AFTER_DATE_E || store->error == ASN_BEFORE_DATE_E ||
            store->error == ASN_SIG_CONFIRM_E || store->error == HASH_TYPE_E) &&
           trusted_anyway((WOLFSSL_CERT_MANAGER *)store->userCtx, &store->certs[depth]);
}

// The certificate of the server (depth 0) is compared with the pin whatever the library says about it, so the callback
// is needed for a good one too (WOLFSSL_ALWAYS_VERIFY_CB).
//
// One finding is passed over, ASN_NO_SIGNER_E: "no trusted issuer". With no root loaded it is what the library says
// about every chain (and, with WOLFSSL_ALT_CERT_CHAINS, it keeps to itself for an issuer and adds that issuer to
// nothing), so no certificate here ever gets a signer and no later check of signature, dates or constraints is
// reached. Whatever else comes (a key the rules of this file refuse, no memory, a certificate that cannot be read)
// stays a failure
static int pin_verify(int preverify, WOLFSSL_X509_STORE_CTX *store)
{
    wolf_ecc_pin_t *p = (wolf_ecc_pin_t *)store->userCtx;
    int allowed = preverify || store->error == ASN_NO_SIGNER_E;

    if (!p) {
        return 0;
    }
    if (chain_too_long(store->certs, store->totalCerts)) {
        p->error = MAX_CHAIN_ERROR;
        return 0;
    }
    if (store->error_depth == 0) {
        const WOLFSSL_BUFFER_INFO *leaf = (store->totalCerts > 0) ? &store->certs[0] : NULL;
        int hashed = leaf && wolf_ecc_spki_sha256(leaf->buffer, leaf->length, p->spki) == 0;
        int faults = leaf ? wolf_ecc_cert_faults(leaf->buffer, leaf->length, NULL) : -1;

        p->mismatch = !hashed || XMEMCMP(p->spki, p->pin, sizeof(p->pin)) != 0;
        p->usage = (faults < 0) ? 0 : (faults & (WOLF_ECC_CERT_KEY_USAGE | WOLF_ECC_CERT_EXT_KEY_USAGE));
        // faults < 0: not read, so nothing is known about its usage
        allowed = allowed && !p->mismatch && faults >= 0 && !p->usage;
        p->leaf_seen = (unsigned char)allowed;
    }
    if (!allowed && !p->error) {
        p->error = (!preverify && store->error) ? store->error : VERIFY_CERT_ERROR;
    }
    return allowed;
}

int wolf_ecc_connection_pin(WOLFSSL *ssl, wolf_ecc_pin_t *state)
{
    if (!ssl || !state) {
        return BAD_FUNC_ARG;
    }
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, pin_verify);
    wolfSSL_SetCertCbCtx(ssl, state);
    return 0;
}

static wolf_ecc_cert_observer_t cert_observer;
static void *cert_observer_arg;

void wolf_ecc_set_cert_observer(wolf_ecc_cert_observer_t observer, void *arg)
{
    cert_observer = observer;
    cert_observer_arg = arg;
}

// The verdict is chain_accepts()'s. The observer learns it and returns nothing
static int chain_verify(int preverify, WOLFSSL_X509_STORE_CTX *store)
{
    int accepted = chain_accepts(preverify, store);

    if (cert_observer) {
        cert_observer(cert_observer_arg, accepted, store->error, store->error_depth, store->certs,
                      store->totalCerts);
    }
    return accepted;
}

int wolf_ecc_ca_check(const unsigned char *der, unsigned int len)
{
    DecodedCert *cert = (DecodedCert *)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    int ret;

    if (!cert) {
        return MEMORY_E;
    }
    wc_InitDecodedCert(cert, der, len, NULL);
    ret = parse_only(cert);
    if (ret == 0) {
        ret = check_rsa_key_of(cert);
    }
    if (ret == RSA_KEY_SIZE_E) {
        ret = WOLF_ECC_CA_RSA_SHORT;
    } else if (ret == ECC_CURVE_OID_E) {
        ret = WOLF_ECC_CA_CURVE; // one the library was built without
    } else if (ret == 0) {
        // The device verifies with P-256 and P-384, the library with RSA
        int usable = 0;
#ifndef NO_RSA
        usable = cert->keyOID == RSAk || cert->keyOID == RSAPSSk;
#endif
        if (cert->keyOID == ECDSAk) {
            usable = cert->pkCurveOID == ECC_SECP256R1_OID || cert->pkCurveOID == ECC_SECP384R1_OID;
        }
        if (!usable) {
            ret = WOLF_ECC_CA_CURVE;
        } else if ((cert->version >= 2 && !cert->isCA) || // version 3 is 2
                   (cert->extKeyUsageSet && !(cert->extKeyUsage & KEYUSE_KEY_CERT_SIGN))) {
            ret = WOLF_ECC_CA_NOT_CA;
        }
    }
    certificate_free(cert);
    return ret;
}

// Both certificate dates are a tag, a length of one byte and the digits
static int date_holds(const byte *date, int which)
{
    return date && wc_ValidateDate(date + 2, date[0], which, date[1]);
}

int wolf_ecc_cert_faults(const unsigned char *der, unsigned int len, const char *name)
{
    DecodedCert *cert = certificate_new(der, len);
    int faults = 0;

    if (!cert) {
        return -1;
    }
    if (name && CheckHostName(cert, name, XSTRLEN(name), 0, 0) != 0) {
        faults |= WOLF_ECC_CERT_NAME;
    }
    if (!date_holds(cert->afterDate, ASN_AFTER)) {
        faults |= WOLF_ECC_CERT_EXPIRED;
    }
    if (!date_holds(cert->beforeDate, ASN_BEFORE)) {
        faults |= WOLF_ECC_CERT_FUTURE;
    }
    // (wolfSSL's extKeyUsage is the key usage extension, extExtKeyUsage the extended one)
    if (cert->extKeyUsageSet && !(cert->extKeyUsage & KEYUSE_DIGITAL_SIG)) {
        faults |= WOLF_ECC_CERT_KEY_USAGE;
    }
    if (cert->extExtKeyUsageSet && !(cert->extExtKeyUsage & (EXTKEYUSE_ANY | EXTKEYUSE_SERVER_AUTH))) {
        faults |= WOLF_ECC_CERT_EXT_KEY_USAGE;
    }
    certificate_free(cert);
    return faults;
}

int wolf_ecc_names_issuer(const unsigned char *der, unsigned int len, const unsigned char *anchor,
                          unsigned int anchor_len)
{
    DecodedCert *cert = certificate_new(der, len);
    DecodedCert *ca = cert ? certificate_new(anchor, anchor_len) : NULL;
    int same = ca && XMEMCMP(cert->issuerHash, ca->subjectHash, sizeof(ca->subjectHash)) == 0;

    if (ca) {
        certificate_free(ca);
    }
    if (cert) {
        certificate_free(cert);
    }
    return same;
}

int wolf_ecc_signed_by(const unsigned char *der, unsigned int len, const unsigned char *anchor,
                       unsigned int anchor_len)
{
    quiet++; // the load of the anchor
    WOLFSSL_CERT_MANAGER *cm = wolfSSL_CertManagerNew();
    int ret = WOLFSSL_FATAL_ERROR;

    if (cm) {
        ret = wolfSSL_CertManagerLoadCABuffer_ex(cm, anchor, (long)anchor_len, WOLFSSL_FILETYPE_ASN1, 0,
                                                 WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY);
        if (ret == WOLFSSL_SUCCESS) {
            asked++;
            ret = wolfSSL_CertManagerVerifyBuffer(cm, der, (long)len, WOLFSSL_FILETYPE_ASN1);
            asked--;
        }
        wolfSSL_CertManagerFree(cm);
    }
    quiet--;
    // A date error is reported only once the signature has been found good
    return ret == WOLFSSL_SUCCESS || ret == ASN_AFTER_DATE_E || ret == ASN_BEFORE_DATE_E;
}

int wolf_ecc_spki_sha256(const unsigned char *der, unsigned int len, unsigned char out[32])
{
    word32 size = len; // the key is part of the certificate
    byte *spki = (byte *)XMALLOC(len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    int ret;

    if (!spki) {
        return MEMORY_E;
    }
    ret = wc_GetSubjectPubKeyInfoDerFromCert(der, len, spki, &size);
    if (ret == 0) {
        ret = wc_Sha256Hash(spki, size, out);
    }
    XFREE(spki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

// In the order of preference. TLS 1.3 is preferred to 1.2 by the protocol
// version, whatever the order here. A TLS 1.2 suite that is not listed (CBC,
// static RSA, DHE) is not offered
#define SUITES13 "TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"
#ifdef WOLFSSL_NO_TLS12
#define SUITES SUITES13
#elif defined(NO_RSA)
#define SUITES SUITES13 ":ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:" \
               "ECDHE-ECDSA-AES256-GCM-SHA384"
#else
#define SUITES SUITES13 ":ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" \
               "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" \
               "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
#endif

int wolf_ecc_ctx_configure(WOLFSSL_CTX *ctx)
{
    static const int groups[] = {
#ifndef WOLF_GLUE_NO_PQ
        WOLFSSL_X25519MLKEM768,
#endif
        WOLFSSL_ECC_X25519, WOLFSSL_ECC_SECP256R1, WOLFSSL_ECC_SECP384R1
    };
    int list[sizeof(groups) / sizeof(groups[0])];

    memcpy(list, groups, sizeof(groups));
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, chain_verify);
    wolfSSL_CTX_SetCertCbCtx(ctx, wolfSSL_CTX_GetCertManager(ctx));
    if (wolfSSL_CTX_SetDevId(ctx, WOLF_ECC_DEVID) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_set_cipher_list(ctx, SUITES) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_set_groups(ctx, list, (int)(sizeof(list) / sizeof(list[0]))) != WOLFSSL_SUCCESS) {
        return BAD_FUNC_ARG;
    }
    return 0;
}

int wolf_ecc_ctx_tls13_suites(WOLFSSL_CTX *ctx)
{
    return (wolfSSL_CTX_set_cipher_list(ctx, SUITES13) == WOLFSSL_SUCCESS) ? 0 : BAD_FUNC_ARG;
}

// The key shares of the first ClientHello, in this order. The library would send
// one, for the first group of the list; a server that has X25519 and not the
// hybrid then asks again. The keys are made here, on the device, and the one the
// server does not take is wiped and freed by the library at the end of the
// handshake, or with the object
static int offer_key_shares(WOLFSSL *ssl)
{
    static const word16 shares[] = {
#ifndef WOLF_GLUE_NO_PQ
        WOLFSSL_X25519MLKEM768,
#endif
        WOLFSSL_ECC_X25519
    };

    for (unsigned i = 0; i < sizeof(shares) / sizeof(shares[0]); i++) {
        int ret = wolfSSL_UseKeyShare(ssl, shares[i]);
        if (ret != WOLFSSL_SUCCESS) {
            return ret;
        }
    }
    return 0;
}

// The library keeps every intermediate it has verified in the context, without its
// dates, and then takes it from there
int wolf_ecc_connection_new(WOLFSSL_CTX *ctx, WOLFSSL **ssl)
{
    int ret = wolfSSL_CTX_UnloadIntermediateCerts(ctx);

    *ssl = NULL;
    if (ret != WOLFSSL_SUCCESS) {
        return ret;
    }
    *ssl = wolfSSL_new(ctx);
    if (!*ssl) {
        return MEMORY_E;
    }
    ret = offer_key_shares(*ssl);
    if (ret != 0) {
        wolfSSL_free(*ssl);
        *ssl = NULL;
    } else {
        owe_reseed(wolfSSL_GetRNG(*ssl)); // after the draws of OPEN, which follow the seed
    }
    // Key generation outside the connect wrapper: cleared like its stack
    wolf_ecc_scrub_stack();
    return ret;
}

__attribute__((noinline)) void wolf_ecc_scrub_stack(void)
{
    byte below[WOLF_ECC_SCRUB_BYTES];
    wc_ForceZero(below, sizeof(below));
}

// The library leaves the TLS 1.2 master secret in the session object until the
// object is freed, for resumption and renegotiation, which this client does not
// do. The record keys are derived by the time the handshake is done
static void forget_master_secret(WOLFSSL *ssl)
{
#ifndef WOLFSSL_NO_TLS12
    if (ssl && ssl->options.handShakeDone && !ssl->options.tls1_3 && ssl->session) {
        wc_ForceZero(ssl->session->masterSecret, sizeof(ssl->session->masterSecret));
    }
#else
    (void)ssl;
#endif
}

int wolf_ecc_connect(WOLFSSL *ssl)
{
    quiet++;
    int ret = wolfSSL_connect(ssl);
    // anchors_then_verify() has suspended the handshake, and has removed itself: once
    if (ret != WOLFSSL_SUCCESS && wolfSSL_get_error(ssl, ret) == CHAIN_VERIFY_WANT_E) {
        ret = wolfSSL_connect(ssl);
    }
    quiet--;
    forget_master_secret(ssl);
    wolf_ecc_scrub_stack();
    return ret;
}

// HelloRequest (TLS 1.2). The library answers the first one with the
// no_renegotiation warning and ends the connection at the second, without an
// alert, because it has one already. It has no call for this, so: the next thing
// it sends is that warning, and on the way out the mark of the first is cleared,
// for up to HELLO_REQUESTS_ALLOWED of them. The count is kept in the object
#ifndef WOLFSSL_NO_TLS12
#define HELLO_EX_INDEX (MAX_EX_DATA - 1)

static CallbackIOSend app_send; // of the connection that is being read, one task

static uintptr_t hello_requests(WOLFSSL *ssl)
{
    return (uintptr_t)wolfSSL_get_ex_data(ssl, HELLO_EX_INDEX);
}

static int count_hello_request(WOLFSSL *ssl, char *buffer, int size, void *ctx)
{
    if (ssl->options.handShakeDone && !ssl->options.tls1_3 && ssl->msgsReceived.got_hello_request) {
        uintptr_t n = hello_requests(ssl) + 1;
        wolfSSL_set_ex_data(ssl, HELLO_EX_INDEX, (void *)n);
        if (n <= HELLO_REQUESTS_ALLOWED) {
            ssl->msgsReceived.got_hello_request = 0;
        }
    }
    return app_send(ssl, buffer, size, ctx);
}

static int too_many_hello_requests(WOLFSSL *ssl)
{
    return ssl && hello_requests(ssl) > HELLO_REQUESTS_ALLOWED;
}

// The end of a connection with too many: a fatal alert, once, and an error that
// wolfSSL_get_error() gives as DUPLICATE_MSG_E
static int close_for_hello_requests(WOLFSSL *ssl)
{
    if (!ssl->options.fatalAlert) {
        SendAlert(ssl, alert_fatal, unexpected_message);
    }
    ssl->error = DUPLICATE_MSG_E;
    return WOLFSSL_FATAL_ERROR;
}

static int library_read(WOLFSSL *ssl, void *data, int size)
{
    if (!ssl) {
        return wolfSSL_read(ssl, data, size);
    }
    if (too_many_hello_requests(ssl)) {
        return close_for_hello_requests(ssl);
    }
    app_send = ssl->CBIOSend;
    ssl->CBIOSend = count_hello_request;
    int ret = wolfSSL_read(ssl, data, size);
    ssl->CBIOSend = app_send;
    // What came with the last one is not given to the application
    return too_many_hello_requests(ssl) ? close_for_hello_requests(ssl) : ret;
}
#else
#define library_read wolfSSL_read
#endif

int wolf_ecc_read(WOLFSSL *ssl, void *data, int size)
{
    int ret = library_read(ssl, data, size);
    forget_master_secret(ssl); // these two do a handshake that is still owed
    wolf_ecc_scrub_stack();
    return ret;
}

int wolf_ecc_write(WOLFSSL *ssl, const void *data, int size)
{
#ifndef WOLFSSL_NO_TLS12
    if (too_many_hello_requests(ssl)) {
        return close_for_hello_requests(ssl);
    }
#endif
    int ret = wolfSSL_write(ssl, data, size);
    forget_master_secret(ssl);
    wolf_ecc_scrub_stack();
    return ret;
}

int wolf_ecc_shutdown(WOLFSSL *ssl)
{
    int ret = wolfSSL_shutdown(ssl); // reads what the server still sends
    forget_master_secret(ssl);
    wolf_ecc_scrub_stack();
    return ret;
}

int wolf_ecc_group(const WOLFSSL *ssl)
{
    if (!ssl || !ssl->options.handShakeDone) {
        return 0;
    }
    if (ssl->options.tls1_3) {
        return ssl->namedGroup;
    }
    switch (ssl->ecdhCurveOID) {
    case ECC_X25519_OID:    return WOLFSSL_ECC_X25519;
    case ECC_SECP256R1_OID: return WOLFSSL_ECC_SECP256R1;
    case ECC_SECP384R1_OID: return WOLFSSL_ECC_SECP384R1;
    default:                return 0;
    }
}

int wolf_ecc_update_keys(WOLFSSL *ssl)
{
    int ret = wolfSSL_update_keys(ssl);
    wolf_ecc_scrub_stack();
    return ret;
}

int wolf_ecc_ems(const WOLFSSL *ssl)
{
    if (!ssl || !ssl->options.handShakeDone) {
        return 0;
    }
    if (ssl->options.tls1_3) {
        return 1;
    }
#ifdef HAVE_EXTENDED_MASTER
    return ssl->options.haveEMS != 0;
#else
    return 0;
#endif
}

const wolf_ecc_stats_t *wolf_ecc_stats(void)
{
    return &stats;
}

void wolf_ecc_stats_clear(void)
{
    memset(&stats, 0, sizeof(stats));
}
