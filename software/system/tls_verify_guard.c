/*
 * tls_verify_guard.c: see tls_verify_guard.h.
 *
 * Never computed, budget or not: secp521r1 (11 s a verification or so in software; such a certificate still parses, so
 * one that no path needs does no harm), any other curve than secp256r1 and secp384r1, RSA with a long public exponent.
 */
#include <stddef.h>
#include "psa/crypto.h"
#include "mbedtls/x509_crt.h"
#include "tls_verify_guard.h"

static tls_verify_budget_t *budget;

void tls_verify_bind(tls_verify_budget_t *next)
{
    budget = next;
}

// The length of the DER element at *p and its start in *p; 0 when it does not fit before end
static size_t der_element(const uint8_t **p, const uint8_t *end)
{
    const uint8_t *q = *p;
    if (end - q < 2) {
        return 0;
    }
    size_t length = q[1];
    q += 2;
    if (length & 0x80) {
        int bytes = (int)(length & 0x7F);
        if (bytes > 2 || end - q < bytes) {
            return 0;
        }
        length = 0;
        while (bytes--) {
            length = (length << 8) | *q++;
        }
    }
    if ((size_t)(end - q) < length) {
        return 0;
    }
    *p = q;
    return length;
}

// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
static int short_exponent(mbedtls_svc_key_id_t key)
{
    uint8_t der[560]; // a 4096-bit key: 526 bytes
    size_t length = 0;
    if (psa_export_public_key(key, der, sizeof(der), &length) != PSA_SUCCESS) {
        return 0;
    }
    const uint8_t *p = der, *end = der + length;
    if (!der_element(&p, end)) {
        return 0;
    }
    size_t modulus = der_element(&p, end);
    if (!modulus) {
        return 0;
    }
    p += modulus;
    size_t n = der_element(&p, end);
    if (!n || n > 4) {
        return 0;
    }
    uint32_t e = 0;
    for (size_t i = 0; i < n; i++) {
        e = (e << 8) | p[i];
    }
    return e <= TLS_VERIFY_MAX_RSA_EXPONENT;
}

// The estimate for one verification with this key, 0: never computed
static uint32_t cost_of(mbedtls_svc_key_id_t key)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    if (psa_get_key_attributes(key, &attributes) != PSA_SUCCESS) {
        return 0;
    }
    psa_key_type_t type = psa_get_key_type(&attributes);
    size_t bits = psa_get_key_bits(&attributes);
    psa_reset_key_attributes(&attributes);
    if (PSA_KEY_TYPE_IS_ECC(type)) {
        if (PSA_KEY_TYPE_ECC_GET_FAMILY(type) != PSA_ECC_FAMILY_SECP_R1) {
            return 0;
        }
        return (bits == 256) ? TLS_VERIFY_COST_P256_MS : (bits == 384) ? TLS_VERIFY_COST_P384_MS : 0;
    }
    if (!PSA_KEY_TYPE_IS_RSA(type) || bits > 4096 || !short_exponent(key)) {
        return 0;
    }
    return (bits <= 2048) ? TLS_VERIFY_COST_RSA2048_MS
         : (bits <= 3072) ? TLS_VERIFY_COST_RSA3072_MS : TLS_VERIFY_COST_RSA4096_MS;
}

psa_status_t u1541_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                   size_t hash_length, const uint8_t *signature, size_t signature_length);

psa_status_t u1541_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                   size_t hash_length, const uint8_t *signature, size_t signature_length)
{
    uint32_t cost = cost_of(key);
    if (!cost || (budget && (budget->verifications >= TLS_VERIFY_MAX_COUNT ||
                             budget->cost_ms + cost > TLS_VERIFY_MAX_COST_MS))) {
        if (budget) {
            budget->refused++;
        }
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (budget) {
        budget->verifications++;
        budget->cost_ms += cost;
    }
    return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}

static int list_too_long(const mbedtls_x509_crt *crt)
{
    size_t bytes = 0;
    int n = 0;
    for (; crt && crt->raw.p; crt = crt->next) {
        bytes += crt->raw.len;
        if (++n > TLS_CHAIN_MAX_CERTS || bytes > TLS_CHAIN_MAX_BYTES) {
            return 1;
        }
    }
    return 0;
}

int u1541_x509_crt_verify_with_ca_cb(mbedtls_x509_crt *crt, mbedtls_x509_crt_ca_cb_t f_ca_cb, void *p_ca_cb,
                                     const mbedtls_x509_crt_profile *profile, const char *cn, uint32_t *flags,
                                     int (*f_vrfy)(void *, mbedtls_x509_crt *, int, uint32_t *), void *p_vrfy);

int u1541_x509_crt_verify_with_ca_cb(mbedtls_x509_crt *crt, mbedtls_x509_crt_ca_cb_t f_ca_cb, void *p_ca_cb,
                                     const mbedtls_x509_crt_profile *profile, const char *cn, uint32_t *flags,
                                     int (*f_vrfy)(void *, mbedtls_x509_crt *, int, uint32_t *), void *p_vrfy)
{
    if (list_too_long(crt)) {
        *flags = MBEDTLS_X509_BADCERT_OTHER;
        return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    }
    return mbedtls_x509_crt_verify_with_ca_cb(crt, f_ca_cb, p_ca_cb, profile, cn, flags, f_vrfy, p_vrfy);
}

int u1541_x509_crt_verify_restartable(mbedtls_x509_crt *crt, mbedtls_x509_crt *trust_ca, mbedtls_x509_crl *ca_crl,
                                      const mbedtls_x509_crt_profile *profile, const char *cn, uint32_t *flags,
                                      int (*f_vrfy)(void *, mbedtls_x509_crt *, int, uint32_t *), void *p_vrfy,
                                      mbedtls_x509_crt_restart_ctx *rs_ctx);

int u1541_x509_crt_verify_restartable(mbedtls_x509_crt *crt, mbedtls_x509_crt *trust_ca, mbedtls_x509_crl *ca_crl,
                                      const mbedtls_x509_crt_profile *profile, const char *cn, uint32_t *flags,
                                      int (*f_vrfy)(void *, mbedtls_x509_crt *, int, uint32_t *), void *p_vrfy,
                                      mbedtls_x509_crt_restart_ctx *rs_ctx)
{
    if (list_too_long(crt)) {
        *flags = MBEDTLS_X509_BADCERT_OTHER;
        return MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
    }
    return mbedtls_x509_crt_verify_restartable(crt, trust_ca, ca_crl, profile, cn, flags, f_vrfy, p_vrfy, rs_ctx);
}
