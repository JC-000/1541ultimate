/*
 * tls_verify_guard.c: see tls_verify_guard.h.
 *
 * Never computed, budget or not: RSA under 2048 or over 4096 bits (a pinned server key included), secp521r1 (11 s a verification or so in software; such a certificate still parses, so
 * one that no path needs does no harm), any other curve than secp256r1 and secp384r1, RSA with a long public exponent.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS // the message in the SSL context (u1541_ssl_read_record)
#include <stddef.h>
#include <stdio.h>
#include "psa/crypto.h"
#include "mbedtls/ssl.h"
#include "tls_verify_guard.h"

#if defined(MBEDTLS_PK_PARSE_EC_COMPRESSED)
#error "compressed points are parsed: a TF-PSA-Crypto made without tfpsa_patch (U1541_NO_COMPRESSED_POINTS)"
#endif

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
    if (!PSA_KEY_TYPE_IS_RSA(type) || bits < TLS_VERIFY_MIN_RSA_BITS || bits > 4096 || !short_exponent(key)) {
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
            *(cost ? &budget->refused : &budget->refused_key) += 1;
        }
        printf("TLS: a signature was not verified (the key, or this handshake's limit)\n");
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (budget) {
        budget->verifications++;
        budget->cost_ms += cost;
    }
    return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}

static size_t u24(const uint8_t *p)
{
    return ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | p[2];
}

// Walks the entries as the library's two parsers do (ssl_tls.c ssl_parse_certificate_chain, ssl_tls13_generic.c
// mbedtls_ssl_tls13_parse_certificate) and stops where they stop: an entry that does not fit is one they never parse.
// Message framing that is wrong in any other way is left for them to refuse.
int tls_cert_list_too_long(const uint8_t *p, size_t len, int tls13)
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
        if (++n > TLS_CHAIN_MAX_CERTS || bytes > TLS_CHAIN_MAX_BYTES) {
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

int mbedtls_ssl_read_record(mbedtls_ssl_context *ssl, unsigned update_hs_digest); // library/ssl_misc.h
int u1541_ssl_read_record(mbedtls_ssl_context *ssl, unsigned update_hs_digest);

// The library has read a whole handshake message, decrypted and reassembled, and has not looked at it yet
int u1541_ssl_read_record(mbedtls_ssl_context *ssl, unsigned update_hs_digest)
{
    int ret = mbedtls_ssl_read_record(ssl, update_hs_digest);
    if (ret != 0 || ssl->MBEDTLS_PRIVATE(in_msgtype) != MBEDTLS_SSL_MSG_HANDSHAKE ||
        ssl->MBEDTLS_PRIVATE(in_hslen) < 4 || ssl->MBEDTLS_PRIVATE(in_msg)[0] != MBEDTLS_SSL_HS_CERTIFICATE ||
        !tls_cert_list_too_long(ssl->MBEDTLS_PRIVATE(in_msg) + 4, ssl->MBEDTLS_PRIVATE(in_hslen) - 4,
                                ssl->MBEDTLS_PRIVATE(tls_version) == MBEDTLS_SSL_VERSION_TLS1_3)) {
        return ret;
    }
    printf("TLS: the server's certificate list is too long\n");
    if (ssl->MBEDTLS_PRIVATE(session_negotiate)) { // what mbedtls_ssl_get_verify_result() answers
        ssl->MBEDTLS_PRIVATE(session_negotiate)->MBEDTLS_PRIVATE(verify_result) = MBEDTLS_X509_BADCERT_OTHER;
    }
    mbedtls_ssl_send_alert_message(ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL, MBEDTLS_SSL_ALERT_MSG_BAD_CERT);
    return MBEDTLS_ERR_SSL_BAD_CERTIFICATE;
}
