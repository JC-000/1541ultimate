/*
 * tls_verify_guard.h
 *
 * What one handshake of TLS in software may cost in signature verification, whatever the server sends. One
 * verification call of Mbed TLS cannot be cut short, and it tries every certificate of the server's list that carries
 * the issuer's name, so without these limits a server decides for how long the worker is busy.
 *
 * Two functions of the library are renamed, per object (tls_soft.mk, test/tls_engine/run_port.sh, both check the
 * objects), so that nothing goes round this file and no file of the library is changed:
 *   extras/pk.c, extras/pk_wrap.c  psa_verify_hash -> u1541_psa_verify_hash   (every certificate and handshake signature)
 *   library/ssl_tls.c, library/ssl_tls13_generic.c
 *                                  mbedtls_ssl_read_record -> u1541_ssl_read_record   (the server's certificate list)
 */
#ifndef TLS_VERIFY_GUARD_H
#define TLS_VERIFY_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The server's list: more certificates, or more bytes of them, are refused before the first one is parsed
// (status 93, flags 0x00000100). The longest seen in a survey of 40 hosts was 4 certificates and 6,577 bytes.
#define TLS_CHAIN_MAX_CERTS 6
#define TLS_CHAIN_MAX_BYTES 12288

// Signature verifications of one handshake, the server's CertificateVerify or ServerKeyExchange included: at most this
// many, and at most this much estimated time on the device. A verification past either limit is not computed; it counts
// as a bad signature.
#define TLS_VERIFY_MAX_COUNT   16
// What else the same call does: the parsing of a list within the limits (up to about 0.5 s, many subject alternative
// names) and the key exchange. So 4.5 s of signatures keeps it under 5 s.
#define TLS_VERIFY_MAX_COST_MS 4500

// The estimates, upper figures for the CPU at 100 MHz: RSA in software, the two curves in the field engine
#define TLS_VERIFY_COST_RSA2048_MS 220
#define TLS_VERIFY_COST_RSA3072_MS 480
#define TLS_VERIFY_COST_RSA4096_MS 850
#define TLS_VERIFY_COST_P256_MS    50
#define TLS_VERIFY_COST_P384_MS    100

// A longer public exponent is not computed: its cost grows with its length. 65537 is what certificates use.
#define TLS_VERIFY_MAX_RSA_EXPONENT 65537u
// A shorter modulus is not used in any mode: under PIN the key is all there is (the wolfSSL engine: the same)
#define TLS_VERIFY_MIN_RSA_BITS     2048

typedef struct {
    uint32_t cost_ms;
    uint16_t verifications; // computed
    uint16_t refused;     // not computed: the limit was reached
    uint16_t refused_key; // not computed: the key (size, exponent, curve)
} tls_verify_budget_t;

// Whether a Certificate message, from behind its handshake header, is over the list limits. Reads nothing past len.
int tls_cert_list_too_long(const uint8_t *body, size_t len, int tls13);

// The handshake the next verifications belong to, NULL for none (then only the key limits apply). One task verifies.
void tls_verify_bind(tls_verify_budget_t *budget);

#ifdef __cplusplus
}
#endif

#endif
