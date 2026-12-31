/*
 * tls_x509_rules.h: what the Mbed TLS engine asks of a chain that Mbed TLS 4.1 does not ask itself, so that it refuses
 * what the wolfSSL engine refuses. Called from the engine's verify callback, which the library calls for every
 * certificate of the chain it built, from the top down to the server's own (depth 0).
 *
 * Name constraints (RFC 5280 4.2.1.10), of every CA on the chain, the trust anchor included, over every certificate
 * below it:
 *   dNSName     the subject alternative names, and the common name of a server certificate that has no DNS name among
 *               them, whatever its basicConstraints says. A wildcard name has to be inside a permitted subtree as a whole, and is refused when an excluded
 *               subtree holds one of its names
 *   iPAddress   the subject alternative names
 *   any other form (directoryName, rfc822Name, URI, ...) is not evaluated: a critical extension that holds one is
 *               refused, one that is not critical is passed over for that form
 * Refused too: an extension that cannot be read, a subtree with a minimum or maximum, more than
 * TLS_X509_MAX_SUBTREES permitted or excluded subtrees, and more than TLS_X509_MAX_COMPARISONS in one verification of:
 * names held against an extension, plus subtrees looked at for them.
 *
 * The library does not parse a certificate with a critical name constraints extension: the calls that parse the
 * server's and the trust anchors' certificates go through u1541_x509_crt_parse_der*() (tls_soft.mk, run_port.sh).
 *
 * The same two calls: a certificate of the list behind the server's own that the library cannot read (a curve it was
 * built without, an unknown critical extension, RSA over 4096 bits) is left out of the list, as wolfSSL does; a path
 * that needs it is not found. The server's own, an unknown kind of key, two signature algorithms that differ, name
 * constraints on a certificate that is no CA or twice on one, and an alternative name of a primitive form with the constructed bit set
 * (the library matches it as if it were well formed) refuse the list, and tls_x509_take_unreadable() gives the verify bits.
 */
#ifndef TLS_X509_RULES_H
#define TLS_X509_RULES_H

#include <stdint.h>
#include "mbedtls/x509_crt.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TLS_X509_MAX_SUBTREES    128   // as wolfSSL
#define TLS_X509_MAX_COMPARISONS 16384 // bounds what a list made for it can cost

// The certificates of one verification seen so far. Zero it for a new handshake
typedef struct {
    const mbedtls_x509_crt *above[MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE];
    uint32_t comparisons;
    uint8_t seen;
} tls_x509_rules_t;

// As the library's mbedtls_x509_crt_parse_der() and _nocopy(), which refuse a critical name constraints extension
int u1541_x509_crt_parse_der(mbedtls_x509_crt *chain, const unsigned char *der, size_t len);
int u1541_x509_crt_parse_der_nocopy(mbedtls_x509_crt *chain, const unsigned char *der, size_t len);

// Verify bits for a list that the calls above refused: 0x10000 for an RSA key out of range, else 0xFFFFFFFF; 0: none
// since the last call
uint32_t tls_x509_take_unreadable(void);
// Whether a certificate holds an RSA key that is not used (2048-4096 bits, exponent 3..65537), from the DER alone
int tls_x509_rsa_out_of_range(const unsigned char *der, size_t len);

// Whether the certificate covers 'host' by nothing but a wildcard directly under a top level name ("*.test"), which
// the wolfSSL engine, as browsers, does not take. For a certificate the library has matched with the name
int tls_x509_only_top_wildcard(const mbedtls_x509_crt *crt, const char *host);

// Adds verify bits for what the certificate at 'depth' breaks
void tls_x509_rules(tls_x509_rules_t *rules, const mbedtls_x509_crt *crt, int depth, uint32_t *flags);

#ifdef __cplusplus
}
#endif

#endif
