/* roots_mbedtls.h: the trust root table (root_table.h) as the trusted certificates of Mbed TLS. */
#ifndef ROOTS_MBEDTLS_H
#define ROOTS_MBEDTLS_H

#include "mbedtls/x509_crt.h"
#include "root_table.h"

// For mbedtls_ssl_conf_ca_cb(), with the root_table_t as context: parses, for the certificate whose issuer is sought,
// only the roots that carry that name. The library checks the signature, the dates and the rest, and frees the list.
// The certificates keep pointing into the table. A root that the library configuration cannot parse is left out, so a
// chain to it is not trusted; only a lack of memory is an error.
// A root outside its own dates is left out too, so that it does not stand in the way of another path (Mbed TLS takes a
// trusted certificate, out of date or not, before the ones the server sent).
int roots_mbedtls_ca_cb(void *table, mbedtls_x509_crt const *child, mbedtls_x509_crt **candidates);

// For the verify callback, when no trusted root was found: MBEDTLS_X509_BADCERT_EXPIRED and _FUTURE when a root that
// was left out for its dates does complete the chain that starts at leaf (the server's list), else 0
uint32_t roots_mbedtls_out_of_date(const root_table_t *t, mbedtls_x509_crt *leaf);

#endif
