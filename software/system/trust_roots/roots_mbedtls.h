/* roots_mbedtls.h: the trust root table (root_table.h) as the trusted certificates of Mbed TLS. */
#ifndef ROOTS_MBEDTLS_H
#define ROOTS_MBEDTLS_H

#include "mbedtls/x509_crt.h"
#include "root_table.h"

// For mbedtls_ssl_conf_ca_cb(), with the root_table_t as context: parses, for the certificate whose issuer is sought,
// only the roots that carry that name. The library checks the signature, the dates and the rest, and frees the list.
// The certificates keep pointing into the table. A root that the library configuration cannot parse is left out, so a
// chain to it is not trusted; only a lack of memory is an error.
int roots_mbedtls_ca_cb(void *table, mbedtls_x509_crt const *child, mbedtls_x509_crt **candidates);

#endif
