/* tls_x509_rules.c: see tls_x509_rules.h. */
#include "mbedtls/oid.h"
#include "tls_x509_rules.h"

void tls_x509_rules(tls_x509_rules_t *rules, const mbedtls_x509_crt *crt, int depth, int trusted, uint32_t *flags)
{
    // The first one of a verification is the trust anchor, when there is one
    int anchor = !rules->seen && trusted && (depth > 0);

    rules->seen = (depth > 0); // the server's own comes last

    // Every CA below the anchor has to be good for a TLS server (the server's own the library asks itself)
    if ((depth > 0) && !anchor &&
        mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_SERVER_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH))) {
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
}
