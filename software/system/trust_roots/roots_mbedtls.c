/* roots_mbedtls.c: see roots_mbedtls.h. */
#include "mbedtls/platform.h"
#include "psa/crypto.h"
#include "roots_mbedtls.h"

static int out_of_memory(int ret)
{
    return (ret == MBEDTLS_ERR_X509_ALLOC_FAILED) || (ret == PSA_ERROR_INSUFFICIENT_MEMORY);
}

int roots_mbedtls_ca_cb(void *table, mbedtls_x509_crt const *child, mbedtls_x509_crt **candidates)
{
    const root_table_t *t = (const root_table_t *)table;
    mbedtls_x509_crt *list = NULL;
    unsigned first = 0, n = root_table_find_subject(t, child->issuer_raw.p, child->issuer_raw.len, &first);

    *candidates = NULL;
    for (unsigned i = first; i < first + n; i++) {
        if (!list) {
            list = mbedtls_calloc(1, sizeof(*list));
            if (!list) {
                return MBEDTLS_ERR_X509_ALLOC_FAILED;
            }
            mbedtls_x509_crt_init(list);
        }
        size_t len;
        const uint8_t *der = root_table_der(t, i, &len);
        // Appends to the list; on failure it leaves what the list already held
        int ret = mbedtls_x509_crt_parse_der_nocopy(list, der, len);
        if (out_of_memory(ret)) {
            mbedtls_x509_crt_free(list);
            mbedtls_free(list);
            return ret;
        }
    }
    if (list && !list->raw.len) { // none of them parsed
        mbedtls_free(list);
        list = NULL;
    }
    *candidates = list;
    return 0;
}
