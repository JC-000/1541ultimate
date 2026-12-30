/* roots_mbedtls.c: see roots_mbedtls.h. */
#include "mbedtls/platform.h"
#include "psa/crypto.h"
#include "roots_mbedtls.h"
#include "tls_x509_rules.h"

static int out_of_memory(int ret)
{
    return (ret == MBEDTLS_ERR_X509_ALLOC_FAILED) || (ret == PSA_ERROR_INSUFFICIENT_MEMORY);
}

static void roots_mbedtls_free(mbedtls_x509_crt *list)
{
    if (list) {
        mbedtls_x509_crt_free(list);
        mbedtls_free(list);
    }
}

static int in_date(const mbedtls_x509_crt *crt)
{
    return !mbedtls_x509_time_is_past(&crt->valid_to) && !mbedtls_x509_time_is_future(&crt->valid_from);
}

// The table's roots of this name that are within their dates, or those that are not, as a list the caller frees
static int load(const root_table_t *t, const mbedtls_x509_buf *name, int dated, mbedtls_x509_crt **list)
{
    unsigned first = 0, n = root_table_find_subject(t, name->p, name->len, &first);
    mbedtls_x509_crt **tail = list;

    *list = NULL;
    for (unsigned i = first; i < first + n; i++) {
        mbedtls_x509_crt *crt = mbedtls_calloc(1, sizeof(*crt));
        int ret = MBEDTLS_ERR_X509_ALLOC_FAILED;
        if (crt) {
            size_t len;
            const uint8_t *der = root_table_der(t, i, &len);
            mbedtls_x509_crt_init(crt);
            ret = u1541_x509_crt_parse_der_nocopy(crt, der, len);
            if ((ret == 0) && (in_date(crt) == dated)) {
                *tail = crt; // mbedtls_x509_crt_free() of the head frees those behind it
                tail = &crt->next;
                continue;
            }
            mbedtls_x509_crt_free(crt);
            mbedtls_free(crt);
        }
        if (out_of_memory(ret)) {
            roots_mbedtls_free(*list);
            *list = NULL;
            return ret;
        }
    }
    return 0;
}

int roots_mbedtls_ca_cb(void *table, mbedtls_x509_crt const *child, mbedtls_x509_crt **candidates)
{
    return load((const root_table_t *)table, &child->issuer_raw, 1, candidates);
}

uint32_t roots_mbedtls_out_of_date(const root_table_t *t, mbedtls_x509_crt *leaf)
{
    mbedtls_x509_crt *list = NULL, **tail = &list;
    uint32_t flags = 0;

    // Every root that is out of date and that some certificate of the chain names as its issuer
    for (const mbedtls_x509_crt *crt = leaf; crt; crt = crt->next) {
        if (load(t, &crt->issuer_raw, 0, tail) != 0) {
            roots_mbedtls_free(list);
            return 0;
        }
        while (*tail) {
            tail = &(*tail)->next;
        }
    }
    if (!list) {
        return 0;
    }
    int ret = mbedtls_x509_crt_verify(leaf, list, NULL, NULL, &flags, NULL, NULL);
    roots_mbedtls_free(list);
    if ((ret != MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) || (flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED)) {
        return 0;
    }
    return flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
}
