/* roots_wolf.c: see roots_wolf.h. */
#include "roots_wolf.h"
#include <wolfssl/wolfcrypt/error-crypt.h>

// One DER element at p, before end: its tag, its content and the content's length. Returns the byte after it, or NULL
static const uint8_t *element(const uint8_t *p, const uint8_t *end, uint8_t *tag, const uint8_t **content, size_t *len)
{
    if (!p || (end - p < 2)) {
        return NULL;
    }
    *tag = p[0];
    size_t n = p[1];
    p += 2;
    if (n & 0x80) {
        unsigned bytes = n & 0x7F;
        // No indefinite length, and nothing a certificate of this client could need four bytes for
        if (!bytes || (bytes > 3) || ((size_t)(end - p) < bytes)) {
            return NULL;
        }
        for (n = 0; bytes; bytes--) {
            n = (n << 8) | *p++;
        }
    }
    if ((size_t)(end - p) < n) {
        return NULL;
    }
    *content = p;
    *len = n;
    return p + n;
}

const uint8_t *roots_wolf_issuer(const uint8_t *der, size_t len, size_t *name_len)
{
    const uint8_t *content, *p, *next, *end;
    uint8_t tag;
    size_t n;

    // Certificate, then TBSCertificate: two sequences, each entered
    if (!element(der, der + len, &tag, &content, &n) || (tag != 0x30) ||
        !element(content, content + n, &tag, &content, &n) || (tag != 0x30)) {
        return NULL;
    }
    p = content;
    end = content + n;
    next = element(p, end, &tag, &content, &n);
    if (next && (tag == 0xA0)) { // version, absent in a v1 certificate
        p = next;
        next = element(p, end, &tag, &content, &n);
    }
    if (!next || (tag != 0x02)) { // serialNumber
        return NULL;
    }
    p = element(next, end, &tag, &content, &n); // signature
    if (!p || (tag != 0x30)) {
        return NULL;
    }
    next = element(p, end, &tag, &content, &n); // issuer
    if (!next || (tag != 0x30)) {
        return NULL;
    }
    *name_len = (size_t)(next - p);
    return p;
}

int roots_wolf_anchored(const root_table_t *table, const uint8_t *der, size_t len)
{
    size_t name_len = 0;
    const uint8_t *name = roots_wolf_issuer(der, len, &name_len);
    unsigned first = 0, n = name ? root_table_find_subject(table, name, name_len, &first) : 0;

    for (unsigned k = first; k < first + n; k++) {
        size_t root_len;
        const uint8_t *root = root_table_der(table, k, &root_len);
        int faults = wolf_ecc_cert_faults(root, (unsigned)root_len, NULL);
        if ((faults >= 0) && !(faults & (WOLF_ECC_CERT_EXPIRED | WOLF_ECC_CERT_FUTURE))) {
            return 1;
        }
    }
    return 0;
}

int roots_wolf_choose(void *arg, const WOLFSSL_BUFFER_INFO *certs, int count)
{
    roots_wolf_t *r = (roots_wolf_t *)arg;

    for (int i = 0; i < count; i++) {
        size_t name_len = 0;
        const uint8_t *name = roots_wolf_issuer(certs[i].buffer, certs[i].length, &name_len);
        unsigned first = 0, n = name ? root_table_find_subject(r->table, name, name_len, &first) : 0;
        // Every root of that name. One that is loaded already, for another certificate, is not added twice
        for (unsigned k = first; k < first + n; k++) {
            size_t len;
            const uint8_t *der = root_table_der(r->table, k, &len);
            int ret = wolf_ecc_add_anchor(der, (long)len);
            r->named = 1;
            if (ret == MEMORY_E) {
                return ret;
            }
            // A root out of its dates is not an anchor, and so cannot stand in the way of another path. Any other
            // failure leaves the root out too: what needs it is refused
            if (((ret == ASN_AFTER_DATE_E) || (ret == ASN_BEFORE_DATE_E)) &&
                wolf_ecc_signed_by(certs[i].buffer, certs[i].length, der, (unsigned)len)) {
                r->dates |= (ret == ASN_AFTER_DATE_E) ? ROOTS_WOLF_EXPIRED : ROOTS_WOLF_FUTURE;
            }
        }
    }
    return 0;
}
