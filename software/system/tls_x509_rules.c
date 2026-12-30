/* tls_x509_rules.c: see tls_x509_rules.h. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS // ext_types, v3_ext
#include <string.h>
#include "mbedtls/asn1.h"
#include "mbedtls/oid.h"
#include "tls_x509_rules.h"

#define SEQUENCE (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
#define CONTEXT(n) (MBEDTLS_ASN1_CONTEXT_SPECIFIC | (n))
#define DNS_NAME   CONTEXT(2) // the GeneralName tags that are evaluated
#define IP_ADDRESS CONTEXT(7)

static int oid_is(const mbedtls_x509_buf *oid, const char *value, size_t len)
{
    return (oid->len == len) && !memcmp(oid->p, value, len);
}
#define OID_IS(oid, value) oid_is(oid, value, MBEDTLS_OID_SIZE(value))

// ---- parsing ------------------------------------------------------------------

static int accept_name_constraints(void *arg, const mbedtls_x509_crt *crt, const mbedtls_x509_buf *oid, int critical,
                                   const unsigned char *p, const unsigned char *end)
{
    (void)arg;
    (void)crt;
    (void)critical;
    (void)p;
    (void)end;
    // Read, and judged, by the verify callback. Any other extension: as the library does without a callback
    return OID_IS(oid, MBEDTLS_OID_NAME_CONSTRAINTS) ? 0 : MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
}

int u1541_x509_crt_parse_der(mbedtls_x509_crt *chain, const unsigned char *der, size_t len)
{
    return mbedtls_x509_crt_parse_der_with_ext_cb(chain, der, len, 1, accept_name_constraints, NULL);
}

int u1541_x509_crt_parse_der_nocopy(mbedtls_x509_crt *chain, const unsigned char *der, size_t len)
{
    return mbedtls_x509_crt_parse_der_with_ext_cb(chain, der, len, 0, accept_name_constraints, NULL);
}

// ---- name constraints ---------------------------------------------------------

typedef struct {
    const unsigned char *p;
    size_t len;
} span_t;

// The element at *p with this tag: its content, and *p behind it
static int take(unsigned char **p, const unsigned char *end, int tag, span_t *content)
{
    size_t len;
    if (mbedtls_asn1_get_tag(p, end, &len, tag) != 0) {
        return 0;
    }
    content->p = *p;
    content->len = len;
    *p += len;
    return 1;
}

// One GeneralSubtree at *p: the tag and content of its base. A minimum or a maximum is not taken
static int subtree(unsigned char **p, const unsigned char *end, int *tag, span_t *base)
{
    span_t s;
    if (!take(p, end, SEQUENCE, &s) || (s.len < 2)) {
        return 0;
    }
    unsigned char *q = (unsigned char *)s.p;
    const unsigned char *qe = s.p + s.len;
    *tag = *q;
    return take(&q, qe, *tag, base) && (q == qe);
}

static char lower(unsigned char c)
{
    return (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
}

// Whether a DNS name is in a subtree, label by label from the right. A label of the name that holds a '*' stands for
// any label: it is not inside a permitted subtree, and it may be inside an excluded one
static int dns_match(span_t name, span_t base, int permitted)
{
    if (!name.len || !memcmp(name.p, ".", 1)) {
        return 0;
    }
    if (name.p[name.len - 1] == '.') {
        name.len--;
    }
    if (!base.len || (base.len == 1 && base.p[0] == '.')) {
        return 1; // every name
    }
    if (base.p[base.len - 1] == '.') {
        base.len--;
    }
    int below = (base.p[0] == '.'); // subdomains only
    if (below) {
        base.p++;
        base.len--;
    }
    if (!name.len || !base.len || base.p[0] == '.') {
        return 0;
    }
    size_t n = name.len, b = base.len;
    for (;;) {
        size_t ns = n, bs = b;
        int wild = 0;
        while (ns && name.p[ns - 1] != '.') {
            wild |= (name.p[--ns] == '*');
        }
        while (bs && base.p[bs - 1] != '.') {
            bs--;
        }
        if (ns == n || bs == b) {
            return 0; // an empty label
        }
        if (wild) {
            if (permitted) {
                return 0;
            }
        } else {
            if (n - ns != b - bs) {
                return 0;
            }
            for (size_t i = 0; i < n - ns; i++) {
                if (lower(name.p[ns + i]) != lower(base.p[bs + i])) {
                    return 0;
                }
            }
        }
        if (!bs) {
            return ns || !below; // ns: more labels are left of the name
        }
        if (!ns) {
            return 0;
        }
        n = ns - 1;
        b = bs - 1;
    }
}

static int ip_match(span_t address, span_t base)
{
    if (base.len != 2 * address.len) {
        return 0;
    }
    for (size_t i = 0; i < address.len; i++) {
        if ((address.p[i] ^ base.p[i]) & base.p[address.len + i]) {
            return 0;
        }
    }
    return 1;
}

// One list of subtrees against one name: -1: not to be read, else whether one of them holds the name, and in *any
// whether the list has one of the name's form
static int in_list(tls_x509_rules_t *rules, span_t list, int tag, span_t name, int permitted, int *any)
{
    unsigned char *p = (unsigned char *)list.p;
    const unsigned char *end = list.p + list.len;
    int found = 0;
    *any = 0;
    while (p < end) {
        int form;
        span_t base;
        if (!subtree(&p, end, &form, &base) || (++rules->comparisons > TLS_X509_MAX_COMPARISONS)) {
            return -1;
        }
        if (form == tag) {
            *any = 1;
            found |= (tag == DNS_NAME) ? dns_match(name, base, permitted) : ip_match(name, base);
        }
    }
    return found;
}

static int name_allowed(tls_x509_rules_t *rules, span_t permitted, span_t excluded, int tag, span_t name)
{
    int any;
    if (in_list(rules, excluded, tag, name, 0, &any) != 0) {
        return 0;
    }
    int found = in_list(rules, permitted, tag, name, 1, &any);
    return (found > 0) || (!found && !any);
}

// Whether a list is well formed and, critical, holds no form that is not evaluated
static int list_readable(span_t list, int critical)
{
    unsigned char *p = (unsigned char *)list.p;
    const unsigned char *end = list.p + list.len;
    int n = 0;
    while (p < end) {
        int form;
        span_t base;
        if (!subtree(&p, end, &form, &base) || (++n > TLS_X509_MAX_SUBTREES)) {
            return 0;
        }
        if (critical && (form != DNS_NAME) && (form != IP_ADDRESS)) {
            return 0;
        }
        if ((form == IP_ADDRESS) && (base.len != 8) && (base.len != 32)) {
            return 0;
        }
    }
    return 1;
}

// A common name that a server name could be matched with
static int host_like(const unsigned char *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = p[i];
        if (!((lower(c) >= 'a' && lower(c) <= 'z') || (c >= '0' && c <= '9') || c >= 0x80 ||
              (c && strchr("-._*:", c)))) {
            return 0;
        }
    }
    return len > 0;
}

// Whether the names of crt are within one NameConstraints value
static int names_within(tls_x509_rules_t *rules, span_t value, int critical, const mbedtls_x509_crt *crt, int depth)
{
    unsigned char *p = (unsigned char *)value.p;
    span_t all, permitted = { value.p, 0 }, excluded = { value.p, 0 };
    if (!take(&p, value.p + value.len, SEQUENCE, &all) || (p != value.p + value.len)) {
        return 0;
    }
    p = (unsigned char *)all.p;
    const unsigned char *end = all.p + all.len;
    (void)take(&p, end, CONTEXT(0) | MBEDTLS_ASN1_CONSTRUCTED, &permitted);
    (void)take(&p, end, CONTEXT(1) | MBEDTLS_ASN1_CONSTRUCTED, &excluded);
    if ((p != end) || !list_readable(permitted, critical) || !list_readable(excluded, critical)) {
        return 0;
    }

    int dns_names = 0;
    if (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
        for (const mbedtls_x509_sequence *alt = &crt->subject_alt_names; alt; alt = alt->next) {
            span_t name = { alt->buf.p, alt->buf.len };
            int tag = alt->buf.tag;
            dns_names |= (tag == DNS_NAME);
            if (((tag == DNS_NAME) || (tag == IP_ADDRESS)) && !name_allowed(rules, permitted, excluded, tag, name)) {
                return 0;
            }
        }
    }
    if ((depth == 0) && !dns_names && !mbedtls_x509_crt_get_ca_istrue(crt)) {
        for (const mbedtls_x509_name *part = &crt->subject; part; part = part->next) {
            span_t name = { part->val.p, part->val.len };
            if (OID_IS(&part->oid, MBEDTLS_OID_AT_CN) && host_like(name.p, name.len) &&
                !name_allowed(rules, permitted, excluded, DNS_NAME, name)) {
                return 0;
            }
        }
    }
    return 1;
}

// Every name constraints extension of the CA, over the names of crt
static int within_constraints(tls_x509_rules_t *rules, const mbedtls_x509_crt *ca, const mbedtls_x509_crt *crt,
                              int depth)
{
    unsigned char *p = ca->v3_ext.p;
    const unsigned char *end = p + ca->v3_ext.len;
    span_t list;
    if (!ca->v3_ext.len) {
        return 1;
    }
    if (!take(&p, end, SEQUENCE, &list)) {
        return 0;
    }
    p = (unsigned char *)list.p;
    end = list.p + list.len;
    while (p < end) {
        span_t ext, oid, value;
        int critical = 0;
        if (!take(&p, end, SEQUENCE, &ext)) {
            return 0;
        }
        unsigned char *q = (unsigned char *)ext.p;
        const unsigned char *qe = ext.p + ext.len;
        if (!take(&q, qe, MBEDTLS_ASN1_OID, &oid)) {
            return 0;
        }
        (void)mbedtls_asn1_get_bool(&q, qe, &critical);
        if (!take(&q, qe, MBEDTLS_ASN1_OCTET_STRING, &value)) {
            return 0;
        }
        mbedtls_x509_buf id = { .p = (unsigned char *)oid.p, .len = oid.len };
        if (OID_IS(&id, MBEDTLS_OID_NAME_CONSTRAINTS) && !names_within(rules, value, critical, crt, depth)) {
            return 0;
        }
    }
    return 1;
}

// ---- one certificate of the chain ---------------------------------------------

void tls_x509_rules(tls_x509_rules_t *rules, const mbedtls_x509_crt *crt, int depth, int trusted, uint32_t *flags)
{
    // The first one of a verification is the trust anchor, when there is one
    int anchor = !rules->seen && trusted && (depth > 0);

    if (!rules->seen) {
        rules->comparisons = 0;
    }
    for (int i = 0; i < rules->seen; i++) {
        if (!within_constraints(rules, rules->above[i], crt, depth)) {
            *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
        }
    }
    if (depth == 0) {
        rules->seen = 0; // the server's own comes last
    } else if (rules->seen < MBEDTLS_X509_MAX_VERIFY_CHAIN_SIZE) {
        rules->above[rules->seen++] = crt;
    } else {
        *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED; // the library builds no longer chain
    }

    // Every CA below the anchor has to be good for a TLS server (the server's own the library asks itself)
    if ((depth > 0) && !anchor &&
        mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_SERVER_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH))) {
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
}
