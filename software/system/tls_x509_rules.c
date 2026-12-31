/* tls_x509_rules.c: see tls_x509_rules.h. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS // ext_types, v3_ext
#include <string.h>
#include "mbedtls/asn1.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform.h"
#include "psa/crypto.h"
#include "tls_x509_rules.h"

#define SEQUENCE (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
#define CONTEXT(n) (MBEDTLS_ASN1_CONTEXT_SPECIFIC | (n))
#define RSA_ENCRYPTION "\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01" // 1.2.840.113549.1.1.1
#define RSASSA_PSS     "\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A"
#define DNS_NAME   CONTEXT(2) // the GeneralName tags that are evaluated
#define IP_ADDRESS CONTEXT(7)

static int oid_is(const mbedtls_x509_buf *oid, const char *value, size_t len)
{
    return (oid->len == len) && !memcmp(oid->p, value, len);
}
#define OID_IS(oid, value) oid_is(oid, value, MBEDTLS_OID_SIZE(value))

typedef struct {
    const unsigned char *p;
    size_t len;
} span_t;

// ---- name constraints ---------------------------------------------------------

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

// Whether a GeneralName has the constructed bit on a form that is primitive (rfc822Name, dNSName, URI, iPAddress,
// registeredID). The library's parser takes it and its name match looks at the number alone
static int constructed_name(int tag)
{
    int form = tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
    return (tag & MBEDTLS_ASN1_CONSTRUCTED) && (form == 1 || form == 2 || (form >= 6 && form <= 8));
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
    // The name itself counts, for every extension it is held against: empty lists cost its walk all the same
    if (++rules->comparisons > TLS_X509_MAX_COMPARISONS) {
        return 0;
    }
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
        if (!subtree(&p, end, &form, &base) || (++n > TLS_X509_MAX_SUBTREES) || constructed_name(form)) {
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

// The list with this tag, where there is one. 0: it is there and cannot be read, which take() alone would not say: the
// library's reader has moved on before it finds the length wrong, maybe to the very end
static int optional_list(unsigned char **p, const unsigned char *end, int tag, span_t *list)
{
    return (*p >= end) || (**p != tag) || take(p, end, tag, list);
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
    if (!optional_list(&p, end, CONTEXT(0) | MBEDTLS_ASN1_CONSTRUCTED, &permitted) ||
        !optional_list(&p, end, CONTEXT(1) | MBEDTLS_ASN1_CONSTRUCTED, &excluded) || (p != end) ||
        !list_readable(permitted, critical) || !list_readable(excluded, critical)) {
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
    if ((depth == 0) && !dns_names) { // whatever its basicConstraints says: the library matches the name with it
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

// The next name constraints extension of the certificate from *p on (NULL: from the start): 1 with its value, 0 when
// there is none left, -1 when the extensions cannot be read
static int next_name_constraints(const mbedtls_x509_crt *crt, unsigned char **p, span_t *value, int *critical)
{
    const unsigned char *end = crt->v3_ext.p + crt->v3_ext.len;
    if (!crt->v3_ext.len) {
        return 0;
    }
    if (!*p) {
        span_t list;
        unsigned char *q = crt->v3_ext.p;
        if (!take(&q, end, SEQUENCE, &list)) {
            return -1;
        }
        *p = (unsigned char *)list.p;
    }
    while (*p < end) {
        span_t ext, oid;
        if (!take(p, end, SEQUENCE, &ext)) {
            return -1;
        }
        unsigned char *q = (unsigned char *)ext.p;
        const unsigned char *qe = ext.p + ext.len;
        if (!take(&q, qe, MBEDTLS_ASN1_OID, &oid)) {
            return -1;
        }
        *critical = 0;
        (void)mbedtls_asn1_get_bool(&q, qe, critical);
        if (!take(&q, qe, MBEDTLS_ASN1_OCTET_STRING, value)) {
            return -1;
        }
        mbedtls_x509_buf id = { .p = (unsigned char *)oid.p, .len = oid.len };
        if (OID_IS(&id, MBEDTLS_OID_NAME_CONSTRAINTS)) {
            return 1;
        }
    }
    return 0;
}

// Every name constraints extension of the CA, over the names of crt
static int within_constraints(tls_x509_rules_t *rules, const mbedtls_x509_crt *ca, const mbedtls_x509_crt *crt,
                              int depth)
{
    unsigned char *p = NULL;
    span_t value;
    int critical, found;
    while ((found = next_name_constraints(ca, &p, &value, &critical)) > 0) {
        if (!names_within(rules, value, critical, crt, depth)) {
            return 0;
        }
    }
    return !found;
}

// ---- the server's name ---------------------------------------------------------

static int same_name(const unsigned char *p, size_t len, const char *host)
{
    for (size_t i = 0; i < len; i++) {
        if (!host[i] || lower(p[i]) != lower((unsigned char)host[i])) {
            return 0;
        }
    }
    return !host[len];
}

int tls_x509_only_top_wildcard(const mbedtls_x509_crt *crt, const char *host)
{
    // A wildcard stands for one label: only a name of two labels can be covered by one directly under the top
    const char *dot = strchr(host, '.');
    if (!dot || strchr(dot + 1, '.')) {
        return 0;
    }
    if (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
        for (const mbedtls_x509_sequence *alt = &crt->subject_alt_names; alt; alt = alt->next) {
            if (alt->buf.tag == DNS_NAME && same_name(alt->buf.p, alt->buf.len, host)) {
                return 0;
            }
        }
        return 1;
    }
    for (const mbedtls_x509_name *part = &crt->subject; part; part = part->next) {
        if (OID_IS(&part->oid, MBEDTLS_OID_AT_CN) && same_name(part->val.p, part->val.len, host)) {
            return 0;
        }
    }
    return 1;
}

// ---- parsing ------------------------------------------------------------------

static uint32_t unreadable; // verify bits of the last certificate that made a list fail, 0: none

uint32_t tls_x509_take_unreadable(void)
{
    uint32_t flags = unreadable;
    unreadable = 0;
    return flags;
}

// RSAPublicKey outside 2048-4096 bits or with a public exponent outside 3..65537, in a certificate the library has not
// read: from the DER alone
int tls_x509_rsa_out_of_range(const unsigned char *der, size_t len)
{
    unsigned char *p = (unsigned char *)der;
    span_t s, spki, alg, oid, bits, key, n, e;
    if (!take(&p, der + len, SEQUENCE, &s)) {
        return 0;
    }
    p = (unsigned char *)s.p;
    if (!take(&p, s.p + s.len, SEQUENCE, &s)) { // TBSCertificate
        return 0;
    }
    const unsigned char *end = s.p + s.len;
    p = (unsigned char *)s.p;
    (void)take(&p, end, CONTEXT(0) | MBEDTLS_ASN1_CONSTRUCTED, &spki); // version
    if (!take(&p, end, MBEDTLS_ASN1_INTEGER, &spki) || !take(&p, end, SEQUENCE, &spki) || // serial, signature
        !take(&p, end, SEQUENCE, &spki) || !take(&p, end, SEQUENCE, &spki) ||             // issuer, validity
        !take(&p, end, SEQUENCE, &spki) || !take(&p, end, SEQUENCE, &spki)) {             // subject, then the key
        return 0;
    }
    end = spki.p + spki.len;
    p = (unsigned char *)spki.p;
    if (!take(&p, end, SEQUENCE, &alg) || !take(&p, end, MBEDTLS_ASN1_BIT_STRING, &bits) || (bits.len < 1)) {
        return 0;
    }
    unsigned char *q = (unsigned char *)alg.p;
    if (!take(&q, alg.p + alg.len, MBEDTLS_ASN1_OID, &oid)) {
        return 0;
    }
    mbedtls_x509_buf id = { .p = (unsigned char *)oid.p, .len = oid.len };
    if (!OID_IS(&id, RSA_ENCRYPTION) && !OID_IS(&id, RSASSA_PSS)) {
        return 0;
    }
    q = (unsigned char *)bits.p + 1; // the unused bits
    if (!take(&q, bits.p + bits.len, SEQUENCE, &key)) {
        return 0;
    }
    q = (unsigned char *)key.p;
    if (!take(&q, key.p + key.len, MBEDTLS_ASN1_INTEGER, &n) || !take(&q, key.p + key.len, MBEDTLS_ASN1_INTEGER, &e)) {
        return 0;
    }
    while (n.len && !n.p[0]) {
        n.p++, n.len--;
    }
    while (e.len && !e.p[0]) {
        e.p++, e.len--;
    }
    size_t size = n.len * 8;
    for (unsigned char top = n.len ? n.p[0] : 0x80; !(top & 0x80); top <<= 1) {
        size--;
    }
    uint32_t exponent = 0;
    for (size_t i = 0; i < e.len && i < 4; i++) {
        exponent = (exponent << 8) | e.p[i];
    }
    return (size < 2048) || (size > 4096) || (e.len > 4) || (exponent < 3) || (exponent > 65537) || !(exponent & 1);
}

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

// Whether a certificate that could not be read is one to leave out of the list. Not for lack of memory, and not one
// that is wrong in itself: an unknown kind of key, or two signature algorithms that differ
static int may_be_left_out(int ret)
{
    return (ret != MBEDTLS_ERR_X509_ALLOC_FAILED) && (ret != PSA_ERROR_INSUFFICIENT_MEMORY) &&
           (ret != MBEDTLS_ERR_PK_UNKNOWN_PK_ALG) && (ret != MBEDTLS_ERR_X509_SIG_MISMATCH);
}

// Whether a certificate the library has read is one that is not taken: a malformed alternative name, name
// constraints where the certificate is no CA, or that extension more than once (RFC 5280 4.2)
static int refused_form(const mbedtls_x509_crt *crt)
{
    if (crt->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME) {
        for (const mbedtls_x509_sequence *alt = &crt->subject_alt_names; alt; alt = alt->next) {
            if (constructed_name(alt->buf.tag)) {
                return 1;
            }
        }
    }
    unsigned char *p = NULL;
    span_t value;
    int critical;
    if (next_name_constraints(crt, &p, &value, &critical) <= 0) {
        return 0; // extensions that cannot be read refuse the path (within_constraints)
    }
    return (mbedtls_x509_crt_get_ca_istrue(crt) != 1) || (next_name_constraints(crt, &p, &value, &critical) > 0);
}

static int parse(mbedtls_x509_crt *chain, const unsigned char *der, size_t len, int copy)
{
    int first = (chain->version == 0); // the server's own, in a server's list
    int ret = mbedtls_x509_crt_parse_der_with_ext_cb(chain, der, len, copy, accept_name_constraints, NULL);
    if (ret == 0) {
        mbedtls_x509_crt *crt = chain, *before = NULL;
        while (crt->next) {
            before = crt;
            crt = crt->next;
        }
        if (!refused_form(crt)) {
            return 0;
        }
        mbedtls_x509_crt_free(crt);
        if (before) {
            before->next = NULL;
            mbedtls_free(crt);
        }
        unreadable = 0xFFFFFFFFu;
        return MBEDTLS_ERR_X509_INVALID_EXTENSIONS;
    }
    if (ret == MBEDTLS_ERR_X509_ALLOC_FAILED || ret == PSA_ERROR_INSUFFICIENT_MEMORY) {
        return ret;
    }
    if (!first && may_be_left_out(ret)) {
        // The entry is gone from the list again; a path that needs it is not found. (Not
        // MBEDTLS_ERR_X509_UNKNOWN_OID, which the TLS 1.3 parser of 4.1.2 passes on from a last entry)
        return 0;
    }
    unreadable = tls_x509_rsa_out_of_range(der, len) ? MBEDTLS_X509_BADCERT_BAD_KEY : 0xFFFFFFFFu;
    return (ret == MBEDTLS_ERR_X509_UNKNOWN_OID) ? MBEDTLS_ERR_X509_INVALID_FORMAT : ret;
}

int u1541_x509_crt_parse_der(mbedtls_x509_crt *chain, const unsigned char *der, size_t len)
{
    return parse(chain, der, len, 1);
}

int u1541_x509_crt_parse_der_nocopy(mbedtls_x509_crt *chain, const unsigned char *der, size_t len)
{
    return parse(chain, der, len, 0);
}

// ---- one certificate of the chain ---------------------------------------------

void tls_x509_rules(tls_x509_rules_t *rules, const mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    // The first one of a verification is the trust anchor when there is one, and else the certificate the way up ends
    // at, which is refused as not trusted: nothing more is asked of it, as on wolfSSL
    int top = !rules->seen && (depth > 0);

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

    // Every CA below the top has to be good for a TLS server (the server's own the library asks itself)
    if ((depth > 0) && !top &&
        mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_SERVER_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH))) {
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
}
