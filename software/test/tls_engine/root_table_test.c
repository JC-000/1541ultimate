/* root_table_test.c: the shipped trust root table (software/system/trust_roots) against Mbed TLS with the firmware's
 * configuration: every root's recorded subject and key identifier are what the library parses, the lookups find them,
 * and the Mbed TLS CA callback gives a child the roots that carry its issuer's name. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "mbedtls/platform.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "ecc_psa_driver.h"
#include "psa/crypto.h"
#include "root_table.h"
#include "roots_mbedtls.h"
#include "table_env.h"

static int checks, failures;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                              printf(__VA_ARGS__); printf("\n"); } } while (0)

// How many certificates the callback gives for this issuer name, and whether "want" is one of them
static int callback(const root_table_t *t, const uint8_t *name, size_t len, const uint8_t *want, int *found)
{
    mbedtls_x509_crt child, *list = NULL;
    mbedtls_x509_crt_init(&child);
    child.issuer_raw.p = (unsigned char *)name;
    child.issuer_raw.len = len;
    int ret = roots_mbedtls_ca_cb((void *)t, &child, &list);
    CHECK(ret == 0, "callback: -0x%04x", (unsigned)-ret);
    int n = 0;
    *found = 0;
    for (mbedtls_x509_crt *c = list; c; c = c->next, n++) {
        if (c->raw.p == want) { // the certificate is used where it is, in flash, not copied
            *found = 1;
        }
    }
    if (list) {
        mbedtls_x509_crt_free(list);
        mbedtls_free(list);
    }
    return n;
}

// A real secp521r1 signature, the root's own, through the library with the driver registered: the driver is asked,
// declines (the field engine has no 521 bits) and the built-in code verifies
static void verify_p521(mbedtls_x509_crt *crt)
{
    uint8_t hash[64], sig[160];
    size_t n = 0;
    CHECK(crt->MBEDTLS_PRIVATE(sig_md) == MBEDTLS_MD_SHA512, "digest of the root's signature");
    CHECK(psa_hash_compute(PSA_ALG_SHA_512, crt->tbs.p, crt->tbs.len, hash, sizeof(hash), &n) == PSA_SUCCESS, "hash");
    size_t sig_len = crt->MBEDTLS_PRIVATE(sig).len;
    CHECK(sig_len <= sizeof(sig), "signature of %zu bytes", sig_len);
    memcpy(sig, crt->MBEDTLS_PRIVATE(sig).p, sig_len);
    unsigned calls = ecc_psa_driver_calls(ECC_PSA_VERIFY_HASH), errors = ecc_psa_driver_engine_errors();
    for (int bad = 0; bad < 2; bad++) {
        sig[sig_len - 1] ^= (uint8_t)bad;
        int ret = mbedtls_pk_verify_ext(MBEDTLS_PK_SIGALG_ECDSA, &crt->pk, MBEDTLS_MD_SHA512, hash, n, sig, sig_len);
        CHECK(bad ? ret != 0 : ret == 0, "verify %s: -0x%04x", bad ? "of a changed signature" : "", (unsigned)-ret);
    }
    CHECK(ecc_psa_driver_calls(ECC_PSA_VERIFY_HASH) == calls + 2, "the driver was asked %u times",
          ecc_psa_driver_calls(ECC_PSA_VERIFY_HASH) - calls);
    CHECK(ecc_psa_driver_engine_errors() == errors, "engine errors");
}

int main(void)
{
    const root_table_t *t = &root_table_bundle;
    env_init();
    env_set_clock((uint32_t)time(NULL)); // the callback gives only roots within their dates
    CHECK(psa_crypto_init() == PSA_SUCCESS, "psa");
    CHECK(t->count >= 100, "%u roots", t->count);

    int shared = 0, p521 = 0;
    for (unsigned i = 0; i < t->count; i++) {
        const root_entry_t *e = &t->entries[i];
        size_t len;
        const uint8_t *der = root_table_der(t, i, &len), *subject = der + e->subject;

        if (i) {
            const root_entry_t *p = e - 1;
            size_t n = (p->subject_len < e->subject_len) ? p->subject_len : e->subject_len;
            int c = memcmp(t->der + p->der + p->subject, subject, n);
            CHECK(c < 0 || (c == 0 && p->subject_len <= e->subject_len), "entry %u out of order", i);
        }

        unsigned first = 999999, n = root_table_find_subject(t, subject, e->subject_len, &first);
        CHECK(n >= 1 && first <= i && i < first + n, "entry %u: found %u from %u", i, n, first);
        shared += n > 1;
        unsigned at;
        CHECK(!root_table_find_subject(t, subject, e->subject_len - 1u, &at), "entry %u: a prefix is found", i);
        uint8_t longer[512] = { 0 };
        CHECK(e->subject_len < sizeof(longer), "entry %u: subject of %u bytes", i, e->subject_len);
        memcpy(longer, subject, e->subject_len);
        CHECK(!root_table_find_subject(t, longer, e->subject_len + 1u, &at), "entry %u: a longer name is found", i);
        longer[e->subject_len - 1] ^= 0x80; // the names are text
        CHECK(!root_table_find_subject(t, longer, e->subject_len, &at), "entry %u: another name is found", i);

        if (e->skid_len) {
            int j = root_table_find_skid(t, der + e->skid, e->skid_len, 0);
            int hit = 0;
            for (; j >= 0; j = root_table_find_skid(t, der + e->skid, e->skid_len, (unsigned)j + 1)) {
                hit |= j == (int)i;
            }
            CHECK(hit, "entry %u: not found by its key identifier", i);
            CHECK(root_table_find_skid(t, der + e->skid, e->skid_len - 1u, 0) < 0, "entry %u: half an id found", i);
        }

        mbedtls_x509_crt crt;
        mbedtls_x509_crt_init(&crt);
        int ret = mbedtls_x509_crt_parse_der(&crt, der, len);
        CHECK(ret == 0, "entry %u does not parse: -0x%04x", i, (unsigned)-ret);
        if (ret == 0) {
            CHECK(crt.subject_raw.len == e->subject_len && !memcmp(crt.subject_raw.p, subject, e->subject_len),
                  "entry %u: subject", i);
            CHECK(crt.subject_key_id.len == e->skid_len &&
                  (!e->skid_len || !memcmp(crt.subject_key_id.p, der + e->skid, e->skid_len)),
                  "entry %u: key identifier, %zu and %u bytes", i, crt.subject_key_id.len, e->skid_len);
            int found = 0;
            int dated = !mbedtls_x509_time_is_past(&crt.valid_to) && !mbedtls_x509_time_is_future(&crt.valid_from);
            callback(t, subject, e->subject_len, der, &found);
            CHECK(found == dated, "entry %u: callback", i);
        }
        if ((ret == 0) && (mbedtls_pk_get_bitlen(&crt.pk) == 521)) {
            p521++;
            verify_p521(&crt);
        }
        mbedtls_x509_crt_free(&crt);
    }
    CHECK(p521 == 1, "%d secp521r1 roots", p521);

    unsigned at;
    CHECK(!root_table_find_subject(t, NULL, 0, &at), "no name is found");
    CHECK(!root_table_find_subject(t, (const uint8_t *)"\x00", 1, &at), "a name before all");
    CHECK(!root_table_find_subject(t, (const uint8_t *)"\xff", 1, &at), "a name after all");
    CHECK(root_table_find_skid(t, NULL, 0, 0) < 0, "no id is found");
    int found;
    CHECK(callback(t, (const uint8_t *)"\x30\x00", 2, NULL, &found) == 0, "an unknown issuer");
    root_table_t empty = { t->der, t->entries, 0 };
    CHECK(!root_table_find_subject(&empty, t->der, 10, &at), "found in an empty table");

    printf("root_table_test: %u roots, %d share a name, %d checks, %d failures\n", t->count, shared, checks, failures);
    return failures ? 1 : 0;
}
