/* env_mbedtls.c: engine_table.c's environment for tls_engine.c in the port (software/system/tls_port) on Mbed TLS with
 * the field engine driver, the engine model in place of the engine and a stubbed seed CSR under the shipping TRNG
 * driver and entropy callback. The clock runs through tls_time.cc from sntp_utc_now() in env_clock.cc. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ecc_psa_driver.h"
#include "ecc_engine.h"
#include "field_engine_model.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/threading.h"
#include "psa/crypto.h"
#include "mbedtls/x509_crt.h"
#include "tls_port.h"
#include "trng.h"
#include "trng_mbedtls.h"
#include "table_env.h"
#include "table_server.h"
#include "root_table.h"

static field_engine_t fe;
static pthread_mutex_t driver_mutex = PTHREAD_MUTEX_INITIALIZER;
static int dead_trng;

void ecc_psa_driver_lock(void)
{
    pthread_mutex_lock(&driver_mutex);
}

void ecc_psa_driver_unlock(void)
{
    pthread_mutex_unlock(&driver_mutex);
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (mbedtls_ms_time_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int64_t tls_port_time_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

uint32_t trng_read_seed(void)
{
    static uint32_t prng = 0x2545F491;
    if (dead_trng) {
        return (uint32_t)TRNG_DEAD << 30;
    }
    prng ^= prng << 13;
    prng ^= prng >> 17;
    prng ^= prng << 5;
    return ((uint32_t)TRNG_ES16 << 30) | (uint16_t)prng;
}

static int mutex_init(mbedtls_platform_mutex_t *m) { return pthread_mutex_init(&m->handle, NULL); }
static void mutex_destroy(mbedtls_platform_mutex_t *m) { pthread_mutex_destroy(&m->handle); }
static int mutex_lock(mbedtls_platform_mutex_t *m) { return pthread_mutex_lock(&m->handle); }
static int mutex_unlock(mbedtls_platform_mutex_t *m) { return pthread_mutex_unlock(&m->handle); }
static int cond_nothing(mbedtls_platform_condition_variable_t *c) { (void)c; return 0; }
static void cond_destroy(mbedtls_platform_condition_variable_t *c) { (void)c; }
static int cond_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m)
{
    (void)c;
    pthread_mutex_unlock(&m->handle);
    return pthread_mutex_lock(&m->handle);
}

void env_init(void)
{
    mbedtls_threading_set_alt(mutex_init, mutex_destroy, mutex_lock, mutex_unlock,
                              cond_nothing, cond_destroy, cond_nothing, cond_nothing, cond_wait);
    fem_init(32, 4);
    if (ecc_psa_driver_enable(&fe, 1) != ECC_FE_OK) {
        printf("env: the engine model did not enable\n");
        exit(2);
    }
}

// Only the TRNG: what notices its loss is the product's own setting (tls_port_psa_ready())
// The second source of the entropy callback, used to tell when a seed has just been given: fetch() runs after the
// TRNG has been read
static int source_yes(void)
{
    return 1;
}

static int source_then_dead(uint8_t *buf, size_t len)
{
    (void)buf;
    (void)len;
    dead_trng = 1;
    return 0; // nothing of it is used
}

void env_entropy(int alive)
{
    trng_mbedtls_set_second_source(NULL);
    dead_trng = !alive;
}

void env_entropy_dies_after_next_seed(void)
{
    static const trng_second_source_t dies = { source_yes, source_yes, source_then_dead };
    trng_mbedtls_set_second_source(&dies);
}

uint32_t env_seeds(void)
{
    const trng_second_stats_t *s = trng_mbedtls_second_stats();
    return s->mixed + s->absent + s->no_wait + s->failed + s->short_read + s->empty + trng_mbedtls_failures();
}

int env_seeds_after_open(void)
{
    return 0;
}

// The table BUNDLE looks roots up in: tls_port_roots.c gives the shipped one in the firmware, this one the rows' own
static uint8_t roots_der[16384];
static root_entry_t roots_entries[8];
static root_table_t roots_table = { roots_der, roots_entries, 0 };

const root_table_t *tls_port_roots(void)
{
    return &roots_table;
}

static int by_subject(const void *a, const void *b)
{
    const root_entry_t *x = a, *y = b;
    size_t n = (x->subject_len < y->subject_len) ? x->subject_len : y->subject_len;
    int c = memcmp(roots_der + x->der + x->subject, roots_der + y->der + y->subject, n);
    return c ? c : (int)x->subject_len - (int)y->subject_len;
}

void env_set_roots(const uint8_t *const der[], const int len[], int count)
{
    int at = 0;
    for (int i = 0; i < count; i++) {
        if ((i >= 8) || (at + len[i] > (int)sizeof(roots_der))) {
            printf("env: root %d of the test table does not fit\n", i);
            exit(2);
        }
        int n = 0;
        int subject = cert_der_subject(der[i], len[i], &n);
        memcpy(roots_der + at, der[i], (size_t)len[i]);
        roots_entries[i] = (root_entry_t){ .der = (uint32_t)at, .der_len = (uint16_t)len[i],
                                           .subject = (uint16_t)subject, .subject_len = (uint16_t)n };
        at += len[i];
    }
    qsort(roots_entries, (size_t)count, sizeof(roots_entries[0]), by_subject);
    roots_table.count = (unsigned)count;
}

// One X25519 share; TLS 1.3 suites then 1.2 ones, as tls_engine.c lists them
const env_hello_t *env_hello(int only13)
{
    static const uint16_t suites[] = { 0x1303, 0x1302, 0x1301, 0xCCA8, 0xCCA9, 0xC02C, 0xC030, 0xC02B, 0xC02F };
    static const uint16_t groups[] = { 29, 23, 24 };
    static const uint16_t shares[] = { 29 };
    static const int share_len[] = { 32 };
    static env_hello_t h;
    h = (env_hello_t){ suites, only13 ? 3 : 9, groups, 3, shares, share_len, 1 };
    return &h;
}

uint16_t env_group(int version)
{
    (void)version;
    return 29;
}

int env_takes_same_key_intermediate(void)
{
    return 1;
}

// DNS names and addresses (system/tls_x509_rules.h)
int env_has_all_name_forms(void)
{
    return 0;
}

int env_alerts_p521_server(void)
{
    return 1; // no secp521r1 signature is verified, so it is not offered (tls_verify_guard.c)
}

int env_has_bundle(void)
{
    return 1;
}

int env_offers_ecdsa_sha512(void)
{
    return 0; // no secp521r1 signature is verified, so ECDSA with SHA-512 is not offered (tls_engine.c)
}

int env_has_hybrid(void)
{
    return 0; // Mbed TLS 4.1 has no ML-KEM
}

// What Mbed TLS 4.1.2 offers with this configuration when TLS 1.3 and 1.2 are both allowed: ECDSA on P-256, P-384
// and P-521,
// RSA-PSS and PKCS#1 v1.5 with SHA-2
int env_sigalgs(const uint16_t **list)
{
    static const uint16_t algs[] = { 0x0403, 0x0503, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401 };
    *list = algs;
    return (int)(sizeof(algs) / sizeof(algs[0]));
}

int env_takes_trailing_dot(void)
{
    return 0;
}

int env_takes_ca_server_without_san(void)
{
    return 1;
}

int env_passes_over_constructed_address(void)
{
    return 0;
}

int env_takes_empty_name_constraints(void)
{
    return 1;
}

int env_takes_odd_names(void)
{
    return 1;
}

int env_picks_usable_issuer(void)
{
    return 0;
}

int env_caps_chain(void)
{
    return 1; // tls_verify_guard.c
}

// The two counters: run_port.sh renames the guard's verification and the parser's library call to these
static int verifications, parses;

psa_status_t test_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                  size_t hash_length, const uint8_t *signature, size_t signature_length);
psa_status_t test_psa_verify_hash(mbedtls_svc_key_id_t key, psa_algorithm_t alg, const uint8_t *hash,
                                  size_t hash_length, const uint8_t *signature, size_t signature_length)
{
    verifications++;
    return psa_verify_hash(key, alg, hash, hash_length, signature, signature_length);
}

int test_parse_der_with_ext_cb(mbedtls_x509_crt *chain, const unsigned char *buf, size_t buflen, int make_copy,
                               mbedtls_x509_crt_ext_cb_t cb, void *p_ctx);
int test_parse_der_with_ext_cb(mbedtls_x509_crt *chain, const unsigned char *buf, size_t buflen, int make_copy,
                               mbedtls_x509_crt_ext_cb_t cb, void *p_ctx)
{
    parses++;
    return mbedtls_x509_crt_parse_der_with_ext_cb(chain, buf, buflen, make_copy, cb, p_ctx);
}

void env_count_verifications(void)
{
    verifications = 0;
}

int env_verifications(void)
{
    return verifications;
}

void env_count_parses(void)
{
    parses = 0;
}

int env_parses(void)
{
    return parses;
}

int env_passes_renewed_below_limit(void)
{
    return 0;
}

int env_fail_allocation(int n)
{
    (void)n;
    return -1;
}

int env_fuzz_certificate(const uint8_t *der, int len)
{
    (void)der;
    (void)len;
    return 0;
}

int env_takes_underscore(void)
{
    return 0;
}

int env_takes_idn_wildcard(void)
{
    return 1;
}

int env_engine_fault(int on)
{
    (void)on;
    return 0;
}

int env_reports_signing_issuer(void)
{
    return 0;
}
