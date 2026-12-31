/* env_wolf.c: engine_table.c's environment for tls_engine_wolf.c on wolfSSL through the glue (software/system/
 * wolf_ecc_cb.h), the engine model in place of the field engine and a stubbed seed CSR under the shipping TRNG driver
 * and seed glue. The clock is sntp_utc_now() of env_clock.cc,
 * through env_wolf_time.cc. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "field_engine_model.h"
#include "tls_port.h"
#include "trng.h"
#include "trng_mbedtls.h"
#include "wolf_ecc_cb.h"
#include "roots_wolf.h"
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include "table_env.h"
#include "table_server.h"

static int dead_trng;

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

void env_init(void)
{
    fem_init(32, 4);
    if (wolfSSL_Init() != WOLFSSL_SUCCESS || wolf_ecc_register(1) != 0) {
        printf("env: wolfSSL or the engine model did not start\n");
        exit(2);
    }
}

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
    return 1;
}

// The glue's offer (wolf_ecc_cb.c): X25519MLKEM768 first with a share of X25519 behind it, ChaCha20 first, ECDSA
// before RSA in TLS 1.2
const env_hello_t *env_hello(int only13)
{
    static const uint16_t suites[] = { 0x1303, 0x1301, 0x1302, 0xCCA9, 0xCCA8, 0xC02B, 0xC02F, 0xC02C, 0xC030 };
    static const uint16_t groups[] = { 4588, 29, 23, 24 };
    static const uint16_t shares[] = { 4588, 29 };
    static const int share_len[] = { 1184 + 32, 32 };
    static env_hello_t h;
    h = (env_hello_t){ suites, only13 ? 3 : 9, groups, 4, shares, share_len, 2 };
    return &h;
}

uint16_t env_group(int version)
{
    return (version == 0x0304) ? 4588 : 29; // the hybrid is TLS 1.3 only
}

// wolfSSL knows a CA by its key identifier: an intermediate with the key of a loaded CA is that CA to it, is not
// added under its own name, and what it signed finds no signer. No public CA issues such a certificate.
int env_takes_same_key_intermediate(void)
{
    return 0;
}

int env_has_all_name_forms(void)
{
    return 1;
}

int env_alerts_p521_server(void)
{
    return 0;
}

int env_has_bundle(void)
{
    return 1;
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

// 0x0603 is in wolfSSL's list without secp521r1
int env_offers_ecdsa_sha512(void)
{
    return 1;
}

int env_has_hybrid(void)
{
    return 1;
}

// ECDSA with SHA-2 (SHA-512 included), RSA-PSS for both kinds of RSA key, then PKCS#1 v1.5
int env_sigalgs(const uint16_t **list)
{
    static const uint16_t algs[] = { 0x0603, 0x0503, 0x0403, 0x0806, 0x080b, 0x0805, 0x080a, 0x0804, 0x0809,
                                     0x0601, 0x0501, 0x0401 };
    *list = algs;
    return (int)(sizeof(algs) / sizeof(algs[0]));
}

int env_takes_trailing_dot(void)
{
    return 1;
}

int env_takes_ca_server_without_san(void)
{
    return 0;
}

int env_passes_over_constructed_address(void)
{
    return 1;
}

int env_takes_empty_name_constraints(void)
{
    return 0;
}

int env_takes_odd_names(void)
{
    return 0;
}

int env_picks_usable_issuer(void)
{
    return 1;
}

int env_caps_chain(void)
{
    return 1;
}

// The glue's device with a counter in front of it: the signature verifications it is given
static int verifications;

static int counting_cb(int devId, wc_CryptoInfo *info, void *ctx)
{
    int verification =
        (info->algo_type == WC_ALGO_TYPE_PK) &&
        ((info->pk.type == WC_PK_TYPE_ECDSA_VERIFY) ||
         ((info->pk.type == WC_PK_TYPE_RSA) && ((info->pk.rsa.type == RSA_PUBLIC_DECRYPT) ||
                                                (info->pk.rsa.type == RSA_PUBLIC_ENCRYPT))));
    int ret = wolf_ecc_cb(devId, info, ctx);
    if (verification && (ret != SIG_VERIFY_E)) { // one that the budget refused was not done
        verifications++;
    }
    return ret;
}

void env_count_verifications(void)
{
    static int in_front;
    verifications = 0;
    if (!in_front) {
        wc_CryptoCb_UnRegisterDevice(WOLF_ECC_DEVID);
        if (wc_CryptoCb_RegisterDevice(WOLF_ECC_DEVID, counting_cb, NULL) != 0) {
            printf("env: no counting device\n");
            exit(2);
        }
        in_front = 1;
    }
}

int env_verifications(void)
{
    return verifications;
}

int env_passes_renewed_below_limit(void)
{
    return 1;
}

static int allocations_left, allocation_failed;
// The library and the glue allocate one DecodedCert for every certificate they read
static int parses;

static int fail_now(void)
{
    if (allocations_left && !--allocations_left) {
        allocation_failed = 1;
        return 1;
    }
    return 0;
}

static void *failing_malloc(size_t n)
{
    parses += (n == sizeof(DecodedCert));
    return fail_now() ? NULL : malloc(n);
}

static void *failing_realloc(void *p, size_t n)
{
    return fail_now() ? NULL : realloc(p, n);
}

void env_count_parses(void)
{
    wolfSSL_SetAllocators(failing_malloc, free, failing_realloc);
    parses = 0;
}

int env_parses(void)
{
    return parses;
}

int env_fail_allocation(int n)
{
    int was = allocation_failed;
    wolfSSL_SetAllocators(failing_malloc, free, failing_realloc);
    allocation_failed = 0;
    allocations_left = n;
    return was;
}

// Each copy is of its exact length, so that the address sanitizer sees a read past it
static int issuer_inside(const uint8_t *der, int len)
{
    uint8_t *copy = malloc(len ? (size_t)len : 1);
    size_t n = 0;
    memcpy(copy, der, (size_t)len);
    const uint8_t *name = roots_wolf_issuer(copy, (size_t)len, &n);
    int bad = name && ((name < copy) || (n > (size_t)len) || (name + n > copy + len));
    free(copy);
    return bad;
}

int env_fuzz_certificate(const uint8_t *der, int len)
{
    static const uint8_t values[] = { 0x00, 0x01, 0x30, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0xFF };
    uint8_t altered[4096];
    int bad = 0;
    for (int n = 0; n <= len; n++) {
        bad += issuer_inside(der, n);
    }
    for (int i = 0; i < len; i++) {
        for (unsigned k = 0; k < sizeof(values); k++) {
            memcpy(altered, der, (size_t)len);
            altered[i] = values[k];
            for (int n = i; n <= len; n += (len - i < 64) ? 1 : (len - i) / 16) {
                bad += issuer_inside(altered, n);
            }
        }
    }
    return bad;
}

int env_takes_underscore(void)
{
    return 1;
}

int env_takes_idn_wildcard(void)
{
    return 0;
}

int env_engine_fault(int on)
{
    static int broken;
    fem_force_status(on ? 0xFFFFFFFFu : 0);
    if (broken && !on && (wolf_ecc_recover() != 0)) {
        printf("env: the engine did not recover\n");
        exit(2);
    }
    broken = on;
    return 1;
}

int env_reports_signing_issuer(void)
{
    return 1;
}
