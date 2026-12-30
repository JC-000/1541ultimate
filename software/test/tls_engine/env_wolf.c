/* env_wolf.c: engine_table.c's environment for tls_engine_wolf.c on wolfSSL through the glue (software/system/
 * wolf_ecc_cb.h), the engine model in place of the field engine and a stubbed seed CSR under the shipping TRNG driver
 * and seed glue. The clock is sntp_utc_now() of env_clock.cc,
 * through env_wolf_time.cc. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "field_engine_model.h"
#include "tls_port.h"
#include "trng.h"
#include "wolf_ecc_cb.h"
#include "table_env.h"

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

void env_entropy(int alive)
{
    dead_trng = !alive;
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

// wolfSSL refuses a wildcard with one label after it, as browsers do for public suffixes
int env_takes_top_level_wildcard(void)
{
    return 0;
}

// The glue refuses every RSA operation with a key under 2048 bits, the CertificateVerify check included
int env_takes_short_rsa_pin(void)
{
    return 0;
}

int env_has_name_constraints(void)
{
    return 1;
}

int env_has_bundle(void)
{
    return 0; // WP8
}

void env_set_roots(const uint8_t *const der[], const int len[], int count)
{
    (void)der;
    (void)len;
    (void)count;
    printf("env: no bundle here\n");
    exit(2);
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
