/*
 * ecc_psa_wiring.c
 *
 * See ecc_psa_driver_check_wiring() in ecc_psa_driver.h.
 */
#include <string.h>
#include "psa/crypto.h"
#include "mbedtls/pk.h"
#include "ecc_psa_driver.h"

// RFC 4754 section 8.1: public key, SHA-256 of "abc", signature r || s
static const uint8_t sig_public[64] = {
    0x24, 0x42, 0xa5, 0xcc, 0x0e, 0xcd, 0x01, 0x5f, 0xa3, 0xca, 0x31, 0xdc, 0x8e, 0x2b, 0xbc, 0x70,
    0xbf, 0x42, 0xd6, 0x0c, 0xbc, 0xa2, 0x00, 0x85, 0xe0, 0x82, 0x2c, 0xb0, 0x42, 0x35, 0xe9, 0x70,
    0x6f, 0xc9, 0x8b, 0xd7, 0xe5, 0x02, 0x11, 0xa4, 0xa2, 0x71, 0x02, 0xfa, 0x35, 0x49, 0xdf, 0x79,
    0xeb, 0xcb, 0x4b, 0xf2, 0x46, 0xb8, 0x09, 0x45, 0xcd, 0xdf, 0xe7, 0xd5, 0x09, 0xbb, 0xfd, 0x7d };
static const uint8_t sig_hash[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };
static const uint8_t sig_r[32] = {
    0xcb, 0x28, 0xe0, 0x99, 0x9b, 0x9c, 0x77, 0x15, 0xfd, 0x0a, 0x80, 0xd8, 0xe4, 0x7a, 0x77, 0x07,
    0x97, 0x16, 0xcb, 0xbf, 0x91, 0x7d, 0xd7, 0x2e, 0x97, 0x56, 0x6e, 0xa1, 0xc0, 0x66, 0x95, 0x7c };
static const uint8_t sig_s[32] = {
    0x86, 0xfa, 0x3b, 0xb4, 0xe2, 0x6c, 0xad, 0x5b, 0xf9, 0x0b, 0x7f, 0x81, 0x89, 0x92, 0x56, 0xce,
    0x75, 0x94, 0xbb, 0x1e, 0xa0, 0xc8, 0x92, 0x12, 0x74, 0x8b, 0xff, 0x3b, 0x3d, 0x5b, 0x03, 0x15 };

#define P256 PSA_ECC_FAMILY_SECP_R1
// Of the pinned release: the public key in operations(), two by
// mbedtls_pk_parse_public_key() and one by mbedtls_pk_verify_ext()
#define EXPECTED_IMPORTS 4

static psa_status_t operations(void)
{
    psa_key_attributes_t verify = PSA_KEY_ATTRIBUTES_INIT, pair = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t verify_key = MBEDTLS_SVC_KEY_ID_INIT, pair_key = MBEDTLS_SVC_KEY_ID_INIT;
    uint8_t point[65], signature[64], out[65];
    size_t length;
    psa_status_t status;

    point[0] = 0x04;
    memcpy(point + 1, sig_public, 64);
    memcpy(signature, sig_r, 32);
    memcpy(signature + 32, sig_s, 32);
    psa_set_key_type(&verify, PSA_KEY_TYPE_ECC_PUBLIC_KEY(P256));
    psa_set_key_bits(&verify, 256);
    psa_set_key_usage_flags(&verify, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&verify, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&pair, PSA_KEY_TYPE_ECC_KEY_PAIR(P256));
    psa_set_key_bits(&pair, 256);
    psa_set_key_usage_flags(&pair, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&pair, PSA_ALG_ECDH);

    status = psa_import_key(&verify, point, sizeof(point), &verify_key);
    if (status == PSA_SUCCESS) {
        status = psa_verify_hash(verify_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), sig_hash,
                                 sizeof(sig_hash), signature, sizeof(signature));
    }
    if (status == PSA_SUCCESS) {
        status = psa_generate_key(&pair, &pair_key);
    }
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(pair_key, out, sizeof(out), &length);
    }
    if (status == PSA_SUCCESS) {
        status = psa_raw_key_agreement(PSA_ALG_ECDH, pair_key, point, sizeof(point), out,
                                       sizeof(out), &length);
    }
    psa_destroy_key(verify_key);
    psa_destroy_key(pair_key);
    return status;
}

// The same signature, verified as certificate and CertificateVerify signatures
// are: a parsed public key, a DER signature, mbedtls_pk_verify_ext()
static psa_status_t tls_verify(void)
{
    // SubjectPublicKeyInfo of a P-256 key, up to X
    static const uint8_t spki_head[27] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04 };
    // r and s both have their top bit set, so each is a 33 byte INTEGER
    static const uint8_t der_head[5] = { 0x30, 0x46, 0x02, 0x21, 0x00 };
    static const uint8_t der_middle[3] = { 0x02, 0x21, 0x00 };
    uint8_t spki[sizeof(spki_head) + sizeof(sig_public)];
    uint8_t der[sizeof(der_head) + 32 + sizeof(der_middle) + 32];
    mbedtls_pk_context pk;

    memcpy(spki, spki_head, sizeof(spki_head));
    memcpy(spki + sizeof(spki_head), sig_public, sizeof(sig_public));
    memcpy(der, der_head, sizeof(der_head));
    memcpy(der + 5, sig_r, 32);
    memcpy(der + 37, der_middle, sizeof(der_middle));
    memcpy(der + 40, sig_s, 32);

    mbedtls_pk_init(&pk);
    int ret = mbedtls_pk_parse_public_key(&pk, spki, sizeof(spki));
    if (!ret) {
        ret = mbedtls_pk_verify_ext(MBEDTLS_PK_SIGALG_ECDSA, &pk, MBEDTLS_MD_SHA256, sig_hash,
                                    sizeof(sig_hash), der, sizeof(der));
    }
    mbedtls_pk_free(&pk);
    return ret ? PSA_ERROR_GENERIC_ERROR : PSA_SUCCESS;
}

// The calls of the entry points that operations() and tls_verify() make
static psa_status_t counted_operations(void)
{
    static const unsigned expected[ECC_PSA_ENTRIES] = {
        [ECC_PSA_IMPORT_KEY] = EXPECTED_IMPORTS, [ECC_PSA_GENERATE_KEY] = 1,
        [ECC_PSA_EXPORT_PUBLIC_KEY] = 1, [ECC_PSA_KEY_AGREEMENT] = 1, [ECC_PSA_VERIFY_HASH] = 2 };
    unsigned before[ECC_PSA_ENTRIES];
    for (int i = 0; i < ECC_PSA_ENTRIES; i++) {
        before[i] = ecc_psa_driver_calls((ecc_psa_entry_t)i);
    }
    psa_status_t status = operations();
    if (status == PSA_SUCCESS) {
        status = tls_verify();
    }
    if (status != PSA_SUCCESS) {
        return status;
    }
    for (int i = 0; i < ECC_PSA_ENTRIES; i++) {
        if (ecc_psa_driver_calls((ecc_psa_entry_t)i) - before[i] != expected[i]) {
            return PSA_ERROR_GENERIC_ERROR;
        }
    }
    return PSA_SUCCESS;
}

psa_status_t ecc_psa_driver_check_wiring(void)
{
    ecc_psa_driver_refuse(0);
    // without an engine the calls are counted too, and software does the work
    psa_status_t status = ecc_psa_driver_ready() ? counted_operations() : PSA_ERROR_BAD_STATE;
    if (status != PSA_SUCCESS) {
        ecc_psa_driver_refuse(1);
    }
    return status;
}
