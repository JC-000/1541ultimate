/*
 * For run.sh: extras/pk_wrap.c is built with this in place of psa_verify_hash(),
 * so that certificate and CertificateVerify signatures are verified in software
 * although every driver wrapper is as it should be.
 */
#include "psa/crypto.h"
#include "psa_crypto_ecp.h"

psa_status_t u1541_test_other_verify(mbedtls_svc_key_id_t id, psa_algorithm_t alg,
                                     const uint8_t *hash, size_t hash_length,
                                     const uint8_t *signature, size_t signature_length);

psa_status_t u1541_test_other_verify(mbedtls_svc_key_id_t id, psa_algorithm_t alg,
                                     const uint8_t *hash, size_t hash_length,
                                     const uint8_t *signature, size_t signature_length)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    uint8_t key[97];
    size_t length;
    psa_status_t status = psa_get_key_attributes(id, &attributes);

    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(id, key, sizeof(key), &length);
    }
    if (status == PSA_SUCCESS) {
        status = mbedtls_psa_ecdsa_verify_hash(&attributes, key, length, alg, hash, hash_length,
                                               signature, signature_length);
    }
    return status;
}
