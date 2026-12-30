#ifndef STUB_PSA_CRYPTO_H
#define STUB_PSA_CRYPTO_H
#include "psa/crypto_types.h"
#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_ERROR_GENERIC_ERROR ((psa_status_t)-132)
#define PSA_ERROR_INSUFFICIENT_ENTROPY ((psa_status_t)-148)
psa_status_t psa_crypto_init(void);
void mbedtls_psa_crypto_free(void);
psa_status_t psa_random_reseed(const uint8_t *perso, size_t perso_size);
#endif
