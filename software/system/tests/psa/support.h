/* What the host tests of the library with the driver share: see support.c */
#ifndef PSA_TEST_SUPPORT_H
#define PSA_TEST_SUPPORT_H

#include "psa/crypto.h"
#include "ecc_psa_driver.h"
#include "ecc_engine.h"
#include "x25519_fe.h"
#include "field_engine_model.h"
#include "test_util.h"

// Calls counted by -finstrument-functions on the software ECC of the library (SW_)
// and on the engine's curve code (HW_). SW_ECC_FUNCTION counts every function
// entered in the library's elliptic curve sources, so that no path is missed; the
// other SW_ counters name the main ones
enum {
    SW_ECC_FUNCTION, SW_ECP_MUL, SW_ECP_MULADD, SW_CHECK_PUBKEY, SW_GEN_PRIVKEY, SW_ECDSA_VERIFY, SW_ECDSA_SIGN,
    HW_PUBLIC_KEY, HW_ECDH, HW_VERIFY, HW_VALIDATE, HW_X_PUBLIC, HW_X_SHARED, COUNTERS
};
typedef struct { unsigned long n[COUNTERS]; } counts_t;

extern counts_t counted;
extern const char *const counter_names[COUNTERS];
counts_t counts_since(const counts_t *before);
void counts_add(counts_t *to, const counts_t *delta);
unsigned long counts_software(const counts_t *c);
unsigned long counts_engine(const counts_t *c);
void counts_print(const char *label, const counts_t *c);

// Faults exactly one engine operation: the n-th one entered while the window is
// open. Kind 0: a wrong status register; 1: every command runs twice. n = 0: none.
void fault_arm(unsigned long n, int kind);
void fault_window(int open);
int fault_fired(void); // since fault_arm()

// Threading, clock and lock functions of the integration, then psa_crypto_init()
void platform_setup(void);
// A fresh engine of this width, enabled and given to the driver
void engine_up(int word_bits, int stride_bits);
void engine_absent(void);
// No engine yet, and an enable that fails
void engine_enable_fails(void);
// Makes the stubbed TRNG dead, or alive again
void trng_dead(int dead);

#endif
