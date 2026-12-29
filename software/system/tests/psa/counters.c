/*
 * The hooks of -finstrument-functions. Which function was entered is told by its
 * address, so nothing of the library or the core is changed for the count.
 */
#include <stdio.h>
#include "support.h"

counts_t counted;

const char *const counter_names[COUNTERS] = {
    "sw any ecp/ecdsa/ecdh function", "sw ecp_mul", "sw ecp_muladd", "sw check_pubkey", "sw gen_privkey", "sw ecdsa_verify", "sw ecdsa_sign",
    "engine public_key", "engine ecdh", "engine verify", "engine validate", "engine x25519 public",
    "engine x25519 shared"
};

// only their addresses are used
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
extern void mbedtls_ecp_mul(void), mbedtls_ecp_mul_restartable(void), mbedtls_ecp_muladd(void),
    mbedtls_ecp_muladd_restartable(void), mbedtls_ecp_check_pubkey(void), mbedtls_ecp_gen_privkey(void),
    mbedtls_ecdsa_verify(void), mbedtls_ecdsa_verify_restartable(void), mbedtls_ecdsa_sign(void),
    mbedtls_ecdsa_sign_restartable(void);
#endif

void __cyg_profile_func_enter(void *function, void *caller) __attribute__((no_instrument_function));
void __cyg_profile_func_exit(void *function, void *caller) __attribute__((no_instrument_function));

static unsigned long fault_after; // operations still to go, 0: none
static int fault_kind, fault_open, fault_happened;
static void *faulted;             // the operation running with the fault

void fault_arm(unsigned long n, int kind)
{
    fault_after = n;
    fault_kind = kind;
    fault_happened = 0;
    faulted = NULL;
}

void fault_window(int open)
{
    fault_open = open;
}

int fault_fired(void)
{
    return fault_happened;
}

void __cyg_profile_func_enter(void *function, void *caller)
{
    static const struct {
        void (*function)(void);
        int counter;
    } table[] = {
#ifndef U1541_ECC_NO_SOFTWARE_FALLBACK
        { mbedtls_ecp_mul, SW_ECP_MUL }, { mbedtls_ecp_mul_restartable, SW_ECP_MUL },
        { mbedtls_ecp_muladd, SW_ECP_MULADD }, { mbedtls_ecp_muladd_restartable, SW_ECP_MULADD },
        { mbedtls_ecp_check_pubkey, SW_CHECK_PUBKEY }, { mbedtls_ecp_gen_privkey, SW_GEN_PRIVKEY },
        { mbedtls_ecdsa_verify, SW_ECDSA_VERIFY }, { mbedtls_ecdsa_verify_restartable, SW_ECDSA_VERIFY },
        { mbedtls_ecdsa_sign, SW_ECDSA_SIGN }, { mbedtls_ecdsa_sign_restartable, SW_ECDSA_SIGN },
#endif
        { (void (*)(void))ecc_fe_public_key, HW_PUBLIC_KEY }, { (void (*)(void))ecc_fe_ecdh, HW_ECDH },
        { (void (*)(void))ecc_fe_ecdsa_verify, HW_VERIFY },
        { (void (*)(void))ecc_fe_validate_public_key, HW_VALIDATE },
        { (void (*)(void))x25519_fe_public_key, HW_X_PUBLIC },
        { (void (*)(void))x25519_fe_shared_secret, HW_X_SHARED },
    };
    (void)caller;
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((void *)table[i].function == function) {
            counted.n[table[i].counter]++;
            if (table[i].counter >= HW_PUBLIC_KEY && fault_open && fault_after && !--fault_after) {
                faulted = function;
                fault_happened = 1;
                if (fault_kind) {
                    fem_repeat_commands(65536, 1);
                } else {
                    fem_force_status(0xFFFFFFFFu);
                }
            }
        }
    }
}

void __cyg_profile_func_exit(void *function, void *caller)
{
    (void)caller;
    if (function == faulted) {
        fem_force_status(0);
        fem_repeat_commands(0, 1);
        faulted = NULL;
    }
}

// What run.sh renames the hooks of the library's elliptic curve sources to
void u1541_sw_ecc_enter(void *function, void *caller) __attribute__((no_instrument_function));
void u1541_sw_ecc_exit(void *function, void *caller) __attribute__((no_instrument_function));

void u1541_sw_ecc_enter(void *function, void *caller)
{
    counted.n[SW_ECC_FUNCTION]++;
    __cyg_profile_func_enter(function, caller);
}

void u1541_sw_ecc_exit(void *function, void *caller)
{
    __cyg_profile_func_exit(function, caller);
}

counts_t counts_since(const counts_t *before)
{
    counts_t d;
    for (int i = 0; i < COUNTERS; i++) {
        d.n[i] = counted.n[i] - before->n[i];
    }
    return d;
}

void counts_add(counts_t *to, const counts_t *delta)
{
    for (int i = 0; i < COUNTERS; i++) {
        to->n[i] += delta->n[i];
    }
}

unsigned long counts_software(const counts_t *c)
{
    unsigned long sum = 0;
    for (int i = SW_ECC_FUNCTION; i < HW_PUBLIC_KEY; i++) {
        sum += c->n[i];
    }
    return sum;
}

unsigned long counts_engine(const counts_t *c)
{
    unsigned long sum = 0;
    for (int i = HW_PUBLIC_KEY; i < COUNTERS; i++) {
        sum += c->n[i];
    }
    return sum;
}

void counts_print(const char *label, const counts_t *c)
{
    printf("%s:", label);
    for (int i = 0; i < COUNTERS; i++) {
        if (c->n[i]) {
            printf(" [%s %lu]", counter_names[i], c->n[i]);
        }
    }
    printf("\n");
}
