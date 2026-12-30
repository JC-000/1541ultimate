/*
 * ct_target.c
 *
 * The entry points that ct_emu.c calls, built for the RiscV core with the code
 * under test.
 */
#include <string.h>
#include "ecc_engine.h"
#include "x25519_fe.h"

static field_engine_t fe;
static ecc_fe_t ecc;
static x25519_fe_t x25519;
static int montgomery; // X25519 is selected

int ct_enable(void)
{
    return ecc_engine_enable(&fe, 1, &ecc);
}

int ct_select(int curve)
{
    static const ecc_fe_curve_t *const curves[] = { &ecc_fe_p256, &ecc_fe_p384 };

    montgomery = curve == 2;
    if (montgomery) {
        x25519_fe_init(&x25519, &fe);
        return 0;
    }
    if (curve > 2) {
        return 1;
    }
    ecc_fe_init(&ecc, &fe, curves[curve]);
    return 0;
}

int ct_public_key(const uint8_t *private_key, uint8_t *public_key)
{
    return montgomery ? x25519_fe_public_key(&x25519, private_key, public_key)
                      : ecc_fe_public_key(&ecc, private_key, public_key);
}

int ct_ecdh(const uint8_t *private_key, const uint8_t *peer_public_key, uint8_t *shared)
{
    return montgomery ? x25519_fe_shared_secret(&x25519, private_key, peer_public_key, shared)
                      : ecc_fe_ecdh(&ecc, private_key, peer_public_key, shared);
}
