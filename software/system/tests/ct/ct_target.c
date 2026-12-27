/*
 * ct_target.c
 *
 * The entry points that ct_emu.c calls, built for the RiscV core with the code
 * under test.
 */
#include <string.h>
#include "ecc_engine.h"

static field_engine_t fe;
static ecc_fe_t ecc;

int ct_enable(void)
{
    return ecc_engine_enable(&fe, 1, &ecc);
}

int ct_select(int curve)
{
    static const ecc_fe_curve_t *const curves[] = { &ecc_fe_p256, &ecc_fe_p384 };

    if (curve >= (int)(sizeof(curves) / sizeof(curves[0]))) {
        return 1;
    }
    ecc_fe_init(&ecc, &fe, curves[curve]);
    return 0;
}

int ct_public_key(const uint8_t *private_key, uint8_t *public_key)
{
    return ecc_fe_public_key(&ecc, private_key, public_key);
}

int ct_ecdh(const uint8_t *private_key, const uint8_t *peer_public_key, uint8_t *shared)
{
    return ecc_fe_ecdh(&ecc, private_key, peer_public_key, shared);
}
