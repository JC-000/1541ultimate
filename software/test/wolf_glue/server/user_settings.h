/* The test server: the shipping configuration plus the server side and software
 * ECC, which it needs to sign. Never part of the firmware. */
#ifndef WOLF_GLUE_SERVER_SETTINGS_H
#define WOLF_GLUE_SERVER_SETTINGS_H
#include "../../../system/wolfssl/user_settings.h"
#undef NO_WOLFSSL_SERVER
#undef WOLF_CRYPTO_CB_ONLY_ECC
#undef WOLF_CRYPTO_CB_ONLY_CURVE25519
#undef NO_FILESYSTEM
#undef WOLFSSL_NO_PEM
#undef WOLFSSL_RSA_PUBLIC_ONLY
#endif
