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
/* signing in software needs more room than the client has without RSA */
#ifdef NO_RSA
  #undef WOLFSSL_SP_MATH
  #define WOLFSSL_SP_MATH_ALL
  #undef SP_INT_BITS
  #define SP_INT_BITS 1024
#endif
#undef WOLFSSL_RSA_PUBLIC_ONLY
/* to send the chains with keys that the client has to refuse */
#undef WOLFSSL_MIN_RSA_BITS
#define WOLFSSL_MIN_RSA_BITS 1024
#endif
