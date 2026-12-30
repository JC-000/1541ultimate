/* Stand-in for the ESP-IDF sdkconfig: what tls_engine.c tests, taken from the Mbed TLS configuration actually built. */
#ifndef TLS_PORT_SDKCONFIG_H
#define TLS_PORT_SDKCONFIG_H
#include "mbedtls/build_info.h"
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_3 1
#endif
#ifdef MBEDTLS_SSL_PROTO_TLS1_2
#define CONFIG_MBEDTLS_SSL_PROTO_TLS1_2 1
#endif
#ifdef MBEDTLS_HAVE_TIME_DATE
#define CONFIG_MBEDTLS_HAVE_TIME_DATE 1
#endif
#define CONFIG_MBEDTLS_CERTIFICATE_BUNDLE 0 // no ESP-IDF bundle: BUNDLE uses software/system/trust_roots
#endif
