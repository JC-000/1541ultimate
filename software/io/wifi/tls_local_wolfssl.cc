// tls_local_wolfssl.cc: the second copy of tls_local.cc, over the wolfSSL engine, in a build that links both engines
// (TLS_SOFT=both, system/tls_soft.mk). A build with wolfSSL alone compiles tls_local.cc only.

#include "tls_engine_wolf_names.h"
#define TLS_LOCAL_LIB    TLS_SOFT_LIB_WOLFSSL
#define TLS_LOCAL_ID     TLS_BACKEND_ID_WOLFSSL
#define TLS_LOCAL_NAME   "wolfSSL"
#define TLS_LOCAL_TABLE  tls_backend_wolfssl
#include "tls_local.cc"
