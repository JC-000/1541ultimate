// tls_backend.cc: which TLS back end is wanted. A stub policy: the build's default, and, in a build that links more
// than one back end (TLS_BACKEND_CHOICE), the bench setting "TLS Back End" in the network settings.

#include "tls_backend.h"
#include <stddef.h>
#if TLS_BACKEND_CHOICE
#include "network_config.h"
#endif

// The back ends this build links, and the one used when the bench setting does not name another of them.
// A build with TLS_SOFT links its back end beside the module's and uses it unless told otherwise. A device whose FPGA
// cannot run it then answers 90: there is no fall back to the module.
#ifndef TLS_BACKEND_LIST
#if defined(TLS_SOFT_MBEDTLS) && defined(TLS_SOFT_WOLFSSL) // TLS_SOFT=both, a bench build
#define TLS_BACKEND_LIST &tls_backend_offload, &tls_backend_mbedtls, &tls_backend_wolfssl
#elif defined(TLS_SOFT_MBEDTLS)
#define TLS_BACKEND_LIST &tls_backend_offload, &tls_backend_mbedtls
#elif defined(TLS_SOFT_WOLFSSL)
#define TLS_BACKEND_LIST &tls_backend_offload, &tls_backend_wolfssl
#else
#define TLS_BACKEND_LIST &tls_backend_offload
#endif
#endif
#ifndef TLS_BACKEND_DEFAULT
#if defined(TLS_SOFT_MBEDTLS)
#define TLS_BACKEND_DEFAULT TLS_BACKEND_ID_MBEDTLS
#elif defined(TLS_SOFT_WOLFSSL)
#define TLS_BACKEND_DEFAULT TLS_BACKEND_ID_WOLFSSL
#else
#define TLS_BACKEND_DEFAULT TLS_BACKEND_ID_MODULE
#endif
#endif

static const tls_backend_t *const backends[] = { TLS_BACKEND_LIST };

static const tls_backend_t *find_backend(int id)
{
    for (size_t i = 0; i < sizeof(backends) / sizeof(backends[0]); i++) {
        if (backends[i]->id == id) {
            return backends[i];
        }
    }
    return NULL;
}

const tls_backend_t *tls_backend_wanted(void)
{
    const tls_backend_t *wanted = NULL;
#if TLS_BACKEND_CHOICE
    // 0 is "Default", n is the back end with id n - 1. One that is not linked here is not an override; the id in
    // $23 says which back end really runs. No store yet (the target is a static object): the default.
    if (networkConfig.cfg) {
        wanted = find_backend(networkConfig.cfg->get_value(CFG_NETWORK_TLS_BACKEND) - 1);
    }
#endif
    if (!wanted) {
        wanted = find_backend(TLS_BACKEND_DEFAULT);
    }
    return wanted ? wanted : backends[0];
}
