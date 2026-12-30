// Two TLS back ends for tests only. Each counts its calls and passes them on to the pretend module of net_world.cc,
// so that whole sessions run through it; its availability, version and generation are its own.
#ifndef FAKE_BACKENDS_H_
#define FAKE_BACKENDS_H_

#include "tls_backend.h"

#define FAKE_A_ID TLS_BACKEND_ID_MBEDTLS
#define FAKE_B_ID TLS_BACKEND_ID_WOLFSSL

extern const tls_backend_t fake_backend_a;
extern const tls_backend_t fake_backend_b;
extern int fake_default_id; // the build default of this test binary

#endif /* FAKE_BACKENDS_H_ */
