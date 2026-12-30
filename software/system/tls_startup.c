#include "tls_startup.h"
tls_soft_result_t tls_soft_prepare(tls_soft_lib_t lib) { (void)lib; return TLS_SOFT_OK; }
tls_soft_result_t tls_soft_before_handshake(tls_soft_lib_t lib) { (void)lib; return TLS_SOFT_OK; }
int tls_soft_entropy_lost(void) { return 0; }
unsigned tls_soft_stack_free(void) { return 0; }
