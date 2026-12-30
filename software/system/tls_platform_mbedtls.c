#include <time.h>
#include "tls_startup_lib.h"
#include "ecc_psa_driver.h"
void ecc_psa_driver_lock(void) { }
void ecc_psa_driver_unlock(void) { }
int tls_platform_mbedtls_locks(void) { return 0; }
long long mbedtls_ms_time(void) { return 0; }
