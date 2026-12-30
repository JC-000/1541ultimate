#include <time.h>
#include <stddef.h>
extern "C" time_t u1541_tls_time(time_t *t) { (void)t; return 1; }
extern "C" time_t wolf_glue_time(time_t *t) { (void)t; return 1; }
