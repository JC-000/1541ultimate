#include <stdint.h>
void sntp_stop(void);
void sntp_init(void);
void sntp_setservername(uint8_t idx, const char *server);
