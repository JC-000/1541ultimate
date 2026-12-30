/* What the engine asks of the module's radio code: whether there is an entropy source. Here that is the TRNG. */
#ifndef TLS_PORT_WIFI_MODEM_H
#define TLS_PORT_WIFI_MODEM_H
typedef enum { ENTROPY_NONE = 0, ENTROPY_TRNG = 1 } entropy_source_t;
int entropy_source(void);
#endif
