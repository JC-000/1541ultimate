/* tls_port_roots.c: the roots trust mode BUNDLE verifies against. In its own file so that a host test can give others. */
#include "tls_port.h"

const root_table_t *tls_port_roots(void)
{
    return &root_table_bundle;
}
